use crate::crypto::to_eip55_checksum;
use crate::domain::AtomicAmount;
use crate::tx_signer::{
    SecretKeyBytes, SignedTxReceipt, SignerError, TransferIntent, TxConfirmation,
};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use tiny_keccak::{Hasher, Keccak};
use tracing::warn;

#[derive(Debug, Clone)]
pub struct Eip1559Tx {
    pub chain_id: u64,
    pub nonce: u64,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub gas_limit: u64,
    pub to: [u8; 20],
    pub value: u128,
    pub data: Vec<u8>,
}

/// Derive EIP-55 checksummed EVM address from a 32-byte secp256k1 private key.
pub fn evm_address_from_key(key: &SecretKeyBytes) -> Result<String, SignerError> {
    let signing = SigningKey::from_bytes((&key.0).into())
        .map_err(|e| SignerError::Permanent(format!("invalid secp256k1 key: {e}")))?;
    let addr20 = verifying_key_to_addr20(signing.verifying_key())?;
    Ok(to_eip55_checksum(&addr20))
}

fn verifying_key_to_addr20(vk: &VerifyingKey) -> Result<[u8; 20], SignerError> {
    let uncompressed = vk.to_encoded_point(false);
    let bytes = uncompressed.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(SignerError::Permanent(
            "unexpected secp256k1 public key".into(),
        ));
    }
    let hash = keccak256(&bytes[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

pub fn parse_evm_addr20(addr: &str) -> Result<[u8; 20], SignerError> {
    let clean = addr
        .trim()
        .strip_prefix("0x")
        .or_else(|| addr.trim().strip_prefix("0X"))
        .unwrap_or(addr.trim());
    let raw = hex::decode(clean)
        .map_err(|e| SignerError::Permanent(format!("invalid EVM address {addr}: {e}")))?;
    if raw.len() != 20 {
        return Err(SignerError::Permanent(format!(
            "EVM address must be 20 bytes: {addr}"
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// Encode ERC-20 `transfer(address,uint256)` calldata (68 bytes).
pub fn encode_erc20_transfer_data(to: [u8; 20], amount: u128) -> Vec<u8> {
    let mut data = Vec::with_capacity(68);
    // keccak256("transfer(address,uint256)")[..4] = 0xa9059cbb
    data.extend_from_slice(&[0xa9, 0x05, 0x9c, 0xbb]);
    data.extend_from_slice(&[0u8; 12]);
    data.extend_from_slice(&to);
    data.extend_from_slice(&[0u8; 16]);
    data.extend_from_slice(&amount.to_be_bytes());
    data
}

/// Sign an EIP-1559 (Type 2) transaction in pure Rust and return `(tx_hash_0x, raw_tx_0x)`.
/// Performs immediate local public-key recovery self-check before returning.
pub fn sign_eip1559_tx(
    tx: &Eip1559Tx,
    key: &SecretKeyBytes,
) -> Result<(String, String), SignerError> {
    let signing = SigningKey::from_bytes((&key.0).into())
        .map_err(|e| SignerError::Permanent(format!("invalid secp256k1 key: {e}")))?;
    let expected_sender = verifying_key_to_addr20(signing.verifying_key())?;

    let unsigned_items = vec![
        rlp_encode_u64(tx.chain_id),
        rlp_encode_u64(tx.nonce),
        rlp_encode_u128(tx.max_priority_fee_per_gas),
        rlp_encode_u128(tx.max_fee_per_gas),
        rlp_encode_u64(tx.gas_limit),
        rlp_encode_bytes(&tx.to),
        rlp_encode_u128(tx.value),
        rlp_encode_bytes(&tx.data),
        rlp_encode_list(&[]), // empty accessList
    ];

    let mut sighash_payload = Vec::with_capacity(128);
    sighash_payload.push(0x02);
    sighash_payload.extend_from_slice(&rlp_encode_list(&unsigned_items));
    let sighash = keccak256(&sighash_payload);

    let (sig, rec_id): (Signature, RecoveryId) = signing
        .sign_prehash_recoverable(&sighash)
        .map_err(|e| SignerError::Permanent(format!("ecdsa sign failed: {e}")))?;

    if sig.normalize_s().is_some() {
        return Err(SignerError::Permanent(
            "non-canonical high-s ECDSA signature produced".into(),
        ));
    }

    // Self-verify signature recovery locally before broadcasting
    let recovered = VerifyingKey::recover_from_prehash(&sighash, &sig, rec_id)
        .map_err(|e| SignerError::Permanent(format!("signature self-check failed: {e}")))?;
    if verifying_key_to_addr20(&recovered)? != expected_sender {
        return Err(SignerError::Permanent(
            "recovered sender address mismatch on signed EIP-1559 tx".into(),
        ));
    }

    let sig_bytes = sig.to_bytes();
    let r_trimmed = strip_leading_zeros(&sig_bytes[..32]);
    let s_trimmed = strip_leading_zeros(&sig_bytes[32..64]);
    let y_parity: u64 = u64::from(rec_id.is_y_odd());

    let mut signed_items = unsigned_items;
    signed_items.push(rlp_encode_u64(y_parity));
    signed_items.push(rlp_encode_bytes(r_trimmed));
    signed_items.push(rlp_encode_bytes(s_trimmed));

    let mut signed_raw = Vec::with_capacity(256);
    signed_raw.push(0x02);
    signed_raw.extend_from_slice(&rlp_encode_list(&signed_items));

    let tx_hash = keccak256(&signed_raw);
    Ok((
        format!("0x{}", hex::encode(tx_hash)),
        format!("0x{}", hex::encode(signed_raw)),
    ))
}

/// Query native EVM coin balance (`eth_getBalance`).
pub async fn get_native_balance(
    http: &Client,
    rpc_urls: &[String],
    address: &str,
) -> Result<u128, SignerError> {
    let val = evm_rpc_call(http, rpc_urls, "eth_getBalance", json!([address, "latest"])).await?;
    parse_hex_u128(val.as_str().unwrap_or_default())
}

/// Query ERC-20 `balanceOf(address)` via `eth_call`.
pub async fn get_erc20_balance(
    http: &Client,
    rpc_urls: &[String],
    contract: &str,
    owner: &str,
) -> Result<u128, SignerError> {
    let owner20 = parse_evm_addr20(owner)?;
    let mut call_data = Vec::with_capacity(36);
    // keccak256("balanceOf(address)")[..4] = 0x70a08231
    call_data.extend_from_slice(&[0x70, 0xa0, 0x82, 0x31]);
    call_data.extend_from_slice(&[0u8; 12]);
    call_data.extend_from_slice(&owner20);
    let val = evm_rpc_call(
        http,
        rpc_urls,
        "eth_call",
        json!([
            {
                "to": contract,
                "data": format!("0x{}", hex::encode(call_data)),
            },
            "latest"
        ]),
    )
    .await?;
    parse_hex_u128(val.as_str().unwrap_or_default())
}

/// Estimate current EIP-1559 fees `(max_priority_fee_per_gas, max_fee_per_gas)` from RPC.
pub async fn estimate_eip1559_fees(
    http: &Client,
    rpc_urls: &[String],
) -> Result<(u128, u128), SignerError> {
    let gas_price_v = evm_rpc_call(http, rpc_urls, "eth_gasPrice", json!([])).await?;
    let gas_price = parse_hex_u128(gas_price_v.as_str().unwrap_or_default())?;

    let priority = match evm_rpc_call(http, rpc_urls, "eth_maxPriorityFeePerGas", json!([])).await {
        Ok(v) => parse_hex_u128(v.as_str().unwrap_or_default()).unwrap_or(1_500_000_000),
        Err(_) => (gas_price / 10).max(100_000_000),
    };
    // Provide a natural wallet-like buffer (1.25x–1.45x) above current gasPrice
    let fee_mult: u128 = rand::Rng::gen_range(&mut rand::thread_rng(), 125u128..=145u128);
    let max_fee = gas_price
        .saturating_mul(fee_mult)
        .checked_div(100)
        .unwrap_or(gas_price)
        .max(priority.saturating_add(gas_price));
    Ok((priority.min(max_fee), max_fee.max(1)))
}

/// Build, sign, self-verify, and optionally broadcast an EVM native or ERC-20 transfer.
pub async fn sign_and_broadcast_evm(
    http: &Client,
    rpc_urls: &[String],
    intent: &TransferIntent,
    key: &SecretKeyBytes,
    dry_run: bool,
) -> Result<SignedTxReceipt, SignerError> {
    let expected_chain_id = intent
        .chain
        .evm_chain_id(intent.network)
        .ok_or_else(|| SignerError::Permanent(format!("not an EVM chain: {}", intent.chain)))?;

    let rpc_chain_id_v = evm_rpc_call(http, rpc_urls, "eth_chainId", json!([])).await?;
    let rpc_chain_id = parse_hex_u64(rpc_chain_id_v.as_str().unwrap_or_default())?;
    if rpc_chain_id != expected_chain_id {
        return Err(SignerError::Permanent(format!(
            "RPC chainId mismatch: expected {} ({} {}), got {}",
            expected_chain_id, intent.chain, intent.network, rpc_chain_id
        )));
    }

    let from_address = evm_address_from_key(key)?;
    if intent.amount_atomic.0 == 0 {
        return Err(SignerError::Permanent(
            "EVM transfer amount must be > 0".into(),
        ));
    }
    if from_address.eq_ignore_ascii_case(intent.to_address.trim()) {
        return Err(SignerError::Permanent(format!(
            "refusing self-transfer on {}: sender == destination ({from_address})",
            intent.chain
        )));
    }
    let to_addr20 = parse_evm_addr20(&intent.to_address)?;

    let (tx_to, tx_value, tx_data, default_gas) = if let Some(ref contract) = intent.contract {
        let contract20 = parse_evm_addr20(contract)?;
        let token_bal = get_erc20_balance(http, rpc_urls, contract, &from_address).await?;
        if token_bal < intent.amount_atomic.0 {
            return Err(SignerError::Permanent(format!(
                "insufficient {} balance on {}: have {}, need {}",
                intent.asset, from_address, token_bal, intent.amount_atomic.0
            )));
        }
        (
            contract20,
            0u128,
            encode_erc20_transfer_data(to_addr20, intent.amount_atomic.0),
            65_000u64,
        )
    } else {
        (to_addr20, intent.amount_atomic.0, Vec::new(), 21_000u64)
    };

    let nonce_v = evm_rpc_call(
        http,
        rpc_urls,
        "eth_getTransactionCount",
        json!([from_address, "pending"]),
    )
    .await?;
    let nonce = parse_hex_u64(nonce_v.as_str().unwrap_or_default())?;

    let (max_priority_fee, max_fee) = estimate_eip1559_fees(http, rpc_urls).await?;

    let mut estimate_obj = json!({
        "from": from_address,
        "to": to_eip55_checksum(&tx_to),
        "value": format!("0x{tx_value:x}"),
    });
    if !tx_data.is_empty() {
        estimate_obj["data"] = json!(format!("0x{}", hex::encode(&tx_data)));
    }
    let gas_limit = if tx_data.is_empty() {
        // Standard native ETH transfer gas limit matches all mainstream wallets (21,000)
        21_000
    } else {
        match evm_rpc_call(http, rpc_urls, "eth_estimateGas", json!([estimate_obj])).await {
            Ok(v) => {
                let est = parse_hex_u64(v.as_str().unwrap_or_default()).unwrap_or(default_gas);
                let buf: u64 = rand::Rng::gen_range(&mut rand::thread_rng(), 115u64..=128u64);
                let padded = (est.saturating_mul(buf) / 100).max(21_000);
                // Round up to clean 100-gas increments like mainstream wallets
                padded.div_ceil(100) * 100
            }
            Err(SignerError::Permanent(msg)) => return Err(SignerError::Permanent(msg)),
            Err(_) => default_gas.max(21_000),
        }
    };

    let max_gas_cost = max_fee.saturating_mul(u128::from(gas_limit));
    let native_bal = get_native_balance(http, rpc_urls, &from_address).await?;
    let required_native = tx_value.saturating_add(max_gas_cost);
    if native_bal < required_native {
        return Err(SignerError::Permanent(format!(
            "insufficient native gas/balance on {}: have {}, need {} (value {} + max_gas {})",
            from_address, native_bal, required_native, tx_value, max_gas_cost
        )));
    }

    let tx = Eip1559Tx {
        chain_id: expected_chain_id,
        nonce,
        max_priority_fee_per_gas: max_priority_fee,
        max_fee_per_gas: max_fee,
        gas_limit,
        to: tx_to,
        value: tx_value,
        data: tx_data,
    };

    let (local_tx_hash, raw_tx) = sign_eip1559_tx(&tx, key)?;
    if dry_run {
        return Ok(SignedTxReceipt {
            tx_hash: local_tx_hash,
            from_address,
            raw_tx,
            estimated_fee_atomic: Some(AtomicAmount(max_gas_cost)),
            broadcasted: false,
        });
    }

    match evm_rpc_call(http, rpc_urls, "eth_sendRawTransaction", json!([raw_tx])).await {
        Ok(sent) => {
            let rpc_tx_hash = sent
                .as_str()
                .map(ToOwned::to_owned)
                .unwrap_or(local_tx_hash);
            Ok(SignedTxReceipt {
                tx_hash: rpc_tx_hash,
                from_address,
                raw_tx,
                estimated_fee_atomic: Some(AtomicAmount(max_gas_cost)),
                broadcasted: true,
            })
        }
        Err(err) => {
            let lower = err.to_string().to_ascii_lowercase();
            // If RPC failover reports the tx is already known in mempool, broadcast succeeded!
            if lower.contains("already known") || lower.contains("known transaction") {
                return Ok(SignedTxReceipt {
                    tx_hash: local_tx_hash,
                    from_address,
                    raw_tx,
                    estimated_fee_atomic: Some(AtomicAmount(max_gas_cost)),
                    broadcasted: true,
                });
            }
            if matches!(err, SignerError::Permanent(_)) {
                return Err(err);
            }
            // Ambiguous network/timeout error during broadcast: check mempool/chain once before declaring BroadcastUncertain (NEVER auto-retry!)
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Ok(tx_obj) = evm_rpc_call(
                http,
                rpc_urls,
                "eth_getTransactionByHash",
                json!([local_tx_hash]),
            )
            .await
                && !tx_obj.is_null()
            {
                return Ok(SignedTxReceipt {
                    tx_hash: local_tx_hash,
                    from_address,
                    raw_tx,
                    estimated_fee_atomic: Some(AtomicAmount(max_gas_cost)),
                    broadcasted: true,
                });
            }
            Err(SignerError::BroadcastUncertain {
                tx_hash: local_tx_hash,
                message: err.to_string(),
            })
        }
    }
}

/// Poll confirmation status for a broadcasted EVM transaction.
pub async fn check_evm_tx_confirmation(
    http: &Client,
    rpc_urls: &[String],
    tx_hash: &str,
    required_confirmations: u64,
) -> Result<TxConfirmation, SignerError> {
    let receipt = evm_rpc_call(
        http,
        rpc_urls,
        "eth_getTransactionReceipt",
        json!([tx_hash]),
    )
    .await?;
    if receipt.is_null() {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic: None,
            error: None,
        });
    }

    let status = receipt.get("status").and_then(Value::as_str);
    let gas_used = receipt
        .get("gasUsed")
        .and_then(Value::as_str)
        .and_then(|s| parse_hex_u128(s).ok());
    let eff_price = receipt
        .get("effectiveGasPrice")
        .and_then(Value::as_str)
        .and_then(|s| parse_hex_u128(s).ok());
    let fee_atomic = match (gas_used, eff_price) {
        (Some(g), Some(p)) => Some(AtomicAmount(g.saturating_mul(p))),
        _ => None,
    };

    if status != Some("0x1") {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: true,
            fee_atomic,
            error: Some(format!(
                "EVM transaction reverted on-chain (status={status:?})"
            )),
        });
    }

    let Some(blk_hex) = receipt.get("blockNumber").and_then(Value::as_str) else {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic,
            error: None,
        });
    };
    let blk_num = parse_hex_u64(blk_hex)?;
    let tip_v = evm_rpc_call(http, rpc_urls, "eth_blockNumber", json!([])).await?;
    let tip = parse_hex_u64(tip_v.as_str().unwrap_or_default())?;
    let confs = tip.saturating_sub(blk_num) + 1;

    Ok(TxConfirmation {
        confirmed: confs >= required_confirmations.max(1),
        failed_on_chain: false,
        fee_atomic,
        error: None,
    })
}

#[derive(Deserialize)]
struct RpcResp {
    result: Option<Value>,
    error: Option<RpcErr>,
}

#[derive(Deserialize)]
struct RpcErr {
    code: i64,
    message: String,
}

async fn evm_rpc_call(
    http: &Client,
    rpc_urls: &[String],
    method: &str,
    params: Value,
) -> Result<Value, SignerError> {
    if rpc_urls.is_empty() {
        return Err(SignerError::Permanent(format!(
            "no EVM RPC URLs configured for {method}"
        )));
    }
    let mut last_err = String::new();
    for (i, url) in rpc_urls.iter().enumerate() {
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        match http.post(url).json(&body).send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok) => match ok.json::<RpcResp>().await {
                    Ok(parsed) => {
                        if let Some(err) = parsed.error {
                            // Nonce / insufficient funds / execution reverted errors are permanent on estimate & broadcast
                            last_err = format!("rpc error {}: {}", err.code, err.message);
                            let lower = err.message.to_ascii_lowercase();
                            if (method == "eth_sendRawTransaction" || method == "eth_estimateGas")
                                && (lower.contains("insufficient funds")
                                    || lower.contains("nonce too low")
                                    || lower.contains("intrinsic gas")
                                    || lower.contains("execution reverted")
                                    || lower.contains("revert"))
                            {
                                return Err(SignerError::Permanent(last_err));
                            }
                        } else if let Some(result) = parsed.result {
                            return Ok(result);
                        } else {
                            last_err = "empty rpc result".into();
                        }
                    }
                    Err(e) => last_err = e.to_string(),
                },
                Err(e) => last_err = e.to_string(),
            },
            Err(e) => last_err = e.to_string(),
        }
        if i + 1 < rpc_urls.len() {
            warn!(method, url, error = %last_err, "evm signer rpc failed, failing over");
        }
    }
    Err(SignerError::Transient(format!(
        "evm rpc {method} failed across all endpoints: {last_err}"
    )))
}

// ──────────────────────── Minimal Pure-Rust RLP Encoder ────────────────────────

pub fn rlp_encode_bytes(data: &[u8]) -> Vec<u8> {
    if data.len() == 1 && data[0] < 0x80 {
        return vec![data[0]];
    }
    if data.len() <= 55 {
        let mut out = Vec::with_capacity(1 + data.len());
        out.push(0x80 + data.len() as u8);
        out.extend_from_slice(data);
        out
    } else {
        let len_bytes = u64_to_min_be_bytes(data.len() as u64);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + data.len());
        out.push(0xb7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(data);
        out
    }
}

pub fn rlp_encode_u64(v: u64) -> Vec<u8> {
    if v == 0 {
        vec![0x80]
    } else {
        rlp_encode_bytes(&u64_to_min_be_bytes(v))
    }
}

pub fn rlp_encode_u128(v: u128) -> Vec<u8> {
    if v == 0 {
        vec![0x80]
    } else {
        let be = v.to_be_bytes();
        rlp_encode_bytes(strip_leading_zeros(&be))
    }
}

pub fn rlp_encode_list(items: &[Vec<u8>]) -> Vec<u8> {
    let total_len: usize = items.iter().map(Vec::len).sum();
    let mut payload = Vec::with_capacity(total_len);
    for item in items {
        payload.extend_from_slice(item);
    }
    if total_len <= 55 {
        let mut out = Vec::with_capacity(1 + total_len);
        out.push(0xc0 + total_len as u8);
        out.extend_from_slice(&payload);
        out
    } else {
        let len_bytes = u64_to_min_be_bytes(total_len as u64);
        let mut out = Vec::with_capacity(1 + len_bytes.len() + total_len);
        out.push(0xf7 + len_bytes.len() as u8);
        out.extend_from_slice(&len_bytes);
        out.extend_from_slice(&payload);
        out
    }
}

fn u64_to_min_be_bytes(v: u64) -> Vec<u8> {
    let be = v.to_be_bytes();
    strip_leading_zeros(&be).to_vec()
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_non_zero = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len());
    &bytes[first_non_zero..]
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn parse_hex_u64(s: &str) -> Result<u64, SignerError> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    if clean.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(clean, 16)
        .map_err(|e| SignerError::Transient(format!("invalid hex u64 {s}: {e}")))
}

fn parse_hex_u128(s: &str) -> Result<u128, SignerError> {
    let clean = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim());
    if clean.is_empty() {
        return Ok(0);
    }
    let trimmed = clean.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(trimmed, 16)
        .map_err(|e| SignerError::Transient(format!("invalid hex u128 {s}: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_signer::parse_hex_privkey;

    #[test]
    fn rlp_and_eip1559_signing_self_verifies() {
        // Hardhat/Anvil well-known test key #0
        let key =
            parse_hex_privkey("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let addr = evm_address_from_key(&key).unwrap();
        assert_eq!(addr, "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266");

        let to = parse_evm_addr20("0x70997970C51812dc3A010C7d01b50e0d17dc79C8").unwrap();
        let data = encode_erc20_transfer_data(to, 19_990_000);
        assert_eq!(data.len(), 68);
        assert_eq!(&data[..4], &[0xa9, 0x05, 0x9c, 0xbb]);

        let tx = Eip1559Tx {
            chain_id: 11_155_111,
            nonce: 7,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 25_000_000_000,
            gas_limit: 65_000,
            to: parse_evm_addr20("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06").unwrap(),
            value: 0,
            data,
        };

        let (tx_hash, raw_tx) = sign_eip1559_tx(&tx, &key).unwrap();
        assert!(tx_hash.starts_with("0x") && tx_hash.len() == 66);
        assert!(raw_tx.starts_with("0x02"));
    }

    #[test]
    fn rlp_matches_ethereum_vectors() {
        assert_eq!(rlp_encode_bytes(b"dog"), vec![0x83, b'd', b'o', b'g']);
        assert_eq!(rlp_encode_u64(0), vec![0x80]);
        assert_eq!(rlp_encode_u64(15), vec![0x0f]);
        assert_eq!(rlp_encode_u64(1024), vec![0x82, 0x04, 0x00]);
        assert_eq!(rlp_encode_list(&[]), vec![0xc0]);
    }
}
