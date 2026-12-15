use crate::crypto::derive_solana_ata;
use crate::domain::AtomicAmount;
use crate::tx_signer::{
    SecretKeyBytes, SignedTxReceipt, SignerError, TransferIntent, TxConfirmation,
    sanitize_reqwest_error, sanitize_url_for_log,
};
use ed25519_dalek::{Signer, SigningKey};
use reqwest::Client;
use serde_json::{Value, json};
use tracing::warn;

const SYSTEM_PROGRAM_ID: &str = "11111111111111111111111111111111";
const TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const ATA_PROGRAM_ID: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// Derive Solana Base58 public key from a 32-byte Ed25519 signing seed.
pub fn sol_address_from_key(key: &SecretKeyBytes) -> String {
    let signing = SigningKey::from_bytes(&key.0);
    bs58::encode(signing.verifying_key().as_bytes()).into_string()
}

fn decode_pubkey32(b58: &str) -> Result<[u8; 32], SignerError> {
    let bytes = bs58::decode(b58.trim())
        .into_vec()
        .map_err(|e| SignerError::Permanent(format!("invalid Solana pubkey {b58}: {e}")))?;
    if bytes.len() != 32 {
        return Err(SignerError::Permanent(format!(
            "Solana pubkey must be 32 bytes: {b58}"
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

#[derive(Clone)]
struct AccountMeta {
    pubkey: [u8; 32],
    is_signer: bool,
    is_writable: bool,
}

struct Instruction {
    program_id: [u8; 32],
    accounts: Vec<AccountMeta>,
    data: Vec<u8>,
}

/// Build and sign a Solana Legacy Transaction supporting separate `fee_payer` and `authority` signers
/// (enables zero-top-up SPL sweeping from derived deposit addresses using a dedicated fee payer!).
fn build_and_sign_sol_tx(
    instructions: &[Instruction],
    recent_blockhash_b58: &str,
    fee_payer: &SecretKeyBytes,
    extra_signers: &[&SecretKeyBytes],
) -> Result<(String, String), SignerError> {
    let blockhash = decode_pubkey32(recent_blockhash_b58)?;
    let fee_payer_sk = SigningKey::from_bytes(&fee_payer.0);
    let fee_payer_pk = fee_payer_sk.verifying_key().to_bytes();

    // Collect signer map (pubkey -> SigningKey)
    let mut signer_keys: Vec<([u8; 32], SigningKey)> = vec![(fee_payer_pk, fee_payer_sk)];
    for sk_bytes in extra_signers {
        let sk = SigningKey::from_bytes(&sk_bytes.0);
        let pk = sk.verifying_key().to_bytes();
        if !signer_keys.iter().any(|(existing, _)| *existing == pk) {
            signer_keys.push((pk, sk));
        }
    }

    // Deduplicate all accounts, upgrading signer/writable flags when referenced multiple times
    let mut metas: Vec<AccountMeta> = vec![AccountMeta {
        pubkey: fee_payer_pk,
        is_signer: true,
        is_writable: true,
    }];

    let upsert = |list: &mut Vec<AccountMeta>, pk: [u8; 32], is_signer: bool, is_writable: bool| {
        if let Some(m) = list.iter_mut().find(|m| m.pubkey == pk) {
            m.is_signer |= is_signer;
            m.is_writable |= is_writable;
        } else {
            list.push(AccountMeta {
                pubkey: pk,
                is_signer,
                is_writable,
            });
        }
    };

    for ix in instructions {
        for acc in &ix.accounts {
            upsert(&mut metas, acc.pubkey, acc.is_signer, acc.is_writable);
        }
        upsert(&mut metas, ix.program_id, false, false);
    }

    // Sort according to Solana Legacy Message header spec:
    // 1. fee_payer (writable signer, index 0)
    // 2. other writable signers
    // 3. readonly signers
    // 4. writable non-signers
    // 5. readonly non-signers
    let mut writable_signers = Vec::new();
    let mut readonly_signers = Vec::new();
    let mut writable_non_signers = Vec::new();
    let mut readonly_non_signers = Vec::new();

    for m in metas {
        if m.pubkey == fee_payer_pk {
            writable_signers.insert(0, m);
        } else if m.is_signer && m.is_writable {
            writable_signers.push(m);
        } else if m.is_signer {
            readonly_signers.push(m);
        } else if m.is_writable {
            writable_non_signers.push(m);
        } else {
            readonly_non_signers.push(m);
        }
    }

    let num_required_signatures = (writable_signers.len() + readonly_signers.len()) as u8;
    let num_readonly_signed = readonly_signers.len() as u8;
    let num_readonly_unsigned = readonly_non_signers.len() as u8;

    let mut ordered_keys: Vec<[u8; 32]> = Vec::new();
    for m in writable_signers
        .into_iter()
        .chain(readonly_signers)
        .chain(writable_non_signers)
        .chain(readonly_non_signers)
    {
        ordered_keys.push(m.pubkey);
    }

    let index_of = |pk: [u8; 32]| -> Result<u8, SignerError> {
        let pos = ordered_keys.iter().position(|k| *k == pk).ok_or_else(|| {
            SignerError::Permanent("account missing from compiled message".into())
        })?;
        u8::try_from(pos)
            .map_err(|_| SignerError::Permanent("too many accounts in Solana tx".into()))
    };

    // Serialize Message
    let mut msg = Vec::with_capacity(256);
    msg.push(num_required_signatures);
    msg.push(num_readonly_signed);
    msg.push(num_readonly_unsigned);
    encode_short_u16(&mut msg, ordered_keys.len() as u16);
    for k in &ordered_keys {
        msg.extend_from_slice(k);
    }
    msg.extend_from_slice(&blockhash);
    encode_short_u16(&mut msg, instructions.len() as u16);

    for ix in instructions {
        msg.push(index_of(ix.program_id)?);
        encode_short_u16(&mut msg, ix.accounts.len() as u16);
        for acc in &ix.accounts {
            msg.push(index_of(acc.pubkey)?);
        }
        encode_short_u16(&mut msg, ix.data.len() as u16);
        msg.extend_from_slice(&ix.data);
    }

    // Sign with each required signer in exact ordered_keys[0..num_required_signatures] order
    let mut wire = Vec::with_capacity(1 + 64 * (num_required_signatures as usize) + msg.len());
    encode_short_u16(&mut wire, u16::from(num_required_signatures));

    let mut primary_sig_b58 = String::new();
    for (i, req_pk) in ordered_keys
        .iter()
        .take(num_required_signatures as usize)
        .enumerate()
    {
        let (_, sk) = signer_keys
            .iter()
            .find(|(pk, _)| pk == req_pk)
            .ok_or_else(|| {
                SignerError::Permanent("missing required Solana signing key for transaction".into())
            })?;
        let sig = sk.sign(&msg);
        if i == 0 {
            primary_sig_b58 = bs58::encode(sig.to_bytes()).into_string();
        }
        wire.extend_from_slice(&sig.to_bytes());
    }
    wire.extend_from_slice(&msg);

    Ok((primary_sig_b58, base64_encode(&wire)))
}

/// Query native SOL balance in lamports (1 SOL = 1_000_000_000 lamports).
pub async fn get_sol_balance(
    http: &Client,
    rpc_urls: &[String],
    address_b58: &str,
) -> Result<u128, SignerError> {
    let val = sol_rpc_call(
        http,
        rpc_urls,
        "getBalance",
        json!([address_b58, {"commitment": "confirmed"}]),
    )
    .await?;
    Ok(val.get("value").and_then(Value::as_u64).unwrap_or(0) as u128)
}

/// Query SPL Token balance for `owner`'s ATA of `mint` (returns 0 if ATA does not exist yet).
pub async fn get_spl_balance(
    http: &Client,
    rpc_urls: &[String],
    owner_b58: &str,
    mint_b58: &str,
) -> Result<u128, SignerError> {
    let ata = derive_solana_ata(owner_b58, mint_b58)
        .map_err(|e| SignerError::Permanent(e.to_string()))?;
    match sol_rpc_call(
        http,
        rpc_urls,
        "getTokenAccountBalance",
        json!([ata, {"commitment": "confirmed"}]),
    )
    .await
    {
        Ok(val) => {
            let amt_s = val
                .pointer("/value/amount")
                .and_then(Value::as_str)
                .unwrap_or("0");
            amt_s
                .parse::<u128>()
                .map_err(|e| SignerError::Transient(format!("parse SPL balance: {e}")))
        }
        Err(SignerError::Permanent(msg)) if msg.contains("could not find account") => Ok(0),
        Err(SignerError::Transient(msg)) if msg.contains("could not find account") => Ok(0),
        Err(e) => Err(e),
    }
}

/// Build, sign, and optionally broadcast a Solana native SOL or SPL Token transfer.
/// `authority_key` owns the funds; `fee_payer_key` pays the tx fee (pass the same key for normal hot-wallet payouts,
/// or a dedicated gas funder key when sweeping derived deposit addresses).
pub async fn sign_and_broadcast_sol(
    http: &Client,
    rpc_urls: &[String],
    intent: &TransferIntent,
    authority_key: &SecretKeyBytes,
    fee_payer_key: &SecretKeyBytes,
    dry_run: bool,
) -> Result<SignedTxReceipt, SignerError> {
    sign_and_broadcast_sol_with_ata_creation(
        http,
        rpc_urls,
        intent,
        authority_key,
        fee_payer_key,
        dry_run,
        true,
    )
    .await
}

/// Signs and broadcasts a Solana SOL or SPL transfer with explicit control over whether
/// `CreateAssociatedTokenAccountIdempotent` is included.
/// Omitting ATA creation when the signer already verified `dst_ata` exists closes the
/// `CloseAccount` TOCTOU and pre-funded System-Account rent-harvesting bypasses completely.
pub async fn sign_and_broadcast_sol_with_ata_creation(
    http: &Client,
    rpc_urls: &[String],
    intent: &TransferIntent,
    authority_key: &SecretKeyBytes,
    fee_payer_key: &SecretKeyBytes,
    dry_run: bool,
    create_ata_if_missing: bool,
) -> Result<SignedTxReceipt, SignerError> {
    let from_address = sol_address_from_key(authority_key);
    let fee_payer_address = sol_address_from_key(fee_payer_key);
    let verified_urls = verify_sol_rpc_urls_network(http, rpc_urls, intent.network).await?;
    let rpc_urls = verified_urls.as_slice();
    if intent.amount_atomic.0 == 0 {
        return Err(SignerError::Permanent(
            "Solana transfer amount must be > 0".into(),
        ));
    }
    if from_address == intent.to_address.trim() {
        return Err(SignerError::Permanent(format!(
            "refusing self-transfer on Solana: sender == destination ({from_address})"
        )));
    }
    let amount_u64 = u64::try_from(intent.amount_atomic.0)
        .map_err(|_| SignerError::Permanent("Solana amount exceeds u64".into()))?;

    let from_pk = decode_pubkey32(&from_address)?;
    let fee_payer_pk = decode_pubkey32(&fee_payer_address)?;
    let to_pk = decode_pubkey32(&intent.to_address)?;
    let sys_prog = decode_pubkey32(SYSTEM_PROGRAM_ID)?;

    let mut instructions = Vec::new();

    if let Some(ref mint) = intent.contract {
        // Guard against nested ATA-of-an-ATA token burn: if a caller mistakenly passes an SPL Token
        // Account (ATA) or executable program as `to_address`, deriving an ATA owned by a Tokenkeg
        // account would permanently burn both the SPL tokens and ATA rent.
        validate_sol_spl_recipient_owner(http, rpc_urls, &intent.to_address).await?;

        let spl_bal = get_spl_balance(http, rpc_urls, &from_address, mint).await?;
        if spl_bal < intent.amount_atomic.0 {
            return Err(SignerError::Permanent(format!(
                "insufficient SPL {} balance on {}: have {}, need {}",
                intent.asset, from_address, spl_bal, intent.amount_atomic.0
            )));
        }

        let mint_pk = decode_pubkey32(mint)?;
        let token_prog = decode_pubkey32(TOKEN_PROGRAM_ID)?;
        let ata_prog = decode_pubkey32(ATA_PROGRAM_ID)?;

        let src_ata = derive_solana_ata(&from_address, mint)
            .map_err(|e| SignerError::Permanent(e.to_string()))?;
        let dst_ata = derive_solana_ata(&intent.to_address, mint)
            .map_err(|e| SignerError::Permanent(e.to_string()))?;
        let src_ata_pk = decode_pubkey32(&src_ata)?;
        let dst_ata_pk = decode_pubkey32(&dst_ata)?;

        // 1. CreateAssociatedTokenAccountIdempotent (data = [1]): ONLY included when explicitly budgeted
        //    so a CloseAccount TOCTOU or pre-funded System-Program PDA can never silently drain SOL rent.
        if create_ata_if_missing {
            instructions.push(Instruction {
                program_id: ata_prog,
                accounts: vec![
                    AccountMeta {
                        pubkey: fee_payer_pk,
                        is_signer: true,
                        is_writable: true,
                    },
                    AccountMeta {
                        pubkey: dst_ata_pk,
                        is_signer: false,
                        is_writable: true,
                    },
                    AccountMeta {
                        pubkey: to_pk,
                        is_signer: false,
                        is_writable: false,
                    },
                    AccountMeta {
                        pubkey: mint_pk,
                        is_signer: false,
                        is_writable: false,
                    },
                    AccountMeta {
                        pubkey: sys_prog,
                        is_signer: false,
                        is_writable: false,
                    },
                    AccountMeta {
                        pubkey: token_prog,
                        is_signer: false,
                        is_writable: false,
                    },
                ],
                data: vec![1u8],
            });
        }

        // 2. SPL Token TransferChecked (instruction tag = 12, amount u64 LE, decimals u8)
        let mut data = Vec::with_capacity(10);
        data.push(12u8);
        data.extend_from_slice(&amount_u64.to_le_bytes());
        data.push(intent.decimals);
        instructions.push(Instruction {
            program_id: token_prog,
            accounts: vec![
                AccountMeta {
                    pubkey: src_ata_pk,
                    is_signer: false,
                    is_writable: true,
                },
                AccountMeta {
                    pubkey: mint_pk,
                    is_signer: false,
                    is_writable: false,
                },
                AccountMeta {
                    pubkey: dst_ata_pk,
                    is_signer: false,
                    is_writable: true,
                },
                AccountMeta {
                    pubkey: from_pk,
                    is_signer: true,
                    is_writable: false,
                },
            ],
            data,
        });
    } else {
        let sol_bal = get_sol_balance(http, rpc_urls, &from_address).await?;
        let fee_reserve = if from_address == fee_payer_address {
            5_000u128
        } else {
            0
        };
        if sol_bal < intent.amount_atomic.0.saturating_add(fee_reserve) {
            return Err(SignerError::Permanent(format!(
                "insufficient SOL balance on {}: have {}, need {} (+ {} fee)",
                from_address, sol_bal, intent.amount_atomic.0, fee_reserve
            )));
        }

        // SystemProgram::Transfer (tag 2u32 LE + lamports u64 LE)
        let mut data = Vec::with_capacity(12);
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&amount_u64.to_le_bytes());
        instructions.push(Instruction {
            program_id: sys_prog,
            accounts: vec![
                AccountMeta {
                    pubkey: from_pk,
                    is_signer: true,
                    is_writable: true,
                },
                AccountMeta {
                    pubkey: to_pk,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data,
        });
    }

    let bh_val = sol_rpc_call(
        http,
        rpc_urls,
        "getLatestBlockhash",
        json!([{"commitment": "finalized"}]),
    )
    .await?;
    let recent_blockhash = bh_val
        .pointer("/value/blockhash")
        .and_then(Value::as_str)
        .ok_or_else(|| SignerError::Transient("missing recent blockhash from Solana RPC".into()))?;

    let (sig_b58, tx_b64) = build_and_sign_sol_tx(
        &instructions,
        recent_blockhash,
        fee_payer_key,
        &[authority_key],
    )?;

    let estimated_fee = if from_address == fee_payer_address {
        5_000u128
    } else {
        10_000u128
    };

    if dry_run {
        return Ok(SignedTxReceipt {
            tx_hash: sig_b58,
            from_address,
            raw_tx: tx_b64,
            estimated_fee_atomic: Some(AtomicAmount(estimated_fee)),
            broadcasted: false,
            used_nonce: None,
        });
    }

    // Hard lease-deadline check immediately before broadcast AND across failover endpoints
    intent.check_broadcast_deadline()?;

    match sol_rpc_call_with_deadline(
        http,
        rpc_urls,
        "sendTransaction",
        json!([
            tx_b64,
            {
                "encoding": "base64",
                "preflightCommitment": "confirmed",
                "maxRetries": 3
            }
        ]),
        intent.broadcast_deadline,
    )
    .await
    {
        Ok(sent) => {
            // ALWAYS trust locally computed cryptographic Ed25519 signature `sig_b58`
            if let Some(rpc_sig) = sent.as_str()
                && rpc_sig != sig_b58
            {
                warn!(
                    local_sig = %sig_b58,
                    rpc_sig = %rpc_sig,
                    "Solana RPC returned mismatched signature; keeping locally computed cryptographic signature"
                );
            }
            Ok(SignedTxReceipt {
                tx_hash: sig_b58,
                from_address,
                raw_tx: tx_b64,
                estimated_fee_atomic: Some(AtomicAmount(estimated_fee)),
                broadcasted: true,
                used_nonce: None,
            })
        }
        Err(err) => {
            // Guaranteed pre-broadcast errors on endpoint 0 (e.g. lease deadline exceeded before
            // transmission or preflight "Blockhash not found") MUST return Transient directly so
            // LocalSpendLedger aborts cleanly and the payout retries rather than wedging in BroadcastUncertain.
            if matches!(err, SignerError::Transient(ref m) if m.starts_with("PREBROADCAST_RETRYABLE:"))
            {
                return Err(err);
            }
            let lower = err.to_string().to_ascii_lowercase();
            if lower.contains("already been processed") {
                return Ok(SignedTxReceipt {
                    tx_hash: sig_b58,
                    from_address,
                    raw_tx: tx_b64,
                    estimated_fee_atomic: Some(AtomicAmount(estimated_fee)),
                    broadcasted: true,
                    used_nonce: None,
                });
            }
            // Probe signature status on-chain BEFORE accepting Permanent failure (guards multi-RPC failover where node 0 mined it)
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Ok(raw_st) = sol_rpc_call(
                http,
                rpc_urls,
                "getSignatureStatuses",
                json!([[sig_b58], {"searchTransactionHistory": true}]),
            )
            .await
                && raw_st
                    .pointer("/value/0")
                    .is_some_and(|v| !v.is_null() && v.get("err").is_none_or(Value::is_null))
            {
                return Ok(SignedTxReceipt {
                    tx_hash: sig_b58,
                    from_address,
                    raw_tx: tx_b64,
                    estimated_fee_atomic: Some(AtomicAmount(estimated_fee)),
                    broadcasted: true,
                    used_nonce: None,
                });
            }
            if matches!(err, SignerError::Permanent(_)) {
                return Err(err);
            }
            Err(SignerError::BroadcastUncertain {
                tx_hash: sig_b58,
                message: err.to_string(),
            })
        }
    }
}

/// Poll finalized confirmation status for a broadcasted Solana signature.
pub async fn check_sol_tx_confirmation(
    http: &Client,
    rpc_urls: &[String],
    signature: &str,
) -> Result<TxConfirmation, SignerError> {
    let val = sol_rpc_call(
        http,
        rpc_urls,
        "getSignatureStatuses",
        json!([[signature], {"searchTransactionHistory": true}]),
    )
    .await?;

    let Some(entry) = val.pointer("/value/0") else {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic: None,
            error: None,
        });
    };
    if entry.is_null() {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic: None,
            error: None,
        });
    }

    let finalized = entry.get("confirmationStatus").and_then(Value::as_str) == Some("finalized");

    // Gate on-chain failure finalization behind `"finalized"` commitment so a non-finalized fork
    // error cannot mark a payout Failed while the tx later succeeds on the canonical fork.
    if let Some(err) = entry.get("err")
        && !err.is_null()
    {
        if finalized {
            return Ok(TxConfirmation {
                confirmed: false,
                failed_on_chain: true,
                fee_atomic: None,
                error: Some(format!("Solana tx failed on-chain (finalized): {err}")),
            });
        }
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic: None,
            error: None,
        });
    }

    Ok(TxConfirmation {
        confirmed: finalized,
        failed_on_chain: false,
        fee_atomic: None,
        error: None,
    })
}

/// Verifies whether `pubkey` is ALREADY an initialized classic SPL Token Account (`owner == TOKEN_PROGRAM_ID`
/// and decoded account data length == 165 bytes).
/// Rejects pre-funded 0-byte System Program accounts at the deterministic ATA PDA so attackers cannot
/// fool `CreateAssociatedTokenAccountIdempotent` into topping up ~0.00115 SOL untracked.
pub async fn sol_spl_ata_initialized(
    http: &Client,
    rpc_urls: &[String],
    pubkey: &str,
) -> Result<bool, SignerError> {
    let val = sol_rpc_call(
        http,
        rpc_urls,
        "getAccountInfo",
        json!([pubkey, { "encoding": "base64", "commitment": "confirmed" }]),
    )
    .await?;
    let Some(acct) = val.get("value").filter(|v| !v.is_null()) else {
        return Ok(false);
    };
    let owner_ok = acct.get("owner").and_then(Value::as_str) == Some(TOKEN_PROGRAM_ID);
    if !owner_ok {
        return Ok(false);
    }
    let Some(data_arr) = acct.get("data").and_then(Value::as_array) else {
        return Ok(false);
    };
    if data_arr.get(1).and_then(Value::as_str) != Some("base64") {
        return Ok(false);
    }
    let data_b64 = data_arr
        .first()
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    // Classic SPL Token Account layout is strictly 165 bytes (55 * 3 bytes => exactly 220 base64 chars, no padding)
    let is_valid_b64_char = |b: u8| b.is_ascii_alphanumeric() || b == b'+' || b == b'/';
    let decoded_len_is_165 = data_b64.len() == 220 && data_b64.bytes().all(is_valid_b64_char);
    Ok(decoded_len_is_165)
}

pub async fn verify_sol_rpc_urls_network(
    http: &Client,
    rpc_urls: &[String],
    network: crate::domain::Network,
) -> Result<Vec<String>, SignerError> {
    if rpc_urls.is_empty() {
        return Err(SignerError::Permanent(
            "no Solana RPC URLs configured".into(),
        ));
    }
    static VERIFIED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<(String, bool)>>> =
        std::sync::OnceLock::new();
    let cache = VERIFIED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let want_mainnet = network == crate::domain::Network::Mainnet;

    let mut verified_urls = Vec::new();
    let mut last_transient = String::new();
    for url in rpc_urls {
        if cache
            .lock()
            .map(|c| c.contains(&(url.clone(), want_mainnet)))
            .unwrap_or(false)
        {
            verified_urls.push(url.clone());
            continue;
        }
        let body = json!({ "jsonrpc": "2.0", "id": 1, "method": "getGenesisHash", "params": [] });
        match http.post(url).json(&body).send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok) => match ok.json::<Value>().await {
                    Ok(parsed) => {
                        let safe_url = sanitize_url_for_log(url);
                        let Some(genesis) = parsed.get("result").and_then(Value::as_str) else {
                            last_transient = format!("getGenesisHash missing string result on {safe_url}");
                            continue;
                        };
                        let is_mainnet = genesis == crate::chains::sol::SOL_MAINNET_GENESIS;
                        if want_mainnet != is_mainnet || genesis.is_empty() {
                            return Err(SignerError::Permanent(format!(
                                "Solana RPC genesis hash mismatch on {safe_url} for network {network}: got {genesis}"
                            )));
                        }
                        if let Ok(mut c) = cache.lock() {
                            c.insert((url.clone(), want_mainnet));
                        }
                        verified_urls.push(url.clone());
                    }
                    Err(e) => last_transient = sanitize_reqwest_error(&e),
                },
                Err(e) => last_transient = sanitize_reqwest_error(&e),
            },
            Err(e) => last_transient = sanitize_reqwest_error(&e),
        }
    }
    if verified_urls.is_empty() {
        return Err(SignerError::Transient(format!(
            "failed to verify Solana getGenesisHash on any RPC endpoint: {last_transient}"
        )));
    }
    Ok(verified_urls)
}

async fn sol_rpc_call(
    http: &Client,
    rpc_urls: &[String],
    method: &str,
    params: Value,
) -> Result<Value, SignerError> {
    sol_rpc_call_with_deadline(http, rpc_urls, method, params, None).await
}

async fn sol_rpc_call_with_deadline(
    http: &Client,
    rpc_urls: &[String],
    method: &str,
    params: Value,
    deadline: Option<std::time::Instant>,
) -> Result<Value, SignerError> {
    if rpc_urls.is_empty() {
        return Err(SignerError::Permanent(format!(
            "no Solana RPC URLs configured for {method}"
        )));
    }
    let mut last_err = String::new();
    for (i, url) in rpc_urls.iter().enumerate() {
        let req_timeout = if let Some(dl) = deadline {
            match dl.checked_duration_since(std::time::Instant::now()) {
                Some(rem) if rem >= std::time::Duration::from_secs(1) => {
                    Some(rem.min(std::time::Duration::from_secs(20)))
                }
                _ => {
                    if i == 0 {
                        return Err(SignerError::Transient(
                            "PREBROADCAST_RETRYABLE: payout lease deadline exceeded before broadcast"
                                .into(),
                        ));
                    }
                    last_err = format!(
                        "{last_err}; lease deadline reached before failover endpoint {i}"
                    );
                    break;
                }
            }
        } else {
            None
        };
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        });
        let mut req = http.post(url).json(&body);
        if let Some(t) = req_timeout {
            req = req.timeout(t);
        }
        match req.send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok) => match ok.json::<Value>().await {
                    Ok(parsed) => {
                        if let Some(err_obj) = parsed.get("error").filter(|v| !v.is_null()) {
                            let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
                            let msg = err_obj
                                .get("message")
                                .and_then(Value::as_str)
                                .unwrap_or("unknown sol rpc error");
                            last_err = format!("sol rpc {code}: {msg}");
                            let msg_lc = msg.to_ascii_lowercase();
                            // Preflight "Blockhash not found" on endpoint 0 is guaranteed pre-broadcast
                            // (node rejected before submission); return retryable Transient immediately
                            // without failing over or wedging into BroadcastUncertain.
                            if method == "sendTransaction"
                                && i == 0
                                && msg_lc.contains("simulation failed")
                                && msg_lc.contains("blockhash not found")
                            {
                                return Err(SignerError::Transient(format!(
                                    "PREBROADCAST_RETRYABLE: {last_err}"
                                )));
                            }
                            // Never treat `could not find account` as Permanent on `sendTransaction`
                            // (failover node lag after node 0 accepted tx would abort LocalSpendLedger!).
                            let is_permanent_read_miss =
                                method != "sendTransaction" && msg_lc.contains("could not find account");
                            let is_permanent_send_sim = method == "sendTransaction"
                                && i == 0
                                && msg_lc.contains("simulation failed");
                            if is_permanent_read_miss || is_permanent_send_sim {
                                return Err(SignerError::Permanent(last_err));
                            }
                        } else if let Some(result) = parsed.get("result") {
                            return Ok(result.clone());
                        } else {
                            last_err = "empty sol rpc result".into();
                        }
                    }
                    Err(e) => last_err = sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = sanitize_reqwest_error(&e),
            },
            Err(e) => last_err = sanitize_reqwest_error(&e),
        }
        if i + 1 < rpc_urls.len() {
            let safe_url = sanitize_url_for_log(url);
            warn!(method, url = %safe_url, error = %last_err, "sol signer rpc failed, failing over");
        }
    }
    Err(SignerError::Transient(format!(
        "sol rpc {method} failed across all endpoints: {last_err}"
    )))
}

const TOKEN_2022_PROGRAM_ID: &str = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";

/// Rejects SPL transfer destinations that are themselves SPL Token Accounts (ATAs) or executable
/// programs, preventing accidental creation of an unspendable nested ATA-of-an-ATA.
/// Standard wallets (uninitialized or System Program) and PDA multisigs (e.g. Squads) remain allowed.
async fn validate_sol_spl_recipient_owner(
    http: &Client,
    rpc_urls: &[String],
    to_address: &str,
) -> Result<(), SignerError> {
    let v = sol_rpc_call(
        http,
        rpc_urls,
        "getAccountInfo",
        json!([to_address, { "encoding": "base64", "commitment": "confirmed" }]),
    )
    .await?;
    let Some(val) = v.get("value").filter(|x| !x.is_null()) else {
        return Ok(()); // Uninitialized wallet EOA is valid
    };
    if val
        .get("executable")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        return Err(SignerError::Permanent(format!(
            "refusing SPL transfer to executable Solana program address ({to_address}); supply a wallet owner address"
        )));
    }
    let owner = val.get("owner").and_then(Value::as_str).unwrap_or("");
    if owner == TOKEN_PROGRAM_ID || owner == TOKEN_2022_PROGRAM_ID {
        return Err(SignerError::Permanent(format!(
            "refusing SPL transfer to existing SPL Token Account / ATA ({to_address}); supply the wallet owner address instead to avoid burning tokens in a nested ATA"
        )));
    }
    Ok(())
}

fn encode_short_u16(buf: &mut Vec<u8>, mut val: u16) {
    loop {
        let mut elem = (val & 0x7f) as u8;
        val >>= 7;
        if val == 0 {
            buf.push(elem);
            break;
        }
        elem |= 0x80;
        buf.push(elem);
    }
}

/// Minimal RFC 4648 standard Base64 encoder (zero extra crate dependency).
fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_and_sol_legacy_tx_signing_works() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");

        let payer = SecretKeyBytes([7u8; 32]);
        let auth = SecretKeyBytes([9u8; 32]);
        let sys_prog = decode_pubkey32(SYSTEM_PROGRAM_ID).unwrap();
        let auth_pk = decode_pubkey32(&sol_address_from_key(&auth)).unwrap();
        let dest_pk = decode_pubkey32(&sol_address_from_key(&payer)).unwrap();

        let mut data = Vec::new();
        data.extend_from_slice(&2u32.to_le_bytes());
        data.extend_from_slice(&1_000_000u64.to_le_bytes());
        let ix = Instruction {
            program_id: sys_prog,
            accounts: vec![
                AccountMeta {
                    pubkey: auth_pk,
                    is_signer: true,
                    is_writable: true,
                },
                AccountMeta {
                    pubkey: dest_pk,
                    is_signer: false,
                    is_writable: true,
                },
            ],
            data,
        };
        let blockhash = bs58::encode([3u8; 32]).into_string();
        let (sig, b64) = build_and_sign_sol_tx(&[ix], &blockhash, &payer, &[&auth]).unwrap();
        assert!(!sig.is_empty());
        assert!(!b64.is_empty());
        // Signature must decode to 64 bytes
        assert_eq!(bs58::decode(&sig).into_vec().unwrap().len(), 64);
    }
}
