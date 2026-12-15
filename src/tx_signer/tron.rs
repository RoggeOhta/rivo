use crate::domain::AtomicAmount;
use crate::tx_signer::{
    SecretKeyBytes, SignedTxReceipt, SignerError, TransferIntent, TxConfirmation,
    sanitize_reqwest_error, sanitize_url_for_log,
};
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tiny_keccak::{Hasher, Keccak};
use tracing::warn;

/// Derive TRON Base58Check (`T...`) address from a 32-byte secp256k1 private key.
pub fn tron_address_from_key(key: &SecretKeyBytes) -> Result<String, SignerError> {
    let signing = SigningKey::from_bytes((&key.0).into())
        .map_err(|e| SignerError::Permanent(format!("invalid secp256k1 key: {e}")))?;
    let addr20 = verifying_key_to_addr20(signing.verifying_key())?;
    Ok(addr20_to_tron_base58(&addr20))
}

fn verifying_key_to_addr20(vk: &VerifyingKey) -> Result<[u8; 20], SignerError> {
    let uncompressed = vk.to_encoded_point(false);
    let bytes = uncompressed.as_bytes();
    if bytes.len() != 65 || bytes[0] != 0x04 {
        return Err(SignerError::Permanent(
            "unexpected secp256k1 public key".into(),
        ));
    }
    let mut hasher = Keccak::v256();
    let mut hash = [0u8; 32];
    hasher.update(&bytes[1..]);
    hasher.finalize(&mut hash);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

pub fn addr20_to_tron_base58(addr20: &[u8; 20]) -> String {
    let mut payload = [0u8; 21];
    payload[0] = 0x41;
    payload[1..21].copy_from_slice(addr20);
    bs58::encode(payload).with_check().into_string()
}

pub fn tron_base58_to_addr20(addr_b58: &str) -> Result<[u8; 20], SignerError> {
    let decoded = bs58::decode(addr_b58.trim())
        .with_check(None)
        .into_vec()
        .map_err(|e| SignerError::Permanent(format!("invalid TRON address {addr_b58}: {e}")))?;
    if decoded.len() != 21 || decoded[0] != 0x41 {
        return Err(SignerError::Permanent(format!(
            "invalid TRON address payload: {addr_b58}"
        )));
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&decoded[1..21]);
    Ok(out)
}

pub fn tron_base58_to_hex41(addr_b58: &str) -> Result<String, SignerError> {
    let addr20 = tron_base58_to_addr20(addr_b58)?;
    let mut full = [0u8; 21];
    full[0] = 0x41;
    full[1..21].copy_from_slice(&addr20);
    Ok(hex::encode(full))
}

/// Encode TRC-20 `transfer(address,uint256)` ABI parameter (128 hex chars, without 4-byte selector; used by `/wallet/triggersmartcontract`).
pub fn encode_trc20_transfer_param(to_b58: &str, amount: u128) -> Result<String, SignerError> {
    let to20 = tron_base58_to_addr20(to_b58)?;
    let mut buf = [0u8; 64];
    buf[12..32].copy_from_slice(&to20);
    buf[48..64].copy_from_slice(&amount.to_be_bytes());
    Ok(hex::encode(buf))
}

/// Sign a TRON transaction's `raw_data_hex` and verify `sha256(raw_data_hex) == txID`.
/// Returns 130-char hex signature (`r || s || (v + 27)`).
pub fn sign_tron_tx_id(
    tx_id_hex: &str,
    raw_data_hex: &str,
    key: &SecretKeyBytes,
) -> Result<String, SignerError> {
    let raw_bytes = hex::decode(raw_data_hex.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid TRON raw_data_hex: {e}")))?;
    let computed_hash: [u8; 32] = Sha256::digest(&raw_bytes).into();
    let expected_hash = hex::decode(tx_id_hex.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid TRON txID hex: {e}")))?;
    if expected_hash.as_slice() != computed_hash.as_slice() {
        return Err(SignerError::Permanent(
            "TRON node integrity failure: sha256(raw_data_hex) != txID (refusing to sign)".into(),
        ));
    }

    let signing = SigningKey::from_bytes((&key.0).into())
        .map_err(|e| SignerError::Permanent(format!("invalid secp256k1 key: {e}")))?;
    let expected_addr20 = verifying_key_to_addr20(signing.verifying_key())?;

    let (sig, rec_id): (Signature, RecoveryId) =
        signing
            .sign_prehash_recoverable(&computed_hash)
            .map_err(|e| SignerError::Permanent(format!("TRON ECDSA sign failed: {e}")))?;

    if sig.normalize_s().is_some() {
        return Err(SignerError::Permanent(
            "non-canonical high-s ECDSA signature produced for TRON tx".into(),
        ));
    }

    let recovered = VerifyingKey::recover_from_prehash(&computed_hash, &sig, rec_id)
        .map_err(|e| SignerError::Permanent(format!("TRON signature self-check failed: {e}")))?;
    if verifying_key_to_addr20(&recovered)? != expected_addr20 {
        return Err(SignerError::Permanent(
            "TRON signature recovered address mismatch".into(),
        ));
    }

    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig.to_bytes());
    sig65[64] = rec_id.to_byte() + 27;
    Ok(hex::encode(sig65))
}

/// Defense-in-Depth: validate that the unsigned transaction returned by the TRON RPC node
/// strictly matches our intended sender, destination/contract, and amount before signing!
fn verify_unsigned_tron_tx(
    tx: &Value,
    expected_from: &str,
    intent: &TransferIntent,
    expected_trc20_param: Option<&str>,
) -> Result<(String, String), SignerError> {
    let tx_id = tx
        .get("txID")
        .and_then(Value::as_str)
        .ok_or_else(|| SignerError::Permanent("unsigned TRON tx missing txID".into()))?
        .to_string();
    let raw_data_hex = tx
        .get("raw_data_hex")
        .and_then(Value::as_str)
        .ok_or_else(|| SignerError::Permanent("unsigned TRON tx missing raw_data_hex".into()))?
        .to_string();

    let contracts = tx
        .pointer("/raw_data/contract")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SignerError::Permanent("unsigned TRON tx missing raw_data.contract".into())
        })?;
    if contracts.len() != 1 {
        return Err(SignerError::Permanent(format!(
            "refusing to sign TRON tx with {} contracts (expected 1)",
            contracts.len()
        )));
    }
    let c = &contracts[0];
    let c_type = c.get("type").and_then(Value::as_str).unwrap_or("");
    let val = c
        .pointer("/parameter/value")
        .ok_or_else(|| SignerError::Permanent("missing contract parameter.value".into()))?;

    let owner = val
        .get("owner_address")
        .and_then(Value::as_str)
        .unwrap_or("");
    if !tron_addr_eq(owner, expected_from) {
        return Err(SignerError::Permanent(format!(
            "TRON node tampered owner_address: expected {expected_from}, got {owner}"
        )));
    }

    if let Some(ref contract_addr) = intent.contract {
        if c_type != "TriggerSmartContract" {
            return Err(SignerError::Permanent(format!(
                "expected TriggerSmartContract, got {c_type}"
            )));
        }
        let got_contract = val
            .get("contract_address")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !tron_addr_eq(got_contract, contract_addr) {
            return Err(SignerError::Permanent(format!(
                "TRON node tampered contract_address: expected {contract_addr}, got {got_contract}"
            )));
        }
        let expected_data = format!("a9059cbb{}", expected_trc20_param.unwrap_or_default());
        let got_data = val.get("data").and_then(Value::as_str).unwrap_or("");
        if !got_data.eq_ignore_ascii_case(&expected_data) {
            return Err(SignerError::Permanent(
                "TRON node tampered TRC-20 transfer calldata (refusing to sign)".into(),
            ));
        }
    } else {
        if c_type != "TransferContract" {
            return Err(SignerError::Permanent(format!(
                "expected TransferContract, got {c_type}"
            )));
        }
        let got_to = val.get("to_address").and_then(Value::as_str).unwrap_or("");
        if !tron_addr_eq(got_to, &intent.to_address) {
            return Err(SignerError::Permanent(format!(
                "TRON node tampered to_address: expected {}, got {got_to}",
                intent.to_address
            )));
        }
        let got_amount = val.get("amount").and_then(Value::as_u64).unwrap_or(0) as u128;
        if got_amount != intent.amount_atomic.0 {
            return Err(SignerError::Permanent(format!(
                "TRON node tampered TRX amount: expected {}, got {got_amount}",
                intent.amount_atomic.0
            )));
        }
    }

    // Wire-level Defense-in-Depth: also decode the ACTUAL Protobuf `raw_data_hex` bytes (not just JSON `raw_data`)
    // so a malicious TRON RPC node cannot spoof benign JSON while tampering the signed Protobuf payload.
    verify_tron_raw_data_protobuf(&raw_data_hex, expected_from, intent, expected_trc20_param)?;

    Ok((tx_id, raw_data_hex))
}

const MAX_TRON_FEE_LIMIT_SUN: u64 = 50_000_000; // 50 TRX hard safety cap

/// Strictly decode TRON `Transaction.raw` Protobuf wire bytes (`raw_data_hex`) and verify that:
/// - there is exactly 1 `Contract` (field 11) and `fee_limit` (field 18) <= 50 TRX
/// - its `ContractType`, `Any.type_url`, and `Any.value` bytes strictly match `expected_from`,
///   `intent.to_address`/`intent.contract`, and `intent.amount_atomic`/`data`, with NO unknown or duplicate fields.
pub fn verify_tron_raw_data_protobuf(
    raw_data_hex: &str,
    expected_from_b58: &str,
    intent: &TransferIntent,
    expected_trc20_param: Option<&str>,
) -> Result<(), SignerError> {
    let raw_bytes = hex::decode(raw_data_hex.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid TRON raw_data_hex: {e}")))?;

    let mut contracts: Vec<&[u8]> = Vec::new();
    let mut fee_limit: Option<u64> = None;
    let mut seen_ref_block_bytes = false;
    let mut seen_ref_block_num = false;
    let mut seen_ref_block_hash = false;
    let mut seen_expiration: Option<u64> = None;
    let mut seen_timestamp = false;
    for (field_num, wire) in parse_protobuf_fields(&raw_bytes)? {
        match (field_num, wire) {
            // Explicit strict allowlist of safe `protocol.Transaction.raw` fields:
            // rejects auths(9), data(10), scripts(12), unknown fields, and duplicate scalar fields.
            (1, PbValue::Bytes(_)) => {
                if seen_ref_block_bytes {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate ref_block_bytes (field 1)".into(),
                    ));
                }
                seen_ref_block_bytes = true;
            }
            (3, PbValue::Varint(_)) => {
                if seen_ref_block_num {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate ref_block_num (field 3)".into(),
                    ));
                }
                seen_ref_block_num = true;
            }
            (4, PbValue::Bytes(_)) => {
                if seen_ref_block_hash {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate ref_block_hash (field 4)".into(),
                    ));
                }
                seen_ref_block_hash = true;
            }
            (8, PbValue::Varint(exp)) => {
                if seen_expiration.replace(exp).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate expiration (field 8)".into(),
                    ));
                }
            }
            (11, PbValue::Bytes(b)) => contracts.push(b),
            (14, PbValue::Varint(_)) => {
                if seen_timestamp {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate timestamp (field 14)".into(),
                    ));
                }
                seen_timestamp = true;
            }
            (18, PbValue::Varint(v)) => {
                if fee_limit.replace(v).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON raw_data_hex duplicate fee_limit (field 18)".into(),
                    ));
                }
            }
            _ => {
                return Err(SignerError::Permanent(format!(
                    "TRON raw_data_hex contains unexpected or forbidden field {field_num} (refusing to sign)"
                )));
            }
        }
    }
    let fee_limit = fee_limit.unwrap_or(0);
    if fee_limit > MAX_TRON_FEE_LIMIT_SUN {
        return Err(SignerError::Permanent(format!(
            "TRON raw_data_hex fee_limit={fee_limit} sun exceeds hard cap {MAX_TRON_FEE_LIMIT_SUN} sun (refusing to sign)"
        )));
    }
    if let Some(exp_ms) = seen_expiration {
        let now_ms = chrono::Utc::now().timestamp_millis().max(0) as u64;
        // Reject already-expired txs or absurdly distant expirations (> 24h in future)
        if exp_ms <= now_ms || exp_ms > now_ms.saturating_add(86_400_000) {
            return Err(SignerError::Permanent(format!(
                "TRON raw_data_hex expiration={exp_ms} ms is outside safe bounds (now={now_ms} ms)"
            )));
        }
    }
    if contracts.len() != 1 {
        return Err(SignerError::Permanent(format!(
            "TRON raw_data_hex must contain exactly 1 contract, found {}",
            contracts.len()
        )));
    }

    let mut contract_type: Option<u64> = None;
    let mut param_any_bytes: Option<&[u8]> = None;
    let mut seen_perm_id = false;
    for (field_num, wire) in parse_protobuf_fields(contracts[0])? {
        match (field_num, wire) {
            (1, PbValue::Varint(v)) => {
                if contract_type.replace(v).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON protobuf duplicate contract type field".into(),
                    ));
                }
            }
            (2, PbValue::Bytes(b)) => {
                if param_any_bytes.replace(b).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON protobuf duplicate contract parameter field".into(),
                    ));
                }
            }
            (5, PbValue::Varint(0)) => {
                if seen_perm_id {
                    return Err(SignerError::Permanent(
                        "TRON protobuf duplicate permission_id".into(),
                    ));
                }
                seen_perm_id = true;
            }
            (5, _) => {
                return Err(SignerError::Permanent(
                    "TRON protobuf unexpected non-zero permission_id".into(),
                ));
            }
            _ => {
                return Err(SignerError::Permanent(format!(
                    "TRON protobuf Contract contains unexpected/forbidden field {field_num}"
                )));
            }
        }
    }
    let any_bytes = param_any_bytes
        .ok_or_else(|| SignerError::Permanent("TRON protobuf contract missing parameter".into()))?;

    let mut type_url: Option<&[u8]> = None;
    let mut inner_value: Option<&[u8]> = None;
    for (field_num, wire) in parse_protobuf_fields(any_bytes)? {
        match (field_num, wire) {
            (1, PbValue::Bytes(b)) => {
                if type_url.replace(b).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON protobuf duplicate Any.type_url".into(),
                    ));
                }
            }
            (2, PbValue::Bytes(b)) => {
                if inner_value.replace(b).is_some() {
                    return Err(SignerError::Permanent(
                        "TRON protobuf duplicate Any.value".into(),
                    ));
                }
            }
            _ => {
                return Err(SignerError::Permanent(format!(
                    "TRON protobuf unexpected field {field_num} in Any"
                )));
            }
        }
    }
    let val_bytes = inner_value.ok_or_else(|| {
        SignerError::Permanent("TRON protobuf Any parameter missing value bytes".into())
    })?;

    let expected_owner = tron_addr_bytes21(expected_from_b58)?;
    let mut pb_owner: Option<&[u8]> = None;

    if let Some(ref contract_b58) = intent.contract {
        if contract_type != Some(31) {
            return Err(SignerError::Permanent(format!(
                "TRON protobuf type mismatch: expected 31 (TriggerSmartContract), got {contract_type:?}"
            )));
        }
        if type_url != Some(b"type.googleapis.com/protocol.TriggerSmartContract".as_slice()) {
            return Err(SignerError::Permanent(
                "TRON protobuf Any.type_url missing or mismatch for TriggerSmartContract".into(),
            ));
        }
        let expected_contract = tron_addr_bytes21(contract_b58)?;
        let expected_data = hex::decode(format!(
            "a9059cbb{}",
            expected_trc20_param.unwrap_or_default()
        ))
        .map_err(|e| SignerError::Permanent(format!("invalid expected TRC-20 data: {e}")))?;

        let mut pb_contract: Option<&[u8]> = None;
        let mut pb_call_value: Option<u64> = None;
        let mut pb_data: Option<&[u8]> = None;
        for (field_num, wire) in parse_protobuf_fields(val_bytes)? {
            match (field_num, wire) {
                (1, PbValue::Bytes(b)) => {
                    if pb_owner.replace(b).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TriggerSmartContract duplicate owner_address".into(),
                        ));
                    }
                }
                (2, PbValue::Bytes(b)) => {
                    if pb_contract.replace(b).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TriggerSmartContract duplicate contract_address".into(),
                        ));
                    }
                }
                (3, PbValue::Varint(v)) => {
                    if pb_call_value.replace(v).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TriggerSmartContract duplicate call_value".into(),
                        ));
                    }
                }
                (4, PbValue::Bytes(b)) => {
                    if pb_data.replace(b).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TriggerSmartContract duplicate data".into(),
                        ));
                    }
                }
                _ => {
                    return Err(SignerError::Permanent(format!(
                        "TRON TriggerSmartContract contains unexpected/forbidden field {field_num} (e.g. TRC-10 call_token_value)"
                    )));
                }
            }
        }
        let pb_call_value = pb_call_value.unwrap_or(0);
        if pb_owner != Some(expected_owner.as_slice()) {
            return Err(SignerError::Permanent(
                "TRON raw_data_hex owner_address mismatch (refusing to sign)".into(),
            ));
        }
        if pb_contract != Some(expected_contract.as_slice()) {
            return Err(SignerError::Permanent(
                "TRON raw_data_hex contract_address mismatch (refusing to sign)".into(),
            ));
        }
        if pb_call_value != 0 {
            return Err(SignerError::Permanent(format!(
                "TRON raw_data_hex unexpected non-zero TRX call_value={pb_call_value} on TRC-20 transfer"
            )));
        }
        if pb_data != Some(expected_data.as_slice()) {
            return Err(SignerError::Permanent(
                "TRON raw_data_hex TRC-20 calldata mismatch (refusing to sign)".into(),
            ));
        }
    } else {
        if contract_type != Some(1) {
            return Err(SignerError::Permanent(format!(
                "TRON protobuf type mismatch: expected 1 (TransferContract), got {contract_type:?}"
            )));
        }
        if type_url != Some(b"type.googleapis.com/protocol.TransferContract".as_slice()) {
            return Err(SignerError::Permanent(
                "TRON protobuf Any.type_url missing or mismatch for TransferContract".into(),
            ));
        }
        let expected_to = tron_addr_bytes21(&intent.to_address)?;
        let mut pb_to: Option<&[u8]> = None;
        let mut pb_amount: Option<u64> = None;
        for (field_num, wire) in parse_protobuf_fields(val_bytes)? {
            match (field_num, wire) {
                (1, PbValue::Bytes(b)) => {
                    if pb_owner.replace(b).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TransferContract duplicate owner_address".into(),
                        ));
                    }
                }
                (2, PbValue::Bytes(b)) => {
                    if pb_to.replace(b).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TransferContract duplicate to_address".into(),
                        ));
                    }
                }
                (3, PbValue::Varint(v)) => {
                    if pb_amount.replace(v).is_some() {
                        return Err(SignerError::Permanent(
                            "TRON TransferContract duplicate amount".into(),
                        ));
                    }
                }
                _ => {
                    return Err(SignerError::Permanent(format!(
                        "TRON TransferContract contains unexpected field {field_num}"
                    )));
                }
            }
        }
        if pb_owner != Some(expected_owner.as_slice()) {
            return Err(SignerError::Permanent(
                "TRON raw_data_hex owner_address mismatch (refusing to sign)".into(),
            ));
        }
        if pb_to != Some(expected_to.as_slice()) {
            return Err(SignerError::Permanent(
                "TRON raw_data_hex to_address mismatch (refusing to sign)".into(),
            ));
        }
        if pb_amount.map(u128::from) != Some(intent.amount_atomic.0) {
            return Err(SignerError::Permanent(format!(
                "TRON raw_data_hex amount mismatch: expected {}, got {pb_amount:?}",
                intent.amount_atomic.0
            )));
        }
    }

    Ok(())
}

fn tron_addr_bytes21(addr_b58: &str) -> Result<[u8; 21], SignerError> {
    let addr20 = tron_base58_to_addr20(addr_b58)?;
    let mut out = [0u8; 21];
    out[0] = 0x41;
    out[1..21].copy_from_slice(&addr20);
    Ok(out)
}

enum PbValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
    Fixed,
}

fn parse_protobuf_fields(input: &[u8]) -> Result<Vec<(u64, PbValue<'_>)>, SignerError> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < input.len() {
        let tag = read_varint(input, &mut pos)?;
        // CRITICAL: Enforce 32-bit canonical Protobuf tags (`tag <= u32::MAX`, `1 <= field_num <= 2^29-1`)
        // to eliminate 32-bit tag truncation differentials against `java-tron`'s CodedInputStream.readTag().
        if tag > u64::from(u32::MAX) {
            return Err(SignerError::Permanent(
                "protobuf tag exceeds 32-bit limit (potential parser differential attack)".into(),
            ));
        }
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 536_870_911 {
            return Err(SignerError::Permanent(format!(
                "invalid protobuf field number {field_num}"
            )));
        }
        let wire_type = tag & 0x07;
        match wire_type {
            0 => {
                let v = read_varint(input, &mut pos)?;
                out.push((field_num, PbValue::Varint(v)));
            }
            1 => {
                if pos + 8 > input.len() {
                    return Err(SignerError::Permanent("truncated protobuf fixed64".into()));
                }
                pos += 8;
                out.push((field_num, PbValue::Fixed));
            }
            2 => {
                let len_u64 = read_varint(input, &mut pos)?;
                let len = usize::try_from(len_u64)
                    .map_err(|_| SignerError::Permanent("protobuf length exceeds usize".into()))?;
                let end = pos
                    .checked_add(len)
                    .filter(|&e| e <= input.len())
                    .ok_or_else(|| SignerError::Permanent("truncated protobuf bytes".into()))?;
                let slice = &input[pos..end];
                pos = end;
                out.push((field_num, PbValue::Bytes(slice)));
            }
            5 => {
                if pos + 4 > input.len() {
                    return Err(SignerError::Permanent("truncated protobuf fixed32".into()));
                }
                pos += 4;
                out.push((field_num, PbValue::Fixed));
            }
            _ => {
                return Err(SignerError::Permanent(format!(
                    "unsupported protobuf wire type {wire_type}"
                )));
            }
        }
    }
    Ok(out)
}

fn read_varint(input: &[u8], pos: &mut usize) -> Result<u64, SignerError> {
    let start = *pos;
    let mut result = 0u64;
    let mut shift = 0u32;
    while *pos < input.len() && shift < 64 {
        let b = input[*pos];
        *pos += 1;
        // Reject 10th-byte overflow bits (> 0x01)
        if shift == 63 && b > 0x01 {
            return Err(SignerError::Permanent("overflowing protobuf varint".into()));
        }
        result |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            // Reject non-canonical (overlong) varint encodings with redundant leading zero groups
            let bytes_read = *pos - start;
            if bytes_read > 1 && b == 0 {
                return Err(SignerError::Permanent("non-canonical overlong protobuf varint".into()));
            }
            return Ok(result);
        }
        shift += 7;
    }
    Err(SignerError::Permanent("malformed protobuf varint".into()))
}

fn tron_addr_eq(a: &str, b_b58: &str) -> bool {
    if a.trim() == b_b58.trim() {
        return true;
    }
    if let Ok(hex41) = tron_base58_to_hex41(b_b58) {
        return a
            .trim()
            .strip_prefix("0x")
            .unwrap_or(a.trim())
            .eq_ignore_ascii_case(&hex41);
    }
    false
}

/// Query native TRX balance in SUN (1 TRX = 1_000_000 SUN).
pub async fn get_trx_balance(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    address_b58: &str,
) -> Result<u128, SignerError> {
    let val = tron_post(
        http,
        api_urls,
        api_key,
        "/wallet/getaccount",
        json!({ "address": address_b58, "visible": true }),
    )
    .await?;
    Ok(val.get("balance").and_then(Value::as_u64).unwrap_or(0) as u128)
}

/// Query TRC-20 balance via `/wallet/triggerconstantcontract`.
pub async fn get_trc20_balance(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    contract_b58: &str,
    owner_b58: &str,
) -> Result<u128, SignerError> {
    let owner20 = tron_base58_to_addr20(owner_b58)?;
    let mut param = [0u8; 32];
    param[12..32].copy_from_slice(&owner20);

    let val = tron_post(
        http,
        api_urls,
        api_key,
        "/wallet/triggerconstantcontract",
        json!({
            "owner_address": owner_b58,
            "contract_address": contract_b58,
            "function_selector": "balanceOf(address)",
            "parameter": hex::encode(param),
            "visible": true,
        }),
    )
    .await?;

    let hex_res = val
        .pointer("/constant_result/0")
        .and_then(Value::as_str)
        .unwrap_or("");
    let trimmed = hex_res.trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(trimmed, 16)
        .map_err(|e| SignerError::Transient(format!("invalid TRC-20 balance hex {hex_res}: {e}")))
}

/// Build, verify, sign, and optionally broadcast a TRON TRX or TRC-20 transfer.
pub async fn sign_and_broadcast_tron(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    intent: &TransferIntent,
    key: &SecretKeyBytes,
    dry_run: bool,
) -> Result<SignedTxReceipt, SignerError> {
    let from_address = tron_address_from_key(key)?;
    let verified_urls = verify_tron_api_urls_network(http, api_urls, api_key, intent.network).await?;
    let api_urls = verified_urls.as_slice();
    if intent.amount_atomic.0 == 0 {
        return Err(SignerError::Permanent(
            "TRON transfer amount must be > 0".into(),
        ));
    }
    if tron_addr_eq(&from_address, &intent.to_address) {
        return Err(SignerError::Permanent(format!(
            "refusing self-transfer on TRON: sender == destination ({from_address})"
        )));
    }
    let (mut unsigned_tx, trc20_param) = if let Some(ref contract) = intent.contract {
        let bal = get_trc20_balance(http, api_urls, api_key, contract, &from_address).await?;
        if bal < intent.amount_atomic.0 {
            return Err(SignerError::Permanent(format!(
                "insufficient TRC-20 {} balance on {}: have {}, need {}",
                intent.asset, from_address, bal, intent.amount_atomic.0
            )));
        }
        let param = encode_trc20_transfer_param(&intent.to_address, intent.amount_atomic.0)?;
        let fee_limit =
            select_tron_trc20_fee_limit(http, api_urls, api_key, &from_address, contract, &param)
                .await;
        let resp = tron_post(
            http,
            api_urls,
            api_key,
            "/wallet/triggersmartcontract",
            json!({
                "owner_address": from_address,
                "contract_address": contract,
                "function_selector": "transfer(address,uint256)",
                "parameter": param,
                "fee_limit": fee_limit,
                "visible": true,
            }),
        )
        .await?;
        let ok = resp
            .pointer("/result/result")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        if !ok {
            return Err(SignerError::Permanent(format!(
                "TRON triggersmartcontract rejected: {resp}"
            )));
        }
        let tx_obj = resp
            .get("transaction")
            .cloned()
            .ok_or_else(|| SignerError::Transient("missing transaction in TRON response".into()))?;
        (tx_obj, Some(param))
    } else {
        // Native TRX protobuf `TransferContract.amount` is signed int64 (sun)
        let amount_i64 = i64::try_from(intent.amount_atomic.0)
            .map_err(|_| SignerError::Permanent("native TRX amount exceeds i64".into()))?;
        let trx_bal = get_trx_balance(http, api_urls, api_key, &from_address).await?;
        if trx_bal < intent.amount_atomic.0 {
            return Err(SignerError::Permanent(format!(
                "insufficient TRX balance on {}: have {}, need {}",
                from_address, trx_bal, intent.amount_atomic.0
            )));
        }
        let tx_obj = tron_post(
            http,
            api_urls,
            api_key,
            "/wallet/createtransaction",
            json!({
                "owner_address": from_address,
                "to_address": intent.to_address,
                "amount": amount_i64,
                "visible": true,
            }),
        )
        .await?;
        if let Some(err) = tx_obj.get("Error").and_then(Value::as_str) {
            return Err(SignerError::Permanent(format!(
                "TRON createtransaction error: {err}"
            )));
        }
        (tx_obj, None)
    };

    let (tx_id, raw_data_hex) =
        verify_unsigned_tron_tx(&unsigned_tx, &from_address, intent, trc20_param.as_deref())?;
    let sig_hex = sign_tron_tx_id(&tx_id, &raw_data_hex, key)?;
    unsigned_tx["signature"] = json!([sig_hex]);
    let signed_json = unsigned_tx.to_string();

    if dry_run {
        return Ok(SignedTxReceipt {
            tx_hash: tx_id,
            from_address,
            raw_tx: signed_json,
            estimated_fee_atomic: None,
            broadcasted: false,
            used_nonce: None,
        });
    }

    // Hard lease-deadline check immediately before broadcast AND across failover endpoints
    intent.check_broadcast_deadline()?;

    let (bcast, used_endpoint_idx) = match tron_post_with_index_deadline(
        http,
        api_urls,
        api_key,
        "/wallet/broadcasttransaction",
        unsigned_tx,
        intent.broadcast_deadline,
    )
    .await
    {
        Ok(v) => v,
        Err(err) => {
            if matches!(err, SignerError::Transient(ref m) if m.starts_with("PREBROADCAST_RETRYABLE:"))
            {
                return Err(err);
            }
            // Ambiguous network error during TRON broadcast: probe once by deterministic txID; never auto-retry a fresh tx!
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if let Ok(found) = tron_post(
                http,
                api_urls,
                api_key,
                "/wallet/gettransactionbyid",
                json!({ "value": tx_id }),
            )
            .await
                && found.get("txID").and_then(Value::as_str).is_some()
            {
                return Ok(SignedTxReceipt {
                    tx_hash: tx_id,
                    from_address,
                    raw_tx: signed_json,
                    estimated_fee_atomic: None,
                    broadcasted: true,
                    used_nonce: None,
                });
            }
            return Err(SignerError::BroadcastUncertain {
                tx_hash: tx_id,
                message: err.to_string(),
            });
        }
    };
    let ok = bcast
        .get("result")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !ok {
        let code = bcast
            .get("code")
            .and_then(Value::as_str)
            .unwrap_or("UNKNOWN");
        if code == "DUP_TRANSACTION_ERROR" {
            return Ok(SignedTxReceipt {
                tx_hash: tx_id,
                from_address,
                raw_tx: signed_json,
                estimated_fee_atomic: None,
                broadcasted: true,
                used_nonce: None,
            });
        }
        // Sleep 4s (covering TRON's 3s block interval) and probe by deterministic txID before deciding
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        if let Ok(found) = tron_post(
            http,
            api_urls,
            api_key,
            "/wallet/gettransactionbyid",
            json!({ "value": tx_id }),
        )
        .await
            && found.get("txID").and_then(Value::as_str).is_some()
        {
            return Ok(SignedTxReceipt {
                tx_hash: tx_id,
                from_address,
                raw_tx: signed_json,
                estimated_fee_atomic: None,
                broadcasted: true,
                used_nonce: None,
            });
        }
        let msg_hex = bcast.get("message").and_then(Value::as_str).unwrap_or("");
        let msg = hex::decode(msg_hex)
            .ok()
            .and_then(|b| String::from_utf8(b).ok())
            .unwrap_or_else(|| msg_hex.to_string());
        // Only classify explicitly pre-execution rejections on endpoint 0 as Permanent.
        // Failover (`used_endpoint_idx > 0`) or ambiguous/transient codes (`SERVER_BUSY`,
        // `CONNECTION_ERROR`, `OTHER_ERROR`, `BANDWITH_ERROR`, etc.) MUST return BroadcastUncertain
        // so LocalSpendLedger never aborts a potentially-mined transaction.
        let definitive_pre_exec = used_endpoint_idx == 0
            && matches!(
                code,
                "SIGERROR"
                    | "CONTRACT_VALIDATE_ERROR"
                    | "VALIDATE_SIGNATURE_ERROR"
                    | "TAPOS_ERROR"
                    | "TRANSACTION_EXPIRATION_ERROR"
                    | "CONTRACT_EXE_ERROR"
            );
        if !definitive_pre_exec {
            return Err(SignerError::BroadcastUncertain {
                tx_hash: tx_id,
                message: format!("TRON broadcast uncertain/rejected ({code}): {msg}"),
            });
        }
        return Err(SignerError::Permanent(format!(
            "TRON broadcast rejected ({code}): {msg}"
        )));
    }

    Ok(SignedTxReceipt {
        tx_hash: tx_id,
        from_address,
        raw_tx: signed_json,
        estimated_fee_atomic: None,
        broadcasted: true,
        used_nonce: None,
    })
}

/// Poll solidified confirmation status for a broadcasted TRON transaction.
pub async fn check_tron_tx_confirmation(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    tx_hash: &str,
) -> Result<TxConfirmation, SignerError> {
    let info = tron_post(
        http,
        api_urls,
        api_key,
        "/walletsolidity/gettransactioninfobyid",
        json!({ "value": tx_hash }),
    )
    .await?;

    if info.get("id").and_then(Value::as_str).is_none() {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: false,
            fee_atomic: None,
            error: None,
        });
    }

    let fee = info
        .get("fee")
        .and_then(Value::as_u64)
        .map(|f| AtomicAmount(u128::from(f)));
    let top_res = info.get("result").and_then(Value::as_str);
    let receipt_res = info.pointer("/receipt/result").and_then(Value::as_str);
    let failed = top_res == Some("FAILED")
        || matches!(
            receipt_res,
            Some(r) if r != "SUCCESS" && r != "DEFAULT"
        );

    if failed {
        return Ok(TxConfirmation {
            confirmed: false,
            failed_on_chain: true,
            fee_atomic: fee,
            error: Some(format!(
                "TRON transaction failed on-chain: result={top_res:?} receipt={receipt_res:?}"
            )),
        });
    }

    Ok(TxConfirmation {
        confirmed: true,
        failed_on_chain: false,
        fee_atomic: fee,
        error: None,
    })
}

/// Estimate a realistic wallet-like TRC-20 `fee_limit` (rounded to 5 TRX tiers, capped at `MAX_TRON_FEE_LIMIT_SUN`).
/// Avoids emitting an identical constant `fee_limit` fingerprint on every transaction.
async fn select_tron_trc20_fee_limit(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    from_address: &str,
    contract: &str,
    param: &str,
) -> u64 {
    let est = tron_post(
        http,
        api_urls,
        api_key,
        "/wallet/triggerconstantcontract",
        json!({
            "owner_address": from_address,
            "contract_address": contract,
            "function_selector": "transfer(address,uint256)",
            "parameter": param,
            "visible": true,
        }),
    )
    .await;

    if let Ok(resp) = est
        && let Some(energy_used) = resp.get("energy_used").and_then(Value::as_u64)
        && energy_used > 0
    {
        // Standard TRON energy price ~420 sun/energy + 5 TRX cushion, rounded up to 5 TRX increments
        let raw_sun = energy_used.saturating_mul(420).saturating_add(5_000_000);
        let tier = raw_sun.div_ceil(5_000_000).saturating_mul(5_000_000);
        return tier.clamp(30_000_000, MAX_TRON_FEE_LIMIT_SUN);
    }

    const FALLBACK_TIERS: [u64; 4] = [35_000_000, 40_000_000, 45_000_000, 50_000_000];
    let idx = rand::Rng::gen_range(&mut rand::thread_rng(), 0..FALLBACK_TIERS.len());
    FALLBACK_TIERS[idx].min(MAX_TRON_FEE_LIMIT_SUN)
}

pub async fn verify_tron_api_urls_network(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    network: crate::domain::Network,
) -> Result<Vec<String>, SignerError> {
    if api_urls.is_empty() {
        return Err(SignerError::Permanent(
            "no TRON API URLs configured".into(),
        ));
    }
    static VERIFIED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<(String, bool)>>> =
        std::sync::OnceLock::new();
    let cache = VERIFIED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let want_mainnet = network == crate::domain::Network::Mainnet;

    let mut verified_urls = Vec::new();
    let mut last_transient = String::new();
    for base in api_urls {
        if cache
            .lock()
            .map(|c| c.contains(&(base.clone(), want_mainnet)))
            .unwrap_or(false)
        {
            verified_urls.push(base.clone());
            continue;
        }
        let url = format!("{}/wallet/getblockbynum", base.trim_end_matches('/'));
        let mut req = http.post(&url).json(&json!({ "num": 0 }));
        if !api_key.is_empty() {
            req = req.header("TRON-PRO-API-KEY", api_key);
        }
        match req.send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok) => match ok.json::<Value>().await {
                    Ok(val) => {
                        let safe_base = sanitize_url_for_log(base);
                        let Some(block_id) = val.get("blockID").and_then(Value::as_str) else {
                            last_transient = format!("TRON getblockbynum(0) missing blockID on {safe_base}");
                            continue;
                        };
                        let id_lc = block_id.to_ascii_lowercase();
                        let is_mainnet = id_lc == crate::chains::tron::TRON_MAINNET_GENESIS_BLOCK_ID;
                        if want_mainnet != is_mainnet || id_lc.is_empty() {
                            return Err(SignerError::Permanent(format!(
                                "TRON API genesis blockID mismatch on {safe_base} for network {network}: got {id_lc}"
                            )));
                        }
                        if let Ok(mut c) = cache.lock() {
                            c.insert((base.clone(), want_mainnet));
                        }
                        verified_urls.push(base.clone());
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
            "failed to verify TRON genesis blockID on any endpoint: {last_transient}"
        )));
    }
    Ok(verified_urls)
}

async fn tron_post(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    path: &str,
    body: Value,
) -> Result<Value, SignerError> {
    tron_post_with_index(http, api_urls, api_key, path, body)
        .await
        .map(|(v, _)| v)
}

async fn tron_post_with_index(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    path: &str,
    body: Value,
) -> Result<(Value, usize), SignerError> {
    tron_post_with_index_deadline(http, api_urls, api_key, path, body, None).await
}

async fn tron_post_with_index_deadline(
    http: &Client,
    api_urls: &[String],
    api_key: &str,
    path: &str,
    body: Value,
    deadline: Option<std::time::Instant>,
) -> Result<(Value, usize), SignerError> {
    if api_urls.is_empty() {
        return Err(SignerError::Permanent(format!(
            "no TRON API URLs configured for {path}"
        )));
    }
    let mut last_err = String::new();
    for (i, base) in api_urls.iter().enumerate() {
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
        let url = format!("{}{}", base.trim_end_matches('/'), path);
        let mut req = http.post(&url).json(&body);
        if let Some(t) = req_timeout {
            req = req.timeout(t);
        }
        if !api_key.is_empty() {
            req = req.header("TRON-PRO-API-KEY", api_key);
        }
        match req.send().await {
            Ok(resp) => match resp.error_for_status() {
                Ok(ok) => match ok.json::<Value>().await {
                    Ok(v) => return Ok((v, i)),
                    Err(e) => last_err = sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = sanitize_reqwest_error(&e),
            },
            Err(e) => last_err = sanitize_reqwest_error(&e),
        }
        if i + 1 < api_urls.len() {
            let safe_base = sanitize_url_for_log(base);
            warn!(path, url = %safe_base, error = %last_err, "tron signer api failed, failing over");
        }
    }
    Err(SignerError::Transient(format!(
        "tron api {path} failed across all endpoints: {last_err}"
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx_signer::parse_hex_privkey;

    #[test]
    fn tron_key_address_and_integrity_signature_check() {
        let key =
            parse_hex_privkey("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let addr = tron_address_from_key(&key).unwrap();
        assert!(addr.starts_with('T'));
        assert!(crate::crypto::validate_tron_address(&addr));

        let raw_data_hex = "0a02123422080102030405060708";
        let tx_id = hex::encode(Sha256::digest(hex::decode(raw_data_hex).unwrap()));
        let sig = sign_tron_tx_id(&tx_id, raw_data_hex, &key).unwrap();
        assert_eq!(sig.len(), 130);

        // Tampered txID must be rejected
        let err = sign_tron_tx_id(&"00".repeat(32), raw_data_hex, &key).unwrap_err();
        assert!(err.to_string().contains("integrity failure"));
    }

    fn pb_varint(mut v: u64) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v == 0 {
                out.push(b);
                break;
            }
            b |= 0x80;
            out.push(b);
        }
        out
    }

    fn pb_bytes(field_num: u64, data: &[u8]) -> Vec<u8> {
        let mut out = pb_varint((field_num << 3) | 2);
        out.extend_from_slice(&pb_varint(data.len() as u64));
        out.extend_from_slice(data);
        out
    }

    fn pb_varint_field(field_num: u64, val: u64) -> Vec<u8> {
        let mut out = pb_varint(field_num << 3);
        out.extend_from_slice(&pb_varint(val));
        out
    }

    #[test]
    fn tron_protobuf_raw_data_verification_catches_spoofed_node() {
        let from_key =
            parse_hex_privkey("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
                .unwrap();
        let to_key =
            parse_hex_privkey("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
                .unwrap();
        let attacker_key =
            parse_hex_privkey("0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a")
                .unwrap();

        let from_addr = tron_address_from_key(&from_key).unwrap();
        let to_addr = tron_address_from_key(&to_key).unwrap();
        let attacker_addr = tron_address_from_key(&attacker_key).unwrap();

        let from21 = tron_addr_bytes21(&from_addr).unwrap();
        let to21 = tron_addr_bytes21(&to_addr).unwrap();
        let attacker21 = tron_addr_bytes21(&attacker_addr).unwrap();

        let build_raw_trx = |dest21: &[u8; 21], amt: u64| {
            let mut tc = Vec::new();
            tc.extend_from_slice(&pb_bytes(1, &from21));
            tc.extend_from_slice(&pb_bytes(2, dest21));
            tc.extend_from_slice(&pb_varint_field(3, amt));
            let mut any = pb_bytes(1, b"type.googleapis.com/protocol.TransferContract");
            any.extend_from_slice(&pb_bytes(2, &tc));
            let mut contract = pb_varint_field(1, 1); // TransferContract
            contract.extend_from_slice(&pb_bytes(2, &any));
            hex::encode(pb_bytes(11, &contract))
        };

        let intent = TransferIntent {
            chain: crate::domain::Chain::Tron,
            network: crate::domain::Network::Testnet,
            asset: "TRX".into(),
            contract: None,
            decimals: 6,
            to_address: to_addr,
            amount_atomic: AtomicAmount(5_000_000),
            broadcast_deadline: None,
        };

        // Valid protobuf passes
        let valid_hex = build_raw_trx(&to21, 5_000_000);
        verify_tron_raw_data_protobuf(&valid_hex, &from_addr, &intent, None).unwrap();

        // Malicious RPC swaps recipient in raw_data_hex -> rejected!
        let spoofed_dest = build_raw_trx(&attacker21, 5_000_000);
        assert!(
            verify_tron_raw_data_protobuf(&spoofed_dest, &from_addr, &intent, None)
                .unwrap_err()
                .to_string()
                .contains("to_address mismatch")
        );

        // Malicious RPC inflates amount in raw_data_hex -> rejected!
        let spoofed_amt = build_raw_trx(&to21, 50_000_000);
        assert!(
            verify_tron_raw_data_protobuf(&spoofed_amt, &from_addr, &intent, None)
                .unwrap_err()
                .to_string()
                .contains("amount mismatch")
        );

        // Malicious RPC sets outrageous fee_limit = 10_000 TRX (field 18) -> rejected!
        let mut with_huge_fee = hex::decode(&valid_hex).unwrap();
        with_huge_fee.extend_from_slice(&pb_varint_field(18, 10_000_000_000));
        assert!(
            verify_tron_raw_data_protobuf(&hex::encode(with_huge_fee), &from_addr, &intent, None)
                .unwrap_err()
                .to_string()
                .contains("fee_limit")
        );

        // Malicious RPC sends usize-overflowing protobuf length (0xffffffffffffffff) -> clean error, no panic!
        let mut overflow_pb = pb_varint((11 << 3) | 2);
        overflow_pb.extend_from_slice(&pb_varint(u64::MAX));
        assert!(
            verify_tron_raw_data_protobuf(&hex::encode(overflow_pb), &from_addr, &intent, None)
                .is_err()
        );

        // CRITICAL regression: 32-bit tag truncation differential (tag = 0x1_0000_0090 truncates to field 18 fee_limit in java-tron!)
        let mut trunc_tag_attack = hex::decode(&valid_hex).unwrap();
        trunc_tag_attack.extend_from_slice(&pb_varint(0x1_0000_0090));
        trunc_tag_attack.extend_from_slice(&pb_varint(999_999_999_999));
        assert!(
            verify_tron_raw_data_protobuf(
                &hex::encode(trunc_tag_attack),
                &from_addr,
                &intent,
                None
            )
            .unwrap_err()
            .to_string()
            .contains("32-bit")
        );

        // Unknown/forbidden field (e.g. field 12 scripts) must be rejected
        let mut with_scripts = hex::decode(&valid_hex).unwrap();
        with_scripts.extend_from_slice(&pb_bytes(12, b"evil"));
        assert!(
            verify_tron_raw_data_protobuf(&hex::encode(with_scripts), &from_addr, &intent, None)
                .is_err()
        );
    }
}
