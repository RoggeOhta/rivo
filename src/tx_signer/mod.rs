pub mod evm;
pub mod sol;
pub mod tron;

use crate::domain::{AtomicAmount, Chain, Network};
use bip32::{DerivationPath, XPrv};
use bip39::{Language, Mnemonic};
use hmac::{Hmac, Mac};
use sha2::Sha512;
use std::str::FromStr;
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

/// 32-byte private key wrapper that automatically scrubs memory on drop.
#[derive(Clone)]
pub struct SecretKeyBytes(pub [u8; 32]);

impl Drop for SecretKeyBytes {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretKeyBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretKeyBytes([REDACTED])")
    }
}

#[derive(Debug, Clone)]
pub struct TransferIntent {
    pub chain: Chain,
    pub network: Network,
    pub asset: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub to_address: String,
    pub amount_atomic: AtomicAmount,
    /// Optional monotonic local deadline derived from `payout.lease_expires_at` minus a safety margin.
    /// Enforced strictly BEFORE broadcasting so slow pre-broadcast RPC failover can never submit a
    /// transaction after the gateway lease has expired (preventing cancelled/requeued double-spends).
    pub broadcast_deadline: Option<std::time::Instant>,
}

impl TransferIntent {
    pub fn check_broadcast_deadline(&self) -> Result<(), SignerError> {
        if let Some(deadline) = self.broadcast_deadline
            && std::time::Instant::now() >= deadline
        {
            return Err(SignerError::Transient(
                "payout lease deadline exceeded before broadcast; aborting without submission"
                    .into(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct SignedTxReceipt {
    pub tx_hash: String,
    pub from_address: String,
    pub raw_tx: String,
    pub estimated_fee_atomic: Option<AtomicAmount>,
    pub broadcasted: bool,
    /// EVM transaction nonce used (if applicable), persisted in `LocalSpendLedger` so restarts
    /// and `--once` cron runs preserve the monotonic nonce floor across lagging failover RPCs.
    pub used_nonce: Option<u64>,
}

/// Strips path segments, query parameters, and credentials from an RPC/API URL before logging or
/// including in error messages (prevents leaking Alchemy/Infura/Helius/QuickNode API keys).
pub fn sanitize_url_for_log(raw: &str) -> String {
    match reqwest::Url::parse(raw.trim()) {
        Ok(u) => {
            let host = u.host_str().unwrap_or("unknown");
            match u.port() {
                Some(p) => format!("{}://{}:{}", u.scheme(), host, p),
                None => format!("{}://{}", u.scheme(), host),
            }
        }
        Err(_) => "<invalid-url>".to_string(),
    }
}

/// Formats a `reqwest::Error` without embedding raw URL paths or query strings so RPC API keys
/// never leak from the isolated signer into gateway DB `payouts.error_message` or outbound webhooks.
pub fn sanitize_reqwest_error(e: &reqwest::Error) -> String {
    let host_part = e
        .url()
        .map(|u| format!(" ({})", sanitize_url_for_log(u.as_str())))
        .unwrap_or_default();
    if let Some(status) = e.status() {
        format!("http status {}{}", status.as_u16(), host_part)
    } else if e.is_timeout() {
        format!("request timeout{host_part}")
    } else if e.is_connect() {
        format!("connection error{host_part}")
    } else if e.is_decode() {
        format!("response decode error{host_part}")
    } else if e.is_redirect() {
        format!("unexpected redirect{host_part}")
    } else {
        format!("http transport error{host_part}")
    }
}

#[derive(Debug, Clone)]
pub struct TxConfirmation {
    pub confirmed: bool,
    pub failed_on_chain: bool,
    pub fee_atomic: Option<AtomicAmount>,
    pub error: Option<String>,
}

/// Secret string wrapper that automatically scrubs memory on drop (safe across early `?` returns and panics).
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(s)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for SecretString {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    /// Failed BEFORE broadcasting (e.g. RPC timeout during balance/nonce/blockhash fetch). Safe to retry automatically.
    #[error("transient signer/rpc error: {0}")]
    Transient(String),
    /// Broadcast request returned an ambiguous network/RPC error AFTER submission attempt.
    /// MUST NEVER be automatically retried with a new nonce/blockhash (prevents double-spend).
    #[error(
        "BROADCAST_UNCERTAIN (tx_hash={tx_hash}): {message} — verify on-chain before manual requeue"
    )]
    BroadcastUncertain { tx_hash: String, message: String },
    #[error("permanent signer error: {0}")]
    Permanent(String),
}

impl SignerError {
    pub fn is_transient(&self) -> bool {
        matches!(self, SignerError::Transient(_))
    }

    pub fn uncertain_tx_hash(&self) -> Option<&str> {
        match self {
            SignerError::BroadcastUncertain { tx_hash, .. } => Some(tx_hash.as_str()),
            _ => None,
        }
    }
}

/// Parse a 32-byte hex private key (with or without `0x` prefix).
pub fn parse_hex_privkey(input: &str) -> Result<SecretKeyBytes, SignerError> {
    let clean = input
        .trim()
        .strip_prefix("0x")
        .or_else(|| input.trim().strip_prefix("0X"))
        .unwrap_or(input.trim());
    let mut raw = hex::decode(clean)
        .map_err(|e| SignerError::Permanent(format!("invalid hex private key: {e}")))?;
    if raw.len() != 32 {
        raw.zeroize();
        return Err(SignerError::Permanent(format!(
            "private key must be 32 bytes, got {}",
            raw.len()
        )));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    raw.zeroize();
    Ok(SecretKeyBytes(bytes))
}

/// Parse a Solana signing key from:
/// - 32-byte hex string
/// - 32-byte or 64-byte Base58 string (Phantom / Solflare export)
/// - JSON byte array `[u8; 32]` or `[u8; 64]` (`solana-keygen` format)
pub fn parse_sol_privkey(input: &str) -> Result<SecretKeyBytes, SignerError> {
    let trimmed = input.trim();
    if trimmed.starts_with('[') {
        let mut arr: Vec<u8> = serde_json::from_str(trimmed)
            .map_err(|e| SignerError::Permanent(format!("invalid solana keypair JSON: {e}")))?;
        if arr.len() != 32 && arr.len() != 64 {
            arr.zeroize();
            return Err(SignerError::Permanent(format!(
                "solana keypair JSON must have 32 or 64 bytes, got {}",
                arr.len()
            )));
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&arr[..32]);
        arr.zeroize();
        return Ok(SecretKeyBytes(bytes));
    }

    if let Ok(sk) = parse_hex_privkey(trimmed) {
        return Ok(sk);
    }

    let mut decoded = bs58::decode(trimmed)
        .into_vec()
        .map_err(|e| SignerError::Permanent(format!("invalid solana base58 private key: {e}")))?;
    if decoded.len() != 32 && decoded.len() != 64 {
        decoded.zeroize();
        return Err(SignerError::Permanent(format!(
            "solana base58 key must decode to 32 or 64 bytes, got {}",
            decoded.len()
        )));
    }
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&decoded[..32]);
    decoded.zeroize();
    Ok(SecretKeyBytes(bytes))
}

/// Derive a non-hardened secp256k1 child private key at `index` from an Account/Change `xprv`
/// (exact counterpart to `crate::crypto::derive_secp256k1_address20(xpub, index)`).
pub fn derive_secp256k1_privkey_from_xprv(
    xprv_str: &str,
    index: u32,
) -> Result<SecretKeyBytes, SignerError> {
    let xprv = XPrv::from_str(xprv_str.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid xprv: {e}")))?;
    let child_num = bip32::ChildNumber::new(index, false)
        .map_err(|e| SignerError::Permanent(format!("invalid derivation index {index}: {e}")))?;
    let child = xprv
        .derive_child(child_num)
        .map_err(|e| SignerError::Permanent(format!("xprv child derivation failed: {e}")))?;
    let mut raw = child.to_bytes();
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw);
    raw.zeroize();
    Ok(SecretKeyBytes(bytes))
}

/// Derive a secp256k1 private key from a BIP-39 mnemonic and derivation path prefix (e.g. `"m/44'/60'/0'/0"` for EVM, `"m/44'/195'/0'/0"` for TRON).
pub fn derive_secp256k1_privkey_from_mnemonic(
    mnemonic_words: &str,
    path_prefix: &str,
    index: u32,
) -> Result<SecretKeyBytes, SignerError> {
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic_words.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid BIP-39 mnemonic: {e}")))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let full_path = format!("{}/{}", path_prefix.trim_end_matches('/'), index);
    let path = DerivationPath::from_str(&full_path)
        .map_err(|e| SignerError::Permanent(format!("invalid derivation path {full_path}: {e}")))?;
    let xprv = XPrv::derive_from_path(&seed[..], &path)
        .map_err(|e| SignerError::Permanent(format!("BIP-32 derivation failed: {e}")))?;
    let raw = Zeroizing::new(xprv.to_bytes());
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&raw[..]);
    Ok(SecretKeyBytes(bytes))
}

/// Derive a Solana Ed25519 child private key from BIP-39 mnemonic using SLIP-0010 `m/44'/501'/{index}'/0'`
/// (exact counterpart to `crate::crypto::generate_sol_slip0010_pool`).
pub fn derive_sol_privkey_from_mnemonic(
    mnemonic_words: &str,
    index: u32,
) -> Result<SecretKeyBytes, SignerError> {
    if index >= 0x8000_0000 {
        return Err(SignerError::Permanent(
            "solana derivation index exceeds non-hardened 2^31-1 range".into(),
        ));
    }
    let mnemonic = Mnemonic::parse_in_normalized(Language::English, mnemonic_words.trim())
        .map_err(|e| SignerError::Permanent(format!("invalid BIP-39 mnemonic: {e}")))?;
    let seed = Zeroizing::new(mnemonic.to_seed(""));
    slip0010_derive_ed25519(&seed[..], &[44, 501, index, 0]).map(SecretKeyBytes)
}

fn slip0010_derive_ed25519(seed: &[u8], hardened_path: &[u32]) -> Result<[u8; 32], SignerError> {
    let mut mac = HmacSha512::new_from_slice(b"ed25519 seed")
        .map_err(|_| SignerError::Permanent("hmac init failed".into()))?;
    mac.update(seed);
    let i = Zeroizing::new(mac.finalize().into_bytes());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut chain_code = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);

    for &idx in hardened_path {
        let mut data = Zeroizing::new([0u8; 37]);
        data[0] = 0x00;
        data[1..33].copy_from_slice(&key[..]);
        let hardened = idx | 0x8000_0000;
        data[33..37].copy_from_slice(&hardened.to_be_bytes());

        let mut child_mac = HmacSha512::new_from_slice(&chain_code[..])
            .map_err(|_| SignerError::Permanent("hmac child init failed".into()))?;
        child_mac.update(&data[..]);
        let child_i = Zeroizing::new(child_mac.finalize().into_bytes());
        key.copy_from_slice(&child_i[..32]);
        chain_code.copy_from_slice(&child_i[32..]);
    }

    Ok(*key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{derive_eth_address, derive_tron_address, generate_sol_slip0010_pool};
    use crate::tx_signer::evm::evm_address_from_key;
    use crate::tx_signer::sol::sol_address_from_key;
    use crate::tx_signer::tron::tron_address_from_key;

    #[test]
    fn offline_derived_privkeys_match_watch_only_addresses() {
        let mnemonic = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        // 1. EVM & TRON xprv <-> xpub parity
        let seed = Mnemonic::parse_in_normalized(Language::English, mnemonic)
            .unwrap()
            .to_seed("");
        let acct_xprv =
            XPrv::derive_from_path(seed, &DerivationPath::from_str("m/44'/60'/0'/0").unwrap())
                .unwrap();
        let acct_xpub = acct_xprv.public_key().to_string(bip32::Prefix::XPUB);
        let acct_xprv_str = acct_xprv.to_string(bip32::Prefix::XPRV);

        for idx in 0..3 {
            let child_key = derive_secp256k1_privkey_from_xprv(&acct_xprv_str, idx).unwrap();
            let eth_watch = derive_eth_address(&acct_xpub, idx).unwrap();
            let eth_signed = evm_address_from_key(&child_key).unwrap();
            assert_eq!(eth_watch, eth_signed);

            let tron_watch = derive_tron_address(&acct_xpub, idx).unwrap();
            let tron_signed = tron_address_from_key(&child_key).unwrap();
            assert_eq!(tron_watch, tron_signed);

            // Also verify mnemonic direct derivation matches xprv derivation
            let from_mnem =
                derive_secp256k1_privkey_from_mnemonic(mnemonic, "m/44'/60'/0'/0", idx).unwrap();
            assert_eq!(evm_address_from_key(&from_mnem).unwrap(), eth_watch);
        }

        // 2. Solana SLIP-0010 offline pool parity
        let (_, pool) = generate_sol_slip0010_pool(Some(mnemonic), 0, 3).unwrap();
        for (idx, expected_addr) in pool {
            let sk = derive_sol_privkey_from_mnemonic(mnemonic, idx as u32).unwrap();
            assert_eq!(sol_address_from_key(&sk), expected_addr);
        }

        // 3. BroadcastUncertain must NEVER be classified as auto-retryable transient error
        let uncertain = SignerError::BroadcastUncertain {
            tx_hash: "0xabc".into(),
            message: "connection reset".into(),
        };
        assert!(!uncertain.is_transient());
        assert_eq!(uncertain.uncertain_tx_hash(), Some("0xabc"));

        let sec = SecretString::new("super-secret-mnemonic".into());
        assert_eq!(format!("{sec:?}"), "SecretString([REDACTED])");

        // 4. RPC URL sanitization strips path tokens and query API keys
        let safe_alchemy = sanitize_url_for_log("https://eth-mainnet.g.alchemy.com/v2/SUPER_SECRET_TOKEN?api-key=QUERY_SECRET");
        assert_eq!(safe_alchemy, "https://eth-mainnet.g.alchemy.com");
        assert!(!safe_alchemy.contains("SUPER_SECRET_TOKEN"));
        assert!(!safe_alchemy.contains("QUERY_SECRET"));

        // 5. Expired broadcast_deadline aborts pre-broadcast cleanly as Transient
        let expired_intent = TransferIntent {
            chain: Chain::Eth,
            network: Network::Testnet,
            asset: "ETH".into(),
            contract: None,
            decimals: 18,
            to_address: "0x1111111111111111111111111111111111111111".into(),
            amount_atomic: AtomicAmount(1),
            broadcast_deadline: Some(std::time::Instant::now() - std::time::Duration::from_secs(1)),
        };
        assert!(expired_intent.check_broadcast_deadline().unwrap_err().is_transient());
    }
}
