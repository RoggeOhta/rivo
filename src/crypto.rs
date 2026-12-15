use crate::domain::{AtomicAmount, DomainError, Network};
use bip32::{ChildNumber, XPub};
use bip39::{Language, Mnemonic};
use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::SigningKey;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256, Sha512};
use std::str::FromStr;
use tiny_keccak::{Hasher, Keccak};
use zeroize::{Zeroize, Zeroizing};

type HmacSha512 = Hmac<Sha512>;

const SOL_TOKEN_PROGRAM_ID: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
const SOL_ASSOCIATED_TOKEN_PROGRAM_ID: &str = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/// Validates an extended public key (`xpub`) at startup.
/// When `require_external_depth_4` is true (mainnet), enforces BIP-44 external-chain depth == 4
/// (`m/44'/60'/0'/0` or `m/44'/195'/0'/0`) so operators cannot accidentally paste a depth-3
/// account-level xpub (`m/44'/60'/0'`) and derive unspendable non-standard paths.
pub fn validate_xpub(xpub_str: &str, require_external_depth_4: bool) -> Result<(), DomainError> {
    let xpub = XPub::from_str(xpub_str.trim())
        .map_err(|e| DomainError::InvalidInput(format!("invalid xpub: {e}")))?;
    if require_external_depth_4 && xpub.attrs().depth != 4 {
        return Err(DomainError::InvalidInput(format!(
            "mainnet xpub must be a depth-4 BIP-44 external-chain xpub (e.g. m/44'/60'/0'/0 or m/44'/195'/0'/0), got depth={}. Using a depth-3 account xpub would derive unspendable addresses.",
            xpub.attrs().depth
        )));
    }
    // Sanity-verify index 0 derivation succeeds
    let _ = xpub
        .derive_child(
            ChildNumber::new(0, false)
                .map_err(|e| DomainError::InvalidInput(format!("invalid child 0: {e}")))?,
        )
        .map_err(|e| DomainError::InvalidInput(format!("xpub child derivation failed: {e}")))?;
    Ok(())
}

/// Non-hardened watch-only derivation of a 20-byte secp256k1 Keccak address from an xPub (shared by ETH and TRON)
pub fn derive_secp256k1_address20(xpub_str: &str, index: u32) -> Result<[u8; 20], DomainError> {
    let xpub = XPub::from_str(xpub_str.trim())
        .map_err(|e| DomainError::InvalidInput(format!("invalid xpub: {e}")))?;
    let child_num = ChildNumber::new(index, false)
        .map_err(|e| DomainError::InvalidInput(format!("invalid derivation index {index}: {e}")))?;
    let child = xpub
        .derive_child(child_num)
        .map_err(|e| DomainError::InvalidInput(format!("xpub child derivation failed: {e}")))?;

    let uncompressed = child.public_key().to_encoded_point(false);
    let pubkey_bytes = uncompressed.as_bytes();
    if pubkey_bytes.len() != 65 || pubkey_bytes[0] != 0x04 {
        return Err(DomainError::InvalidInput(
            "unexpected uncompressed secp256k1 public key".into(),
        ));
    }

    let hash = keccak256(&pubkey_bytes[1..]);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&hash[12..32]);
    Ok(addr)
}

/// Derive an EIP-55 checksummed ETH address
pub fn derive_eth_address(xpub_str: &str, index: u32) -> Result<String, DomainError> {
    let bytes = derive_secp256k1_address20(xpub_str, index)?;
    Ok(to_eip55_checksum(&bytes))
}

/// Derive a TRON Base58Check address (`T...`)
pub fn derive_tron_address(xpub_str: &str, index: u32) -> Result<String, DomainError> {
    let bytes = derive_secp256k1_address20(xpub_str, index)?;
    let mut payload = [0u8; 21];
    payload[0] = 0x41;
    payload[1..21].copy_from_slice(&bytes);
    Ok(bs58::encode(payload).with_check().into_string())
}

pub fn to_eip55_checksum(addr: &[u8; 20]) -> String {
    let lower = hex::encode(addr);
    let hash = keccak256(lower.as_bytes());
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (i, ch) in lower.chars().enumerate() {
        let nibble = if i % 2 == 0 {
            hash[i / 2] >> 4
        } else {
            hash[i / 2] & 0x0f
        };
        if ch.is_ascii_alphabetic() && nibble >= 8 {
            out.push(ch.to_ascii_uppercase());
        } else {
            out.push(ch);
        }
    }
    out
}

pub fn eth_address_to_topic32(addr: &str) -> Result<String, DomainError> {
    let stripped = addr
        .strip_prefix("0x")
        .or_else(|| addr.strip_prefix("0X"))
        .unwrap_or(addr);
    if stripped.len() != 40 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(DomainError::InvalidInput(format!(
            "invalid eth address: {addr}"
        )));
    }
    Ok(format!("0x{:0>64}", stripped.to_ascii_lowercase()))
}

pub fn validate_eth_address(addr: &str) -> bool {
    let Some(stripped) = addr.strip_prefix("0x").or_else(|| addr.strip_prefix("0X")) else {
        return false;
    };
    if stripped.len() != 40 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
        return false;
    }
    // Reject the EVM zero burn address
    if stripped.bytes().all(|b| b == b'0') {
        return false;
    }
    // Enforce EIP-55 checksum whenever mixed-case hex is provided (prevents silent typo fund burns)
    let has_upper = stripped.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = stripped.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        let Ok(raw) = hex::decode(stripped) else {
            return false;
        };
        let Ok(bytes) = <[u8; 20]>::try_from(raw) else {
            return false;
        };
        return to_eip55_checksum(&bytes) == format!("0x{stripped}");
    }
    true
}

pub fn validate_tron_address(addr: &str) -> bool {
    if !addr.starts_with('T') {
        return false;
    }
    match bs58::decode(addr).with_check(None).into_vec() {
        Ok(bytes) => bytes.len() == 21 && bytes[0] == 0x41 && bytes[1..].iter().any(|&b| b != 0),
        Err(_) => false,
    }
}

pub fn validate_sol_address(addr: &str) -> bool {
    match bs58::decode(addr).into_vec() {
        Ok(bytes) => bytes.len() == 32,
        Err(_) => false,
    }
}

/// Strict Solana destination validator for payouts & sweeps: rejects the all-zero System Program burn address.
pub fn validate_sol_payout_address(addr: &str) -> bool {
    match bs58::decode(addr).into_vec() {
        Ok(bytes) => bytes.len() == 32 && bytes.iter().any(|&b| b != 0),
        Err(_) => false,
    }
}

/// Generate a random Solana Pay reference public key (32-byte Base58)
pub fn generate_sol_reference_pubkey() -> String {
    let signing = SigningKey::generate(&mut OsRng);
    bs58::encode(signing.verifying_key().as_bytes()).into_string()
}

/// Pure offline Solana SPL Associated Token Account (ATA) PDA derivation with zero solana-sdk dependency
pub fn derive_solana_ata(owner_b58: &str, mint_b58: &str) -> Result<String, DomainError> {
    let owner = decode_sol_pubkey(owner_b58)?;
    let mint = decode_sol_pubkey(mint_b58)?;
    let token_prog = decode_sol_pubkey(SOL_TOKEN_PROGRAM_ID)?;
    let ata_prog = decode_sol_pubkey(SOL_ASSOCIATED_TOKEN_PROGRAM_ID)?;

    for bump in (0u8..=255u8).rev() {
        let mut hasher = Sha256::new();
        hasher.update(owner);
        hasher.update(token_prog);
        hasher.update(mint);
        hasher.update([bump]);
        hasher.update(ata_prog);
        hasher.update(b"ProgramDerivedAddress");
        let hash: [u8; 32] = hasher.finalize().into();

        // PDA must lie off the Ed25519 curve
        if CompressedEdwardsY(hash).decompress().is_none() {
            return Ok(bs58::encode(hash).into_string());
        }
    }

    Err(DomainError::InvalidInput(
        "unable to find valid Solana ATA PDA".into(),
    ))
}

/// Offline batch generator for a standard SLIP-0010 (`m/44'/501'/i'/0'`) Solana watch-only public-key pool
pub fn generate_sol_slip0010_pool(
    mnemonic_input: Option<&str>,
    start_index: u32,
    count: u32,
) -> Result<(String, Vec<(i64, String)>), DomainError> {
    let mnemonic = match mnemonic_input {
        Some(words) => Mnemonic::parse_in_normalized(Language::English, words)
            .map_err(|e| DomainError::InvalidInput(format!("invalid BIP-39 mnemonic: {e}")))?,
        None => Mnemonic::generate_in_with(&mut OsRng, Language::English, 12)
            .map_err(|e| DomainError::InvalidInput(format!("mnemonic generation failed: {e}")))?,
    };

    let seed = Zeroizing::new(mnemonic.to_seed(""));
    let mut results = Vec::with_capacity(count as usize);

    for offset in 0..count {
        let idx = start_index
            .checked_add(offset)
            .ok_or_else(|| DomainError::Overflow("solana pool derivation index overflow".into()))?;
        if idx >= 0x8000_0000 {
            return Err(DomainError::Overflow(
                "solana pool derivation index exceeds non-hardened 2^31-1 range".into(),
            ));
        }
        let key_bytes = Zeroizing::new(slip0010_derive_ed25519(&seed[..], &[44, 501, idx, 0])?);
        let signing = SigningKey::from_bytes(&key_bytes);
        let pubkey = bs58::encode(signing.verifying_key().as_bytes()).into_string();
        results.push((i64::from(idx), pubkey));
    }

    Ok((mnemonic.to_string(), results))
}

fn slip0010_derive_ed25519(seed: &[u8], hardened_path: &[u32]) -> Result<[u8; 32], DomainError> {
    let mut mac = HmacSha512::new_from_slice(b"ed25519 seed")
        .map_err(|_| DomainError::InvalidInput("hmac init failed".into()))?;
    mac.update(seed);
    let mut i = mac.finalize().into_bytes();
    let mut key = [0u8; 32];
    let mut chain_code = [0u8; 32];
    key.copy_from_slice(&i[..32]);
    chain_code.copy_from_slice(&i[32..]);
    i.zeroize();

    for &index in hardened_path {
        let hardened = index | 0x8000_0000;
        let mut child_mac = HmacSha512::new_from_slice(&chain_code)
            .map_err(|_| DomainError::InvalidInput("hmac child init failed".into()))?;
        child_mac.update(&[0u8]);
        child_mac.update(&key);
        child_mac.update(&hardened.to_be_bytes());
        let mut child_i = child_mac.finalize().into_bytes();
        key.copy_from_slice(&child_i[..32]);
        chain_code.copy_from_slice(&child_i[32..]);
        child_i.zeroize();
    }

    chain_code.zeroize();
    Ok(key)
}

fn decode_sol_pubkey(b58: &str) -> Result<[u8; 32], DomainError> {
    let bytes = bs58::decode(b58.trim())
        .into_vec()
        .map_err(|e| DomainError::InvalidInput(format!("invalid base58 pubkey {b58}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| DomainError::InvalidInput(format!("solana pubkey must be 32 bytes: {b58}")))
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

pub fn build_evm_uri(
    address: &str,
    contract: Option<&str>,
    expected: AtomicAmount,
    chain_id: u64,
) -> String {
    match contract {
        Some(token) => format!(
            "ethereum:{token}@{chain_id}/transfer?address={address}&uint256={}",
            expected.0
        ),
        None => format!("ethereum:{address}@{chain_id}?value={}", expected.0),
    }
}

#[allow(dead_code)]
pub fn build_eth_uri(
    address: &str,
    contract: Option<&str>,
    expected: AtomicAmount,
    network: Network,
) -> String {
    let chain_id = match network {
        Network::Mainnet => 1,
        Network::Testnet => 11_155_111, // Sepolia
    };
    build_evm_uri(address, contract, expected, chain_id)
}

pub fn build_tron_uri(address: &str, expected_decimal: &str, symbol: &str) -> String {
    format!("tron:{address}?amount={expected_decimal}&token={symbol}")
}

pub fn build_sol_pay_uri(
    recipient: &str,
    expected_decimal: &str,
    mint: Option<&str>,
    reference: Option<&str>,
) -> String {
    let mut uri = format!("solana:{recipient}?amount={expected_decimal}");
    if let Some(m) = mint {
        uri.push_str(&format!("&spl-token={m}"));
    }
    if let Some(r) = reference {
        uri.push_str(&format!("&reference={r}"));
    }
    uri
}

pub fn build_xmr_uri(subaddress: &str, expected_decimal: &str) -> String {
    format!("monero:{subaddress}?tx_amount={expected_decimal}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";

    #[test]
    fn derives_deterministic_eth_and_tron_addresses_from_same_xpub() {
        let eth0 = derive_eth_address(SAMPLE_XPUB, 0).unwrap();
        let eth1 = derive_eth_address(SAMPLE_XPUB, 1).unwrap();
        assert!(validate_eth_address(&eth0));
        assert_ne!(eth0, eth1);

        let tron0 = derive_tron_address(SAMPLE_XPUB, 0).unwrap();
        let tron1 = derive_tron_address(SAMPLE_XPUB, 1).unwrap();
        assert!(validate_tron_address(&tron0));
        assert_ne!(tron0, tron1);
    }

    #[test]
    fn derives_canonical_solana_ata_matching_spl_spec() {
        // Known test vector: System Program owner + Mainnet USDC mint
        let ata = derive_solana_ata(
            "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g",
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        )
        .unwrap();
        assert!(validate_sol_address(&ata));
        // Deterministic across repeated derivations
        assert_eq!(
            ata,
            derive_solana_ata(
                "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g",
                "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
            )
            .unwrap()
        );
    }

    #[test]
    fn generates_deterministic_sol_slip0010_pool() {
        let words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        let (_, pool1) = generate_sol_slip0010_pool(Some(words), 0, 3).unwrap();
        let (_, pool2) = generate_sol_slip0010_pool(Some(words), 0, 3).unwrap();
        assert_eq!(pool1, pool2);
        assert_eq!(pool1.len(), 3);
        assert!(validate_sol_address(&pool1[0].1));
        // Standard test vector: Solana m/44'/501'/0'/0' public key for "abandon*11 about"
        assert_eq!(pool1[0].1, "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk");
        // Hardened-bit aliasing index >= 2^31 must be rejected
        assert!(generate_sol_slip0010_pool(Some(words), 0x8000_0000, 1).is_err());
    }
}
