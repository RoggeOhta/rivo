use crate::domain::{DomainError, Network};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use std::collections::{HashMap, HashSet};
use tiny_keccak::{Hasher, Keccak};
use zeroize::Zeroize;

const MONERO_B58_ALPHABET: &[u8; 58] =
    b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const ENCODED_BLOCK_SIZES: [usize; 9] = [0, 2, 3, 5, 6, 7, 9, 10, 11];

/// Canonical Monero RingCT Pedersen Commitment generator H (rct::H)
const MONERO_H_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

#[derive(Clone)]
pub struct XmrViewKeys {
    pub public_spend: EdwardsPoint,
    pub private_view: Scalar,
    pub private_view_bytes: [u8; 32],
}

impl Drop for XmrViewKeys {
    fn drop(&mut self) {
        self.private_view.zeroize();
        self.private_view_bytes.zeroize();
    }
}

impl XmrViewKeys {
    pub fn from_hex(public_spend_hex: &str, private_view_hex: &str) -> Result<Self, DomainError> {
        let spend_bytes = decode_hex32(public_spend_hex, "public_spend_key")?;
        let mut view_bytes = decode_hex32(private_view_hex, "private_view_key")?;

        let public_spend = CompressedEdwardsY(spend_bytes)
            .decompress()
            .ok_or_else(|| {
                view_bytes.zeroize();
                DomainError::InvalidInput("invalid XMR public_spend_key point".into())
            })?;
        if public_spend.is_identity() || public_spend.is_small_order() {
            view_bytes.zeroize();
            return Err(DomainError::InvalidInput(
                "invalid XMR public_spend_key: identity or small-order torsion point".into(),
            ));
        }
        let maybe_view: Option<Scalar> = Scalar::from_canonical_bytes(view_bytes).into();
        view_bytes.zeroize();
        let private_view = maybe_view.ok_or_else(|| {
            DomainError::InvalidInput(
                "invalid XMR private_view_key: non-canonical scalar (>= curve order)".into(),
            )
        })?;
        if private_view == Scalar::ZERO {
            return Err(DomainError::InvalidInput(
                "invalid XMR private_view_key: zero scalar".into(),
            ));
        }

        Ok(Self {
            public_spend,
            private_view,
            private_view_bytes: private_view.to_bytes(),
        })
    }

    /// Returns true if `public_spend` lies strictly in the prime-order Ed25519 subgroup (required for mainnet spend keys).
    pub fn is_spend_key_torsion_free(&self) -> bool {
        self.public_spend.is_torsion_free()
    }

    /// Offline derivation of a standard Monero subaddress (major, minor); returns (95-char Base58 address, 32-byte hex of subaddress public spend key D)
    pub fn derive_subaddress(
        &self,
        network: Network,
        major: u32,
        minor: u32,
    ) -> Result<(String, String), DomainError> {
        let (spend_pt, view_pt, net_byte) = if major == 0 && minor == 0 {
            let v = EdwardsPoint::mul_base(&self.private_view);
            let prefix = match network {
                Network::Mainnet => 18u8, // '4'
                Network::Testnet => 24u8, // Stagenet '5'
            };
            (self.public_spend, v, prefix)
        } else {
            let m = subaddress_secret_scalar(&self.private_view_bytes, major, minor);
            let d = self.public_spend + EdwardsPoint::mul_base(&m);
            let c = d * self.private_view;
            let prefix = match network {
                Network::Mainnet => 42u8, // '8'
                Network::Testnet => 36u8, // Stagenet '7'
            };
            (d, c, prefix)
        };

        let spend_bytes = spend_pt.compress().to_bytes();
        let view_bytes = view_pt.compress().to_bytes();

        let mut raw = [0u8; 69];
        raw[0] = net_byte;
        raw[1..33].copy_from_slice(&spend_bytes);
        raw[33..65].copy_from_slice(&view_bytes);
        let checksum = keccak256(&raw[..65]);
        raw[65..69].copy_from_slice(&checksum[..4]);

        Ok((monero_base58_encode(&raw), hex::encode(spend_bytes)))
    }
}

pub struct ParsedOutput<'a> {
    pub index: usize,
    pub target_key: [u8; 32],
    pub view_tag: Option<u8>,
    pub plain_amount: u64,
    pub encrypted_amount8: Option<[u8; 8]>,
    pub commitment: Option<[u8; 32]>,
    pub rct_type: u8,
    pub _marker: std::marker::PhantomData<&'a ()>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedXmrOutput {
    pub invoice_id: String,
    pub output_index: i64,
    pub amount_piconero: u64,
    pub target_key: [u8; 32],
}

/// Parse Monero `tx_extra` to extract the primary tx public key R (first tag 0x01) and additional
/// public keys (first tag 0x04), strictly matching official Monero `wallet2` parsing rules so
/// crafted extra payloads invisible to standard wallets can never credit an invoice.
pub fn parse_tx_extra_pubkeys(extra: &[u8]) -> (Vec<[u8; 32]>, Vec<[u8; 32]>) {
    let mut primaries: Vec<[u8; 32]> = Vec::new();
    let mut additional: Vec<[u8; 32]> = Vec::new();
    let mut seen_additional_tag = false;
    let mut i = 0;

    while i < extra.len() {
        let tag = extra[i];
        i += 1;
        match tag {
            // TX_EXTRA_TAG_PADDING: matches official Monero `wallet2` — padding terminates tx_extra
            // (all remaining padding bytes must be 0x00, up to 255 bytes); stop parsing immediately
            // so tags smuggled after 0x00 padding are never accepted.
            0x00 => {
                break;
            }
            // TX_EXTRA_TAG_PUBKEY (32 bytes): official `wallet2` only uses the FIRST 0x01 tag.
            0x01 => {
                if i + 32 > extra.len() {
                    break;
                }
                if primaries.is_empty() {
                    let mut pk = [0u8; 32];
                    pk.copy_from_slice(&extra[i..i + 32]);
                    primaries.push(pk);
                }
                i += 32;
            }
            // TX_EXTRA_NONCE (tag 0x02): official Monero `wallet2` enforces TX_EXTRA_NONCE_MAX_COUNT = 255
            // and aborts parsing immediately if len > 255 or truncated.
            0x02 => {
                let Some((len, next)) = read_varint(extra, i) else {
                    break;
                };
                if len > 255 {
                    break;
                }
                let Some(end) = next.checked_add(len as usize) else {
                    break;
                };
                if end > extra.len() {
                    break;
                }
                i = end;
            }
            // TX_EXTRA_MERGE_MINING_TAG (tag 0x03): official Monero `wallet2` deserializes
            // the length-prefixed slice as `varint(depth) || 32-byte merkle_root` and aborts
            // `parse_tx_extra` if the inner structure is invalid.
            0x03 => {
                let Some((len, next)) = read_varint(extra, i) else {
                    break;
                };
                let Some(end) = next.checked_add(len as usize) else {
                    break;
                };
                if end > extra.len() {
                    break;
                }
                let inner = &extra[next..end];
                let Some((_, inner_next)) = read_varint(inner, 0) else {
                    break;
                };
                if inner_next.checked_add(32) != Some(inner.len()) {
                    break;
                }
                i = end;
            }
            // TX_EXTRA_MYSTERIOUS_MINERGATE_TAG (varint len + bytes)
            0xde => {
                let Some((len, next)) = read_varint(extra, i) else {
                    break;
                };
                let Some(end) = next.checked_add(len as usize) else {
                    break;
                };
                if end > extra.len() {
                    break;
                }
                i = end;
            }
            // TX_EXTRA_TAG_ADDITIONAL_PUBKEYS (varint count + count * 32 bytes)
            // Matches official Monero `wallet2`: accept ONLY the first `0x04` tag and reject truncated fields.
            0x04 => {
                let Some((count, mut next)) = read_varint(extra, i) else {
                    break;
                };
                if count > 4096 {
                    break;
                }
                let Some(byte_len) = (count as usize).checked_mul(32) else {
                    break;
                };
                let Some(end) = next.checked_add(byte_len) else {
                    break;
                };
                if end > extra.len() {
                    // Truncated `0x04` tag: reject cleanly instead of accepting partial pubkeys
                    break;
                }
                if !seen_additional_tag {
                    seen_additional_tag = true;
                    for _ in 0..count {
                        let mut pk = [0u8; 32];
                        pk.copy_from_slice(&extra[next..next + 32]);
                        additional.push(pk);
                        next += 32;
                    }
                }
                i = end;
            }
            _ => break,
        }
    }

    (primaries, additional)
}

/// Scan all outputs of a Monero transaction using the merchant Private View Key (with HF15 View Tag pruning, RingCT amount decryption, and Pedersen commitment verification)
pub fn scan_tx_outputs(
    keys: &XmrViewKeys,
    extra: &[u8],
    outputs: &[ParsedOutput<'_>],
    watched_spend_keys: &HashMap<[u8; 32], String>,
) -> Vec<MatchedXmrOutput> {
    scan_tx_outputs_with_vout_count(keys, extra, outputs, outputs.len(), watched_spend_keys)
}

/// Same as `scan_tx_outputs` but takes the original unfiltered `total_vouts` length so skipped
/// outputs can never misalign `additional_pubkeys` indexing or trigger an out-of-bounds panic.
pub fn scan_tx_outputs_with_vout_count(
    keys: &XmrViewKeys,
    extra: &[u8],
    outputs: &[ParsedOutput<'_>],
    total_vouts: usize,
    watched_spend_keys: &HashMap<[u8; 32], String>,
) -> Vec<MatchedXmrOutput> {
    if watched_spend_keys.is_empty() || outputs.is_empty() {
        return Vec::new();
    }

    let (primary_rs, additional_rs) = parse_tx_extra_pubkeys(extra);
    let primary_derivations: Vec<[u8; 32]> = primary_rs
        .iter()
        .filter_map(|r| compute_derivation(r, &keys.private_view))
        .collect();
    let use_additional = additional_rs.len() == total_vouts;

    let h_point = CompressedEdwardsY(MONERO_H_BYTES)
        .decompress()
        .expect("canonical Monero H point is valid");

    let mut matches = Vec::new();
    // Intra-transaction Burning Bug guard: never credit two outputs sharing the same one-time stealth key P
    let mut seen_target_keys: HashSet<[u8; 32]> = HashSet::new();

    for out in outputs {
        let mut candidate_derivations = Vec::with_capacity(primary_derivations.len() + 1);
        candidate_derivations.extend_from_slice(&primary_derivations);
        if use_additional
            && let Some(add_r) = additional_rs.get(out.index)
            && let Some(d) = compute_derivation(add_r, &keys.private_view)
        {
            candidate_derivations.push(d);
        }

        let mut idx_varint = Vec::with_capacity(10);
        encode_varint(out.index as u64, &mut idx_varint);

        for derivation in candidate_derivations {
            // HF15 1-byte View Tag fast filter (skips ~99.6% of unrelated outputs)
            if let Some(expected_tag) = out.view_tag {
                let tag = compute_view_tag(&derivation, &idx_varint);
                if tag != expected_tag {
                    continue;
                }
            }

            let f = derivation_to_scalar(&derivation, &idx_varint);
            let Some(p_point) = CompressedEdwardsY(out.target_key).decompress() else {
                continue;
            };
            let d_candidate = (p_point - EdwardsPoint::mul_base(&f)).compress().to_bytes();

            let Some(invoice_id) = watched_spend_keys.get(&d_candidate) else {
                continue;
            };

            // Strictly require RingCT v2 outputs with verified Pedersen commitments (rejects coinbase / non-RingCT plain amounts)
            let amount = if out.plain_amount == 0 && matches!(out.rct_type, 4..=6) {
                let (Some(enc8), Some(out_pk)) = (out.encrypted_amount8, out.commitment) else {
                    continue;
                };
                let dec_amount = decrypt_rct_v2_amount(&f, &enc8);
                // Strictly verify the Pedersen commitment to prevent forged encrypted amounts
                let mask = commitment_mask_scalar(&f);
                let expected_c = (EdwardsPoint::mul_base(&mask)
                    + h_point * Scalar::from(dec_amount))
                .compress()
                .to_bytes();
                if expected_c != out_pk {
                    continue;
                }
                dec_amount
            } else {
                continue;
            };

            if amount > 0 && seen_target_keys.insert(out.target_key) {
                matches.push(MatchedXmrOutput {
                    invoice_id: invoice_id.clone(),
                    output_index: out.index as i64,
                    amount_piconero: amount,
                    target_key: out.target_key,
                });
                break;
            }
        }
    }

    matches
}

pub fn decode_hex32(hex_str: &str, label: &str) -> Result<[u8; 32], DomainError> {
    let bytes = hex::decode(hex_str.trim())
        .map_err(|e| DomainError::InvalidInput(format!("invalid hex for {label}: {e}")))?;
    bytes
        .try_into()
        .map_err(|_| DomainError::InvalidInput(format!("{label} must be 32 bytes (64 hex chars)")))
}

fn compute_derivation(tx_pubkey: &[u8; 32], private_view: &Scalar) -> Option<[u8; 32]> {
    let r_pt = CompressedEdwardsY(*tx_pubkey).decompress()?;
    Some(
        (r_pt * private_view)
            .mul_by_cofactor()
            .compress()
            .to_bytes(),
    )
}

fn subaddress_secret_scalar(view_key_bytes: &[u8; 32], major: u32, minor: u32) -> Scalar {
    let mut buf = [0u8; 8 + 32 + 4 + 4];
    buf[0..8].copy_from_slice(b"SubAddr\0");
    buf[8..40].copy_from_slice(view_key_bytes);
    buf[40..44].copy_from_slice(&major.to_le_bytes());
    buf[44..48].copy_from_slice(&minor.to_le_bytes());
    let mut digest = keccak256(&buf);
    buf.zeroize();
    let scalar = Scalar::from_bytes_mod_order(digest);
    digest.zeroize();
    scalar
}

fn compute_view_tag(derivation: &[u8; 32], idx_varint: &[u8]) -> u8 {
    let mut hasher = Keccak::v256();
    hasher.update(b"view_tag");
    hasher.update(derivation);
    hasher.update(idx_varint);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    out[0]
}

fn derivation_to_scalar(derivation: &[u8; 32], idx_varint: &[u8]) -> Scalar {
    let mut hasher = Keccak::v256();
    hasher.update(derivation);
    hasher.update(idx_varint);
    let mut out = [0u8; 32];
    hasher.finalize(&mut out);
    Scalar::from_bytes_mod_order(out)
}

fn decrypt_rct_v2_amount(f: &Scalar, encrypted_le: &[u8; 8]) -> u64 {
    let mut hasher = Keccak::v256();
    hasher.update(b"amount");
    hasher.update(&f.to_bytes());
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);

    let mut plain = [0u8; 8];
    for i in 0..8 {
        plain[i] = encrypted_le[i] ^ hash[i];
    }
    u64::from_le_bytes(plain)
}

fn commitment_mask_scalar(f: &Scalar) -> Scalar {
    let mut hasher = Keccak::v256();
    hasher.update(b"commitment_mask");
    hasher.update(&f.to_bytes());
    let mut hash = [0u8; 32];
    hasher.finalize(&mut hash);
    Scalar::from_bytes_mod_order(hash)
}

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn encode_varint(mut n: u64, out: &mut Vec<u8>) {
    loop {
        let mut byte = (n & 0x7f) as u8;
        n >>= 7;
        if n != 0 {
            byte |= 0x80;
            out.push(byte);
        } else {
            out.push(byte);
            break;
        }
    }
}

fn read_varint(data: &[u8], mut pos: usize) -> Option<(u64, usize)> {
    let mut val = 0u64;
    let mut shift = 0u32;
    while pos < data.len() && shift < 64 {
        let b = data[pos];
        pos += 1;
        // Match official Monero `tools::read_varint`: reject 64-bit overflow (10th byte > 1)
        // and non-canonical overlong representations (trailing 0x00 byte with shift > 0).
        if shift == 63 && b > 1 {
            return None;
        }
        if b == 0 && shift > 0 {
            return None;
        }
        val |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return Some((val, pos));
        }
        shift += 7;
    }
    None
}

/// Monero chunked Base58 encoding (8-byte blocks -> 11 chars; trailing remainder padded per ENCODED_BLOCK_SIZES)
fn monero_base58_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() / 8) * 11 + 11);
    for chunk in data.chunks(8) {
        let target_len = ENCODED_BLOCK_SIZES[chunk.len()];
        let mut num = 0u64;
        for &b in chunk {
            num = (num << 8) | u64::from(b);
        }
        let mut block = vec![b'1'; target_len];
        let mut idx = target_len;
        while num > 0 && idx > 0 {
            idx -= 1;
            block[idx] = MONERO_B58_ALPHABET[(num % 58) as usize];
            num /= 58;
        }
        out.push_str(std::str::from_utf8(&block).expect("ASCII Base58"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_monero_general_fund_primary_vector() {
        // Official Monero General Fund primary address and public Private View Key (getmonero.org)
        const OFFICIAL_PRIMARY: &str = "44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A";
        const OFFICIAL_PUB_SPEND_HEX: &str =
            "42f18fc61586554095b0799b5c4b6f00cdeb26a93b20540d366932c6001617b7";
        const OFFICIAL_PRIV_VIEW_HEX: &str =
            "f359631075708155cc3d92a32b75a7d02a5dcf27756707b47a2b31b21c389501";

        let keys = XmrViewKeys::from_hex(OFFICIAL_PUB_SPEND_HEX, OFFICIAL_PRIV_VIEW_HEX).unwrap();
        let (primary, _) = keys.derive_subaddress(Network::Mainnet, 0, 0).unwrap();
        let (sub01, _) = keys.derive_subaddress(Network::Mainnet, 0, 1).unwrap();

        assert_eq!(primary, OFFICIAL_PRIMARY);
        assert_eq!(sub01.len(), 95);
        assert!(sub01.starts_with('8'));
    }

    #[test]
    fn derives_subaddress_and_scans_ringct_v2_tx_with_view_tag_and_commitment() {
        // Construct a test wallet (spend_secret, view_secret)
        let spend_sec = Scalar::from_bytes_mod_order([0x11u8; 32]);
        let view_sec = Scalar::from_bytes_mod_order([0x22u8; 32]);
        let pub_spend = EdwardsPoint::mul_base(&spend_sec).compress().to_bytes();

        let keys =
            XmrViewKeys::from_hex(&hex::encode(pub_spend), &hex::encode(view_sec.to_bytes()))
                .unwrap();

        let (stage_addr, spend_d_hex) = keys.derive_subaddress(Network::Testnet, 0, 7).unwrap();
        let (main_addr, _) = keys.derive_subaddress(Network::Mainnet, 0, 7).unwrap();
        assert_eq!(stage_addr.len(), 95);
        assert!(
            stage_addr.starts_with('7'),
            "stagenet subaddr starts with 7: {stage_addr}"
        );
        assert_eq!(main_addr.len(), 95);
        assert!(
            main_addr.starts_with('8'),
            "mainnet subaddr starts with 8: {main_addr}"
        );

        // Simulate a sender building a real RingCT v2 + HF15 View Tag tx to subaddress (0, 7)
        let m = subaddress_secret_scalar(&keys.private_view_bytes, 0, 7);
        let d_pt = keys.public_spend + EdwardsPoint::mul_base(&m);
        let c_pt = d_pt * keys.private_view;

        let r_sender = Scalar::from_bytes_mod_order([0x33u8; 32]);
        let tx_pubkey_r = (d_pt * r_sender).compress().to_bytes(); // R = r * D
        let sender_derivation = (c_pt * r_sender).mul_by_cofactor().compress().to_bytes(); // 8 * r * C == 8 * a * R

        let out_idx = 1usize;
        let mut idx_var = Vec::new();
        encode_varint(out_idx as u64, &mut idx_var);

        let vt = compute_view_tag(&sender_derivation, &idx_var);
        let f = derivation_to_scalar(&sender_derivation, &idx_var);
        let target_key = (EdwardsPoint::mul_base(&f) + d_pt).compress().to_bytes();

        let expected_amount: u64 = 123_456_789_012; // 0.123456789012 XMR
        let enc_amount = {
            let mut h = Keccak::v256();
            h.update(b"amount");
            h.update(&f.to_bytes());
            let mut digest = [0u8; 32];
            h.finalize(&mut digest);
            let mut enc = expected_amount.to_le_bytes();
            for i in 0..8 {
                enc[i] ^= digest[i];
            }
            enc
        };

        let h_pt = CompressedEdwardsY(MONERO_H_BYTES).decompress().unwrap();
        let mask = commitment_mask_scalar(&f);
        let out_pk = (EdwardsPoint::mul_base(&mask) + h_pt * Scalar::from(expected_amount))
            .compress()
            .to_bytes();

        let mut extra = vec![0x01u8];
        extra.extend_from_slice(&tx_pubkey_r);

        let mut watched = HashMap::new();
        let d_bytes = decode_hex32(&spend_d_hex, "d").unwrap();
        watched.insert(d_bytes, "inv_xmr_test".to_string());

        let outputs = vec![ParsedOutput {
            index: out_idx,
            target_key,
            view_tag: Some(vt),
            plain_amount: 0,
            encrypted_amount8: Some(enc_amount),
            commitment: Some(out_pk),
            rct_type: 6,
            _marker: std::marker::PhantomData,
        }];

        let hits = scan_tx_outputs(&keys, &extra, &outputs, &watched);
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].invoice_id, "inv_xmr_test");
        assert_eq!(hits[0].amount_piconero, expected_amount);

        // A tampered commitment must be rejected (prevents forged-amount attacks)
        let mut tampered_pk = out_pk;
        tampered_pk[0] ^= 0xff;
        let bad_outputs = vec![ParsedOutput {
            index: out_idx,
            target_key,
            view_tag: Some(vt),
            plain_amount: 0,
            encrypted_amount8: Some(enc_amount),
            commitment: Some(tampered_pk),
            rct_type: 6,
            _marker: std::marker::PhantomData,
        }];
        assert!(scan_tx_outputs(&keys, &extra, &bad_outputs, &watched).is_empty());
    }

    #[test]
    fn tx_extra_parser_accepts_only_first_0x04_tag_and_rejects_truncated_0x04() {
        // Two 0x04 tags (count=1 each): must only return the FIRST tag's key (matches official wallet2)
        let mut two_tags = Vec::new();
        two_tags.push(0x04);
        two_tags.push(1);
        two_tags.extend_from_slice(&[0x11u8; 32]);
        two_tags.push(0x04);
        two_tags.push(1);
        two_tags.extend_from_slice(&[0x22u8; 32]);
        let (_, add1) = parse_tx_extra_pubkeys(&two_tags);
        assert_eq!(add1.len(), 1);
        assert_eq!(add1[0], [0x11u8; 32]);

        // Truncated 0x04 tag (claims count=2 but only 32 bytes present): must return 0 additional keys
        let mut trunc = Vec::new();
        trunc.push(0x04);
        trunc.push(2);
        trunc.extend_from_slice(&[0x33u8; 32]);
        let (_, add2) = parse_tx_extra_pubkeys(&trunc);
        assert!(add2.is_empty(), "truncated 0x04 tag must be rejected");

        // Official wallet2 parity: accept only the FIRST 0x01 primary pubkey and stop on 0x00 padding
        let mut two_primary = Vec::new();
        two_primary.push(0x01);
        two_primary.extend_from_slice(&[0x11u8; 32]);
        two_primary.push(0x01);
        two_primary.extend_from_slice(&[0x22u8; 32]);
        let (p1, _) = parse_tx_extra_pubkeys(&two_primary);
        assert_eq!(p1.len(), 1);
        assert_eq!(p1[0], [0x11u8; 32]);

        let mut after_padding = Vec::new();
        after_padding.push(0x00);
        after_padding.push(0x01);
        after_padding.extend_from_slice(&[0x33u8; 32]);
        let (p2, _) = parse_tx_extra_pubkeys(&after_padding);
        assert!(p2.is_empty(), "0x01 smuggled after 0x00 padding must be ignored");

        // Official wallet2 parity: 0x02 (TX_EXTRA_NONCE) with len > 255 MUST abort parsing immediately
        let mut oversized_nonce = Vec::new();
        oversized_nonce.push(0x02);
        oversized_nonce.push(0x80);
        oversized_nonce.push(0x02); // varint 256 (> 255)
        oversized_nonce.extend_from_slice(&[0xAAu8; 256]);
        oversized_nonce.push(0x01);
        oversized_nonce.extend_from_slice(&[0x44u8; 32]);
        let (p3, _) = parse_tx_extra_pubkeys(&oversized_nonce);
        assert!(
            p3.is_empty(),
            "0x01 after oversized (>255B) 0x02 TX_EXTRA_NONCE must be ignored to match wallet2"
        );

        // Overlong varint (0x80 0x00 for 0) must abort parsing
        let mut overlong = vec![0x02, 0x80, 0x00, 0x01];
        overlong.extend_from_slice(&[0x55u8; 32]);
        assert!(parse_tx_extra_pubkeys(&overlong).0.is_empty());

        // 64-bit overflow varint (10th byte = 0x02 > 1) must abort parsing
        let mut overflow = vec![0x02, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02, 0x01];
        overflow.extend_from_slice(&[0x66u8; 32]);
        assert!(parse_tx_extra_pubkeys(&overflow).0.is_empty());

        // Malformed 0x03 merge-mining tag (len=0, missing depth+32B root) must abort parsing
        let mut bad_mm = vec![0x03, 0x00, 0x01];
        bad_mm.extend_from_slice(&[0x77u8; 32]);
        assert!(parse_tx_extra_pubkeys(&bad_mm).0.is_empty());

        // Valid 0x03 merge-mining tag (len=33: depth=0 + 32B merkle root) followed by 0x01 <R> passes
        let mut good_mm = vec![0x03, 33, 0x00];
        good_mm.extend_from_slice(&[0xABu8; 32]);
        good_mm.push(0x01);
        good_mm.extend_from_slice(&[0x88u8; 32]);
        let (p_good, _) = parse_tx_extra_pubkeys(&good_mm);
        assert_eq!(p_good, vec![[0x88u8; 32]]);
    }

    #[test]
    fn round3_xmr_view_keys_rejects_non_canonical_zero_and_identity_keys() {
        let valid_spend = hex::encode(EdwardsPoint::mul_base(&Scalar::from(7u64)).compress().to_bytes());
        let valid_view = "2222222222222222222222222222222222222222222222222222222222222202";
        assert!(XmrViewKeys::from_hex(&valid_spend, valid_view).unwrap().is_spend_key_torsion_free());

        // Non-canonical private_view_key (>= l) rejected
        assert!(XmrViewKeys::from_hex(&valid_spend, &"ff".repeat(32)).is_err());
        // Zero private_view_key rejected
        assert!(XmrViewKeys::from_hex(&valid_spend, &"00".repeat(32)).is_err());
        // Identity public_spend_key rejected
        let identity_hex = format!("01{}", "00".repeat(31));
        assert!(XmrViewKeys::from_hex(&identity_hex, valid_view).is_err());
    }
}
