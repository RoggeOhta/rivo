use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use curve25519_dalek::edwards::{CompressedEdwardsY, EdwardsPoint};
use curve25519_dalek::scalar::Scalar;
use rivo::crypto::{
    derive_eth_address, derive_solana_ata, derive_tron_address, generate_sol_reference_pubkey,
    generate_sol_slip0010_pool,
};
use rivo::domain::{
    AtomicAmount, Chain, Invoice, InvoiceStatus, Network, PaymentRecord, PaymentStatus, PayoutKind,
    PayoutPolicy, evaluate_invoice_state, evaluate_payout_policy,
};
use rivo::epay::{epay_md5_sign, verify_epay_sign};
use rivo::tx_signer::evm::{
    Eip1559Tx, encode_erc20_transfer_data, parse_evm_addr20, sign_eip1559_tx,
};
use rivo::tx_signer::tron::{
    sign_tron_tx_id, tron_address_from_key, tron_base58_to_addr20, verify_tron_raw_data_protobuf,
};
use rivo::tx_signer::{TransferIntent, parse_hex_privkey};
use rivo::webhook::sign_webhook_payload;
use rivo::xmr_crypto::{ParsedOutput, XmrViewKeys, decode_hex32, scan_tx_outputs};
use rust_decimal::Decimal;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::marker::PhantomData;
use std::str::FromStr;
use tiny_keccak::{Hasher, Keccak};

const SAMPLE_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
const SAMPLE_SOL_OWNER: &str = "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g";
const SAMPLE_SOL_MINT: &str = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
const SAMPLE_MNEMONIC: &str =
    "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

const MONERO_H_BYTES: [u8; 32] = [
    0x8b, 0x65, 0x59, 0x70, 0x15, 0x37, 0x99, 0xaf, 0x2a, 0xea, 0xdc, 0x9f, 0xf1, 0xad, 0xd0, 0xea,
    0x6c, 0x72, 0x51, 0xd5, 0x41, 0x54, 0xcf, 0xa9, 0x2c, 0x17, 0x3a, 0x0d, 0xd3, 0x9c, 0x1f, 0x94,
];

fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak::v256();
    let mut out = [0u8; 32];
    hasher.update(data);
    hasher.finalize(&mut out);
    out
}

fn encode_varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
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
    out
}

fn subaddress_secret_scalar(view_key_bytes: &[u8; 32], major: u32, minor: u32) -> Scalar {
    let mut buf = [0u8; 48];
    buf[0..8].copy_from_slice(b"SubAddr\0");
    buf[8..40].copy_from_slice(view_key_bytes);
    buf[40..44].copy_from_slice(&major.to_le_bytes());
    buf[44..48].copy_from_slice(&minor.to_le_bytes());
    Scalar::from_bytes_mod_order(keccak256(&buf))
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

fn make_xmr_keys() -> XmrViewKeys {
    let spend_sec = Scalar::from_bytes_mod_order([0x11u8; 32]);
    let view_sec = Scalar::from_bytes_mod_order([0x22u8; 32]);
    let pub_spend = EdwardsPoint::mul_base(&spend_sec).compress().to_bytes();
    XmrViewKeys::from_hex(&hex::encode(pub_spend), &hex::encode(view_sec.to_bytes()))
        .expect("valid test XMR keys")
}

fn build_synthetic_xmr_tx(
    keys: &XmrViewKeys,
    output_count: usize,
    with_view_tag: bool,
    include_match_at: Option<(usize, u32)>,
) -> (
    Vec<u8>,
    Vec<ParsedOutput<'static>>,
    HashMap<[u8; 32], String>,
) {
    let mut watched = HashMap::with_capacity(100);
    for minor in 1..=100u32 {
        let (_, spend_d_hex) = keys
            .derive_subaddress(Network::Testnet, 0, minor)
            .expect("derive subaddr");
        let d_bytes = decode_hex32(&spend_d_hex, "d").expect("hex32");
        watched.insert(d_bytes, format!("inv_xmr_{minor}"));
    }

    let r_sender = Scalar::from_bytes_mod_order([0x33u8; 32]);
    let (tx_pubkey_r, sender_derivation, matched_d_pt) = if let Some((_, minor)) = include_match_at
    {
        let m = subaddress_secret_scalar(&keys.private_view_bytes, 0, minor);
        let d_pt = keys.public_spend + EdwardsPoint::mul_base(&m);
        let c_pt = d_pt * keys.private_view;
        let r_bytes = (d_pt * r_sender).compress().to_bytes();
        let deriv = (c_pt * r_sender).mul_by_cofactor().compress().to_bytes();
        (r_bytes, deriv, Some(d_pt))
    } else {
        let r_pt = EdwardsPoint::mul_base(&r_sender);
        let r_bytes = r_pt.compress().to_bytes();
        let deriv = (r_pt * keys.private_view)
            .mul_by_cofactor()
            .compress()
            .to_bytes();
        (r_bytes, deriv, None)
    };

    let mut extra = Vec::with_capacity(33);
    extra.push(0x01u8);
    extra.extend_from_slice(&tx_pubkey_r);

    let h_pt = CompressedEdwardsY(MONERO_H_BYTES)
        .decompress()
        .expect("valid Monero H");

    let mut outputs = Vec::with_capacity(output_count);
    for idx in 0..output_count {
        let idx_var = encode_varint(idx as u64);
        let expected_vt = compute_view_tag(&sender_derivation, &idx_var);

        if let (Some((match_idx, _)), Some(d_pt)) = (include_match_at, matched_d_pt)
            && idx == match_idx
        {
            let f = derivation_to_scalar(&sender_derivation, &idx_var);
            let target_key = (EdwardsPoint::mul_base(&f) + d_pt).compress().to_bytes();
            let amount: u64 = 123_456_789_012;

            let mut h_amt = Keccak::v256();
            h_amt.update(b"amount");
            h_amt.update(&f.to_bytes());
            let mut amt_hash = [0u8; 32];
            h_amt.finalize(&mut amt_hash);
            let mut enc = amount.to_le_bytes();
            for i in 0..8 {
                enc[i] ^= amt_hash[i];
            }

            let mut h_mask = Keccak::v256();
            h_mask.update(b"commitment_mask");
            h_mask.update(&f.to_bytes());
            let mut mask_hash = [0u8; 32];
            h_mask.finalize(&mut mask_hash);
            let mask = Scalar::from_bytes_mod_order(mask_hash);
            let out_pk = (EdwardsPoint::mul_base(&mask) + h_pt * Scalar::from(amount))
                .compress()
                .to_bytes();

            outputs.push(ParsedOutput {
                index: idx,
                target_key,
                view_tag: with_view_tag.then_some(expected_vt),
                plain_amount: 0,
                encrypted_amount8: Some(enc),
                commitment: Some(out_pk),
                rct_type: 6,
                _marker: PhantomData,
            });
            continue;
        }

        // Unrelated output: valid curve point with a non-matching view tag (simulating 99.6% filter)
        let noise_scalar = Scalar::from((idx as u64) + 10_000);
        let target_key = EdwardsPoint::mul_base(&noise_scalar).compress().to_bytes();
        let non_matching_vt = expected_vt.wrapping_add(1);
        outputs.push(ParsedOutput {
            index: idx,
            target_key,
            view_tag: with_view_tag.then_some(non_matching_vt),
            plain_amount: 0,
            encrypted_amount8: Some([0u8; 8]),
            commitment: Some([0u8; 32]),
            rct_type: 6,
            _marker: PhantomData,
        });
    }

    (extra, outputs, watched)
}

fn bench_address_derivation(c: &mut Criterion) {
    let mut group = c.benchmark_group("crypto_derivation");

    group.bench_function("eth_xpub_eip55", |b| {
        let mut idx = 0u32;
        b.iter(|| {
            idx = idx.wrapping_add(1) & 0x7fff_ffff;
            derive_eth_address(black_box(SAMPLE_XPUB), black_box(idx)).expect("eth derive")
        });
    });

    group.bench_function("tron_xpub_base58check", |b| {
        let mut idx = 0u32;
        b.iter(|| {
            idx = idx.wrapping_add(1) & 0x7fff_ffff;
            derive_tron_address(black_box(SAMPLE_XPUB), black_box(idx)).expect("tron derive")
        });
    });

    group.bench_function("sol_reference_pubkey", |b| {
        b.iter(generate_sol_reference_pubkey);
    });

    group.bench_function("sol_spl_ata_pda", |b| {
        b.iter(|| {
            derive_solana_ata(black_box(SAMPLE_SOL_OWNER), black_box(SAMPLE_SOL_MINT))
                .expect("sol ata")
        });
    });

    let xmr_keys = make_xmr_keys();
    group.bench_function("xmr_subaddress", |b| {
        let mut minor = 1u32;
        b.iter(|| {
            minor = minor.wrapping_add(1);
            xmr_keys
                .derive_subaddress(black_box(Network::Testnet), 0, black_box(minor))
                .expect("xmr subaddr")
        });
    });

    group.finish();

    let mut pool_group = c.benchmark_group("crypto_sol_pool");
    pool_group.sample_size(20);
    pool_group.throughput(Throughput::Elements(100));
    pool_group.bench_function("sol_slip0010_batch_100", |b| {
        b.iter(|| {
            generate_sol_slip0010_pool(black_box(Some(SAMPLE_MNEMONIC)), 0, 100).expect("sol pool")
        });
    });
    pool_group.finish();
}

fn bench_xmr_scanning(c: &mut Criterion) {
    let keys = make_xmr_keys();
    let mut group = c.benchmark_group("xmr_scan_tx");

    for output_count in [2usize, 16, 64] {
        group.throughput(Throughput::Elements(output_count as u64));

        let (extra_vt, outputs_vt, watched_vt) =
            build_synthetic_xmr_tx(&keys, output_count, true, None);
        group.bench_with_input(
            BenchmarkId::new("hf15_view_tag_on_miss", output_count),
            &output_count,
            |b, _| {
                b.iter(|| {
                    scan_tx_outputs(
                        black_box(&keys),
                        black_box(&extra_vt),
                        black_box(&outputs_vt),
                        black_box(&watched_vt),
                    )
                });
            },
        );

        let (extra_no_vt, outputs_no_vt, watched_no_vt) =
            build_synthetic_xmr_tx(&keys, output_count, false, None);
        group.bench_with_input(
            BenchmarkId::new("hf15_view_tag_off_miss", output_count),
            &output_count,
            |b, _| {
                b.iter(|| {
                    scan_tx_outputs(
                        black_box(&keys),
                        black_box(&extra_no_vt),
                        black_box(&outputs_no_vt),
                        black_box(&watched_no_vt),
                    )
                });
            },
        );
    }

    // Realistic 2-output RingCT v2 tx containing 1 matching payment + Pedersen commitment verification
    let (extra_hit, outputs_hit, watched_hit) =
        build_synthetic_xmr_tx(&keys, 2, true, Some((1, 7)));
    group.throughput(Throughput::Elements(2));
    group.bench_function("ringct_v2_match_and_verify_2out", |b| {
        b.iter(|| {
            let hits = scan_tx_outputs(
                black_box(&keys),
                black_box(&extra_hit),
                black_box(&outputs_hit),
                black_box(&watched_hit),
            );
            debug_assert_eq!(hits.len(), 1);
            hits
        });
    });

    group.finish();
}

fn bench_domain_and_signing(c: &mut Criterion) {
    let mut group = c.benchmark_group("domain_and_signing");

    let fiat = Decimal::from_str("199.99").unwrap();
    let rate = Decimal::from_str("3241.57").unwrap();
    group.bench_function("atomic_from_fiat_ceil_and_format", |b| {
        b.iter(|| {
            let amt = AtomicAmount::from_fiat_ceil(black_box(fiat), black_box(rate), 18).unwrap();
            amt.format_decimal(18)
        });
    });

    let inv = Invoice {
        id: "inv_bench_001".into(),
        idempotency_key: Some("idem_001".into()),
        external_id: Some("ORD-2026-0001".into()),
        network: Network::Testnet,
        chain: Chain::Eth,
        asset: "USDT".into(),
        contract: Some("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06".into()),
        decimals: 6,
        fiat_currency: Some("USD".into()),
        fiat_amount: Some("100.00".into()),
        locked_rate: Some("1.00".into()),
        expected_atomic: AtomicAmount(100_000_000),
        received_atomic: AtomicAmount::ZERO,
        confirmed_atomic: AtomicAmount::ZERO,
        deposit_address: "0x823377e5C639c2762cf55518b32387C6CA2Ae98f".into(),
        watch_address: "0x823377e5C639c2762cf55518b32387C6CA2Ae98f".into(),
        payment_ref: None,
        payment_uri: "ethereum:0x823377e5C639c2762cf55518b32387C6CA2Ae98f".into(),
        sol_mode: None,
        address_mode: rivo::domain::AddressMode::Derived,
        derivation_index: Some(42),
        required_confirmations: 6,
        current_confirmations: 0,
        status: InvoiceStatus::Confirming,
        webhook_url: Some("https://shop.example/webhook".into()),
        return_url: Some("https://shop.example/order/1".into()),
        metadata: None,
        resolved_at: None,
        resolved_note: None,
        refund_tx_hash: None,
        cancelled_at: None,
        expires_at: 2_000,
        watch_until: 88_400,
        created_at: 1_000,
        updated_at: 1_000,
    };

    let payments = vec![
        PaymentRecord {
            id: "pay_1".into(),
            invoice_id: "inv_bench_001".into(),
            chain: Chain::Eth,
            network: Network::Testnet,
            tx_hash: "0xaaa".into(),
            output_index: 0,
            amount_atomic: AtomicAmount(60_000_000),
            block_height: Some(100),
            block_hash: Some("0xblk1".into()),
            confirmations: 8,
            status: PaymentStatus::Confirmed,
            observed_at: 1_100,
            updated_at: 1_200,
        },
        PaymentRecord {
            id: "pay_2".into(),
            invoice_id: "inv_bench_001".into(),
            chain: Chain::Eth,
            network: Network::Testnet,
            tx_hash: "0xbbb".into(),
            output_index: 0,
            amount_atomic: AtomicAmount(40_000_000),
            block_height: Some(102),
            block_hash: Some("0xblk2".into()),
            confirmations: 6,
            status: PaymentStatus::Confirmed,
            observed_at: 1_250,
            updated_at: 1_300,
        },
    ];

    group.bench_function("evaluate_invoice_state_multi_tx", |b| {
        b.iter(|| evaluate_invoice_state(black_box(&inv), black_box(&payments), 1_500, 50));
    });

    let webhook_payload = r#"{"event_id":"evt_01","event_type":"invoice.paid","invoice":{"id":"inv_bench_001","status":"paid","expected_amount":"100","confirmed_amount":"100"}}"#;
    group.bench_function("webhook_hmac_sha256_sign", |b| {
        b.iter(|| {
            sign_webhook_payload(
                black_box("whsec_benchmark_secret_key"),
                black_box(1_760_000_000),
                black_box(webhook_payload),
            )
        });
    });

    let mut epay_params = BTreeMap::new();
    epay_params.insert("pid".into(), "1001".into());
    epay_params.insert("type".into(), "tron_usdt".into());
    epay_params.insert("out_trade_no".into(), "ORD-2026-0001".into());
    epay_params.insert("notify_url".into(), "https://shop.example/notify".into());
    epay_params.insert("return_url".into(), "https://shop.example/return".into());
    epay_params.insert("name".into(), "Pro Plan 30D".into());
    epay_params.insert("money".into(), "19.99".into());
    let sig = epay_md5_sign(&epay_params, "dev-epay-secret");
    epay_params.insert("sign".into(), sig);
    epay_params.insert("sign_type".into(), "MD5".into());

    group.bench_function("epay_md5_sign_and_verify", |b| {
        b.iter(|| {
            let ok = verify_epay_sign(black_box(&epay_params), black_box("dev-epay-secret"));
            debug_assert!(ok);
            ok
        });
    });

    // Defense-in-Depth PayoutPolicy evaluation (address validation + caps + auto-approval decision)
    let policy = PayoutPolicy {
        allowed_chains: vec![Chain::Eth, Chain::Base, Chain::Tron, Chain::Sol],
        allowed_kinds: vec![
            PayoutKind::Refund,
            PayoutKind::Withdrawal,
            PayoutKind::Sweep,
        ],
        destination_allowlist: Vec::new(),
        require_allowlist: false,
        min_single_amount: HashMap::new(),
        max_single_amount: HashMap::from([("USDT".into(), "500".into())]),
        max_daily_amount: HashMap::from([("USDT".into(), "2000".into())]),
        auto_approve_max_amount: HashMap::from([("USDT".into(), "25".into())]),
    };
    policy.validate().expect("valid policy");
    group.bench_function("payout_policy_evaluate", |b| {
        b.iter(|| {
            evaluate_payout_policy(
                black_box(&policy),
                Chain::Eth,
                "USDT",
                6,
                PayoutKind::Refund,
                black_box("0x823377e5C639c2762cf55518b32387C6CA2Ae98f"),
                AtomicAmount(19_990_000),
                AtomicAmount(120_000_000),
            )
            .expect("policy pass")
        });
    });

    // Pure-Rust EIP-1559 ERC-20 transfer signing + local sender recovery self-check
    let evm_key =
        parse_hex_privkey("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80")
            .expect("test evm key");
    let token_contract =
        parse_evm_addr20("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06").expect("contract addr");
    let recipient =
        parse_evm_addr20("0x823377e5C639c2762cf55518b32387C6CA2Ae98f").expect("recipient addr");
    let calldata = encode_erc20_transfer_data(recipient, 19_990_000);
    let eip1559_tx = Eip1559Tx {
        chain_id: 11155111,
        nonce: 42,
        max_priority_fee_per_gas: 1_500_000_000,
        max_fee_per_gas: 30_000_000_000,
        gas_limit: 65_000,
        to: token_contract,
        value: 0,
        data: calldata,
    };
    group.bench_function("evm_eip1559_sign_and_recover", |b| {
        b.iter(|| sign_eip1559_tx(black_box(&eip1559_tx), black_box(&evm_key)).expect("sign evm"));
    });

    // Pure-Rust TRON wire-level Protobuf raw_data integrity verification + ECDSA signing + recovery self-check
    let tron_to_key =
        parse_hex_privkey("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d")
            .expect("test tron to key");
    let tron_from = tron_address_from_key(&evm_key).expect("tron from");
    let tron_to = tron_address_from_key(&tron_to_key).expect("tron to");
    let mut from21 = [0u8; 21];
    from21[0] = 0x41;
    from21[1..].copy_from_slice(&tron_base58_to_addr20(&tron_from).expect("from20"));
    let mut to21 = [0u8; 21];
    to21[0] = 0x41;
    to21[1..].copy_from_slice(&tron_base58_to_addr20(&tron_to).expect("to20"));

    let pb_bytes = |field_num: u64, data: &[u8]| {
        let mut out = encode_varint((field_num << 3) | 2);
        out.extend_from_slice(&encode_varint(data.len() as u64));
        out.extend_from_slice(data);
        out
    };
    let pb_varint_field = |field_num: u64, val: u64| {
        let mut out = encode_varint(field_num << 3);
        out.extend_from_slice(&encode_varint(val));
        out
    };
    let mut tc = Vec::new();
    tc.extend_from_slice(&pb_bytes(1, &from21));
    tc.extend_from_slice(&pb_bytes(2, &to21));
    tc.extend_from_slice(&pb_varint_field(3, 5_000_000));
    let mut any = pb_bytes(1, b"type.googleapis.com/protocol.TransferContract");
    any.extend_from_slice(&pb_bytes(2, &tc));
    let mut contract = pb_varint_field(1, 1);
    contract.extend_from_slice(&pb_bytes(2, &any));
    let mut raw_pb = pb_bytes(11, &contract);
    raw_pb.extend_from_slice(&pb_varint_field(18, 20_000_000)); // fee_limit = 20 TRX
    let tron_raw_hex = hex::encode(&raw_pb);
    let tron_tx_id = hex::encode(Sha256::digest(&raw_pb));
    let tron_intent = TransferIntent {
        chain: Chain::Tron,
        network: Network::Testnet,
        asset: "TRX".into(),
        contract: None,
        decimals: 6,
        to_address: tron_to,
        amount_atomic: AtomicAmount(5_000_000),
        broadcast_deadline: None,
    };
    group.bench_function("tron_protobuf_verify_and_sign", |b| {
        b.iter(|| {
            verify_tron_raw_data_protobuf(
                black_box(&tron_raw_hex),
                black_box(&tron_from),
                black_box(&tron_intent),
                None,
            )
            .expect("verify tron pb");
            sign_tron_tx_id(
                black_box(&tron_tx_id),
                black_box(&tron_raw_hex),
                black_box(&evm_key),
            )
            .expect("sign tron")
        });
    });

    group.finish();
}

criterion_group!(
    benches,
    bench_address_derivation,
    bench_xmr_scanning,
    bench_domain_and_signing
);
criterion_main!(benches);
