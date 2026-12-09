use criterion::{Criterion, black_box, criterion_group, criterion_main};
use rivo::domain::{
    AtomicAmount, Chain, Invoice, InvoiceStatus, Network, ObservedTransfer, Payout, PayoutKind,
    PayoutPolicy, PayoutStatus,
};
use rivo::storage::Storage;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tempfile::TempDir;

fn sample_invoice(seq: u64) -> Invoice {
    Invoice {
        id: format!("inv_bench_{seq:08}"),
        idempotency_key: Some(format!("idem_{seq:08}")),
        external_id: Some(format!("EXT-{seq:08}")),
        network: Network::Testnet,
        chain: Chain::Eth,
        asset: "USDT".into(),
        contract: Some("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06".into()),
        decimals: 6,
        fiat_currency: Some("USD".into()),
        fiat_amount: Some("19.99".into()),
        locked_rate: Some("1".into()),
        expected_atomic: AtomicAmount(19_990_000),
        received_atomic: AtomicAmount::ZERO,
        confirmed_atomic: AtomicAmount::ZERO,
        deposit_address: format!("0x{:040x}", seq + 1),
        watch_address: format!("0x{:040x}", seq + 1),
        payment_ref: None,
        payment_uri: format!("ethereum:0x{:040x}", seq + 1),
        sol_mode: None,
        address_mode: rivo::domain::AddressMode::Derived,
        derivation_index: Some(seq as i64),
        required_confirmations: 6,
        current_confirmations: 0,
        status: InvoiceStatus::Pending,
        webhook_url: Some("https://shop.example/webhook".into()),
        return_url: Some("https://shop.example/return".into()),
        metadata: Some(serde_json::json!({"sku": "PRO-30D", "seq": seq})),
        resolved_at: None,
        resolved_note: None,
        refund_tx_hash: None,
        cancelled_at: None,
        expires_at: 2_000_000_000,
        watch_until: 2_000_086_400,
        created_at: 1_760_000_000 + (seq as i64),
        updated_at: 1_760_000_000 + (seq as i64),
    }
}

fn bench_storage_sqlite_wal(c: &mut Criterion) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    let dir = TempDir::new().expect("tempdir");
    let db_path = dir.path().join("rivo-bench.db");
    let db_str = db_path.to_string_lossy().to_string();

    let storage = rt.block_on(async {
        let s = Storage::connect(&db_str).await.expect("connect sqlite WAL");

        // Pre-populate 10,000 invoices so point-lookup indexes are exercised at realistic scale
        for seq in 0..10_000u64 {
            let inv = sample_invoice(seq);
            s.insert_invoice(&inv).await.expect("seed invoice");
        }

        // Pre-populate Solana offline pool entries for claim benchmark
        let pool_entries: Vec<(i64, String)> = (0..200_000i64)
            .map(|i| (i, format!("SolBenchAddr{i:032}")))
            .collect();
        s.import_sol_pool_addresses(Network::Testnet, &pool_entries, 1_760_000_000)
            .await
            .expect("seed sol pool");

        s
    });

    let mut group = c.benchmark_group("storage_sqlite_wal");
    group.warm_up_time(Duration::from_secs(1));
    group.measurement_time(Duration::from_secs(3));

    group.bench_function("reserve_next_derivation_index", |b| {
        b.to_async(&rt).iter(|| async {
            storage
                .reserve_next_derivation_index(Chain::Eth, Network::Testnet, 0)
                .await
                .expect("reserve index")
        });
    });

    let insert_seq = AtomicU64::new(100_000);
    group.bench_function("insert_invoice", |b| {
        b.to_async(&rt).iter(|| async {
            let seq = insert_seq.fetch_add(1, Ordering::Relaxed);
            let inv = sample_invoice(seq);
            storage
                .insert_invoice(black_box(&inv))
                .await
                .expect("insert invoice")
        });
    });

    group.bench_function("get_invoice_by_id_10k_rows", |b| {
        let lookup_seq = AtomicU64::new(0);
        b.to_async(&rt).iter(|| async {
            let seq = lookup_seq.fetch_add(1, Ordering::Relaxed) % 10_000;
            let id = format!("inv_bench_{seq:08}");
            let found = storage.get_invoice(black_box(&id)).await.expect("get");
            debug_assert!(found.is_some());
            found
        });
    });

    group.bench_function("find_by_external_id_10k_rows", |b| {
        let lookup_seq = AtomicU64::new(0);
        b.to_async(&rt).iter(|| async {
            let seq = lookup_seq.fetch_add(1, Ordering::Relaxed) % 10_000;
            let ext = format!("EXT-{seq:08}");
            let found = storage
                .find_invoice_by_external_id(Network::Testnet, black_box(&ext))
                .await
                .expect("find ext");
            debug_assert!(found.is_some());
            found
        });
    });

    group.bench_function("find_by_idempotency_10k_rows", |b| {
        let lookup_seq = AtomicU64::new(0);
        b.to_async(&rt).iter(|| async {
            let seq = lookup_seq.fetch_add(1, Ordering::Relaxed) % 10_000;
            let key = format!("idem_{seq:08}");
            let found = storage
                .find_invoice_by_idempotency(Network::Testnet, black_box(&key))
                .await
                .expect("find idem");
            debug_assert!(found.is_some());
            found
        });
    });

    let claim_seq = AtomicU64::new(0);
    group.bench_function("claim_sol_pool_address", |b| {
        b.to_async(&rt).iter(|| async {
            let seq = claim_seq.fetch_add(1, Ordering::Relaxed);
            let inv_id = format!("inv_pool_{seq}");
            let claimed = storage
                .claim_sol_pool_address(Network::Testnet, black_box(&inv_id))
                .await
                .expect("claim sol pool");
            debug_assert!(claimed.is_some());
            claimed
        });
    });

    // End-to-end DB write lifecycle: insert invoice + record payment + state transition + enqueue Webhook Outbox
    let tx_seq = AtomicU64::new(0);
    group.bench_function("insert_and_settle_with_outbox_tx", |b| {
        b.to_async(&rt).iter(|| async {
            let seq = tx_seq.fetch_add(1, Ordering::Relaxed);
            let inv_seq = 500_000 + seq;
            let inv = sample_invoice(inv_seq);
            storage.insert_invoice(&inv).await.expect("insert");

            let transfer = ObservedTransfer {
                tx_hash: format!("0xbenchtx_{inv_seq:016x}"),
                output_index: 0,
                amount: AtomicAmount(19_990_000),
                block_height: Some(7_000_000 + seq as i64),
                block_hash: Some(format!("0xblk_{inv_seq:016x}")),
                confirmations: 6,
                is_confirmed: true,
                stealth_key: None,
            };

            let (updated, event) = storage
                .apply_observations_and_transition(&inv, &[transfer], true, 1_760_001_000, 50)
                .await
                .expect("apply observation");
            debug_assert_eq!(updated.status, InvoiceStatus::Paid);
            debug_assert!(event.is_some());
            updated
        });
    });

    // Zero-sweep single-address unique-amount lock reservation (steady state of ~20 active locks)
    let lock_seq = AtomicU64::new(0);
    group.bench_function("reserve_unique_treasury_amount", |b| {
        b.to_async(&rt).iter(|| async {
            let seq = lock_seq.fetch_add(1, Ordering::Relaxed);
            let now_ts = 1_800_000_000i64 + seq as i64;
            let inv_id = format!("inv_treasury_{seq}");
            let amt = storage
                .reserve_unique_treasury_amount(
                    Network::Testnet,
                    Chain::Eth,
                    "USDT",
                    "0x823377e5C639c2762cf55518b32387C6CA2Ae98f",
                    AtomicAmount(19_990_000),
                    100,
                    black_box(&inv_id),
                    now_ts,
                    now_ts + 20,
                )
                .await
                .expect("reserve treasury amount");
            debug_assert!(amt.is_some());
            amt
        });
    });

    // Atomic payout policy + rolling 24h cap check + Outbox enqueue + isolated signer lease acquisition
    let payout_policy = PayoutPolicy {
        allowed_chains: vec![Chain::Eth],
        allowed_kinds: vec![PayoutKind::Refund, PayoutKind::Withdrawal],
        destination_allowlist: Vec::new(),
        require_allowlist: false,
        min_single_amount: HashMap::new(),
        max_single_amount: HashMap::from([("USDT".into(), "500".into())]),
        max_daily_amount: HashMap::from([("USDT".into(), "1000000".into())]),
        auto_approve_max_amount: HashMap::from([("USDT".into(), "25".into())]),
    };
    let payout_seq = AtomicU64::new(0);
    group.bench_function("payout_create_checked_and_lease", |b| {
        b.to_async(&rt).iter(|| async {
            let seq = payout_seq.fetch_add(1, Ordering::Relaxed);
            // Advance timestamp by 1000s each iteration so rolling 24h window stays bounded at ~86 rows
            let now_ts = 1_800_000_000i64 + (seq as i64) * 1000;
            let payout = Payout {
                id: format!("pay_bench_{seq:08}"),
                idempotency_key: Some(format!("pay_idem_{seq:08}")),
                external_id: Some(format!("PAY-EXT-{seq:08}")),
                invoice_id: None,
                network: Network::Testnet,
                chain: Chain::Eth,
                asset: "USDT".into(),
                contract: Some("0x7169D38820dfd117C3FA1f22a697dBA58d90BA06".into()),
                decimals: 6,
                kind: PayoutKind::Withdrawal,
                to_address: "0x823377e5C639c2762cf55518b32387C6CA2Ae98f".into(),
                amount_atomic: AtomicAmount(10_000_000),
                status: PayoutStatus::PendingApproval,
                policy_decision: None,
                approved_by: None,
                approved_at: None,
                rejected_reason: None,
                lease_owner: None,
                lease_token: None,
                lease_expires_at: None,
                tx_hash: None,
                fee_atomic: None,
                error_message: None,
                attempts: 0,
                webhook_url: Some("https://shop.example/webhook".into()),
                metadata: None,
                created_at: now_ts,
                updated_at: now_ts,
            };
            let created = storage
                .create_payout_checked(black_box(payout), black_box(&payout_policy))
                .await
                .expect("db ok")
                .expect("policy ok");
            debug_assert_eq!(created.status, PayoutStatus::Approved);

            let leased = storage
                .lease_next_payout(
                    Network::Testnet,
                    "signer-bench-1",
                    120,
                    &[Chain::Eth],
                    now_ts,
                )
                .await
                .expect("lease ok");
            debug_assert!(leased.is_some());
            leased
        });
    });

    group.finish();
    drop(storage);
    drop(dir);
}

criterion_group!(benches, bench_storage_sqlite_wal);
criterion_main!(benches);
