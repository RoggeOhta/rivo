# Rivo Benchmarks

This document reports reproducible, offline performance and resource-footprint benchmarks for **Rivo** across four layers:

1. **Binary Footprint, Cold Start & Memory (RSS)** — measured against the real stripped release binary (`target/release/rivo`).
2. **Watch-Only Cryptography, Monero HF15 Scanning, Domain Policy & Pure-Rust Tx Signing** — Criterion microbenchmarks (`benches/core_bench.rs`).
3. **Embedded SQLite (WAL) Storage, Treasury Locks, Payout Leases & Transactional Outbox** — Criterion async benchmarks on real on-disk WAL files (`benches/storage_bench.rs`).
4. **End-to-End HTTP API Throughput & Latency** — real TCP loopback load against the compiled `rivo serve` binary (`benches/http_bench.rs`).

> All benchmarks run **100% offline** with deterministic inputs and zero external RPC/price API calls.

---

## Test Environment

| Property | Value |
| --- | --- |
| **CPU** | Apple M5 Pro (18 cores) |
| **RAM** | 64 GiB |
| **OS** | macOS (arm64) |
| **Rust Toolchain** | `rustc 1.94.1 (e408947bf 2026-03-25)` |
| **Release Profile** | `opt-level = "z"`, `lto = true`, `codegen-units = 1`, `strip = true` |
| **Storage Engine** | Embedded SQLite (`WAL` mode, `synchronous = NORMAL`, 8-connection `sqlx` pool, on-disk temp DB) |

---

## How to Reproduce

Run the full four-stage suite with one command:

```bash
./scripts/bench.sh
```

Or run each suite individually:

```bash
# 1. Build the stripped release binary (used by http_bench for size, cold start, RSS, and HTTP load)
cargo build --release

# 2. Cryptographic derivation, Monero HF15 View Tag scanning, domain/policy logic & pure-Rust tx signing
cargo bench --bench core_bench

# 3. Embedded SQLite WAL queries, atomic counters, treasury locks, payout leases, Solana pool & Outbox
cargo bench --bench storage_bench

# 4. Binary size, cold start, idle/peak RSS & end-to-end HTTP throughput/latency
cargo bench --bench http_bench
```

Criterion HTML reports (with violin plots and regression diffs) are written to `target/criterion/report/index.html`.

---

## 1. Binary Footprint, Cold Start & Memory (RSS)

Measured directly against `./target/release/rivo` with all chain adapters (`ETH`/multi-chain EVM, `TRON`, `SOL`, `XMR`), multi-chain Checkout Sessions, `treasury_amount` zero-sweep mode, `EPay` compatibility routes, Payouts/Signer lease API, offline `rivo sweep` + `rivo signer` subcommands, Axum HTTP server, and embedded SQLite WAL enabled:

| Metric | Measured Result | Notes |
| --- | --- | --- |
| **Single Binary Size** | **5.58 MiB** (`5,851,776` bytes) | Zero external DB, zero JS runtime, zero wallet daemons; includes gateway + isolated `signer` + offline `sweep` CLIs |
| **Cold Start to `200 OK`** | **11.31 ms** median (`11.22 ms` min) | 5 fresh spawns; includes SQLite WAL creation + 5 schema migrations (`340.73 ms` max on first macOS dyld/exec launch) |
| **Idle RSS** | **11.23 MiB** (`11,504 KiB`) | Steady state after startup with all chain adapters, EPay, and payout queues initialized |
| **Peak RSS Under Load** | **119.47 MiB** (`122,336 KiB`) | Sustained up to 64-concurrency HTTP read/write load across 26 benchmark runs with SQLite WAL active |

---

## 2. Cryptographic Derivation, Monero Scanning, Policy & Pure-Rust Signing

Executed with `cargo bench --bench core_bench` (Criterion 0.5, 100 samples per benchmark unless noted):

### 2.1 Watch-Only Address Derivation

| Operation | Median Time | Single-Core Throughput | Notes |
| --- | ---: | ---: | --- |
| **ETH / EVM** BIP-32 `xPub` -> EIP-55 (`derive_eth_address`) | **35.40 µs** | ~28,250 addr/s | Secp256k1 child derivation + Keccak-256 + EIP-55 |
| **TRON** BIP-32 `xPub` -> `T...` (`derive_tron_address`) | **37.21 µs** | ~26,880 addr/s | Secp256k1 child derivation + `0x41` Base58Check |
| **SOL** Reference Pubkey (`generate_sol_reference_pubkey`) | **11.08 µs** | ~90,290 addr/s | Random Ed25519 keypair -> Base58 public key |
| **SOL** SPL ATA PDA (`derive_solana_ata`) | **4.98 µs** | ~200,810 addr/s | Pure-Rust PDA search, zero `solana-sdk` dependency |
| **XMR** Subaddress (`XmrViewKeys::derive_subaddress`) | **31.58 µs** | ~31,660 addr/s | Pure-Rust Curve25519 `(major, minor)` -> 95-char Base58 |
| **SOL** Offline SLIP-0010 Pool (`keygen-sol-pool`, 100 addrs) | **2.47 ms** | **40,422 addr/s** | `m/44'/501'/i'/0'` batch generation (20 samples) |

### 2.2 Monero Pure-Rust Transaction Scanning (`scan_tx_outputs`)

Scanned against **100 active watched subaddresses** per call, comparing **HF15 1-byte View Tag pruning ON** vs. **OFF** (pre-HF15 full Ed25519 decompression and scalar multiplication per output):

| Scenario | Outputs / Tx | Median Time | Output Throughput | HF15 Speedup |
| --- | ---: | ---: | ---: | ---: |
| Non-matching tx (**View Tag ON**) | 2 | **26.17 µs** | 76.4k outputs/s | **1.82×** |
| Non-matching tx (View Tag OFF) | 2 | 47.58 µs | 42.0k outputs/s | 1.00× |
| Non-matching tx (**View Tag ON**) | 16 | **29.87 µs** | 535.7k outputs/s | **6.70×** |
| Non-matching tx (View Tag OFF) | 16 | 200.25 µs | 79.9k outputs/s | 1.00× |
| Non-matching tx (**View Tag ON**) | 64 | **41.85 µs** | **1.53M outputs/s** | **17.46×** |
| Non-matching tx (View Tag OFF) | 64 | 730.84 µs | 87.6k outputs/s | 1.00× |
| **Matching RingCT v2 tx** (decrypt + Pedersen verify) | 2 (1 match) | **68.32 µs** | 29.3k outputs/s | Full commitment verification |

> The fixed ~25 µs base cost per transaction comes from the single shared `8 * a * R` Elliptic-Curve Diffie-Hellman derivation on `tx_extra`; once computed, HF15 View Tag filtering checks each additional output with a single Keccak-256 hash (~250 ns/output), scaling to **>1.5M outputs/s per core** on batched transactions.

### 2.3 Pure Domain Logic, Policy Evaluation & Transaction/Callback Signing

| Operation | Median Time | Throughput | Notes |
| --- | ---: | ---: | --- |
| `evaluate_invoice_state` (multi-tx partial + top-up) | **6.02 ns** | ~166M evals/s | Pure state machine, 0 allocations |
| `AtomicAmount::from_fiat_ceil` + `format_decimal` (18 decimals) | **183.44 ns** | ~5.45M ops/s | `rust_decimal` ceiling math -> `u128` |
| `evaluate_payout_policy` (Defense-in-Depth caps & validation) | **390.72 ns** | ~2.56M evals/s | Chain/kind/address check + single/24h caps |
| `epay::verify_epay_sign` (ASCII sort + MD5 + constant-time eq) | **580.38 ns** | ~1.72M ops/s | Pure-Rust EPay verification |
| `webhook::sign_webhook_payload` (HMAC-SHA256 `v1=<hex>`) | **1.69 µs** | ~592.6k sigs/s | Dual-secret rotation ready |
| `tx_signer::evm::sign_eip1559_tx` (ERC-20 transfer + self-recover) | **182.31 µs** | ~5,485 tx/s | Pure-Rust RLP + low-s ECDSA + sender recovery self-check |
| `tx_signer::tron` (`verify_tron_raw_data_protobuf` + `sign_tron_tx_id`) | **182.93 µs** | ~5,467 tx/s | Wire-level Protobuf anti-tampering check + SHA-256 + ECDSA self-check |

---

## 3. SQLite WAL Storage, Treasury Locks, Payout Leases & Outbox

Executed with `cargo bench --bench storage_bench` against a real on-disk SQLite WAL database pre-populated with **10,000 invoices** and **200,000 Solana pool rows**:

| Operation | Median Time | Single-Task Throughput | Notes |
| --- | ---: | ---: | --- |
| `find_invoice_by_idempotency` (10k rows) | **23.27 µs** | ~43.0k ops/s | Unique `idempotency_key` index |
| `get_invoice` (primary key, 10k rows) | **24.58 µs** | ~40.7k ops/s | Indexed point lookup |
| `find_invoice_by_external_id` (10k rows) | **26.10 µs** | ~38.3k ops/s | Composite `(network, external_id)` index |
| `reserve_next_derivation_index` | **69.81 µs** | ~14.3k ops/s | Atomic `INSERT ... ON CONFLICT DO UPDATE RETURNING` (shared `"evm"` counter) |
| `claim_sol_pool_address` | **70.55 µs** | ~14.2k ops/s | Atomic `UPDATE ... RETURNING` on free pool index |
| `insert_invoice` | **79.18 µs** | ~12.6k ops/s | Full invoice row insert + secondary indexes |
| `reserve_unique_treasury_amount` | **84.93 µs** | ~11.8k ops/s | `BEGIN IMMEDIATE` collision-free suffix lock (~20 active locks steady state) |
| `insert_and_settle_with_outbox_tx` | **302.51 µs** | ~3.31k lifecycles/s | Insert invoice + atomic payment upsert + state transition + Outbox insert |
| `payout_create_checked_and_lease` | **320.69 µs** | ~3.12k cycles/s | `BEGIN IMMEDIATE` 24h cap scan + policy + Outbox + atomic signer lease |

---

## 4. End-to-End HTTP API Throughput & Latency

Executed with `cargo bench --bench http_bench` over loopback TCP (`127.0.0.1`) against the compiled `./target/release/rivo` binary using persistent HTTP/1.1 keep-alive connections and a local `200 OK` webhook sink. **Zero errors occurred across all 26 benchmark runs.**

| Scenario | Concurrency | Requests | Errors | Throughput (req/s) | p50 (ms) | p95 (ms) | p99 (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `GET /v1/assets` | 1 | 3,000 | 0 | 20,703.7 | 0.05 | 0.07 | 0.10 |
| `GET /v1/assets` | 16 | 3,000 | 0 | 106,878.8 | 0.14 | 0.22 | 0.27 |
| `GET /v1/assets` | 64 | 3,000 | 0 | **146,146.0** | 0.40 | 0.68 | 1.12 |
| `POST /v1/invoices` (idempotent hit) | 1 | 3,000 | 0 | 10,028.7 | 0.10 | 0.14 | 0.17 |
| `POST /v1/invoices` (idempotent hit) | 16 | 3,000 | 0 | 34,163.4 | 0.46 | 0.62 | 0.70 |
| `POST /v1/invoices` (idempotent hit) | 64 | 3,000 | 0 | **43,664.7** | 1.45 | 1.62 | 1.71 |
| `GET /v1/invoices/{id}` (checkout poll) | 1 | 3,000 | 0 | 8,638.4 | 0.11 | 0.16 | 0.20 |
| `GET /v1/invoices/{id}` (checkout poll) | 16 | 3,000 | 0 | **34,401.7** | 0.46 | 0.59 | 0.66 |
| `GET /v1/invoices/{id}` (checkout poll) | 64 | 3,000 | 0 | 31,784.4 | 1.95 | 2.77 | 3.00 |
| `POST /v1/checkout/sessions` | 1 | 800 | 0 | 4,432.9 | 0.21 | 0.35 | 0.49 |
| `POST /v1/checkout/sessions` | 16 | 800 | 0 | **9,569.9** | 0.94 | 2.26 | 22.47 |
| `POST /v1/invoices` (SOL USDC `reference`) | 1 | 800 | 0 | 6,065.0 | 0.15 | 0.19 | 0.85 |
| `POST /v1/invoices` (SOL USDC `reference`) | 16 | 800 | 0 | **8,211.0** | 0.73 | 2.46 | 10.81 |
| `POST /v1/invoices` (ETH USDT, BIP-32) | 1 | 1,000 | 0 | 4,277.8 | 0.22 | 0.30 | 0.51 |
| `POST /v1/invoices` (ETH USDT, BIP-32) | 16 | 1,000 | 0 | **5,125.8** | 1.60 | 5.21 | 12.77 |
| `POST /v1/invoices` (ETH USDT, BIP-32) | 64 | 1,000 | 0 | 4,292.2 | 10.93 | 17.56 | 46.52 |
| `POST /mapi.php` (EPay TRON USDT) | 1 | 800 | 0 | 3,028.4 | 0.32 | 0.44 | 0.67 |
| `POST /mapi.php` (EPay TRON USDT) | 16 | 800 | 0 | **4,459.0** | 1.92 | 5.75 | 24.52 |
| `POST /v1/invoices` (XMR subaddress) | 1 | 800 | 0 | 4,264.9 | 0.21 | 0.27 | 0.61 |
| `POST /v1/invoices` (XMR subaddress) | 16 | 800 | 0 | **4,452.2** | 1.64 | 5.57 | 23.11 |
| `POST .../simulate-payment` (tx + Outbox) | 1 | 200 | 0 | 1,409.2 | 0.57 | 1.26 | 2.71 |
| `POST .../simulate-payment` (tx + Outbox) | 16 | 300 | 0 | **2,138.3** | 3.00 | 8.06 | 67.02 |
| `POST /v1/payouts` (policy + Outbox) | 1 | 500 | 0 | **1,685.4** | 0.45 | 1.59 | 1.90 |
| `POST /v1/payouts` (policy + Outbox) | 16 | 500 | 0 | 1,267.2 | 5.92 | 14.02 | 123.75 |
| `POST /v1/invoices` (ETH `treasury_amount`) | 1 | 800 | 0 | **1,063.3** | 0.78 | 1.84 | 2.39 |
| `POST /v1/invoices` (ETH `treasury_amount`) | 16 | 800 | 0 | 922.7 | 7.83 | 11.48 | 205.51 |

---

## Key Observations & Bottleneck Analysis

1. **Read Scalability vs. SQLite Single-Writer Serialization**:
   - Read-only and indexed-read endpoints (`GET /v1/assets`, `GET /v1/invoices/{id}`, idempotent `POST /v1/invoices`) scale cleanly under concurrency to **34.4k–146.1k req/s** with sub-3.0 ms p99 latency at up to 64 concurrent clients because SQLite WAL allows concurrent readers without blocking writers.
   - Single-write endpoints (`POST /v1/checkout/sessions` at **9,570 req/s** and SOL `reference` at **8,211 req/s**) achieve the highest write throughput, while HD-derived invoices (`ETH`, `TRON`, `XMR`) perform two sequential writes (`reserve_next_derivation_index` + `insert_invoice`) and sustain **4,452–5,126 req/s**.
   - Transactional safety-critical endpoints that hold a `BEGIN IMMEDIATE` write lock across multi-row scans — `POST /v1/payouts` (**1,685 req/s** single-client; rolling 24h cap sum + Outbox) and `POST /v1/invoices` in `treasury_amount` mode (**1,063 req/s**; scanning active locks for the same treasury address to guarantee zero amount collisions) — intentionally serialize writes to eliminate TOCTOU races, while still exceeding real-world checkout and payout rates by orders of magnitude.
2. **Pure-Rust Watch-Only Crypto & Isolated Tx Signing Are Not the Bottleneck**:
   - Offline watch-only address derivation completes in **5–37 µs** across all chains; pure-Rust EIP-1559 and Protobuf-verified TRON transaction signing (including local sender-recovery self-checks) complete in **~182–183 µs** (~5,470 tx/s per core).
   - Monero HF15 View Tag pruning eliminates ~99.6% of curve operations on unrelated outputs, accelerating 64-output transaction scanning by **17.5×** to **1.53M outputs/s** per core.
3. **Minimal Growth Despite Major Feature Expansion**:
   - Adding multi-chain EVM (`base`/`bsc`/`arbitrum`/`polygon`), Checkout Sessions, `treasury_amount` mode, Payouts/Refunds, the isolated `rivo signer` worker, and the offline `rivo sweep` CLI kept the single stripped binary at **5.58 MiB**, cold start at **11.31 ms**, and idle RSS at **11.23 MiB**.
4. **Candidate Future Optimizations Identified**:
   - Pre-parsing the configured `XPub` once during `EvmAdapter` / `TronAdapter` construction instead of calling `XPub::from_str` on each derivation.
   - Coalescing `reserve_next_derivation_index` (or `reserve_unique_treasury_amount`) and `insert_invoice` into a single SQLite write transaction if write throughput beyond ~5,000 new invoices/s is ever needed.
