# Rivo Architecture

## System Overview

Rivo is a blazingly fast, single-binary, tiny-footprint multi-chain (ETH/EVM · TRON · SOL · XMR) watch-only crypto payment gateway with first-class mainnet/testnet isolation:

- **Headless Rust Engine (Single Binary)**: Bundles the Axum REST/SSE API, embedded SQLite (WAL), multi-source fiat price locking, an on-demand invoice watcher, and a transactional Webhook Outbox dispatcher — requiring zero external databases, zero JS runtimes, and zero wallet daemons.
- **Bring-Your-Own UI or Pure Headless Mode**: Run with `server.headless = true` (`RIVO_HEADLESS=true`) on an internal network so your own storefront renders the checkout UI and proxies payment status (payers never interact with Rivo directly), or optionally point `server.static_dir` to your own private SPA build.

## Module Responsibilities & Dependency Direction

```text
main.rs (Thin CLI entrypoint: serve / keygen-sol-pool / export-sweep / signer / sweep)
 └── lib.rs (Library crate root shared by binary & benches/)
      ├── config.rs         TOML configuration (`AppConfig` for watch-only gateway + separate `SignerAppConfig` for isolated signer)
      ├── security.rs       Constant-time key matching, SSRF IP/DNS guard & sliding-window rate limiter
      ├── alerts.rs         Lightweight proactive notifications (Telegram Bot API + generic Alert Webhook with cooldowns)
      ├── api.rs            HTTP REST / SSE boundaries, Checkout Sessions, exports & static asset hosting
      ├── payout_api.rs     Payout/Refund intent APIs, Admin approval/refund endpoints & isolated Signer lease protocol (`X-Signer-Key`)
      ├── epay.rs           Optional EPay protocol adapter (submit/mapi/api/GET notify + optional Checkout Session redirect)
      ├── watcher.rs        On-demand polling scheduler for active & grace-window invoices (auto-idles when empty)
      ├── webhook.rs        Async Outbox dispatcher (invoices + payouts) with SSRF re-check, dual-secret HMAC-SHA256 rotation & retries
      ├── pricing.rs        Multi-source fiat quotes (Kraken/Binance/CG), separate volatile/stablecoin spread_bps & TTL cache
      ├── chains/           Unified ChainAdapter trait: multi-chain EvmAdapter + TRON / SOL / XMR (Derived HD & TreasuryAmount modes)
      ├── crypto.rs         Watch-only address derivation (EVM/TRON xPub, SOL Reference/ATA/SLIP-0010 offline pool) & EIP-681 URIs
      ├── xmr_crypto.rs     Pure Rust Monero watch-only subaddress derivation, HF15 View Tag pruning & RingCT decryption
      ├── tx_signer/        [Isolated from `rivo serve`] Pure-Rust EIP-1559 EVM, TRON (with raw_data integrity check) & Solana tx builders/signers
      ├── signer_worker.rs  Isolated `rivo signer` daemon: polls `/v1/signer/lease`, independently re-enforces local `PayoutPolicy`, signs & confirms
      ├── sweeper.rs        Offline/local `rivo sweep` CLI: live balance audit, dust filtering, dry-run plan, auto gas-funding / SOL fee-payer sweeping
      ├── storage.rs        SQLite (WAL) repository, shared EVM atomic derivation counter, treasury amount locks, payout queue, audit logs & Outbox
      └── domain/           [Pure logic, 0 I/O] Invoice state machine, Payout state machine & Defense-in-Depth `PayoutPolicy`, AtomicAmount(u128)

benches/ (Offline reproducible benchmarks; dev-dependencies excluded from release binary)
 ├── core_bench.rs       Criterion microbenchmarks (derivation, XMR HF15 scan, domain math, signing)
 ├── storage_bench.rs    Criterion async SQLite WAL & transactional Outbox benchmarks
 └── http_bench.rs       Binary footprint, cold start, RSS & end-to-end HTTP throughput/latency suite
```

Dependencies point strictly inward:
- `domain/` has zero I/O, database, or network dependencies (shared by both watch-only gateway and isolated signer).
- `crypto.rs` and `xmr_crypto.rs` provide pure watch-only cryptographic derivation, encoding, and verification.
- `tx_signer/` holds signing primitives and is **never instantiated by `rivo serve`**; only `signer_worker.rs` (`rivo signer`) and `sweeper.rs` (`rivo sweep`) invoke it.
- `storage.rs`, `pricing.rs`, `chains/`, and `webhook.rs` depend on `domain/` (plus `config.rs` / `crypto.rs` where needed).
- `api.rs`, `payout_api.rs`, and `watcher.rs` orchestrate storage, chain adapters, and domain state machines, wired together in `main.rs`.

## Key Architectural Decisions

1. **Embedded SQLite (WAL) instead of PostgreSQL**: Zero external database overhead for single-node deployments. Uses `BEGIN IMMEDIATE` and a transactional Outbox to guarantee atomic index allocation, idempotent crediting, and reliable event delivery.
2. **Zero Bloated Blockchain SDKs**: Reuses a single `reqwest (rustls-tls)` HTTP client across all four chains' RPC/REST endpoints alongside lightweight pure-Rust cryptographic primitives for address derivation and ATA computation, minimizing compile time, binary size, and memory footprint.
3. **100% Watch-Only, Zero External Daemons & Dual Solana Modes**:
   - ETH/TRON derive addresses via `xPub`; XMR derives subaddresses offline in pure Rust from `public_spend_key + private_view_key` and connects directly to a remote `monerod` HTTP RPC for View Tag filtering and RingCT amount decryption (no `monero-wallet-rpc` daemon required).
   - Solana supports both `reference` (Solana Pay single treasury with zero rent and no sweeping) and `derived` (offline SLIP-0010 public-key pool generated by `keygen-sol-pool` and imported into SQLite — CEX-withdrawal compatible while keeping zero private keys on the server).
4. **Multi-Source Fiat Pricing Resilience**: Kraken covers all four chains including XMR, Binance provides low-latency quotes, and CoinGecko serves as fallback. An in-memory TTL cache avoids excessive upstream traffic and emits `WARN` logs on fallback.
5. **Pure Payment Gateway Boundary (External Storefront Integration)**: Focuses exclusively on price locking, on-chain confirmation, and reliable event delivery with no built-in product or license-key inventory. Supports two integration paths:
   - **Native REST + HMAC-SHA256**: Decoupled integration via `POST /v1/invoices` (`external_id`, `return_url`, `metadata`, `webhook_url`), `GET /v1/invoices/by-external/{external_id}`, and signed webhooks.
   - **Optional EPay Compatibility Layer (`src/epay.rs`)**: Toggled via `[epay] enabled` and isolated at the HTTP protocol translation boundary; implements `/submit.php`, `/mapi.php`, `/api.php?act=order`, and MD5-signed `GET` notifications (reusing the SQLite Outbox backoff queue) for zero-plugin integration with legacy storefronts.
6. **Production Safeguards, Multi-Chain EVM & Manual Recovery**: State evaluation reloads the latest row inside a SQLite transaction to prevent concurrent duplicate callbacks; all EVM chains (`eth`, `bsc`, `base`, `arbitrum`, `polygon`) share one global atomic `"evm"` derivation counter to prevent cross-chain address collisions; `cancelled` invoices remain monitored in the low-frequency grace window so delayed on-chain deposits still transition to `late_paid`; outbound webhooks enforce DNS-resolved SSRF protection and dual-secret rotation; operators get exception resolution (`/v1/admin/exceptions/{id}/resolve`), offline watch-only sweep/reconciliation CSV/JSON exports (`/v1/admin/export/sweep` and `rivo export-sweep`), audit logs, and lightweight Telegram/Webhook alerts.
7. **Hybrid Watch-Only + Isolated Signer / Sweeper Architecture (Zero-Key Public Core)**:
   - **Zero-Sweep Single-Address Unique-Amount Mode (`address_mode = "treasury_amount"`)**: Optional mode (explicit or auto-selected via `treasury_max_fiat` for small orders) for EVM ERC-20, TRON TRX/TRC-20, and Solana SOL/SPL. Uses atomic `BEGIN IMMEDIATE` reservation in `treasury_amount_locks` to assign collision-free exact amounts (e.g. `+0.0001`) pointing directly to a single cold treasury address with zero sweep gas friction and CEX withdrawal compatibility, while larger orders remain on per-order HD `derived` addresses.
   - **Process-Isolated Payouts & Automated Refunds (`rivo signer`)**: Public `rivo serve` never holds private keys; it only manages `payouts` intents, policy checks, manual approval gates, and atomic single-owner leases behind a dedicated `X-Signer-Key`. An isolated internal `rivo signer` process pulls approved leases, **independently re-enforces its own local `PayoutPolicy` and rolling 24h spend ledger (Defense-in-Depth)**, signs pure-Rust EIP-1559 EVM / integrity-verified TRON / Legacy Solana transactions, tracks on-chain finality, and auto-backfills `invoice.refund_tx_hash` upon refund confirmation.
   - **Offline/Local Batch Sweeper (`rivo sweep`)**: Safe dry-run by default; with `--execute` and offline `RIVO_SWEEP_XPRV` / `RIVO_SWEEP_MNEMONIC` (zeroized on drop), verifies derived address parity, auto-funds gas from `RIVO_GAS_FUNDER_KEY` (EVM/TRON) or uses it directly as Solana Fee Payer (zero SOL top-up tx needed), and sweeps strictly to the immutable `--to` cold wallet.
