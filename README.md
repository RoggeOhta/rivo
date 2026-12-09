<p align="center">
  <img src="assets/banner.svg" alt="Rivo — Blazingly Fast, Watch-Only Multi-Chain Crypto Payment Gateway" width="100%" />
</p>

<p align="center">
  <strong>Rivo</strong> is a <strong>blazingly fast, tiny-footprint, headless, watch-only</strong> multi-chain crypto payment engine written in Rust — a single 5.58 MiB binary with zero private keys, no frontend lock-in, no external database, and no wallet daemons to accept <strong>ETH / EVM (Base · BSC · Arbitrum · Polygon) / TRON / SOL / XMR</strong> behind your own storefront UI via REST API, SSE, Webhooks, or EPay compatibility.
</p>

<p align="center">
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-2024%20(1.85%2B)-F97316?style=flat-square&logo=rust&logoColor=white" alt="Rust 2024" />
  <img src="https://img.shields.io/badge/Binary-5.58%20MiB%20%C2%B7%2011.2%20MiB%20RSS-10B981?style=flat-square" alt="5.58 MiB Binary · 11.2 MiB Idle RSS" />
  <img src="https://img.shields.io/badge/Throughput-146k%20Read%20%C2%B7%209.6k%20Write%20RPS-0EA5E9?style=flat-square" alt="146k Read · 9.6k Write RPS" />
  <img src="https://img.shields.io/badge/Storage-SQLite%20WAL-3B82F6?style=flat-square&logo=sqlite&logoColor=white" alt="SQLite WAL" />
  <img src="https://img.shields.io/badge/Mode-Headless%20Engine%20%C2%B7%20Watch--Only-16A34A?style=flat-square" alt="Headless Engine · Watch-Only" />
  <img src="https://img.shields.io/badge/Chains-EVM%20(5)%20%C2%B7%20TRON%20%C2%B7%20SOL%20%C2%B7%20XMR-F59E0B?style=flat-square" alt="EVM (5) · TRON · SOL · XMR" />
  <img src="https://img.shields.io/badge/Integration-REST%20%C2%B7%20SSE%20%C2%B7%20EPay-6366F1?style=flat-square" alt="REST · SSE · EPay" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-64748B?style=flat-square" alt="MIT License" /></a>
</p>

<p align="center">
  <a href="#core-features">Core Features</a> ·
  <a href="#supported-chains--testnets">Chains &amp; Testnets</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#benchmarks">Benchmarks</a> ·
  <a href="#quick-start">Quick Start</a> ·
  <a href="#storefront-integration">Storefront Integration</a> ·
  <a href="#exception-recovery--production-safeguards">Exception Recovery</a> ·
  <a href="#ai-agent-integration-prompt">AI Agent Prompt</a>
</p>

---

## Core Features

- **Blazingly Fast & Tiny Footprint**: Built in memory-safe Rust with zero bloated blockchain SDKs. Shares a single `reqwest (rustls)` connection pool and embedded SQLite (WAL) in a pure headless binary — **zero Node/Bun runtime, zero external database, and zero wallet daemons** (`5.58 MiB` single binary, `11.3 ms` cold start, `11.2 MiB` idle RSS).
- **Headless / White-Label Ready**: Run with `server.headless = true` (`RIVO_HEADLESS=true`) behind your own backend and storefront UI so all invoice, session, SSE, and catalog endpoints require merchant auth, static UI routes are disabled, and payers never interact with Rivo directly (or optionally mount your own private SPA via `server.static_dir`). Neutral default `User-Agent`, customizable `X-Webhook-*` headers, opaque 32-hex IDs, and jittered polling/tx parameters minimize operational fingerprints.
- **100% Watch-Only Public Core + Optional Isolated Signer / Sweeper**: The public `rivo serve` process never stores spend keys or private keys for any chain. EVM & TRON derive addresses offline via `xPub` (with optional zero-sweep **single-treasury unique-amount `treasury_amount` mode** for small orders); Solana supports `reference`, `derived`, and `treasury_amount` modes; Monero derives subaddresses in pure Rust. When you need automated refunds, payouts, or batch sweeping, opt into the process-isolated internal `rivo signer` worker (Defense-in-Depth local `PayoutPolicy` + dedicated `X-Signer-Key` leases + broadcast-ambiguity double-spend guard) and offline `rivo sweep` CLI (pure-Rust EVM/TRON/SOL signing with automatic key zeroization) while keeping the public gateway strictly zero-key.
- **Built-in Multi-Source Fiat Pricing**: Kraken (including XMR) + Binance + CoinGecko with automatic failover and in-memory TTL caching, using `rust_decimal` ceiling rounding converted strictly into `u128` atomic units.
- **Production-Grade Security, State Machine & Loss Prevention**: Supports split/partial top-ups, real-time underpayment alerts (`remaining_amount`), overpayment warnings (`overpaid_amount`), merchant cancellation (`cancelled`, kept under 24h low-frequency grace-window watch so delayed deposits still transition to `late_paid`), short-reorg rollbacks (`reorged`), DNS/IP + no-redirect Webhook SSRF protection, constant-time auth with key rotation, sliding-window rate limits, fiat min/max bounds, separate volatile/stablecoin `spread_bps`, and lightweight Telegram / Webhook alerts.
- **Multi-Chain Checkout Sessions & Native Payment URIs**: In addition to direct invoices, supports `POST /v1/checkout/sessions` so your checkout can present live multi-chain quotes across **ETH / Base / BSC / Arbitrum / Polygon / TRON / SOL / XMR** before locking an invoice (all 5 EVM chains share one global `derivation_index` to prevent cross-chain address collisions), returning EIP-681 / Solana Pay / Monero payment URIs and exact deposit addresses for any custom frontend.
- **Plug-and-Play Storefront Integration**: Offers both a modern REST API + SSE + HMAC-SHA256 Webhook interface (with `return_url`, `metadata` pass-through, and lookup by `external_id`) and an optional pure-Rust **EPay compatibility layer** (`/submit.php`, `/mapi.php`, `/api.php`) for zero-plugin integration with legacy digital storefronts.

---

## Supported Chains & Testnets

| Chain | Assets | Testnet | Watch-Only Receiving Mechanism | On-Chain Observation | External Daemons |
| --- | --- | --- | --- | --- | --- |
| **ETH & EVM**<br>(`eth`, `base`, `bsc`, `arbitrum`, `polygon`) | Native (`ETH`/`BNB`/`POL`), `ERC-20` (USDT/USDC) | **Sepolia**, **Base Sepolia**, **BSC Testnet**, **Arbitrum Sepolia**, **Polygon Amoy** | 1. `derived`: Offline EIP-55 via BIP-32 `xPub` (shared global EVM index)<br>2. `treasury_amount`: Zero-sweep single cold treasury with collision-free unique amount suffix (ERC-20) | Dynamic paginated `eth_getLogs` for ERC-20; safe-block balance delta for native gas tokens | **None** (direct RPC) |
| **TRON** | `TRX`, `TRC-20` (USDT) | **Nile** (official test USDT) | 1. `derived`: Shared `xPub` deriving `T...` addresses<br>2. `treasury_amount`: Single cold treasury + unique amount suffix (TRX / TRC-20) | TronGrid / FullNode HTTP REST API (confirmed vs. unconfirmed) | **None** (direct HTTP) |
| **SOL** | `SOL`, `SPL` (USDC/USDT) | **Devnet** (test USDC) | 1. `reference`: Solana Pay single treasury, zero rent, no sweeping<br>2. `derived`: Offline `keygen-sol-pool` public-key pool (CEX-withdrawal friendly)<br>3. `treasury_amount`: Single cold treasury + unique amount suffix (CEX-friendly, zero sweep) | `getSignaturesForAddress` + `getTransaction` balance deltas (with `finalized` cache) | **None** (direct RPC) |
| **XMR** | `XMR` | **Stagenet** | Pure Rust `public_spend_key + private_view_key` offline `7...`/`8...` subaddress derivation | Direct remote `monerod` block scanning + HF15 View Tag pruning + RingCT Pedersen commitment verification | **None** (no `monero-wallet-rpc`) |

---

## Architecture

```mermaid
flowchart LR
    Shop["External Storefront / Shop"] -->|"REST API / SSE or EPay"| Binary
    Buyer["Customer Browser"] -->|"Your Storefront UI (Headless) or Optional Static UI"| Shop

    subgraph Binary["rivo serve (Watch-Only Rust Engine · Zero Private Keys)"]
        API["Axum REST / SSE / EPay / Payouts"]
        Pricing["Multi-Source Pricing (Kraken/Binance/CG)"]
        Core["Pure Domain State Machine & Policy"]
        DB["SQLite WAL (Atomic Counters + Locks + Outbox)"]
        Watcher["On-Demand Invoice Watcher (Auto-Idles)"]
        Webhook["Outbox Dispatcher (HMAC / EPay GET)"]

        API --> Pricing
        API --> Core
        API --> DB
        Watcher --> Core
        Watcher --> DB
        DB --> Webhook
    end

    Signer["Optional: rivo signer (Isolated Internal Host · Hot Keys via Env)"] -->|"X-Signer-Key Lease Pull"| API
    Sweeper["Optional: rivo sweep (Offline / Local CLI · Zeroized Keys)"] -.->|"Read-Only Export / DB"| DB

    Watcher -->|"JSON-RPC"| EVM["ETH / Base / BSC / Arb / Polygon"]
    Watcher -->|"REST"| TRON["TRON (Nile / Mainnet)"]
    Watcher -->|"JSON-RPC"| SOL["SOL (Devnet / Mainnet)"]
    Watcher -->|"monerod RPC"| XMR["XMR (Stagenet / Mainnet)"]
    Signer -->|"Pure-Rust Signed Tx"| EVM
    Signer -->|"Protobuf-Verified Tx"| TRON
    Signer -->|"Signed Legacy Tx"| SOL
    Webhook -->|"Signed Webhook / EPay Notify"| Shop
```

> See [architecture.md](architecture.md) for module boundaries, dependency direction, and key design decisions.

---

## Benchmarks

Measured on **Apple M5 Pro / macOS arm64 / Rust 1.94.1** against the stripped release binary (`opt-level = "z"`, LTO) with real on-disk SQLite WAL (`./scripts/bench.sh`):

| Dimension | Measured Result |
| --- | --- |
| **Single Binary Size** | **5.58 MiB** (gateway + isolated `signer` + offline `sweep` CLIs; zero external DB / JS runtime / daemons) |
| **Cold Start / Idle RSS** | **11.31 ms** median startup (incl. 5 SQLite migrations) · **11.23 MiB** idle RSS |
| **Watch-Only Derivation** | ETH `35.4 µs` · TRON `37.2 µs` · SOL ref `11.1 µs` · SOL ATA `5.0 µs` · XMR subaddr `31.6 µs` |
| **XMR HF15 View Tag Scan** | **1.53M outputs/s** (64-output tx, **17.5× faster** than non-View-Tag scan) |
| **Pure-Rust Tx Signing & Policy** | `evaluate_payout_policy` `391 ns` · EVM EIP-1559 + recover `182.3 µs` · TRON Protobuf verify + sign `182.9 µs` |
| **HTTP Read / Checkout Poll** | `GET /v1/assets` **146.1k req/s** (`c=64`, p99 `1.12 ms`) · `GET /v1/invoices/{id}` **34.4k req/s** (`c=16`, p99 `0.66 ms`) |
| **HTTP Write / Checkout / Payout** | Checkout Sessions **9,570 req/s** · SOL ref **8,211 req/s** · ETH USDT **5,126 req/s** · EPay **4,459 req/s** · XMR **4,452 req/s** · Payouts **1,685 req/s** · `treasury_amount` **1,063 req/s** |

### What These Numbers Mean in Production

- **Runs Comfortably on a $5 VPS (`512 MiB / 1 vCPU`)**: At **5.58 MiB** on disk, **11.3 ms** cold start, and **11.2 MiB** idle RSS, Rivo uses 1–2 orders of magnitude less memory than database-backed or daemon-backed crypto gateways (no PostgreSQL, Redis, Node/Bun runtime, or wallet nodes to maintain).
- **Non-Blocking Checkout Reads Under Load**: SQLite WAL isolates concurrent readers from writers, sustaining **34k–146k req/s** on asset config, idempotent invoice replays, and checkout status polls with sub-3 ms `p99` latency — thousands of active buyers polling `/pay/{id}` will not starve new invoice creation.
- **Zero-Bottleneck Pure-Rust Crypto & Scanning**: Watch-only address derivation takes **5–37 µs**, Monero HF15 View Tag pruning scans **1.53M outputs/s** per core (clearing dozens of Monero blocks in milliseconds without `monero-wallet-rpc`), and pure-Rust EVM/TRON signing with local recovery / Protobuf integrity self-checks runs at **~5,470 tx/s** per core.
- **Pragmatic Write Headroom & Real-World Limits**: Standard invoice/session creation (**4.4k–9.6k req/s** on local NVMe) leaves massive headroom even on lower-IOPS cloud disks. Safety-critical transactional paths (`treasury_amount` suffix locking at **~1,063 req/s** and rolling-24h-capped `payouts` at **~1,685 req/s**) intentionally serialize inside `BEGIN IMMEDIATE` to eliminate TOCTOU races; in real deployments, the first bottleneck is typically upstream blockchain RPC rate limits rather than Rivo itself. Use `treasury_max_fiat` to route small orders to `treasury_amount` (up to 500 concurrent suffix slots per address/amount bucket) while keeping high-volume or large orders on HD `derived` / SOL `reference`.

> Full methodology, latency percentiles (`p50`/`p95`/`p99`), SQLite WAL numbers, and reproduction steps are in [BENCHMARK.md](BENCHMARK.md).

---

## Quick Start

### Prerequisites

- **Rust 1.85+** (to build the single server binary; zero JS/Node/Bun dependency)

### 1. Build the Single Binary

```bash
cargo build --release
```

### 2. (Optional) Generate an Offline Solana `derived` Watch-Only Public-Key Pool

> To let buyers withdraw directly from centralized exchanges (CEX) to unique Solana addresses, generate a public-key-only JSON pool offline (the server never touches the mnemonic):

```bash
./target/release/rivo keygen-sol-pool --count 50 --out sol-pool.json
```

### 3. Start the Testnet Gateway

```bash
./target/release/rivo serve --config config.testnet.toml
```

For pure **Headless API-only mode** (disables all static UI routes, omits `checkout_url`, and enforces `X-Api-Key` / `X-Admin-Key` on every invoice, checkout session, SSE, and catalog endpoint):

```bash
RIVO_HEADLESS=true ./target/release/rivo serve --config config.testnet.toml
```

Or run with Docker Compose (pure 2-stage Rust container with built-in `rivo healthcheck`, headless by default):

```bash
# Testnet
docker compose up -d --build

# Mainnet (zero code changes: copy config.mainnet.example.toml -> config.mainnet.toml, set xPub/treasury addresses & secrets in .env)
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d --build
```

For production mainnet deployments, copy [config.mainnet.example.toml](config.mainnet.example.toml) to `config.mainnet.toml` (gitignored; `headless = true` by default), replace all placeholder keys/addresses (or inject secrets via environment variables; `RIVO_CONFIG` overrides the config file path), and verify address derivation offline before accepting real funds.

Check live testnet chain heights & health with your admin key:

```bash
curl -s http://127.0.0.1:8080/v1/admin/health -H "X-Admin-Key: dev-admin-key"
```

### 4. Minimal Working Example

Create a USD-priced ETH Sepolia USDT invoice:

```bash
curl -s -X POST http://127.0.0.1:8080/v1/invoices \
  -H "Content-Type: application/json" \
  -H "X-Api-Key: dev-api-key" \
  -H "Idempotency-Key: order-demo-001" \
  -d '{
    "chain": "eth",
    "asset": "USDT",
    "fiat_currency": "USD",
    "fiat_amount": "19.99",
    "external_id": "ORD-2026-0001",
    "return_url": "https://your-shop.example/order/ORD-2026-0001",
    "webhook_url": "https://your-shop.example/api/webhook",
    "metadata": { "sku": "PRO-30D", "qty": 1 }
  }'
```

Expected `201 Created` response (excerpt; `checkout_url` is automatically omitted when `server.headless = true`):

```json
{
  "id": "7bf81d52232b48e1baa3a791c6c59da3",
  "external_id": "ORD-2026-0001",
  "network": "testnet",
  "chain": "eth",
  "chain_network": "sepolia",
  "asset": "USDT",
  "expected_amount": "19.99",
  "remaining_amount": "19.99",
  "deposit_address": "0x823377e5C639c2762cf55518b32387C6CA2Ae98f",
  "payment_uri": "ethereum:0x7169D38820dfd117C3FA1f22a697dBA58d90BA06@11155111/transfer?address=0x823377e5C639c2762cf55518b32387C6CA2Ae98f&uint256=19990000",
  "status": "pending"
}
```

In testnet mode, you can trigger a simulated confirmation to test SSE and webhook delivery end-to-end (automatically disabled on mainnet):

```bash
curl -s -X POST http://127.0.0.1:8080/v1/admin/invoices/<INVOICE_ID>/simulate-payment \
  -H "Content-Type: application/json" \
  -H "X-Admin-Key: dev-admin-key" \
  -d '{}'
```

---

## Storefront Integration

Rivo enforces a **pure payment gateway boundary** (no built-in product catalog or license-key inventory) and supports two integration paths:

### Option 1: Headless REST + HMAC-SHA256 Webhook (Recommended)

Run Rivo on a private/internal network with `server.headless = true` (`RIVO_HEADLESS=true`) so buyers interact exclusively with your own domain and storefront UI:

1. **Create Invoice or Multi-Chain Checkout Session**:
   - **Direct Invoice (`POST /v1/invoices`)**: When your storefront already knows the buyer's chain and asset, pass `Idempotency-Key`, `external_id`, `webhook_url`, and `metadata` (<= 4 KB, passed through verbatim). Render the returned `deposit_address`, `expected_amount`, `payment_uri` (for QR / wallet deep-link), and `expires_at` directly in your own UI, and stream status via your backend (polling `GET /v1/invoices/{id}` or proxying `GET /v1/invoices/{id}/events` SSE with `X-Api-Key`). Optionally pass `address_mode: "treasury_amount"` (or configure `treasury_max_fiat`) for zero-sweep small orders.
   - **Multi-Chain Checkout Session (`POST /v1/checkout/sessions`)**: Pass `fiat_currency`, `fiat_amount`, and optional `allowed_chains` / `allowed_assets` to fetch live multi-chain quotes (`options`) for your own payment-method picker, then call `POST /v1/checkout/sessions/{id}/select` from your backend once the buyer picks a chain/asset to lock the invoice.
   - *(Optional Bring-Your-Own-UI)*: If you build and host your own private SPA via `server.static_dir` (`headless = false`), Rivo also serves static assets and returns `checkout_url` (`/pay/{id}` or `/checkout/{id}`).
2. **Verify Signature & Fulfill Idempotently**:
   - Check `X-Webhook-Timestamp` (recommend a +/-300s replay window; header prefix defaults to `X-Webhook` and is customizable via `server.webhook_header_prefix`).
   - Compute `v1=<hex(HMAC-SHA256(webhook_secret, "{X-Webhook-Timestamp}.{raw_body}"))>` and compare in constant time against `X-Webhook-Signature` (during key rotation, `X-Webhook-Signature` may contain comma-separated `v1=...` entries — accept if any matches).
   - Deduplicate by `X-Webhook-Event-Id`; handle `invoice.paid` (fulfill order), `invoice.expired` (release inventory), `invoice.underpaid` (prompt customer to top up), `invoice.late_paid` (received during post-expiry/cancel grace window — fulfill if in stock or refund), and optional payout events (`payout.approved`, `payout.broadcasted`, `payout.confirmed`, `payout.failed`).
3. **Reconcile by External ID**: Look up any invoice at any time via `GET /v1/invoices/by-external/{external_id}` (with `X-Api-Key`).

### Option 2: Drop-In EPay Compatibility Mode (Zero-Plugin Legacy Storefronts)

Enable `[epay] enabled = true` in [config.testnet.toml](config.testnet.toml) and Rivo natively serves the standard EPay protocol in pure Rust (**no PHP required**):

- **Endpoints**: `/mapi.php` (API mode), `/api.php?act=order` (order query), and `/submit.php` (browser redirect mode when paired with your own hosted checkout UI via `static_dir` and `headless = false`).
- **Merchant ID (`pid`) / Secret (`key`)**: Configured under `[epay]` (overridable via `RIVO_EPAY_KEY`).
- **Channel Mapping (`[epay.channels]`)**: Map any EPay payment `type` (e.g., `tron_usdt`, `eth_usdt`, `sol_usdc`, `sol_usdc_cex`, `xmr`, or existing `alipay`/`wxpay` slots) to any supported chain and asset, or set `use_checkout_session = true` for unmapped / `crypto` orders.
- **Callbacks**: Upon confirmation, the Outbox sends a standard MD5-signed `GET` request to `notify_url` (expecting `success`, with exponential backoff on retries). Synchronous `return_url` redirects are signed server-side so the secret never leaks to the browser.

---

## Exception Recovery & Production Safeguards

| Endpoint | Auth Header | Purpose |
| --- | --- | --- |
| `POST /v1/invoices/{id}/cancel` | `X-Api-Key` | Cancel a `pending` 0-received invoice; degrades to 24h grace-window watch so delayed deposits still surface as `late_paid` |
| `GET /v1/admin/exceptions` | `X-Admin-Key` | Aggregate all unresolved **underpaid (`underpaid`), late-paid (`late_paid`), overpaid (`is_overpaid`)** invoices and dead-letter webhooks |
| `POST /v1/admin/exceptions/{id}/resolve` | `X-Admin-Key` | Mark an exception resolved after offline refund/fulfillment (records note, optional `refund_tx_hash`, and audit log) |
| `GET /v1/admin/export/sweep?format=csv\|json` | `X-Admin-Key` | Export funded watch-only addresses with `derivation_index` and `tx_hashes` for offline sweeping & reconciliation (also via `rivo export-sweep`) |
| `GET /v1/admin/audit-logs` | `X-Admin-Key` | Inspect operator audit trail for reconciliations, force-resolves, exception resolutions, cancellations, and replays |
| `POST /v1/admin/invoices/{id}/reconcile-tx` | `X-Admin-Key` | Verify an on-chain `tx_hash` directly against chain RPC and credit the invoice (handles **missing Solana references** or payments arriving past the 24h grace window); DB unique index prevents duplicate claims (`409 Conflict`) |
| `POST /v1/admin/invoices/{id}/force-resolve` | `X-Admin-Key` | Manually settle an invoice with an audited `reason` (records a `manual_*` ledger entry and emits normal callbacks) |
| `POST /v1/admin/webhooks/{id}/replay` | `X-Admin-Key` | Manually replay failed or dead-letter Webhook / EPay notifications |
| `POST /v1/admin/sol-pool` | `X-Admin-Key` | Import an offline-generated Solana Watch-Only public-key pool |
| `POST /v1/payouts` · `POST /v1/payouts/{id}/cancel` | `X-Api-Key` | Create or cancel withdrawal intents (policy-gated auto-approve or manual approval; public gateway remains zero-key) |
| `POST /v1/admin/invoices/{id}/refund` | `X-Admin-Key` | Create an invoice-linked refund payout intent (auto-backfills `refund_tx_hash` once confirmed on-chain) |
| `POST /v1/admin/payouts/{id}/approve` · `reject` · `requeue` | `X-Admin-Key` | Approve/reject pending payouts, or manually requeue an expired lease after verifying no tx was broadcast (prevents crash double-spend) |
| `POST /v1/signer/lease` · `GET /v1/signer/broadcasted` · `POST /v1/signer/payouts/{id}/{broadcasted,confirmed,failed,release}` | `X-Signer-Key` | Dedicated isolated signer worker lease and finality reporting protocol |

### Offline Batch Sweeper (`rivo sweep`) & Isolated Signer (`rivo signer`)

- **Offline/Local Batch Sweeper (read-only dry-run by default; pass `--execute` to sign & broadcast)**:
  ```bash
  # 1. Inspect live on-chain balances and preview the sweep plan (no private keys needed)
  ./target/release/rivo sweep --config config.testnet.toml --chain eth --to 0xYOUR_COLD_WALLET --min-amount 1.0

  # 2. Execute offline/local sweep with randomized execution order & inter-tx jitter (auto-funds ERC-20/TRC-20 gas; SOL uses Fee Payer directly)
  RIVO_SWEEP_XPRV="xprv..." RIVO_GAS_FUNDER_KEY="0x..." \
    ./target/release/rivo sweep --config config.testnet.toml --chain eth --to 0xYOUR_COLD_WALLET --jitter-secs 15 --execute
  ```
- **Process-Isolated Signer Worker (Automated Refunds & Payouts)**:
  Enable `[payouts] enabled = true` in [config.testnet.toml](config.testnet.toml), then run `rivo signer` on a private internal host (see [config.signer.example.toml](config.signer.example.toml); hot-wallet keys are injected via `RIVO_SIGNER_{EVM,TRON,SOL}_KEY`, independently validated against local policy caps/allowlists, and TRON `raw_data_hex` is wire-level Protobuf verified before signing):
  ```bash
  RIVO_SIGNER_KEY="dev-signer-key-isolated" RIVO_SIGNER_EVM_KEY="0x..." \
    ./target/release/rivo signer --config config.signer.example.toml --dry-run --once
  ```

> [!CAUTION]
> **Mainnet Startup Safety Guard**: When `server.network = "mainnet"`, Rivo refuses to start if any default `dev-*` credentials, weak `signer_key` (< 16 chars), or documentation placeholder `xpub` / treasury / XMR keys remain configured, preventing real funds from being sent to public example addresses.

### Environment Variable Overrides

For production deployments, inject secrets via environment variables (overriding TOML values):

- **Public `rivo serve` gateway**: `RIVO_BIND` · `RIVO_HEADLESS` · `RIVO_API_KEY` · `RIVO_ADMIN_KEY` · `RIVO_SIGNER_KEY` · `RIVO_WEBHOOK_SECRET` · `RIVO_WEBHOOK_HEADER_PREFIX` · `RIVO_HTTP_USER_AGENT` · `RIVO_DB_PATH` · `RIVO_TRON_API_KEY` · `RIVO_EPAY_KEY` · `RIVO_XMR_PUBLIC_SPEND_KEY` · `RIVO_XMR_PRIVATE_VIEW_KEY` · `RIVO_TELEGRAM_BOT_TOKEN` · `RIVO_TELEGRAM_CHAT_ID` · `RIVO_ALERT_WEBHOOK_URL`
- **Private/offline-only (`rivo signer` / `rivo sweep` — never set on the public gateway host)**: `RIVO_GATEWAY_URL` · `RIVO_SIGNER_EVM_KEY` · `RIVO_SIGNER_TRON_KEY` · `RIVO_SIGNER_SOL_KEY` · `RIVO_SWEEP_XPRV` · `RIVO_SWEEP_MNEMONIC` · `RIVO_GAS_FUNDER_KEY`

---

## AI Agent Integration Prompt

> Copy and paste the prompt below into your coding agent to integrate your backend or storefront with Rivo:

```text
Integrate our backend with the headless multi-chain crypto payment engine Rivo (internal URL http://127.0.0.1:8080, testnet config in config.testnet.toml; set RIVO_HEADLESS=true in production so buyers only interact with our own storefront UI):

1. Engine capabilities: Watch-only support for EVM (`eth`, `base`, `bsc`, `arbitrum`, `polygon` + ERC-20), TRON (`tron` + TRC-20), Solana (`sol` + SPL in `reference`, `derived`, or `treasury_amount` modes), and Monero (`xmr`), with built-in multi-source fiat price locking, multi-chain Checkout Sessions, optional isolated Payout/Refund intents, and a transactional Webhook Outbox.
2. Headless payment initiation (pick the flow that fits our UX; always pass `X-Api-Key` from our backend):
   - Direct invoice: `POST /v1/invoices` with headers `X-Api-Key` and `Idempotency-Key`, and JSON body:
     - `chain`: `"eth"` | `"base"` | `"bsc"` | `"arbitrum"` | `"polygon"` | `"tron"` | `"sol"` | `"xmr"`
     - `asset`: e.g. `"ETH"` | `"USDT"` | `"USDC"` | `"TRX"` | `"SOL"` | `"XMR"`
     - Amount (pick one): `fiat_currency` (`"USD"`/`"EUR"`/`"CNY"`) + `fiat_amount`, or `crypto_amount` directly
     - Optional: `sol_mode` (`"reference"` | `"derived"`), `address_mode` (`"derived"` | `"treasury_amount"`), `external_id` (our order ID), `return_url`, `webhook_url`, `metadata` (JSON object, <= 4 KB)
     Render `deposit_address`, `expected_amount`, `payment_uri`, and `expires_at` in our own storefront UI, and relay status updates via webhook or backend-proxied `GET /v1/invoices/{id}/events` (SSE).
   - Buyer-choice multi-chain checkout: `POST /v1/checkout/sessions` with `X-Api-Key`, `Idempotency-Key`, `fiat_currency`, `fiat_amount`, optional `allowed_chains` / `allowed_assets`, `external_id`, `webhook_url`, `metadata` to display live `options` in our UI, then call `POST /v1/checkout/sessions/{id}/select` (`X-Api-Key`) when the buyer chooses a chain/asset to lock the invoice.
3. Webhook verification & fulfillment: Implement the `webhook_url` handler reading headers `X-Webhook-Event-Id`, `X-Webhook-Event-Type`, `X-Webhook-Timestamp`, and `X-Webhook-Signature` (prefix configurable via `server.webhook_header_prefix`). Verify timestamp is within +/-300 seconds, compute lowercase hex `HMAC-SHA256(webhook_secret, "{X-Webhook-Timestamp}.{raw_body}")`, compare in constant time against any comma-separated `v1=<hex>` entry in `X-Webhook-Signature`, and deduplicate by `X-Webhook-Event-Id`. Fulfill on `invoice.paid`; release reserved inventory on `invoice.expired`; fulfill or route to refund on `invoice.late_paid`; prompt the buyer to pay `invoice.remaining_amount` on `invoice.underpaid`.
4. Reconciliation, exceptions & refunds: Look up orders via `GET /v1/invoices/by-external/{external_id}` (`X-Api-Key`); cancel unpaid pending orders via `POST /v1/invoices/{id}/cancel` (`X-Api-Key`); inspect exceptions via `GET /v1/admin/exceptions` (`X-Admin-Key`); manually claim a verified on-chain tx via `POST /v1/admin/invoices/{id}/reconcile-tx`; optionally trigger refunds via `POST /v1/admin/invoices/{id}/refund` (`X-Admin-Key`) when `[payouts]` is enabled.
5. Integration verification steps:
   - Call `GET /v1/admin/health` (`X-Admin-Key`) and confirm `network` is `"testnet"` and target chain `healthy` is `true` (`GET /v1/health` returns minimal `{"status":"ok"}`);
   - Create a test invoice via `POST /v1/invoices` (or session via `POST /v1/checkout/sessions`) and verify `GET /v1/invoices/by-external/{external_id}` matches;
   - Trigger `POST /v1/admin/invoices/{id}/simulate-payment` (`X-Admin-Key`, body `{}`) to verify webhook signature validation and order fulfillment end-to-end.
```

---

## Security & Disclaimer

> [!WARNING]
> **Audit Status**: Rivo has **not** yet undergone an independent third-party cryptographic or security audit. It is provided "as is" under the [MIT License](LICENSE) without warranty of any kind.
>
> - Test thoroughly on testnets (`Sepolia`, `Nile`, `Devnet`, `Stagenet`) and verify offline that derived addresses match your cold wallet before accepting real funds.
> - For high-value production deployments, keep the public gateway strictly **Watch-Only** (`[payouts] enabled = false`) and sweep funds offline or via a hardware wallet / multisig treasury.
> - To report a security vulnerability privately, please follow [SECURITY.md](SECURITY.md) rather than opening a public issue.

---

## Documentation Index

- [architecture.md](architecture.md) — System structure, module boundaries, and dependency direction
- [BENCHMARK.md](BENCHMARK.md) — Reproducible footprint, crypto, pure-Rust signing, SQLite WAL, and HTTP benchmarks
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure policy, audit status, and mainnet hardening checklist
- [config.testnet.toml](config.testnet.toml) — Complete multi-chain testnet, `treasury_amount`, payouts, and EPay configuration example
- [config.mainnet.example.toml](config.mainnet.example.toml) — Sanitized mainnet configuration template with official token contracts
- [config.signer.example.toml](config.signer.example.toml) — Isolated `rivo signer` worker and Defense-in-Depth local policy example
- [Dockerfile](Dockerfile) · [docker-compose.yml](docker-compose.yml) — Multi-stage container build and self-hosted deployment setup
- [README.zh-CN.md](README.zh-CN.md) — 简体中文文档

---

## License

Licensed under the [MIT License](LICENSE).
