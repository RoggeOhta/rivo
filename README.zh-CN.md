<p align="center">
  <img src="assets/banner.svg" alt="Rivo — Blazingly Fast, Watch-Only Multi-Chain Crypto Payment Gateway" width="100%" />
</p>

<p align="center">
  <strong>Rivo</strong> 是一个<strong>极简、高性能、超低占用、原生 Headless 无头、公网零私钥</strong>的多链加密货币收款引擎：单个 5.58 MiB 的 Rust 二进制文件，不绑定前端 UI、无需外部数据库与钱包守护进程，通过 REST API、SSE、Webhook 或易支付兼容层无缝接入自有商城前端，支持 <strong>ETH / EVM (Base · BSC · Arbitrum · Polygon) / TRON / SOL / XMR</strong>。
</p>

<p align="center">
  <a href="README.md">English</a> · <strong>简体中文</strong>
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
  <a href="#核心特性">核心特性</a> ·
  <a href="#多链方案与测试网支持">多链方案</a> ·
  <a href="#系统架构">系统架构</a> ·
  <a href="#性能基准">性能基准</a> ·
  <a href="#快速上手">快速上手</a> ·
  <a href="#对接外部发卡与商城系统">外部发卡对接</a> ·
  <a href="#异常恢复与生产兜底">异常恢复</a> ·
  <a href="#给-ai-agent-的接入提示词">AI Agent 提示词</a>
</p>

---

## 核心特性

- **极致轻量化与低占用**：纯 Rust 构建，不引入重型区块链 SDK，共享单一 `reqwest (rustls)` 连接池与嵌入式 SQLite (WAL)——**零 Node/Bun 运行时、零外部数据库、零外部钱包守护进程**（单二进制 `5.58 MiB`、冷启动 `11.3 ms`、空闲 RSS `11.2 MiB`）。
- **原生 Headless 无头模式与极低指纹**：开启 `server.headless = true`（或 `RIVO_HEADLESS=true`）即可作为纯内网 API 引擎运行，彻底关闭静态页面、隐藏 `checkout_url` 并强制所有订单/会话/SSE/资产接口鉴权，由商户自有前端渲染收银台，**让付款方无法感知底层网关**（也支持按需配置 `server.static_dir` 挂载自有私有前端）。默认使用中性 `User-Agent`、可自定义 `X-Webhook-*` 回调头、纯 32 位随机不透明 ID 及轮询/交易参数抖动。
- **100% Watch-Only 非托管公网核心 + 可选隔离签名扩展**：公网 `rivo serve` 绝不保存任何链的 Spend Key / 私钥。EVM & TRON 通过 `xPub` 离线派生（并可选为小额订单启用 **单地址唯一金额尾数 `treasury_amount` 零归集模式**），Solana 支持 `reference` / `derived` / `treasury_amount` 三模式，Monero 纯 Rust 离线派生 Subaddress。需要自动退款、提现/代付或批量归集时，可通过独立内网进程 `rivo signer`（双层本地策略风控 + 独立 `X-Signer-Key` 租约 + 广播不确定态防双花保护）与离线 `rivo sweep`（纯 Rust 构建签名 EVM/TRON/SOL 且自动内存清零）按需扩展，公网网关始终保持零私钥。
- **内置多源法币锁价**：Kraken（含 XMR）+ Binance + CoinGecko 多源互备与内存 TTL 缓存，全程使用 `rust_decimal` 向上取整换算为 `u128` 原子单位。
- **生产级安全、风控与状态机防丢款**：支持多笔分次补齐、欠付实时提醒（`remaining_amount`）、超付告警（`overpaid_amount`）、主动取消（`cancelled`，仍保留 24h 宽限期低频监听防延迟到账丢款）、过期延迟到账（`late_paid`）、短重组自动回滚（`reorged`）；内置 Webhook SSRF（DNS/私网拦截）、常量时间鉴权、双密钥轮换、建单限流、金额上下限、波动币/稳定币独立加点 `spread_bps`，以及 Telegram / Webhook 主动告警。
- **多链收银台会话与标准支付 URI**：除直接建单外，支持 `POST /v1/checkout/sessions` 为自有前端提供 **ETH / Base / BSC / Arbitrum / Polygon / TRON / SOL / XMR** 实时报价与链选择（5 条 EVM 链共享全局 `derivation_index` 防跨链撞单），标准输出 EIP-681 / Solana Pay / Monero 支付 URI 与精确收款地址，方便任意前端自由定制 UI。
- **即插即用对接外部发卡站**：既提供现代 REST API + SSE + HMAC-SHA256 Webhook（透传 `return_url` / `metadata`、支持按 `external_id` 查单），也内置可选 **EPay（彩虹易支付）兼容层**（`/submit.php`、`/mapi.php`、`/api.php`），免写插件直连独角数卡 / 异次元发卡等存量系统。

---

## 多链方案与测试网支持

| 公链 | 支持资产 | 测试网 | Watch-Only 收款机制 | 链上观测方式 | 外部进程依赖 |
| --- | --- | --- | --- | --- | --- |
| **ETH & EVM**<br>(`eth`, `base`, `bsc`, `arbitrum`, `polygon`) | 原生币 (`ETH`/`BNB`/`POL`)、`ERC-20` (USDT/USDC) | **Sepolia**、**Base Sepolia**、**BSC Testnet**、**Arbitrum Sepolia**、**Polygon Amoy** | ① `derived`：BIP-32 `xPub` 离线派生 EIP-55 地址（全 EVM 共享全局索引）<br>② `treasury_amount`：单冷钱包唯一金额尾数免归集（ERC-20） | ERC-20 动态分页 `eth_getLogs`；原生币安全块余额差分 | **无**（直连 RPC） |
| **TRON** | `TRX`, `TRC-20` (USDT) | **Nile** (官方测试 USDT) | ① `derived`：与 EVM 共用 `xPub` 派生 `T...` 地址<br>② `treasury_amount`：单冷钱包唯一金额尾数免归集（TRX / TRC-20） | TronGrid / FullNode HTTP REST API（区分固化与未确认） | **无**（直连 HTTP） |
| **SOL** | `SOL`, `SPL` (USDC/USDT) | **Devnet** (测试 USDC) | ① `reference`（Solana Pay 单国库，零租金免归集）<br>② `derived`（离线 `keygen-sol-pool` 纯公钥池，兼容交易所提币）<br>③ `treasury_amount`（单冷钱包唯一金额尾数，兼容交易所且免归集） | `getSignaturesForAddress` + `getTransaction` 解析余额增量（含 `finalized` 缓存） | **无**（直连 RPC） |
| **XMR** | `XMR` | **Stagenet** | 纯 Rust `public_spend_key + private_view_key` 离线派生 `7...`/`8...` Subaddress | 直连远程 `monerod` 扫块 + HF15 View Tag 剪枝 + RingCT Pedersen Commitment 校验 | **无**（免 `monero-wallet-rpc`） |

---

## 系统架构

```mermaid
flowchart LR
    Shop["外部发卡站 / 商城后端"] -->|"内网 REST API / SSE 或 EPay"| Binary
    Buyer["付款用户浏览器"] -->|"商户自有收银台 (Headless) 或可选私有 UI"| Shop

    subgraph Binary["rivo serve (Watch-Only 纯 Rust 引擎 · 零私钥)"]
        API["Axum REST / SSE / EPay / Payouts"]
        Pricing["多源法币锁价 (Kraken/Binance/CG)"]
        Core["纯领域状态机 & 风控策略"]
        DB["SQLite WAL (原子计数 + 金额锁 + Outbox)"]
        Watcher["活跃订单按需观测器 (空闲自动休眠)"]
        Webhook["Outbox 投递器 (HMAC / EPay GET)"]

        API --> Pricing
        API --> Core
        API --> DB
        Watcher --> Core
        Watcher --> DB
        DB --> Webhook
    end

    Signer["可选: rivo signer (独立内网进程 · 环境变量注入热钥)"] -->|"X-Signer-Key 拉取租约"| API
    Sweeper["可选: rivo sweep (离线/本地 CLI · 用后内存清零)"] -.->|"只读导出 / SQLite"| DB

    Watcher -->|"JSON-RPC"| EVM["ETH / Base / BSC / Arb / Polygon"]
    Watcher -->|"REST"| TRON["TRON (Nile / Mainnet)"]
    Watcher -->|"JSON-RPC"| SOL["SOL (Devnet / Mainnet)"]
    Watcher -->|"monerod RPC"| XMR["XMR (Stagenet / Mainnet)"]
    Signer -->|"纯 Rust 签名广播"| EVM
    Signer -->|"Protobuf 验真签名"| TRON
    Signer -->|"Legacy 签名广播"| SOL
    Webhook -->|"Signed Webhook / EPay Notify"| Shop
```

> 模块边界、依赖方向与关键设计决策详见 [architecture.md](architecture.md)。

---

## 性能基准

在 **Apple M5 Pro / macOS arm64 / Rust 1.94.1** 环境下，针对裁剪后的发布单二进制（`opt-level = "z"`, LTO）与真实磁盘 SQLite WAL 运行 `./scripts/bench.sh` 的实测结果：

| 维度 | 实测指标 |
| --- | --- |
| **单二进制体积** | **5.58 MiB**（含公网网关 + 隔离 `signer` + 离线 `sweep` CLI；零外部数据库 / 零 JS 运行时 / 零钱包节点） |
| **冷启动 / 空闲内存** | 中位数 **11.31 ms** 启动就绪（含 5 份 SQLite 迁移） · 空闲 RSS **11.23 MiB** |
| **Watch-Only 地址派生** | ETH `35.4 µs` · TRON `37.2 µs` · SOL ref `11.1 µs` · SOL ATA `5.0 µs` · XMR 子地址 `31.6 µs` |
| **XMR HF15 View Tag 扫块** | **1.53M outputs/s**（64 输出交易，较无 View Tag 提速 **17.5×**） |
| **纯 Rust 签名与策略风控** | `evaluate_payout_policy` `391 ns` · EVM EIP-1559 签名自检 `182.3 µs` · TRON Protobuf 验真+签名 `182.9 µs` |
| **HTTP 查询 / 收银台轮询** | `GET /v1/assets` **146.1k req/s**（`c=64`, p99 `1.12 ms`） · `GET /v1/invoices/{id}` **34.4k req/s**（`c=16`, p99 `0.66 ms`） |
| **HTTP 建单 / 会话 / 出金** | Checkout Sessions **9,570 req/s** · SOL ref **8,211 req/s** · ETH USDT **5,126 req/s** · EPay **4,459 req/s** · XMR **4,452 req/s** · Payouts **1,685 req/s** · `treasury_amount` **1,063 req/s** |

### 生产视角下的性能解读

- **最低配 VPS（`512 MiB / 1 vCPU`）即可轻松上线**：**5.58 MiB** 单文件、**11.3 ms** 冷启动、**11.2 MiB** 空闲内存，相较依赖 PostgreSQL、Redis、Node/JVM 运行时或外部钱包节点的支付网关，资源占用降低 1–2 个数量级。
- **读写不互斥，收银台高并发轮询不拖慢建单**：借助 SQLite WAL，资产查询、幂等重放与收银台查单可持续 **3.4 万–14.6 万 req/s**（`p99` 低于 3 ms），即使大促期间数万买家同时停留在 `/pay/{id}` 刷新，也不会阻塞新订单创建。
- **纯 Rust 密码学与扫块零瓶颈**：各链 Watch-Only 地址派生仅需 **5–37 µs**；Monero HF15 View Tag 扫块达 **153 万 outputs/s**（免 `monero-wallet-rpc`，单核毫秒级扫完几十个区块）；纯 Rust EVM/TRON 交易签名与 Protobuf 防篡改自检约 **~5,470 tx/s**，远高于公链广播能力。
- **务实的写容量与真实瓶颈说明**：常规建单与多链会话（本地 NVMe 下 **4,452–9,570 req/s**）即使在普通云盘上也有充足余量；安全强一致路径（`treasury_amount` 唯一尾数锁 **~1,063 req/s**、带 24h 滚动限额扫描的 `payouts` **~1,685 req/s**）刻意在 `BEGIN IMMEDIATE` 写锁内串行以杜绝并发竞态。真实线上部署时，首要瓶颈通常是上游公链 RPC 限速与延迟而非 Rivo 本身；建议通过 `treasury_max_fiat` 让小额订单走 `treasury_amount`（单地址单金额桶上限 500 并发槽位），大额或高频同价爆款走 HD `derived` / SOL `reference`。

> 完整测试方法、`p50`/`p95`/`p99` 延迟分布、SQLite WAL 基准及复现命令详见 [BENCHMARK.md](BENCHMARK.md)。

---

## 快速上手

### 前置条件

- **Rust 1.85+**（构建服务端单二进制，零 Node/Bun 依赖）

### 1. 构建单二进制

```bash
cargo build --release
```

### 2. （可选）离线生成 Solana `derived` 模式 Watch-Only 公钥池

> 若需支持买家直接从中心化交易所向独立 Solana 地址提币，可在离线环境生成纯公钥池 JSON（服务器不接触助记词）：

```bash
./target/release/rivo keygen-sol-pool --count 50 --out sol-pool.json
```

### 3. 启动测试网网关

```bash
./target/release/rivo serve --config config.testnet.toml
```

如需启用**纯 Headless 无头模式**（关闭所有静态 UI 路由、隐藏 `checkout_url`、并强制所有订单/会话/SSE/资产接口携带商户密钥鉴权）：

```bash
RIVO_HEADLESS=true ./target/release/rivo serve --config config.testnet.toml
```

也可以直接使用 Docker Compose（纯 Rust 两阶段构建，内置 `rivo healthcheck` 容器健康检查，默认启用 Headless 模式）：

```bash
# 测试网一键启动
docker compose up -d --build

# 主网一键启动（无需改代码：先复制 config.mainnet.example.toml -> config.mainnet.toml 并填入真实 xPub/冷钱包地址，在 .env 注入密钥）
docker compose -f docker-compose.yml -f docker-compose.mainnet.yml up -d --build
```

生产主网部署请复制 [config.mainnet.example.toml](config.mainnet.example.toml) 为 `config.mainnet.toml`（默认已加入 `.gitignore` 且默认开启 `headless = true`），替换全部占位密钥与地址（或通过环境变量注入密钥，支持 `RIVO_CONFIG` 指定配置路径），并在正式收款前离线核对派生地址与冷钱包一致。

启动后可通过管理员接口查看各链测试网实时块高与健康状态：

```bash
curl -s http://127.0.0.1:8080/v1/admin/health -H "X-Admin-Key: dev-admin-key"
```

### 4. 最小可运行示例

创建一笔以 USD 计价的 ETH Sepolia USDT 订单：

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

预期返回 `201 Created`（节选；开启 `server.headless = true` 时自动省略 `checkout_url`）：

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

在测试网模式下，可直接触发一次模拟确认验证 SSE 与 Webhook 闭环（主网模式自动禁用）：

```bash
curl -s -X POST http://127.0.0.1:8080/v1/admin/invoices/<INVOICE_ID>/simulate-payment \
  -H "Content-Type: application/json" \
  -H "X-Admin-Key: dev-admin-key" \
  -d '{}'
```

---

## 对接外部发卡与商城系统

Rivo 专注做**纯支付网关边界**（不内置商品与卡密库存），提供两种对接方式：

### 方式一：Headless 无头 REST + HMAC-SHA256 Webhook（推荐）

将 Rivo 部署在内网并开启 `server.headless = true`（`RIVO_HEADLESS=true`），付款方全程只与你的自有域名和前端页面交互，无法感知底层支付引擎：

1. **建单或创建多链会话**：
   - **直接建单（`POST /v1/invoices`）**：当业务端已确定链与币种时，由你的后端传入 `Idempotency-Key`、`external_id`（自有订单号）、`webhook_url` 和 `metadata`（≤ 4 KB，原样透传）；将返回的 `deposit_address`、`expected_amount`、`payment_uri`（用于生成二维码或钱包拉起链接）及 `expires_at` 渲染在你自己的收银台 UI 中，通过 Webhook 或后端代理 `GET /v1/invoices/{id}/events`（SSE，带 `X-Api-Key`）同步确认进度。小额订单可传 `address_mode: "treasury_amount"`（或按链配置 `treasury_max_fiat` 自动启用免归集尾数模式）。
   - **多链收银台会话（`POST /v1/checkout/sessions`）**：传入 `fiat_currency`、`fiat_amount` 及可选 `allowed_chains` / `allowed_assets` 获取实时多链报价（`options`）展示给用户选择；买家选定链与币种后，由你的后端调用 `POST /v1/checkout/sessions/{id}/select`（带 `X-Api-Key`）锁价生成订单。
   - *（可选自带私有前端）*：如需通过 Rivo 直接托管你的私有 SPA，可将 `headless = false` 并配置 `server.static_dir`，此时接口会返回 `checkout_url`（`/pay/{id}` 或 `/checkout/{id}`）。
2. **验签与幂等发卡**：
   - 校验 `X-Webhook-Timestamp`（建议 ±300s 防重放；请求头前缀默认 `X-Webhook`，可通过 `server.webhook_header_prefix` 自定义）；
   - 计算 `v1=<hex(HMAC-SHA256(webhook_secret, "{X-Webhook-Timestamp}.{raw_body}"))>` 并与 `X-Webhook-Signature` 常量时间比对（密钥轮换期 `X-Webhook-Signature` 可能包含逗号分隔的多个 `v1=...`，命中任一即通过）；
   - 按 `X-Webhook-Event-Id` 幂等去重；重点处理 `invoice.paid`（正常发货）、`invoice.expired`（释放库存）、`invoice.underpaid`（欠付提醒）、`invoice.late_paid`（过期/取消宽限期后到账，按库存补发或发起退款），以及可选的出金/退款事件（`payout.approved`、`payout.broadcasted`、`payout.confirmed`、`payout.failed`）。
3. **对账查单**：随时可用 `GET /v1/invoices/by-external/{external_id}`（需 `X-Api-Key`）按发卡站订单号反查支付详情。

### 方式二：易支付（EPay）免插件兼容模式（独角数卡 / 异次元发卡）

在 [config.testnet.toml](config.testnet.toml) 中开启 `[epay] enabled = true` 后，Rivo 直接以纯 Rust 路由接管标准易支付协议（**无需安装 PHP**）：

- **接口地址**：`/mapi.php`（API 模式）、`/api.php?act=order`（订单查询），以及 `/submit.php`（浏览器跳转模式，需搭配 `static_dir` 自有私有前端并设置 `headless = false`）。
- **商户 ID (`pid`) / 密钥 (`key`)**：与 `[epay]` 配置一致（支持 `RIVO_EPAY_KEY` 环境变量覆盖）
- **渠道映射 (`[epay.channels]`)**：可将任意易支付 `type`（如 `tron_usdt`、`eth_usdt`、`sol_usdc`、`sol_usdc_cex`、`xmr` 或复用 `alipay`/`wxpay` 槽位）自由映射到已启用的链与资产；开启 `use_checkout_session = true` 时支持未映射或 `type=crypto` 请求创建多链会话。
- **回调机制**：支付确认后，Outbox 自动向 `notify_url` 发送标准 MD5 签名 `GET` 请求（收到 `success` 视为送达，否则指数退避重试）；同步 `return_url` 在服务端自动附加 MD5 签名，密钥绝不暴露到浏览器。

---

## 异常恢复与生产兜底

| 接口 | 鉴权 Header | 用途 |
| --- | --- | --- |
| `POST /v1/invoices/{id}/cancel` | `X-Api-Key` | 商户主动取消 `pending` 0 入账订单，降级至 24h 宽限期低频监听防止延迟到账丢款 |
| `GET /v1/admin/exceptions` | `X-Admin-Key` | 一键汇总所有未处理的 **欠付 (`underpaid`)、过期/取消后到账 (`late_paid`)、超付 (`is_overpaid`)** 订单与死信 Webhook |
| `POST /v1/admin/exceptions/{id}/resolve` | `X-Admin-Key` | 线下退款或手工处理完毕后标记异常已解决（记录备注与可选 `refund_tx_hash` 并写入审计日志） |
| `GET /v1/admin/export/sweep?format=csv\|json` | `X-Admin-Key` | 导出已入账地址、金额、`derivation_index` 与 `tx_hashes`，支持离线 Watch-Only 归集与财务对账（也可用 CLI `rivo export-sweep`） |
| `GET /v1/admin/audit-logs` | `X-Admin-Key` | 查询管理员核销、异常销号、取消订单与 Webhook 重放审计记录 |
| `POST /v1/admin/invoices/{id}/reconcile-tx` | `X-Admin-Key` | 按 `tx_hash` 直连链上 RPC 验真认领入账（解决 **Solana 忘带 Reference** 或超过 24h 宽限期到账），全库唯一索引防重复冒领（`409 Conflict`） |
| `POST /v1/admin/invoices/{id}/force-resolve` | `X-Admin-Key` | 管理员填写审计 `reason` 后人工强制核销放行（写入 `manual_*` 审计流水并触发正常回调） |
| `POST /v1/admin/webhooks/{id}/replay` | `X-Admin-Key` | 手动重放失败或进入死信队列的 Webhook / EPay 通知 |
| `POST /v1/admin/sol-pool` | `X-Admin-Key` | 导入离线生成的 Solana Watch-Only 公钥池 |
| `POST /v1/payouts` · `POST /v1/payouts/{id}/cancel` | `X-Api-Key` | 创建或取消提现意图（按风控策略自动放行或进入人工审批，公网网关零私钥） |
| `POST /v1/admin/invoices/{id}/refund` | `X-Admin-Key` | 为指定订单创建关联退款单（链上确认后自动回填 `refund_tx_hash`） |
| `POST /v1/admin/payouts/{id}/approve` · `reject` · `requeue` | `X-Admin-Key` | 审批/驳回大额出金单，或在确认链上未广播后手动重排过期租约（防止签名器崩溃引发双花） |
| `POST /v1/signer/lease` · `GET /v1/signer/broadcasted` · `POST /v1/signer/payouts/{id}/{broadcasted,confirmed,failed,release}` | `X-Signer-Key` | 独立签名器专用租约拉取与链上终态回报协议 |

### 离线批量归集（`rivo sweep`）与独立内网签名器（`rivo signer`）

- **离线/本地一键归集（默认只读 Dry-Run，显式 `--execute` 才签名广播）**：
  ```bash
  # 1. 先预演检查链上实时余额、过滤尘埃并核对归集计划（无需私钥）
  ./target/release/rivo sweep --config config.testnet.toml --chain eth --to 0xYOUR_COLD_WALLET --min-amount 1.0

  # 2. 离线/本地注入 xprv 或助记词随机打散顺序并带随机间隔执行归集（ERC-20/TRC-20 自动补 Gas；SOL 直接由 Fee Payer 代付免补 SOL）
  RIVO_SWEEP_XPRV="xprv..." RIVO_GAS_FUNDER_KEY="0x..." \
    ./target/release/rivo sweep --config config.testnet.toml --chain eth --to 0xYOUR_COLD_WALLET --jitter-secs 15 --execute
  ```
- **独立内网热钱包签名器（自动退款 / 提现打款）**：
  在 [config.testnet.toml](config.testnet.toml) 开启 `[payouts] enabled = true`，并在**不暴露公网的内网机器**运行 `rivo signer`（配置见 [config.signer.example.toml](config.signer.example.toml)，私钥仅通过 `RIVO_SIGNER_{EVM,TRON,SOL}_KEY` 环境变量注入，在签名器本地二次校验限额与白名单，并在签名前对 TRON `raw_data_hex` 执行字节级 Protobuf 防篡改校验）：
  ```bash
  RIVO_SIGNER_KEY="dev-signer-key-isolated" RIVO_SIGNER_EVM_KEY="0x..." \
    ./target/release/rivo signer --config config.signer.example.toml --dry-run --once
  ```

> [!CAUTION]
> **主网启动防呆**：当配置 `server.network = "mainnet"` 时，若仍残留 `dev-*` 密钥、弱 `signer_key`（< 16 字符）或文档中的示例 `xpub` / 国库 / XMR 密钥，Rivo 会在启动阶段直接拒绝运行，防止真实资金误打入公开示例地址。

### 环境变量覆盖

生产部署推荐通过环境变量注入敏感配置（覆盖 TOML 文件中对应字段）：

- **公网 `rivo serve` 网关**：`RIVO_BIND` · `RIVO_HEADLESS` · `RIVO_API_KEY` · `RIVO_ADMIN_KEY` · `RIVO_SIGNER_KEY` · `RIVO_WEBHOOK_SECRET` · `RIVO_WEBHOOK_HEADER_PREFIX` · `RIVO_HTTP_USER_AGENT` · `RIVO_DB_PATH` · `RIVO_TRON_API_KEY` · `RIVO_EPAY_KEY` · `RIVO_XMR_PUBLIC_SPEND_KEY` · `RIVO_XMR_PRIVATE_VIEW_KEY` · `RIVO_TELEGRAM_BOT_TOKEN` · `RIVO_TELEGRAM_CHAT_ID` · `RIVO_ALERT_WEBHOOK_URL`
- **独立内网 / 离线专用（`rivo signer` / `rivo sweep` — 绝不配置在公网网关主机）**：`RIVO_GATEWAY_URL` · `RIVO_SIGNER_EVM_KEY` · `RIVO_SIGNER_TRON_KEY` · `RIVO_SIGNER_SOL_KEY` · `RIVO_SWEEP_XPRV` · `RIVO_SWEEP_MNEMONIC` · `RIVO_GAS_FUNDER_KEY`

---

## 给 AI Agent 的接入提示词

> 可直接复制以下提示词给你的编程 Agent，用于将现有后端 / 发卡系统快速接入 Rivo：

```text
请将我们的后端接入 Headless 无头多链加密货币支付引擎 Rivo（内网地址 http://127.0.0.1:8080，测试网配置见 config.testnet.toml；生产开启 RIVO_HEADLESS=true，由我们自己的前端展示收银台，不向买家暴露网关）：

1. 引擎能力：Watch-Only 支持多链 EVM（eth / base / bsc / arbitrum / polygon + ERC-20）、TRON（tron + TRC-20）、Solana（sol + SPL，支持 reference / derived / treasury_amount 模式）与 Monero（xmr），内置多源法币换算锁价、多链收银台会话、可选隔离退款/提现队列与事务型 Webhook Outbox。
2. Headless 发起收款（全部由我方后端携带 X-Api-Key 调用，按交互需求二选一）：
   - 直接建单：调用 POST /v1/invoices，请求头携带 X-Api-Key 与 Idempotency-Key，JSON 请求体传入：
     - chain: "eth" | "base" | "bsc" | "arbitrum" | "polygon" | "tron" | "sol" | "xmr"
     - asset: 如 "ETH" | "USDT" | "USDC" | "TRX" | "SOL" | "XMR"
     - 金额二选一：fiat_currency ("USD"/"EUR"/"CNY") + fiat_amount，或直接传 crypto_amount
     - 可选：sol_mode ("reference" | "derived")、address_mode ("derived" | "treasury_amount")、external_id（我方订单号）、return_url、webhook_url、metadata（JSON 对象，<= 4KB）
     在我方自有前端渲染返回的 deposit_address、expected_amount、payment_uri 与 expires_at，并通过 Webhook 或后端代理 GET /v1/invoices/{id}/events（SSE）同步实时确认进度。
   - 多链会话：调用 POST /v1/checkout/sessions（携带 X-Api-Key 与 Idempotency-Key），传入 fiat_currency、fiat_amount 及可选 allowed_chains / allowed_assets / external_id / webhook_url / metadata 获取实时多链 options 报价展示在自有前端；买家选定链与币种后，由我方后端调用 POST /v1/checkout/sessions/{id}/select（X-Api-Key）锁价生成订单。
3. Webhook 验签与发卡：实现 webhook_url 接收端，读取请求头 X-Webhook-Event-Id、X-Webhook-Event-Type、X-Webhook-Timestamp、X-Webhook-Signature（前缀可通过 server.webhook_header_prefix 自定义）。校验时间戳在 ±300 秒内，计算 HMAC-SHA256(webhook_secret, "{X-Webhook-Timestamp}.{raw_body}") 的小写 hex，与 X-Webhook-Signature 中逗号分隔的任一 v1=<hex> 常量时间比对，并用 X-Webhook-Event-Id 做幂等去重。收到 invoice.paid 执行发货；收到 invoice.expired 释放预占库存；收到 invoice.late_paid 按库存补发或转退款；收到 invoice.underpaid 提示买家按 invoice.remaining_amount 补齐差额。
4. 对账、异常与退款接口：按我方订单号查单调用 GET /v1/invoices/by-external/{external_id}（X-Api-Key）；取消未入账订单调用 POST /v1/invoices/{id}/cancel（X-Api-Key）；异常排查调用 GET /v1/admin/exceptions（X-Admin-Key）；按链上交易哈希验真补单调用 POST /v1/admin/invoices/{id}/reconcile-tx；开启 [payouts] 后可调用 POST /v1/admin/invoices/{id}/refund（X-Admin-Key）发起关联退款。
5. 接入验证步骤：
   - 先请求 GET /v1/admin/health（带 X-Admin-Key）确认 network 为 testnet 且目标链 healthy = true（匿名 GET /v1/health 仅返回极简 {"status":"ok"}）；
   - 用 POST /v1/invoices（或 POST /v1/checkout/sessions）创建一笔测试单并核对 GET /v1/invoices/by-external/{external_id} 返回一致；
   - 调用 POST /v1/admin/invoices/{id}/simulate-payment（带 X-Admin-Key，请求体 {}）模拟链上确认，验证我方 Webhook 验签通过且订单状态正确更新为已发货。
```

---

## 安全声明与免责说明

> [!WARNING]
> **审计状态**：Rivo 目前**尚未经过独立第三方密码学或安全审计**，按 [MIT 许可证](LICENSE)「按原样（AS IS）」提供，不附带任何明示或默示担保。
>
> - 上线主网前，请务必先在测试网（`Sepolia`、`Nile`、`Devnet`、`Stagenet`）完整演练，并离线核对派生的收款地址确由你的冷钱包掌控。
> - 大额生产收单建议保持公网网关为纯 **Watch-Only 模式**（`[payouts] enabled = false`），并通过离线/硬件钱包或多签国库进行归集。
> - 如发现安全漏洞，请勿在公开 Issue 披露，按 [SECURITY.md](SECURITY.md) 指引私密报告。

---

## 文档索引

- [README.md](README.md) — English Documentation
- [architecture.md](architecture.md) — 系统结构、模块边界与依赖方向
- [BENCHMARK.md](BENCHMARK.md) — 可复现的体积/内存、多链密码学、纯 Rust 交易签名、SQLite WAL 与 HTTP 端到端基准报告
- [SECURITY.md](SECURITY.md) — 安全漏洞私密披露流程、审计状态与主网加固清单
- [config.testnet.toml](config.testnet.toml) — 多链测试网、小额尾数免归集、`payouts` 与 EPay 完整配置示例
- [config.mainnet.example.toml](config.mainnet.example.toml) — 主网配置模板（内置官方主流稳定币合约与占位防呆校验）
- [config.signer.example.toml](config.signer.example.toml) — 独立内网 `rivo signer` 签名器与本地风控策略示例
- [Dockerfile](Dockerfile) · [docker-compose.yml](docker-compose.yml) — 多阶段容器构建与自托管部署配置

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
