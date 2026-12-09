use reqwest::Client;
use rivo::alerts::AlertService;
use rivo::api::{AppState, build_router};
use rivo::chains::ChainRegistry;
use rivo::config::AppConfig;
use rivo::epay::epay_md5_sign;
use rivo::pricing::PricingService;
use rivo::security::{RateLimiter, SseTracker};
use rivo::storage::Storage;
use rivo::watcher::InvoiceBroadcast;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::{Mutex, Notify, broadcast};

const API_KEY: &str = "dev-api-key";
const ADMIN_KEY: &str = "dev-admin-key";
const EPAY_PID: &str = "1001";
const EPAY_KEY: &str = "dev-epay-secret";

struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct BenchResult {
    name: String,
    concurrency: usize,
    requests: usize,
    errors: usize,
    rps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().expect("local addr").port()
}

fn build_offline_config_toml(bind: &str, db_path: &Path) -> String {
    format!(
        r#"[server]
bind = "{bind}"
network = "testnet"
api_key = "{API_KEY}"
admin_key = "{ADMIN_KEY}"
webhook_secret = "whsec_bench_secret"
db_path = "{db}"
invoice_ttl_secs = 900
tolerance_bps = 50
create_invoice_rpm = 0
max_pending_invoices = 0
max_watchable_invoices = 0

[watcher]
active_poll_secs = 3600
grace_poll_secs = 3600
grace_window_hours = 24

[pricing]
cache_ttl_secs = 30
max_stale_secs = 300
stablecoin_peg_usd = true
quote_fiat_currencies = ["USD", "EUR", "CNY"]

[chains.eth]
enabled = true
rpc_urls = ["http://127.0.0.1:1"]
confirmations = 6
xpub = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj"
treasury_address = "0x823377e5C639c2762cf55518b32387C6CA2Ae98f"
[[chains.eth.tokens]]
symbol = "USDT"
contract = "0x7169D38820dfd117C3FA1f22a697dBA58d90BA06"
decimals = 6

[chains.tron]
enabled = true
api_urls = ["http://127.0.0.1:1"]
api_key = ""
confirmations = 19
xpub = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj"
[[chains.tron.tokens]]
symbol = "USDT"
contract = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf"
decimals = 6

[chains.sol]
enabled = true
rpc_urls = ["http://127.0.0.1:1"]
default_mode = "reference"
treasury_address = "11111111111111111111111111111111"
pool_low_watermark = 20
[[chains.sol.tokens]]
symbol = "USDC"
mint = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
decimals = 6

[chains.xmr]
enabled = true
daemon_urls = ["http://127.0.0.1:1"]
public_spend_key = "886e2f97ace46e09dd9893d29d3577b476e4a8f341b6d21f5e0c2b4f2128725b"
private_view_key = "2222222222222222222222222222222222222222222222222222222222222202"
account_index = 0
confirmations = 2
lookback_blocks = 60

[epay]
enabled = true
pid = "{EPAY_PID}"
key = "{EPAY_KEY}"
fiat_currency = "USD"
public_base_url = "http://{bind}"

[epay.default_channel]
chain = "tron"
asset = "USDT"

[epay.channels.tron_usdt]
chain = "tron"
asset = "USDT"

[payouts]
enabled = true
signer_key = "dev-signer-key-isolated"
lease_ttl_secs = 120
max_attempts = 5

[payouts.policy]
allowed_chains = ["eth", "tron", "sol"]
allowed_kinds = ["refund", "withdrawal", "sweep"]
require_allowlist = false

[payouts.policy.max_single_amount]
USDT = "500"

[payouts.policy.max_daily_amount]
USDT = "10000000"

[payouts.policy.auto_approve_max_amount]
USDT = "25"
"#,
        db = db_path.display()
    )
}

fn find_release_binary() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("RIVO_BIN") {
        let p = PathBuf::from(path);
        if p.is_file() {
            return Some(p);
        }
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let candidate = manifest_dir.join("target/release/rivo");
    if candidate.is_file() {
        return Some(candidate);
    }
    None
}

fn read_process_rss_kib(pid: u32) -> Option<u64> {
    let output = Command::new("ps")
        .args(["-o", "rss=", "-p", &pid.to_string()])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8_lossy(&output.stdout)
        .trim()
        .parse::<u64>()
        .ok()
}

fn percentile_ms(sorted_us: &[u64], pct: f64) -> f64 {
    if sorted_us.is_empty() {
        return 0.0;
    }
    let idx = ((sorted_us.len() as f64 - 1.0) * pct).round() as usize;
    sorted_us[idx.min(sorted_us.len() - 1)] as f64 / 1000.0
}

async fn wait_ready(client: &Client, base_url: &str) -> Duration {
    let start = Instant::now();
    let url = format!("{base_url}/v1/assets");
    loop {
        if let Ok(resp) = client.get(&url).send().await
            && resp.status().is_success()
        {
            return start.elapsed();
        }
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "rivo server did not become ready within 10s"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn run_load<F, Fut>(
    name: &str,
    concurrency: usize,
    total_requests: usize,
    warmup: usize,
    op: F,
) -> BenchResult
where
    F: Fn(u64) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = bool> + Send,
{
    let op = Arc::new(op);

    // Warm-up requests
    for i in 0..warmup {
        let _ = op(i as u64).await;
    }

    let counter = Arc::new(AtomicU64::new(warmup as u64));
    let remaining = Arc::new(AtomicU64::new(total_requests as u64));
    let start = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let op = op.clone();
        let counter = counter.clone();
        let remaining = remaining.clone();
        handles.push(tokio::spawn(async move {
            let mut latencies_us = Vec::with_capacity(total_requests / concurrency + 16);
            let mut errors = 0usize;
            loop {
                let prev = remaining.fetch_sub(1, Ordering::Relaxed);
                if prev == 0 || prev > total_requests as u64 {
                    break;
                }
                let seq = counter.fetch_add(1, Ordering::Relaxed);
                let t0 = Instant::now();
                let ok = op(seq).await;
                let us = t0.elapsed().as_micros() as u64;
                if ok {
                    latencies_us.push(us);
                } else {
                    errors += 1;
                }
            }
            (latencies_us, errors)
        }));
    }

    let mut all_latencies = Vec::with_capacity(total_requests);
    let mut total_errors = 0usize;
    for h in handles {
        let (lats, errs) = h.await.expect("worker join");
        all_latencies.extend(lats);
        total_errors += errs;
    }

    let elapsed = start.elapsed().as_secs_f64();
    all_latencies.sort_unstable();
    let ok_count = all_latencies.len();

    BenchResult {
        name: name.to_string(),
        concurrency,
        requests: ok_count,
        errors: total_errors,
        rps: (ok_count as f64) / elapsed.max(1e-9),
        p50_ms: percentile_ms(&all_latencies, 0.50),
        p95_ms: percentile_ms(&all_latencies, 0.95),
        p99_ms: percentile_ms(&all_latencies, 0.99),
    }
}

async fn start_webhook_sink() -> String {
    let app = axum::Router::new().route(
        "/hook",
        axum::routing::post(|| async { axum::http::StatusCode::OK }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind webhook sink");
    let addr = listener.local_addr().expect("sink addr");
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    format!("http://{addr}/hook")
}

#[tokio::main]
async fn main() {
    let dir = TempDir::new().expect("tempdir");
    let client = Client::builder()
        .pool_max_idle_per_host(128)
        .timeout(Duration::from_secs(10))
        .build()
        .expect("http client");

    let mut child_guard: Option<ChildGuard> = None;
    let mut server_pid: Option<u32> = None;
    let mut peak_rss_kib: u64 = 0;

    println!("=== Rivo Footprint & End-to-End HTTP Benchmark ===\n");

    let base_url = if let Some(bin_path) = find_release_binary() {
        let bin_bytes = std::fs::metadata(&bin_path)
            .expect("stat release binary")
            .len();
        println!(
            "Target binary : {} ({:.2} MiB / {} bytes)",
            bin_path.display(),
            bin_bytes as f64 / (1024.0 * 1024.0),
            bin_bytes
        );

        // Cold start latency across 5 fresh spawns (fresh SQLite DB + migrations each run)
        let mut startup_ms = Vec::with_capacity(5);
        for run in 0..5 {
            let port = free_port();
            let bind = format!("127.0.0.1:{port}");
            let cfg_path = dir.path().join(format!("bench-{run}.toml"));
            let db_path = dir.path().join(format!("bench-{run}.db"));
            std::fs::write(&cfg_path, build_offline_config_toml(&bind, &db_path))
                .expect("write config");

            let t0 = Instant::now();
            let child = Command::new(&bin_path)
                .args(["serve", "--config"])
                .arg(&cfg_path)
                .env("RUST_LOG", "error")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn rivo binary");
            let guard = ChildGuard(child);
            let url = format!("http://{bind}");
            let _ = wait_ready(&client, &url).await;
            let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
            startup_ms.push(elapsed_ms);

            if run == 4 {
                let pid = guard.0.id();
                tokio::time::sleep(Duration::from_millis(250)).await;
                if let Some(rss) = read_process_rss_kib(pid) {
                    peak_rss_kib = peak_rss_kib.max(rss);
                    println!(
                        "Idle RSS      : {:.2} MiB ({rss} KiB, PID {pid})",
                        rss as f64 / 1024.0
                    );
                }
                server_pid = Some(pid);
                child_guard = Some(guard);
            } else {
                drop(guard);
            }
        }

        startup_ms.sort_by(|a, b| a.total_cmp(b));
        println!(
            "Cold start    : median {:.2} ms | min {:.2} ms | max {:.2} ms (5 runs, includes SQLite WAL init + migrations)",
            startup_ms[startup_ms.len() / 2],
            startup_ms[0],
            startup_ms[startup_ms.len() - 1]
        );

        let last_cfg = dir.path().join("bench-4.toml");
        let parsed = AppConfig::load(&last_cfg).expect("load last cfg");
        format!("http://{}", parsed.server.bind)
    } else {
        println!(
            "Note: target/release/rivo not found; running HTTP suite against in-process Axum server."
        );
        println!(
            "      Run `cargo build --release` first to include binary size, cold start, and RSS.\n"
        );

        let port = free_port();
        let bind = format!("127.0.0.1:{port}");
        let cfg_path = dir.path().join("inproc.toml");
        let db_path = dir.path().join("inproc.db");
        std::fs::write(&cfg_path, build_offline_config_toml(&bind, &db_path)).expect("write cfg");

        let cfg = AppConfig::load(&cfg_path).expect("load cfg");
        let storage = Storage::connect(&cfg.server.db_path)
            .await
            .expect("connect sqlite");
        let http = Client::builder()
            .timeout(Duration::from_secs(2))
            .build()
            .expect("http");
        let chains = ChainRegistry::build(&cfg, http.clone()).expect("chains");
        let pricing = PricingService::new(http.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http, cfg.alerts.clone(), cfg.server.network);
        let rate_limiter = RateLimiter::new(cfg.server.create_invoice_rpm);
        let (tx_events, _) = broadcast::channel::<InvoiceBroadcast>(128);
        let state = AppState {
            cfg,
            storage,
            chains,
            pricing,
            alerts,
            rate_limiter,
            auth_fail_limiter: RateLimiter::new(0),
            sse_tracker: SseTracker::new(0, 0),
            health_cache: Arc::new(Mutex::new(None)),
            tx_events,
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind(&bind).await.expect("bind");
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await;
        });
        let url = format!("http://{bind}");
        let _ = wait_ready(&client, &url).await;
        url
    };

    let sink_url = start_webhook_sink().await;
    let mut results: Vec<BenchResult> = Vec::new();

    let sample_rss = |peak: &mut u64| {
        if let Some(pid) = server_pid
            && let Some(rss) = read_process_rss_kib(pid)
        {
            *peak = (*peak).max(rss);
        }
    };

    // 1. GET /v1/assets (read-only JSON config)
    for &c in &[1usize, 16, 64] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/assets");
        let r = run_load("GET /v1/assets", c, 3000, 100, move |_| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                client_c
                    .get(&url)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 2. POST /v1/invoices (ETH USDT: auth + pegged rate + atomic counter + BIP-32 xPub + EIP-55 + SQLite WAL insert)
    let created_ids = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    for &c in &[1usize, 16, 64] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/invoices");
        let ids_ref = created_ids.clone();
        let r = run_load("POST /v1/invoices (ETH USDT)", c, 1000, 50, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            let ids_ref = ids_ref.clone();
            async move {
                let body = json!({
                    "chain": "eth",
                    "asset": "USDT",
                    "fiat_currency": "USD",
                    "fiat_amount": "19.99",
                    "external_id": format!("BENCH-ETH-{c}-{seq}"),
                    "metadata": { "sku": "PRO-30D", "seq": seq }
                });
                let resp = client_c
                    .post(&url)
                    .header("X-Api-Key", API_KEY)
                    .json(&body)
                    .send()
                    .await;
                match resp {
                    Ok(r) if r.status().is_success() => {
                        if seq < 500
                            && let Ok(v) = r.json::<Value>().await
                            && let Some(id) = v.get("id").and_then(Value::as_str)
                        {
                            ids_ref.lock().await.push(id.to_string());
                        }
                        true
                    }
                    _ => false,
                }
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 3. POST /v1/invoices (XMR: Curve25519 subaddress derivation + SQLite WAL insert)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/invoices");
        let r = run_load("POST /v1/invoices (XMR)", c, 800, 50, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                let body = json!({
                    "chain": "xmr",
                    "asset": "XMR",
                    "crypto_amount": "0.15",
                    "external_id": format!("BENCH-XMR-{c}-{seq}")
                });
                client_c
                    .post(&url)
                    .header("X-Api-Key", API_KEY)
                    .json(&body)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 4. POST /v1/invoices (SOL USDC reference mode: Ed25519 reference pubkey + SQLite WAL insert)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/invoices");
        let r = run_load("POST /v1/invoices (SOL USDC ref)", c, 800, 50, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                let body = json!({
                    "chain": "sol",
                    "asset": "USDC",
                    "fiat_currency": "USD",
                    "fiat_amount": "9.99",
                    "sol_mode": "reference",
                    "external_id": format!("BENCH-SOL-{c}-{seq}")
                });
                client_c
                    .post(&url)
                    .header("X-Api-Key", API_KEY)
                    .json(&body)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 5. POST /v1/invoices (Idempotent replay via Idempotency-Key -> DB lookup, zero derivation)
    let idem_key = "bench-idempotency-replay-key";
    let seed_resp = client
        .post(format!("{base_url}/v1/invoices"))
        .header("X-Api-Key", API_KEY)
        .header("Idempotency-Key", idem_key)
        .json(&json!({
            "chain": "eth",
            "asset": "USDT",
            "fiat_currency": "USD",
            "fiat_amount": "19.99",
            "external_id": "BENCH-IDEM-SEED"
        }))
        .send()
        .await
        .expect("seed idempotent invoice");
    assert!(seed_resp.status().is_success());

    for &c in &[1usize, 16, 64] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/invoices");
        let r = run_load(
            "POST /v1/invoices (idempotent hit)",
            c,
            3000,
            100,
            move |_| {
                let client_c = client_c.clone();
                let url = url.clone();
                async move {
                    let body = json!({
                        "chain": "eth",
                        "asset": "USDT",
                        "fiat_currency": "USD",
                        "fiat_amount": "19.99"
                    });
                    client_c
                        .post(&url)
                        .header("X-Api-Key", API_KEY)
                        .header("Idempotency-Key", idem_key)
                        .json(&body)
                        .send()
                        .await
                        .is_ok_and(|r| r.status().as_u16() == 200)
                }
            },
        )
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 6. GET /v1/invoices/{id} (Checkout status polling)
    let sample_ids = Arc::new(created_ids.lock().await.clone());
    assert!(!sample_ids.is_empty(), "expected seeded invoice IDs");
    for &c in &[1usize, 16, 64] {
        let client_c = client.clone();
        let base_c = base_url.clone();
        let ids_c = sample_ids.clone();
        let r = run_load("GET /v1/invoices/{id}", c, 3000, 100, move |seq| {
            let client_c = client_c.clone();
            let id = ids_c[(seq as usize) % ids_c.len()].clone();
            let url = format!("{base_c}/v1/invoices/{id}");
            async move {
                client_c
                    .get(&url)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 7. POST /mapi.php (EPay compatibility create + MD5 sign verification + TRON xPub derivation)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/mapi.php");
        let r = run_load("POST /mapi.php (EPay TRON USDT)", c, 800, 50, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                let mut params = BTreeMap::new();
                params.insert("pid".into(), EPAY_PID.into());
                params.insert("type".into(), "tron_usdt".into());
                params.insert("out_trade_no".into(), format!("EPAY-{c}-{seq}"));
                params.insert("name".into(), "Bench SKU".into());
                params.insert("money".into(), "19.99".into());
                let sign = epay_md5_sign(&params, EPAY_KEY);
                params.insert("sign".into(), sign);
                params.insert("sign_type".into(), "MD5".into());

                client_c
                    .post(&url)
                    .form(&params)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 8. POST /v1/admin/invoices/{id}/simulate-payment (Full settlement + transactional Outbox enqueue + SSE)
    let mut sim_ids = Vec::with_capacity(600);
    for seq in 0..600u64 {
        let resp = client
            .post(format!("{base_url}/v1/invoices"))
            .header("X-Api-Key", API_KEY)
            .json(&json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "5.00",
                "webhook_url": sink_url,
                "external_id": format!("BENCH-SIM-{seq}")
            }))
            .send()
            .await
            .expect("create sim invoice");
        let v: Value = resp.json().await.expect("sim json");
        sim_ids.push(v["id"].as_str().expect("id").to_string());
    }
    let sim_ids = Arc::new(sim_ids);
    let sim_cursor = Arc::new(AtomicU64::new(0));
    for &(c, count) in &[(1usize, 200usize), (16usize, 300usize)] {
        let client_c = client.clone();
        let base_c = base_url.clone();
        let ids_c = sim_ids.clone();
        let cursor_c = sim_cursor.clone();
        let r = run_load(
            "POST .../simulate-payment (tx+outbox)",
            c,
            count,
            20,
            move |_| {
                let client_c = client_c.clone();
                let idx = cursor_c.fetch_add(1, Ordering::Relaxed) as usize;
                let id = ids_c[idx % ids_c.len()].clone();
                let url = format!("{base_c}/v1/admin/invoices/{id}/simulate-payment");
                async move {
                    client_c
                        .post(&url)
                        .header("X-Admin-Key", ADMIN_KEY)
                        .json(&json!({}))
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success())
                }
            },
        )
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 9. POST /v1/invoices (ETH USDT treasury_amount zero-sweep unique-amount mode)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/invoices");
        let r = run_load(
            "POST /v1/invoices (ETH treasury_amt)",
            c,
            800,
            50,
            move |seq| {
                let client_c = client_c.clone();
                let url = url.clone();
                async move {
                    // Vary base amount across 20 buckets so concurrent locks never exhaust the 500-slot suffix window
                    let dollars = 5 + (seq % 20);
                    let body = json!({
                        "chain": "eth",
                        "asset": "USDT",
                        "fiat_currency": "USD",
                        "fiat_amount": format!("{dollars}.00"),
                        "address_mode": "treasury_amount",
                        "external_id": format!("BENCH-TREASURY-{c}-{seq}")
                    });
                    client_c
                        .post(&url)
                        .header("X-Api-Key", API_KEY)
                        .json(&body)
                        .send()
                        .await
                        .is_ok_and(|r| r.status().is_success())
                }
            },
        )
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 10. POST /v1/checkout/sessions (Multi-chain buyer-choice checkout session creation)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/checkout/sessions");
        let r = run_load("POST /v1/checkout/sessions", c, 800, 50, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                let body = json!({
                    "fiat_currency": "USD",
                    "fiat_amount": "19.99",
                    "allowed_assets": ["USDT", "USDC"],
                    "external_id": format!("BENCH-SESS-{c}-{seq}")
                });
                client_c
                    .post(&url)
                    .header("X-Api-Key", API_KEY)
                    .json(&body)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    // 11. POST /v1/payouts (Policy-checked auto-approved payout intent + Outbox)
    for &c in &[1usize, 16] {
        let client_c = client.clone();
        let url = format!("{base_url}/v1/payouts");
        let r = run_load("POST /v1/payouts (policy+outbox)", c, 500, 20, move |seq| {
            let client_c = client_c.clone();
            let url = url.clone();
            async move {
                let body = json!({
                    "chain": "eth",
                    "asset": "USDT",
                    "to_address": "0x823377e5C639c2762cf55518b32387C6CA2Ae98f",
                    "amount": "10.00",
                    "kind": "withdrawal",
                    "external_id": format!("BENCH-PAYOUT-{c}-{seq}")
                });
                client_c
                    .post(&url)
                    .header("X-Api-Key", API_KEY)
                    .json(&body)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success())
            }
        })
        .await;
        sample_rss(&mut peak_rss_kib);
        results.push(r);
    }

    if server_pid.is_some() {
        println!(
            "Peak RSS load : {:.2} MiB ({peak_rss_kib} KiB)",
            peak_rss_kib as f64 / 1024.0
        );
    }

    println!();
    println!(
        "| {:<38} | {:>4} | {:>6} | {:>4} | {:>10} | {:>8} | {:>8} | {:>8} |",
        "Scenario", "Conc", "Reqs", "Err", "Req/s", "p50 (ms)", "p95 (ms)", "p99 (ms)"
    );
    println!(
        "|{:-<40}|{:-<6}|{:-<8}|{:-<6}|{:-<12}|{:-<10}|{:-<10}|{:-<10}|",
        "", "", "", "", "", "", "", ""
    );
    for r in &results {
        println!(
            "| {:<38} | {:>4} | {:>6} | {:>4} | {:>10.1} | {:>8.2} | {:>8.2} | {:>8.2} |",
            r.name, r.concurrency, r.requests, r.errors, r.rps, r.p50_ms, r.p95_ms, r.p99_ms
        );
    }

    drop(child_guard);
}
