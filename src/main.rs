use clap::{Parser, Subcommand};
use reqwest::Client;
use rivo::alerts::AlertService;
use rivo::api::{AppState, build_router, format_sweep_csv};
use rivo::chains::ChainRegistry;
use rivo::config::{AppConfig, SignerAppConfig};
use rivo::crypto::generate_sol_slip0010_pool;
use rivo::domain::Chain;
use rivo::pricing::PricingService;
use rivo::security::{RateLimiter, SseTracker};
use rivo::signer_worker::{SignerKeyRing, run_signer_worker};
use rivo::storage::Storage;
use rivo::sweeper::{SweepCommandOptions, run_sweep_cli};
use rivo::watcher::{InvoiceBroadcast, WatcherContext, run_watcher_loop};
use rivo::webhook::run_webhook_dispatcher;
use serde::Serialize;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, Notify, broadcast, watch};
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "rivo",
    version,
    about = "Blazingly fast, tiny-footprint multi-chain (ETH/EVM/TRON/SOL/XMR) watch-only crypto payment gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP/SSE payment gateway, on-chain watcher, and webhook dispatcher
    Serve {
        /// Path to TOML config file (falls back to RIVO_CONFIG env var, then config.testnet.toml)
        #[arg(short, long)]
        config: Option<PathBuf>,
    },
    /// Probe a running Rivo HTTP gateway's `/v1/health` endpoint (exit 0 when healthy; ideal for Docker HEALTHCHECK)
    Healthcheck {
        #[arg(long, default_value = "http://127.0.0.1:8080/v1/health")]
        url: String,
        #[arg(long, default_value_t = 3)]
        timeout_secs: u64,
    },
    /// Offline batch generator for Solana SLIP-0010 (m/44'/501'/i'/0') watch-only public-key pool JSON (zero private keys on server)
    KeygenSolPool {
        /// Optional: existing 12/24-word BIP-39 mnemonic; generates a new mnemonic if omitted
        #[arg(long)]
        mnemonic: Option<String>,
        #[arg(long, default_value_t = 0)]
        start: u32,
        #[arg(long, default_value_t = 50)]
        count: u32,
        /// Output JSON file path (can be uploaded directly to POST /v1/admin/sol-pool)
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Export funded watch-only deposit addresses (with derivation_index & tx_hashes) for offline sweeping & reconciliation
    ExportSweep {
        #[arg(short, long, default_value = "config.testnet.toml")]
        config: PathBuf,
        /// Output format: csv | json
        #[arg(short, long, default_value = "csv")]
        format: String,
        /// Optional chain filter: eth | bsc | base | arbitrum | polygon | tron | sol | xmr
        #[arg(long)]
        chain: Option<String>,
        #[arg(long, default_value_t = false)]
        include_unconfirmed: bool,
        /// Optional Unix timestamp lower bound (created_at >= since)
        #[arg(long)]
        since: Option<i64>,
        /// Optional Unix timestamp upper bound (created_at <= until)
        #[arg(long)]
        until: Option<i64>,
        /// Max rows to export (1..=10000)
        #[arg(long, default_value_t = 1000)]
        limit: i64,
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Isolated hot-wallet payout/refund signer worker (runs separately from public watch-only gateway; holds keys ONLY in this process)
    Signer {
        #[arg(short, long, default_value = "config.signer.example.toml")]
        config: PathBuf,
        /// Sign & self-verify transactions locally without broadcasting to the chain
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Execute a single poll + confirmation cycle and exit (useful for cron/CI)
        #[arg(long, default_value_t = false)]
        once: bool,
    },
    /// Offline/local batch sweeper for funded watch-only derived deposit addresses (EVM/TRON/SOL). Safe dry-run by default; pass --execute to broadcast.
    Sweep {
        #[arg(short, long, default_value = "config.testnet.toml")]
        config: PathBuf,
        /// Optional JSON file exported from `rivo export-sweep --format json` (reads SQLite DB directly if omitted)
        #[arg(long)]
        input: Option<PathBuf>,
        /// Target chain to sweep: eth | bsc | base | arbitrum | polygon | tron | sol
        #[arg(long)]
        chain: String,
        /// Immutable destination cold wallet address for swept funds
        #[arg(long)]
        to: String,
        /// Optional minimum live balance threshold in human decimal units to skip dust (e.g. "1.0")
        #[arg(long)]
        min_amount: Option<String>,
        /// Optional BIP-32 derivation path prefix when using RIVO_SWEEP_MNEMONIC (defaults to m/44'/60'/0'/0 for EVM, m/44'/195'/0'/0 for TRON)
        #[arg(long)]
        mnemonic_path: Option<String>,
        /// Actually derive private keys offline, sign, and broadcast sweep transactions (omitting this runs a read-only dry-run plan)
        #[arg(long, default_value_t = false)]
        execute: bool,
        /// Random delay upper bound in seconds between executed sweep transactions (0 disables jitter)
        #[arg(long, default_value_t = 0)]
        jitter_secs: u64,
        /// Optional output path for JSON sweep receipt/plan
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
}

#[derive(Serialize)]
struct SolPoolExport {
    entries: Vec<SolPoolEntry>,
}

#[derive(Serialize)]
struct SolPoolEntry {
    derivation_index: i64,
    address: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Serve { config } => {
            let resolved = resolve_config_path(config);
            run_server(resolved).await?;
        }
        Commands::Healthcheck { url, timeout_secs } => {
            run_healthcheck(&url, timeout_secs).await?;
        }
        Commands::KeygenSolPool {
            mnemonic,
            start,
            count,
            out,
        } => run_keygen_sol_pool(mnemonic.as_deref(), start, count, out)?,
        Commands::ExportSweep {
            config,
            format,
            chain,
            include_unconfirmed,
            since,
            until,
            limit,
            out,
        } => {
            run_export_sweep(
                config,
                &format,
                chain.as_deref(),
                include_unconfirmed,
                since,
                until,
                limit,
                out,
            )
            .await?
        }
        Commands::Signer {
            config,
            dry_run,
            once,
        } => {
            let signer_cfg = SignerAppConfig::load(&config)?;
            let keys = SignerKeyRing::from_env()?;
            run_signer_worker(signer_cfg, keys, dry_run, once).await?;
        }
        Commands::Sweep {
            config,
            input,
            chain,
            to,
            min_amount,
            mnemonic_path,
            execute,
            jitter_secs,
            out,
        } => {
            let chain_enum = Chain::from_str(&chain)?;
            run_sweep_cli(SweepCommandOptions {
                config,
                input_json: input,
                chain: chain_enum,
                to_address: to,
                min_amount,
                mnemonic_path,
                execute,
                jitter_secs,
                out_receipt: out,
            })
            .await?;
        }
    }
    Ok(())
}

async fn run_server(config_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = AppConfig::load(&config_path)?;
    let storage = Storage::connect(&cfg.server.db_path).await?;

    // Single shared lightweight reqwest (rustls-tls) connection pool for RPCs & price feeds.
    // Disable HTTP redirects to prevent custom-header (`TRON-PRO-API-KEY`) leakage and 3xx redirect SSRF.
    let http = Client::builder()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .pool_max_idle_per_host(4)
        .user_agent(cfg.server.http_user_agent())
        .build()?;

    // Dedicated no-redirect, no-proxy HTTP client for outbound webhooks to prevent 3xx redirect SSRF & proxy interception
    let webhook_http = Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(4)
        .user_agent(cfg.server.http_user_agent())
        .build()?;

    let chains = ChainRegistry::build(&cfg, http.clone())?;
    let pricing = PricingService::new(http.clone(), cfg.pricing.clone());
    // Operator alert webhook is operator-configured (not caller-supplied), so enforce private-IP
    // SSRF blocking & DNS pinning without inheriting merchant `server.webhook_allowed_hosts`.
    let alert_ssrf_policy = rivo::security::WebhookSsrfPolicy {
        allow_private_webhooks: cfg.server.webhook_ssrf_policy().allow_private_webhooks,
        allowed_hosts: Vec::new(),
    };
    let alerts = AlertService::new_with_policy(
        http.clone(),
        cfg.alerts.clone(),
        cfg.server.network,
        alert_ssrf_policy,
        cfg.server.http_user_agent().to_string(),
    );
    let rate_limiter = RateLimiter::new(cfg.server.create_invoice_rpm);
    let auth_fail_limiter = RateLimiter::new(20);
    let sse_tracker = SseTracker::new(
        cfg.server.max_sse_connections,
        cfg.server.max_sse_per_invoice,
    );
    let (tx_events, _) = broadcast::channel::<InvoiceBroadcast>(128);
    let watcher_wakeup = Arc::new(Notify::new());
    let webhook_wakeup = Arc::new(Notify::new());

    let watcher_ctx = Arc::new(WatcherContext {
        cfg: cfg.clone(),
        storage: storage.clone(),
        chains: chains.clone(),
        alerts: alerts.clone(),
        tx_events: tx_events.clone(),
        wakeup: watcher_wakeup.clone(),
        webhook_wakeup: webhook_wakeup.clone(),
    });

    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let watcher_handle = tokio::spawn(run_watcher_loop(watcher_ctx, shutdown_rx.clone()));
    let webhook_handle = tokio::spawn(run_webhook_dispatcher(
        cfg.server.network,
        storage.clone(),
        webhook_http,
        cfg.server.all_webhook_secrets(),
        cfg.server.webhook_header_prefix().to_string(),
        cfg.server.http_user_agent().to_string(),
        cfg.epay.key.clone(),
        cfg.server.webhook_ssrf_policy(),
        alerts.clone(),
        webhook_wakeup.clone(),
        shutdown_rx,
    ));

    let state = AppState {
        cfg: cfg.clone(),
        storage,
        chains,
        pricing,
        alerts,
        rate_limiter,
        auth_fail_limiter,
        sse_tracker,
        health_cache: Arc::new(Mutex::new(None)),
        tx_events,
        watcher_wakeup,
        webhook_wakeup,
    };

    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind(&cfg.server.bind).await?;

    info!(
        bind = %cfg.server.bind,
        network = %cfg.server.network,
        headless = cfg.server.headless,
        db = %cfg.server.db_path,
        "rivo listening"
    );

    let shutdown_tx_for_signal = shutdown_tx.clone();
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        shutdown_signal().await;
        let _ = shutdown_tx_for_signal.send(true);
    })
    .await?;

    let _ = shutdown_tx.send(true);
    if tokio::time::timeout(Duration::from_secs(10), async {
        let _ = watcher_handle.await;
        let _ = webhook_handle.await;
    })
    .await
    .is_err()
    {
        warn!("timed out waiting for background watcher/webhook tasks to drain");
    }

    info!("rivo shut down cleanly");
    Ok(())
}

fn resolve_config_path(cli_config: Option<PathBuf>) -> PathBuf {
    cli_config
        .or_else(|| {
            std::env::var_os("RIVO_CONFIG")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .unwrap_or_else(|| PathBuf::from("config.testnet.toml"))
}

async fn run_healthcheck(url: &str, timeout_secs: u64) -> Result<(), Box<dyn std::error::Error>> {
    let client = Client::builder()
        .timeout(Duration::from_secs(timeout_secs.max(1)))
        .build()?;
    let resp = client.get(url).send().await?;
    if !resp.status().is_success() {
        return Err(format!("healthcheck failed: HTTP {}", resp.status()).into());
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn run_export_sweep(
    config_path: PathBuf,
    format: &str,
    chain_arg: Option<&str>,
    include_unconfirmed: bool,
    since: Option<i64>,
    until: Option<i64>,
    limit: i64,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let cfg = AppConfig::load(&config_path)?;
    let storage = Storage::connect(&cfg.server.db_path).await?;
    let chain = match chain_arg {
        Some(c) => Some(Chain::from_str(c)?),
        None => None,
    };
    let rows = storage
        .list_sweep_export(
            cfg.server.network,
            chain,
            include_unconfirmed,
            since,
            until,
            limit,
        )
        .await?;

    let content = if format.eq_ignore_ascii_case("json") {
        serde_json::to_string_pretty(&rows)?
    } else {
        format_sweep_csv(&rows)
    };

    if let Some(path) = out {
        write_private_file(&path, content.as_bytes())?;
        eprintln!(
            "Exported {} funded invoice rows to {}",
            rows.len(),
            path.display()
        );
    } else {
        print!("{content}");
    }
    Ok(())
}

fn run_keygen_sol_pool(
    mnemonic: Option<&str>,
    start: u32,
    count: u32,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let (phrase, list) = generate_sol_slip0010_pool(mnemonic, start, count)?;
    if mnemonic.is_none() {
        eprintln!("=== SAVE THIS MNEMONIC OFFLINE (NEVER PUT ON SERVER) ===");
        eprintln!("{phrase}");
        eprintln!("========================================================");
    }

    let payload = SolPoolExport {
        entries: list
            .into_iter()
            .map(|(derivation_index, address)| SolPoolEntry {
                derivation_index,
                address,
            })
            .collect(),
    };
    let json = serde_json::to_string_pretty(&payload)?;
    if let Some(path) = out {
        write_private_file(&path, json.as_bytes())?;
        eprintln!(
            "Wrote {} Solana watch-only addresses to {}",
            payload.entries.len(),
            path.display()
        );
    } else {
        println!("{json}");
    }
    Ok(())
}

fn write_private_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {}
        _ = terminate => {}
    }
}
