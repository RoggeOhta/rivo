use crate::domain::{AddressMode, AssetSpec, Chain, DomainError, Network, PayoutPolicy, SolMode};
use crate::security::WebhookSsrfPolicy;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::Path;
use std::str::FromStr;

#[derive(Debug, Clone, Deserialize)]
pub struct AppConfig {
    pub server: ServerConfig,
    pub watcher: WatcherConfig,
    pub pricing: PricingConfig,
    pub chains: ChainsConfig,
    #[serde(default)]
    pub epay: EpayConfig,
    #[serde(default)]
    pub branding: BrandingConfig,
    #[serde(default)]
    pub alerts: AlertsConfig,
    #[serde(default)]
    pub payouts: PayoutsConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct PayoutsConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Dedicated secret for isolated `rivo signer` workers (`X-Signer-Key`). Never reuse api_key or admin_key.
    #[serde(default)]
    pub signer_key: String,
    #[serde(default)]
    pub signer_keys: Vec<String>,
    #[serde(default = "default_payout_lease_ttl_secs")]
    pub lease_ttl_secs: i64,
    #[serde(default = "default_payout_max_attempts")]
    pub max_attempts: i64,
    #[serde(default)]
    pub policy: PayoutPolicy,
}

impl Default for PayoutsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            signer_key: String::new(),
            signer_keys: Vec::new(),
            lease_ttl_secs: default_payout_lease_ttl_secs(),
            max_attempts: default_payout_max_attempts(),
            policy: PayoutPolicy::default(),
        }
    }
}

impl PayoutsConfig {
    pub fn all_signer_keys(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.signer_key.is_empty() {
            out.push(self.signer_key.clone());
        }
        for k in &self.signer_keys {
            if !k.is_empty() && !out.contains(k) {
                out.push(k.clone());
            }
        }
        out
    }
}

fn default_payout_lease_ttl_secs() -> i64 {
    120
}

fn default_payout_max_attempts() -> i64 {
    5
}

/// Standalone configuration for the isolated `rivo signer` worker process.
/// Deliberately separated from `AppConfig` so the public watch-only gateway never touches signing config or keys.
#[derive(Debug, Clone, Deserialize)]
pub struct SignerAppConfig {
    pub gateway_url: String,
    pub network: Network,
    #[serde(default)]
    pub signer_key: String,
    #[serde(default = "default_worker_id")]
    pub worker_id: String,
    #[serde(default = "default_signer_poll_secs")]
    pub poll_interval_secs: u64,
    #[serde(default = "default_signer_confirm_secs")]
    pub confirm_poll_secs: u64,
    #[serde(default = "default_payout_lease_ttl_secs")]
    pub lease_ttl_secs: i64,
    #[serde(default)]
    pub dry_run: bool,
    /// Optional local JSONL file persisting the signer's rolling 24h spend ledger across restarts
    #[serde(default)]
    pub spend_log_path: Option<String>,
    /// Outbound HTTP User-Agent for gateway/RPC calls (defaults to neutral generic UA)
    #[serde(default = "default_http_user_agent")]
    pub http_user_agent: String,
    #[serde(default)]
    pub policy: PayoutPolicy,
    #[serde(default)]
    pub rpc: SignerRpcConfig,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SignerRpcConfig {
    #[serde(default)]
    pub eth: Vec<String>,
    #[serde(default)]
    pub bsc: Vec<String>,
    #[serde(default)]
    pub base: Vec<String>,
    #[serde(default)]
    pub arbitrum: Vec<String>,
    #[serde(default)]
    pub polygon: Vec<String>,
    #[serde(default)]
    pub tron: Vec<String>,
    #[serde(default)]
    pub tron_api_key: String,
    #[serde(default)]
    pub sol: Vec<String>,
}

impl SignerRpcConfig {
    pub fn urls_for(&self, chain: Chain) -> &[String] {
        match chain {
            Chain::Eth => &self.eth,
            Chain::Bsc => &self.bsc,
            Chain::Base => &self.base,
            Chain::Arbitrum => &self.arbitrum,
            Chain::Polygon => &self.polygon,
            Chain::Tron => &self.tron,
            Chain::Sol => &self.sol,
            Chain::Xmr => &[],
        }
    }
}

impl SignerAppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, DomainError> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            DomainError::InvalidInput(format!(
                "failed to read signer config {}: {e}",
                path.as_ref().display()
            ))
        })?;
        let mut cfg: SignerAppConfig = toml::from_str(&raw)
            .map_err(|e| DomainError::InvalidInput(format!("invalid signer TOML config: {e}")))?;

        if let Ok(v) = std::env::var("RIVO_SIGNER_KEY")
            && !v.trim().is_empty()
        {
            cfg.signer_key = v;
        }
        if let Ok(v) = std::env::var("RIVO_GATEWAY_URL")
            && !v.trim().is_empty()
        {
            cfg.gateway_url = v;
        }
        if let Ok(v) = std::env::var("RIVO_TRON_API_KEY")
            && !v.trim().is_empty()
        {
            cfg.rpc.tron_api_key = v;
        }
        if let Ok(v) = std::env::var("RIVO_HTTP_USER_AGENT")
            && !v.trim().is_empty()
        {
            cfg.http_user_agent = v;
        }

        if cfg.gateway_url.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "signer gateway_url must not be empty".into(),
            ));
        }
        if cfg.signer_key.trim().is_empty() {
            return Err(DomainError::InvalidInput(
                "signer_key (or RIVO_SIGNER_KEY env) must not be empty".into(),
            ));
        }
        if cfg.network == Network::Mainnet
            && (cfg.signer_key.starts_with("dev-") || cfg.signer_key.len() < 16)
        {
            return Err(DomainError::InvalidInput(
                "mainnet signer refused to start: signer_key must be >= 16 chars and not dev-*"
                    .into(),
            ));
        }
        cfg.policy.validate()?;
        Ok(cfg)
    }
}

fn default_worker_id() -> String {
    format!("signer-{}", std::process::id())
}
fn default_signer_poll_secs() -> u64 {
    5
}
fn default_signer_confirm_secs() -> u64 {
    10
}

#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    pub bind: String,
    pub network: Network,
    pub api_key: String,
    #[serde(default)]
    pub api_keys: Vec<String>,
    pub admin_key: String,
    #[serde(default)]
    pub admin_keys: Vec<String>,
    pub webhook_secret: String,
    #[serde(default)]
    pub webhook_secrets: Vec<String>,
    pub db_path: String,
    #[serde(default)]
    pub static_dir: Option<String>,
    #[serde(default = "default_invoice_ttl_secs")]
    pub invoice_ttl_secs: i64,
    #[serde(default = "default_tolerance_bps")]
    pub tolerance_bps: u32,
    #[serde(default)]
    pub cors_allowed_origins: Vec<String>,
    /// Reverse proxy IPs trusted to supply X-Forwarded-For / X-Real-IP for per-IP auth throttling (e.g. ["127.0.0.1", "::1"])
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// None defaults to true on testnet and false on mainnet (blocks loopback/RFC1918/metadata SSRF)
    #[serde(default)]
    pub allow_private_webhooks: Option<bool>,
    #[serde(default)]
    pub webhook_allowed_hosts: Vec<String>,
    /// Sliding-window rate limit for invoice/session creation (requests/min; 0 disables)
    #[serde(default = "default_create_invoice_rpm")]
    pub create_invoice_rpm: u32,
    /// Hard cap on concurrent active pending/detected/confirming invoices (0 disables)
    #[serde(default = "default_max_pending_invoices")]
    pub max_pending_invoices: i64,
    /// Hard cap on total watchable invoices including grace-window cancelled/expired ones (0 disables)
    #[serde(default = "default_max_watchable_invoices")]
    pub max_watchable_invoices: i64,
    /// Global concurrent SSE connection limit (0 disables)
    #[serde(default = "default_max_sse_connections")]
    pub max_sse_connections: usize,
    /// Per-invoice concurrent SSE connection limit (0 disables)
    #[serde(default = "default_max_sse_per_invoice")]
    pub max_sse_per_invoice: usize,
    #[serde(default)]
    pub min_fiat_amount: Option<String>,
    #[serde(default)]
    pub max_fiat_amount: Option<String>,
    /// Headless API-only mode (env override: RIVO_HEADLESS=true).
    /// Disables all static UI routes, omits checkout_url, and requires merchant auth on all invoice/session/SSE/catalog endpoints
    /// so the payer never interacts with or detects this gateway directly.
    #[serde(default)]
    pub headless: bool,
    /// Expose `/admin` and `/` SPA routes publicly. None defaults to true on testnet and false on mainnet (always false when headless = true).
    #[serde(default)]
    pub expose_admin_ui: Option<bool>,
    /// Allow unauthenticated access to `/v1/assets` and `/v1/rates`. None defaults to true on testnet and false on mainnet.
    #[serde(default)]
    pub expose_public_catalog: Option<bool>,
    /// Outbound webhook header prefix (default `"X-Webhook"` -> `X-Webhook-Event-Id`, `X-Webhook-Signature`, etc.)
    #[serde(default = "default_webhook_header_prefix")]
    pub webhook_header_prefix: String,
    /// Outbound HTTP User-Agent for RPC, pricing, and webhook calls (defaults to neutral generic UA)
    #[serde(default = "default_http_user_agent")]
    pub http_user_agent: String,
}

impl ServerConfig {
    pub fn all_api_keys(&self) -> Vec<String> {
        let mut out = vec![self.api_key.clone()];
        for k in &self.api_keys {
            if !k.is_empty() && !out.contains(k) {
                out.push(k.clone());
            }
        }
        out
    }

    pub fn all_admin_keys(&self) -> Vec<String> {
        let mut out = vec![self.admin_key.clone()];
        for k in &self.admin_keys {
            if !k.is_empty() && !out.contains(k) {
                out.push(k.clone());
            }
        }
        out
    }

    pub fn all_webhook_secrets(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.webhook_secret.is_empty() {
            out.push(self.webhook_secret.clone());
        }
        for s in &self.webhook_secrets {
            if !s.is_empty() && !out.contains(s) {
                out.push(s.clone());
            }
        }
        out
    }

    pub fn webhook_ssrf_policy(&self) -> WebhookSsrfPolicy {
        WebhookSsrfPolicy {
            allow_private_webhooks: self
                .allow_private_webhooks
                .unwrap_or(self.network == Network::Testnet),
            allowed_hosts: self.webhook_allowed_hosts.clone(),
        }
    }

    pub fn parsed_min_fiat(&self) -> Option<Decimal> {
        self.min_fiat_amount
            .as_deref()
            .and_then(|s| Decimal::from_str(s.trim()).ok())
    }

    pub fn parsed_max_fiat(&self) -> Option<Decimal> {
        self.max_fiat_amount
            .as_deref()
            .and_then(|s| Decimal::from_str(s.trim()).ok())
    }

    pub fn expose_admin_ui(&self) -> bool {
        if self.headless {
            return false;
        }
        self.expose_admin_ui
            .unwrap_or(self.network != Network::Mainnet)
    }

    pub fn expose_public_catalog(&self) -> bool {
        if self.headless {
            return false;
        }
        self.expose_public_catalog
            .unwrap_or(self.network != Network::Mainnet)
    }

    pub fn webhook_header_prefix(&self) -> &str {
        let trimmed = self.webhook_header_prefix.trim().trim_end_matches('-');
        if trimmed.is_empty() {
            "X-Webhook"
        } else {
            trimmed
        }
    }

    pub fn http_user_agent(&self) -> &str {
        let trimmed = self.http_user_agent.trim();
        if trimmed.is_empty() {
            "Mozilla/5.0 (compatible)"
        } else {
            trimmed
        }
    }
}

fn default_invoice_ttl_secs() -> i64 {
    900
}
fn default_tolerance_bps() -> u32 {
    50
}
fn default_create_invoice_rpm() -> u32 {
    60
}
fn default_max_pending_invoices() -> i64 {
    500
}
fn default_max_watchable_invoices() -> i64 {
    5000
}
fn default_max_sse_connections() -> usize {
    512
}
fn default_max_sse_per_invoice() -> usize {
    16
}

#[derive(Debug, Clone, Deserialize)]
pub struct WatcherConfig {
    #[serde(default = "default_active_poll_secs")]
    pub active_poll_secs: u64,
    #[serde(default = "default_grace_poll_secs")]
    pub grace_poll_secs: u64,
    #[serde(default = "default_grace_window_hours")]
    pub grace_window_hours: i64,
}

fn default_active_poll_secs() -> u64 {
    10
}
fn default_grace_poll_secs() -> u64 {
    120
}
fn default_grace_window_hours() -> i64 {
    24
}

#[derive(Debug, Clone, Deserialize)]
pub struct PricingConfig {
    #[serde(default = "default_cache_ttl_secs")]
    pub cache_ttl_secs: u64,
    #[serde(default = "default_max_stale_secs")]
    pub max_stale_secs: u64,
    #[serde(default = "default_true")]
    pub stablecoin_peg_usd: bool,
    #[serde(default = "default_fiat_currencies")]
    pub quote_fiat_currencies: Vec<String>,
    /// Basis-point spread markup for volatile assets (e.g. 50 = +0.50% crypto amount)
    #[serde(default)]
    pub spread_bps: u32,
    /// Separate basis-point spread markup for stablecoins USDT/USDC (defaults to 0)
    #[serde(default)]
    pub stablecoin_spread_bps: u32,
}

fn default_cache_ttl_secs() -> u64 {
    30
}
fn default_max_stale_secs() -> u64 {
    300
}
fn default_true() -> bool {
    true
}
fn default_fiat_currencies() -> Vec<String> {
    vec!["USD".into(), "EUR".into(), "CNY".into()]
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrandingConfig {
    #[serde(default = "default_merchant_name")]
    pub merchant_name: String,
    #[serde(default)]
    pub support_url: Option<String>,
}

impl Default for BrandingConfig {
    fn default() -> Self {
        Self {
            merchant_name: default_merchant_name(),
            support_url: None,
        }
    }
}

fn default_merchant_name() -> String {
    "Checkout".into()
}
fn default_webhook_header_prefix() -> String {
    "X-Webhook".into()
}
fn default_http_user_agent() -> String {
    "Mozilla/5.0 (compatible)".into()
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AlertsConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub telegram_bot_token: String,
    #[serde(default)]
    pub telegram_chat_id: String,
    #[serde(default)]
    pub webhook_url: String,
    #[serde(default)]
    pub notify_on_paid: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ChainsConfig {
    pub eth: EvmChainConfig,
    #[serde(default)]
    pub bsc: EvmChainConfig,
    #[serde(default)]
    pub base: EvmChainConfig,
    #[serde(default)]
    pub arbitrum: EvmChainConfig,
    #[serde(default)]
    pub polygon: EvmChainConfig,
    pub tron: TronChainConfig,
    pub sol: SolChainConfig,
    pub xmr: XmrChainConfig,
}

impl ChainsConfig {
    pub fn evm_configs(&self) -> [(Chain, &EvmChainConfig); 5] {
        [
            (Chain::Eth, &self.eth),
            (Chain::Bsc, &self.bsc),
            (Chain::Base, &self.base),
            (Chain::Arbitrum, &self.arbitrum),
            (Chain::Polygon, &self.polygon),
        ]
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct EvmChainConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub rpc_urls: Vec<String>,
    #[serde(default = "default_eth_confs")]
    pub confirmations: u64,
    #[serde(default)]
    pub xpub: String,
    #[serde(default)]
    pub address_mode: AddressMode,
    /// Optional single cold treasury address for zero-sweep `treasury_amount` ERC-20 deposits
    #[serde(default)]
    pub treasury_address: Option<String>,
    /// Optional fiat threshold: invoices <= this fiat amount automatically use `treasury_amount` when treasury_address is set
    #[serde(default)]
    pub treasury_max_fiat: Option<String>,
    /// Optional atomic step increment for unique suffix allocation (defaults to 10^(decimals-4) for decimals >= 4)
    #[serde(default)]
    pub amount_suffix_step_atomic: Option<u64>,
    #[serde(default)]
    pub block_time_secs: Option<u64>,
    #[serde(default)]
    pub max_lookback_blocks: Option<u64>,
    /// Maximum block span per `eth_getLogs` RPC call (defaults to 1000; automatically halves on RPC range errors)
    #[serde(default)]
    pub log_chunk_size: Option<u64>,
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
}

impl Default for EvmChainConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rpc_urls: Vec::new(),
            confirmations: default_eth_confs(),
            xpub: String::new(),
            address_mode: AddressMode::Derived,
            treasury_address: None,
            treasury_max_fiat: None,
            amount_suffix_step_atomic: None,
            block_time_secs: None,
            max_lookback_blocks: None,
            log_chunk_size: None,
            tokens: Vec::new(),
        }
    }
}

fn default_eth_confs() -> u64 {
    6
}

#[derive(Debug, Clone, Deserialize)]
pub struct TronChainConfig {
    pub enabled: bool,
    pub api_urls: Vec<String>,
    #[serde(default)]
    pub api_key: String,
    #[serde(default = "default_tron_confs")]
    pub confirmations: u64,
    pub xpub: String,
    #[serde(default)]
    pub address_mode: AddressMode,
    /// Optional single cold treasury address for zero-sweep `treasury_amount` TRX/TRC-20 deposits
    #[serde(default)]
    pub treasury_address: Option<String>,
    /// Optional fiat threshold for automatic `treasury_amount` selection
    #[serde(default)]
    pub treasury_max_fiat: Option<String>,
    #[serde(default)]
    pub amount_suffix_step_atomic: Option<u64>,
    #[serde(default)]
    pub tokens: Vec<TokenConfig>,
}

fn default_tron_confs() -> u64 {
    19
}

#[derive(Debug, Clone, Deserialize)]
pub struct SolChainConfig {
    pub enabled: bool,
    pub rpc_urls: Vec<String>,
    #[serde(default = "default_sol_mode")]
    pub default_mode: SolMode,
    /// Allow public /checkout/{session}/select buyers to choose `derived` mode (set false to reserve derived pool for API callers only)
    #[serde(default = "default_true")]
    pub allow_checkout_derived: bool,
    pub treasury_address: String,
    /// Default address mode: `derived` (uses sol_mode: reference/derived) or `treasury_amount` (single treasury + unique suffix, CEX-withdrawal compatible)
    #[serde(default)]
    pub address_mode: AddressMode,
    /// Optional fiat threshold for automatic `treasury_amount` selection on Solana
    #[serde(default)]
    pub treasury_max_fiat: Option<String>,
    #[serde(default)]
    pub amount_suffix_step_atomic: Option<u64>,
    #[serde(default = "default_pool_watermark")]
    pub pool_low_watermark: i64,
    #[serde(default)]
    pub tokens: Vec<SolTokenConfig>,
}

fn default_sol_mode() -> SolMode {
    SolMode::Reference
}
fn default_pool_watermark() -> i64 {
    20
}

#[derive(Debug, Clone, Deserialize)]
pub struct XmrChainConfig {
    pub enabled: bool,
    pub daemon_urls: Vec<String>,
    pub public_spend_key: String,
    pub private_view_key: String,
    #[serde(default)]
    pub account_index: u32,
    #[serde(default = "default_xmr_confs")]
    pub confirmations: u64,
    #[serde(default = "default_xmr_lookback")]
    pub lookback_blocks: u64,
}

fn default_xmr_confs() -> u64 {
    2
}
fn default_xmr_lookback() -> u64 {
    60
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TokenConfig {
    pub symbol: String,
    pub contract: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct SolTokenConfig {
    pub symbol: String,
    pub mint: String,
    pub decimals: u8,
}

#[derive(Debug, Clone, Deserialize)]
pub struct EpayConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub pid: String,
    #[serde(default)]
    pub key: String,
    #[serde(default = "default_epay_fiat")]
    pub fiat_currency: String,
    #[serde(default)]
    pub public_base_url: String,
    /// When true and `type` is `"crypto"` or unmapped, redirect /submit.php to a multi-chain Checkout Session
    #[serde(default)]
    pub use_checkout_session: bool,
    #[serde(default)]
    pub default_channel: Option<EpayChannelTarget>,
    #[serde(default)]
    pub channels: HashMap<String, EpayChannelTarget>,
}

impl Default for EpayConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            pid: String::new(),
            key: String::new(),
            fiat_currency: default_epay_fiat(),
            public_base_url: String::new(),
            use_checkout_session: false,
            default_channel: None,
            channels: HashMap::new(),
        }
    }
}

fn default_epay_fiat() -> String {
    "USD".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct EpayChannelTarget {
    pub chain: Chain,
    pub asset: String,
    #[serde(default)]
    pub sol_mode: Option<SolMode>,
}

impl AppConfig {
    pub fn load(path: impl AsRef<Path>) -> Result<Self, DomainError> {
        let raw = std::fs::read_to_string(path.as_ref()).map_err(|e| {
            DomainError::InvalidInput(format!(
                "failed to read config {}: {e}",
                path.as_ref().display()
            ))
        })?;
        let mut cfg: AppConfig = toml::from_str(&raw)
            .map_err(|e| DomainError::InvalidInput(format!("invalid TOML config: {e}")))?;

        // Allow non-empty environment variables to override sensitive configuration values
        // (ignoring empty strings prevents Docker Compose `${VAR:-}` placeholders from clobbering TOML values)
        let non_empty_env = |name: &str| std::env::var(name).ok().filter(|v| !v.trim().is_empty());
        if let Some(v) = non_empty_env("RIVO_BIND") {
            cfg.server.bind = v;
        }
        if let Some(v) = non_empty_env("RIVO_API_KEY") {
            cfg.server.api_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_ADMIN_KEY") {
            cfg.server.admin_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_WEBHOOK_SECRET") {
            cfg.server.webhook_secret = v;
        }
        if let Some(v) = non_empty_env("RIVO_DB_PATH") {
            cfg.server.db_path = v;
        }
        if let Some(v) = non_empty_env("RIVO_TRON_API_KEY") {
            cfg.chains.tron.api_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_EPAY_KEY") {
            cfg.epay.key = v;
        }
        if let Some(v) = non_empty_env("RIVO_XMR_PUBLIC_SPEND_KEY") {
            cfg.chains.xmr.public_spend_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_XMR_PRIVATE_VIEW_KEY") {
            cfg.chains.xmr.private_view_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_TELEGRAM_BOT_TOKEN") {
            cfg.alerts.telegram_bot_token = v;
        }
        if let Some(v) = non_empty_env("RIVO_TELEGRAM_CHAT_ID") {
            cfg.alerts.telegram_chat_id = v;
        }
        if let Some(v) = non_empty_env("RIVO_ALERT_WEBHOOK_URL") {
            cfg.alerts.webhook_url = v;
        }
        if let Some(v) = non_empty_env("RIVO_SIGNER_KEY") {
            cfg.payouts.signer_key = v;
        }
        if let Some(v) = non_empty_env("RIVO_WEBHOOK_HEADER_PREFIX") {
            cfg.server.webhook_header_prefix = v;
        }
        if let Some(v) = non_empty_env("RIVO_HTTP_USER_AGENT") {
            cfg.server.http_user_agent = v;
        }
        if let Ok(v) = std::env::var("RIVO_HEADLESS") {
            let trimmed = v.trim();
            if trimmed.eq_ignore_ascii_case("true")
                || trimmed == "1"
                || trimmed.eq_ignore_ascii_case("yes")
            {
                cfg.server.headless = true;
            } else if trimmed.eq_ignore_ascii_case("false")
                || trimmed == "0"
                || trimmed.eq_ignore_ascii_case("no")
            {
                cfg.server.headless = false;
            }
        }

        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), DomainError> {
        if self.server.api_key.is_empty() || self.server.admin_key.is_empty() {
            return Err(DomainError::InvalidInput(
                "server.api_key and server.admin_key must not be empty".into(),
            ));
        }
        let wh_prefix = self.server.webhook_header_prefix();
        if !wh_prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(DomainError::InvalidInput(format!(
                "invalid server.webhook_header_prefix: {wh_prefix}"
            )));
        }
        if let Some(ref support) = self.branding.support_url
            && !support.trim().is_empty()
        {
            crate::security::parse_http_url(support).map_err(|e| {
                DomainError::InvalidInput(format!("invalid branding.support_url: {e}"))
            })?;
        }
        if self.server.invoice_ttl_secs < 60 {
            return Err(DomainError::InvalidInput(
                "server.invoice_ttl_secs must be >= 60".into(),
            ));
        }
        if self.pricing.spread_bps > 5000 || self.pricing.stablecoin_spread_bps > 5000 {
            return Err(DomainError::InvalidInput(
                "pricing spread_bps and stablecoin_spread_bps must be <= 5000 (50%)".into(),
            ));
        }
        let min_fiat = match &self.server.min_fiat_amount {
            Some(s) if !s.trim().is_empty() => {
                let d = Decimal::from_str(s.trim()).map_err(|_| {
                    DomainError::InvalidInput(format!("invalid server.min_fiat_amount: {s}"))
                })?;
                if d <= Decimal::ZERO {
                    return Err(DomainError::InvalidInput(
                        "server.min_fiat_amount must be > 0".into(),
                    ));
                }
                Some(d)
            }
            _ => None,
        };
        let max_fiat = match &self.server.max_fiat_amount {
            Some(s) if !s.trim().is_empty() => {
                let d = Decimal::from_str(s.trim()).map_err(|_| {
                    DomainError::InvalidInput(format!("invalid server.max_fiat_amount: {s}"))
                })?;
                if d <= Decimal::ZERO {
                    return Err(DomainError::InvalidInput(
                        "server.max_fiat_amount must be > 0".into(),
                    ));
                }
                Some(d)
            }
            _ => None,
        };
        if let (Some(min_d), Some(max_d)) = (min_fiat, max_fiat)
            && min_d > max_d
        {
            return Err(DomainError::InvalidInput(
                "server.min_fiat_amount must be <= server.max_fiat_amount".into(),
            ));
        }

        for (chain, evm_cfg) in self.chains.evm_configs() {
            if !evm_cfg.enabled {
                continue;
            }
            if evm_cfg.rpc_urls.is_empty() {
                return Err(DomainError::InvalidInput(format!(
                    "chains.{chain}.rpc_urls cannot be empty when enabled"
                )));
            }
            if evm_cfg.xpub.trim().is_empty() {
                return Err(DomainError::InvalidInput(format!(
                    "chains.{chain}.xpub cannot be empty when enabled"
                )));
            }
            if let Some(ref tr) = evm_cfg.treasury_address
                && !tr.trim().is_empty()
                && !crate::crypto::validate_eth_address(tr)
            {
                return Err(DomainError::InvalidInput(format!(
                    "invalid chains.{chain}.treasury_address: {tr}"
                )));
            }
            if evm_cfg.address_mode == AddressMode::TreasuryAmount
                && evm_cfg
                    .treasury_address
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(DomainError::InvalidInput(format!(
                    "chains.{chain}.treasury_address must be set when address_mode = \"treasury_amount\""
                )));
            }
            if let Some(ref mf) = evm_cfg.treasury_max_fiat
                && !mf.trim().is_empty()
            {
                let d = Decimal::from_str(mf.trim()).map_err(|_| {
                    DomainError::InvalidInput(format!(
                        "invalid chains.{chain}.treasury_max_fiat: {mf}"
                    ))
                })?;
                if d <= Decimal::ZERO {
                    return Err(DomainError::InvalidInput(format!(
                        "chains.{chain}.treasury_max_fiat must be > 0"
                    )));
                }
            }
            if evm_cfg.log_chunk_size == Some(0) {
                return Err(DomainError::InvalidInput(format!(
                    "chains.{chain}.log_chunk_size must be >= 1"
                )));
            }
            for t in &evm_cfg.tokens {
                if !crate::crypto::validate_eth_address(&t.contract) {
                    return Err(DomainError::InvalidInput(format!(
                        "invalid {chain} token contract for {}: {}",
                        t.symbol, t.contract
                    )));
                }
            }
        }
        if self.chains.tron.enabled {
            if self.chains.tron.api_urls.is_empty() {
                return Err(DomainError::InvalidInput(
                    "chains.tron.api_urls cannot be empty when enabled".into(),
                ));
            }
            if let Some(ref tr) = self.chains.tron.treasury_address
                && !tr.trim().is_empty()
                && !crate::crypto::validate_tron_address(tr)
            {
                return Err(DomainError::InvalidInput(format!(
                    "invalid chains.tron.treasury_address: {tr}"
                )));
            }
            if self.chains.tron.address_mode == AddressMode::TreasuryAmount
                && self
                    .chains
                    .tron
                    .treasury_address
                    .as_deref()
                    .map(str::trim)
                    .unwrap_or("")
                    .is_empty()
            {
                return Err(DomainError::InvalidInput(
                    "chains.tron.treasury_address must be set when address_mode = \"treasury_amount\"".into(),
                ));
            }
            if let Some(ref mf) = self.chains.tron.treasury_max_fiat
                && !mf.trim().is_empty()
            {
                let d = Decimal::from_str(mf.trim()).map_err(|_| {
                    DomainError::InvalidInput(format!(
                        "invalid chains.tron.treasury_max_fiat: {mf}"
                    ))
                })?;
                if d <= Decimal::ZERO {
                    return Err(DomainError::InvalidInput(
                        "chains.tron.treasury_max_fiat must be > 0".into(),
                    ));
                }
            }
            for t in &self.chains.tron.tokens {
                if !crate::crypto::validate_tron_address(&t.contract) {
                    return Err(DomainError::InvalidInput(format!(
                        "invalid TRON token contract for {}: {}",
                        t.symbol, t.contract
                    )));
                }
            }
        }
        if self.chains.sol.enabled {
            if self.chains.sol.rpc_urls.is_empty() {
                return Err(DomainError::InvalidInput(
                    "chains.sol.rpc_urls cannot be empty when enabled".into(),
                ));
            }
            if !crate::crypto::validate_sol_address(&self.chains.sol.treasury_address) {
                return Err(DomainError::InvalidInput(format!(
                    "invalid SOL treasury_address: {}",
                    self.chains.sol.treasury_address
                )));
            }
            if let Some(ref mf) = self.chains.sol.treasury_max_fiat
                && !mf.trim().is_empty()
            {
                let d = Decimal::from_str(mf.trim()).map_err(|_| {
                    DomainError::InvalidInput(format!("invalid chains.sol.treasury_max_fiat: {mf}"))
                })?;
                if d <= Decimal::ZERO {
                    return Err(DomainError::InvalidInput(
                        "chains.sol.treasury_max_fiat must be > 0".into(),
                    ));
                }
            }
            for t in &self.chains.sol.tokens {
                if !crate::crypto::validate_sol_address(&t.mint) {
                    return Err(DomainError::InvalidInput(format!(
                        "invalid SOL token mint for {}: {}",
                        t.symbol, t.mint
                    )));
                }
            }
        }
        if self.chains.xmr.enabled {
            if self.chains.xmr.daemon_urls.is_empty() {
                return Err(DomainError::InvalidInput(
                    "chains.xmr.daemon_urls cannot be empty when enabled".into(),
                ));
            }
            crate::xmr_crypto::XmrViewKeys::from_hex(
                &self.chains.xmr.public_spend_key,
                &self.chains.xmr.private_view_key,
            )?;
        }
        if self.epay.enabled {
            if self.epay.pid.trim().is_empty() || self.epay.key.trim().is_empty() {
                return Err(DomainError::InvalidInput(
                    "epay.pid and epay.key must not be empty when epay.enabled = true".into(),
                ));
            }
            if self.epay.channels.is_empty()
                && self.epay.default_channel.is_none()
                && !self.epay.use_checkout_session
            {
                return Err(DomainError::InvalidInput(
                    "epay requires at least one channel mapping, default_channel, or use_checkout_session = true".into(),
                ));
            }
        }

        if self.payouts.enabled {
            if self.payouts.all_signer_keys().is_empty() {
                return Err(DomainError::InvalidInput(
                    "payouts.signer_key (or RIVO_SIGNER_KEY) must not be empty when payouts.enabled = true"
                        .into(),
                ));
            }
            self.payouts.policy.validate()?;
        }

        // Mainnet startup safety guard: reject testnet sample/placeholder keys to prevent real funds going to public example addresses
        if self.server.network == Network::Mainnet {
            const SAMPLE_XPUB: &str = "xpub6BosfCnifzxcFwrSzQiqu2DBVTshkCXacvNsWGYJVVhhawA7d4R5WSWGFNbi8Aw6ZRc1brxMyWMzG3DSSSSoekkudhUd9yLb6qx39T9nMdj";
            const SAMPLE_XMR_SPEND: &str =
                "886e2f97ace46e09dd9893d29d3577b476e4a8f341b6d21f5e0c2b4f2128725b";
            const SAMPLE_XMR_VIEW: &str =
                "2222222222222222222222222222222222222222222222222222222222222202";

            if self
                .server
                .all_api_keys()
                .iter()
                .any(|k| k.starts_with("dev-") || k.len() < 16)
                || self
                    .server
                    .all_admin_keys()
                    .iter()
                    .any(|k| k.starts_with("dev-") || k.len() < 16)
                || self
                    .server
                    .all_webhook_secrets()
                    .iter()
                    .any(|s| s.starts_with("whsec_dev") || s.len() < 16)
            {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: api_key/admin_key/webhook_secret must be >= 16 chars and not default dev-*".into(),
                ));
            }
            if self.epay.enabled && (self.epay.key.starts_with("dev-") || self.epay.key.len() < 16)
            {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: epay.key must be >= 16 chars and not default dev-*"
                        .into(),
                ));
            }
            if self.payouts.enabled
                && self
                    .payouts
                    .all_signer_keys()
                    .iter()
                    .any(|k| k.starts_with("dev-") || k.len() < 16)
            {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: payouts.signer_key must be >= 16 chars and not default dev-*".into(),
                ));
            }
            for (chain, evm_cfg) in self.chains.evm_configs() {
                if evm_cfg.enabled && evm_cfg.xpub.trim() == SAMPLE_XPUB {
                    return Err(DomainError::InvalidInput(format!(
                        "mainnet refused to start: replace sample chains.{chain}.xpub"
                    )));
                }
            }
            if self.chains.tron.enabled && self.chains.tron.xpub.trim() == SAMPLE_XPUB {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: replace sample chains.tron.xpub".into(),
                ));
            }
            if self.chains.sol.enabled
                && self.chains.sol.treasury_address.trim() == "11111111111111111111111111111111"
            {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: replace placeholder chains.sol.treasury_address"
                        .into(),
                ));
            }
            if self.chains.xmr.enabled
                && (self.chains.xmr.public_spend_key.trim() == SAMPLE_XMR_SPEND
                    || self.chains.xmr.private_view_key.trim() == SAMPLE_XMR_VIEW)
            {
                return Err(DomainError::InvalidInput(
                    "mainnet refused to start: replace sample chains.xmr keys".into(),
                ));
            }
        }
        Ok(())
    }

    pub fn enabled_assets(&self) -> Vec<AssetSpec> {
        let net = self.server.network;
        let mut out = Vec::new();
        for (chain, evm_cfg) in self.chains.evm_configs() {
            if !evm_cfg.enabled {
                continue;
            }
            out.push(AssetSpec {
                chain,
                network: net,
                symbol: chain.native_symbol().into(),
                contract: None,
                decimals: 18,
                required_confirmations: evm_cfg.confirmations,
            });
            for t in &evm_cfg.tokens {
                out.push(AssetSpec {
                    chain,
                    network: net,
                    symbol: t.symbol.to_ascii_uppercase(),
                    contract: Some(t.contract.clone()),
                    decimals: t.decimals,
                    required_confirmations: evm_cfg.confirmations,
                });
            }
        }
        if self.chains.tron.enabled {
            out.push(AssetSpec {
                chain: Chain::Tron,
                network: net,
                symbol: "TRX".into(),
                contract: None,
                decimals: 6,
                required_confirmations: self.chains.tron.confirmations,
            });
            for t in &self.chains.tron.tokens {
                out.push(AssetSpec {
                    chain: Chain::Tron,
                    network: net,
                    symbol: t.symbol.to_ascii_uppercase(),
                    contract: Some(t.contract.clone()),
                    decimals: t.decimals,
                    required_confirmations: self.chains.tron.confirmations,
                });
            }
        }
        if self.chains.sol.enabled {
            out.push(AssetSpec {
                chain: Chain::Sol,
                network: net,
                symbol: "SOL".into(),
                contract: None,
                decimals: 9,
                required_confirmations: 1, // Solana uses finalized commitment semantics
            });
            for t in &self.chains.sol.tokens {
                out.push(AssetSpec {
                    chain: Chain::Sol,
                    network: net,
                    symbol: t.symbol.to_ascii_uppercase(),
                    contract: Some(t.mint.clone()),
                    decimals: t.decimals,
                    required_confirmations: 1,
                });
            }
        }
        if self.chains.xmr.enabled {
            out.push(AssetSpec {
                chain: Chain::Xmr,
                network: net,
                symbol: "XMR".into(),
                contract: None,
                decimals: 12,
                required_confirmations: self.chains.xmr.confirmations,
            });
        }
        out
    }

    pub fn resolve_asset(&self, chain: Chain, symbol: &str) -> Result<AssetSpec, DomainError> {
        let upper = symbol.trim().to_ascii_uppercase();
        self.enabled_assets()
            .into_iter()
            .find(|a| a.chain == chain && a.symbol == upper)
            .ok_or_else(|| {
                DomainError::InvalidInput(format!(
                    "asset {upper} on chain {chain} is not enabled on {}",
                    self.server.network
                ))
            })
    }

    /// Resolves whether an invoice should use `Derived` (per-order HD address) or `TreasuryAmount`
    /// (single cold treasury address with atomic unique suffix).
    /// - Explicit caller request is validated strictly.
    /// - Otherwise, uses chain default `address_mode`, or automatically switches to `TreasuryAmount`
    ///   when `fiat_amount <= treasury_max_fiat` and a treasury address is configured.
    /// - EVM native coins (no ERC-20 contract) and Monero always stay on `Derived` unless explicitly requested (which returns an error).
    pub fn resolve_address_mode(
        &self,
        asset: &AssetSpec,
        requested: Option<AddressMode>,
        fiat_amount: Option<Decimal>,
    ) -> Result<AddressMode, DomainError> {
        if asset.chain == Chain::Xmr {
            return match requested {
                Some(AddressMode::TreasuryAmount) => Err(DomainError::InvalidInput(
                    "treasury_amount mode is not needed on Monero (subaddresses are already zero-sweep)".into(),
                )),
                _ => Ok(AddressMode::Derived),
            };
        }

        if asset.chain.is_evm() && asset.contract.is_none() {
            return match requested {
                Some(AddressMode::TreasuryAmount) => Err(DomainError::InvalidInput(
                    "treasury_amount mode on EVM chains is supported for ERC-20 tokens only; native coins use derived mode".into(),
                )),
                _ => Ok(AddressMode::Derived),
            };
        }

        let (default_mode, has_treasury, max_fiat_str) = if asset.chain.is_evm() {
            let evm = self
                .chains
                .evm_configs()
                .into_iter()
                .find(|(c, _)| *c == asset.chain)
                .map(|(_, cfg)| cfg);
            match evm {
                Some(c) => (
                    c.address_mode,
                    c.treasury_address
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|s| !s.is_empty()),
                    c.treasury_max_fiat.as_deref(),
                ),
                None => (AddressMode::Derived, false, None),
            }
        } else if asset.chain == Chain::Tron {
            (
                self.chains.tron.address_mode,
                self.chains
                    .tron
                    .treasury_address
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty()),
                self.chains.tron.treasury_max_fiat.as_deref(),
            )
        } else if asset.chain == Chain::Sol {
            (
                self.chains.sol.address_mode,
                !self.chains.sol.treasury_address.trim().is_empty(),
                self.chains.sol.treasury_max_fiat.as_deref(),
            )
        } else {
            (AddressMode::Derived, false, None)
        };

        if let Some(req) = requested {
            if req == AddressMode::TreasuryAmount && !has_treasury {
                return Err(DomainError::InvalidInput(format!(
                    "treasury_amount mode requested on {}, but chains.{}.treasury_address is not configured",
                    asset.chain, asset.chain
                )));
            }
            return Ok(req);
        }

        if default_mode == AddressMode::TreasuryAmount && has_treasury {
            return Ok(AddressMode::TreasuryAmount);
        }

        if has_treasury
            && let (Some(fiat_dec), Some(thresh_str)) = (fiat_amount, max_fiat_str)
            && let Ok(thresh) = Decimal::from_str(thresh_str.trim())
            && fiat_dec <= thresh
        {
            return Ok(AddressMode::TreasuryAmount);
        }

        Ok(AddressMode::Derived)
    }
}

/// Default suffix increment step for `TreasuryAmount` unique-amount allocation:
/// 6-decimal USDT -> 100 (0.0001 USDT), 9-decimal SOL -> 100_000 (0.0001 SOL), 18-decimal ERC-20 -> 10^14 (0.0001).
pub fn default_amount_suffix_step(decimals: u8) -> u128 {
    if decimals >= 4 {
        10u128.pow((decimals - 4) as u32)
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_refuses_default_dev_keys_and_sample_xpub() {
        let raw = include_str!("../config.testnet.toml")
            .replace("network = \"testnet\"", "network = \"mainnet\"");
        let cfg: AppConfig = toml::from_str(&raw).unwrap();
        let err = cfg.validate().unwrap_err().to_string();
        assert!(
            err.contains("mainnet refused to start"),
            "unexpected err: {err}"
        );
    }

    #[test]
    fn defaults_to_usd_and_rejects_zero_log_chunk_size() {
        assert_eq!(EpayConfig::default().fiat_currency, "USD");
        let raw = include_str!("../config.testnet.toml");
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.chains.eth.log_chunk_size = Some(0);
        let err = cfg.validate().unwrap_err().to_string();
        assert!(err.contains("log_chunk_size"), "unexpected err: {err}");
    }
}
