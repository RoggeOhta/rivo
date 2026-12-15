use crate::alerts::AlertService;
use crate::chains::{ChainHealth, ChainRegistry, TargetAllocationRequest};
use crate::config::{AppConfig, BrandingConfig};
use crate::crypto::validate_sol_address;
use crate::domain::{
    AddressMode, AssetSpec, AtomicAmount, Chain, CheckoutSession, Invoice, InvoiceStatus, Network,
    ObservedTransfer, PaymentRecord, SolMode,
};
use crate::pricing::{PriceQuote, PricingService};
use crate::security::{
    RateLimiter, SseGuard, SseTracker, constant_time_matches_any, parse_http_url,
    validate_webhook_url,
};
use crate::storage::{
    AuditLogEntry, CancelOutcome, ForceResolveOutcome, InsertInvoiceOutcome, SolPoolStats, Storage,
    SweepExportRow, WebhookOutboxItem,
};
use crate::watcher::InvoiceBroadcast;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use futures_util::Stream;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::convert::Infallible;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::sync::{Mutex, Notify, broadcast};
use tokio_stream::StreamExt;
use tower_http::cors::{Any, CorsLayer};
use tower_http::services::{ServeDir, ServeFile};
use tracing::{info, warn};
use uuid::Uuid;

fn checkout_select_lock(session_id: &str) -> &'static Mutex<()> {
    static STRIPES: OnceLock<[Mutex<()>; 64]> = OnceLock::new();
    let stripes = STRIPES.get_or_init(|| std::array::from_fn(|_| Mutex::new(())));
    let mut h = std::collections::hash_map::DefaultHasher::new();
    session_id.hash(&mut h);
    &stripes[(h.finish() as usize) % stripes.len()]
}

fn invoice_idempotency_lock(network: Network, key: &str) -> &'static Mutex<()> {
    static STRIPES: OnceLock<[Mutex<()>; 64]> = OnceLock::new();
    let stripes = STRIPES.get_or_init(|| std::array::from_fn(|_| Mutex::new(())));
    let mut h = std::collections::hash_map::DefaultHasher::new();
    network.as_str().hash(&mut h);
    key.hash(&mut h);
    &stripes[(h.finish() as usize) % stripes.len()]
}

fn reject_reserved_idempotency_key(key: &Option<String>) -> Result<(), ApiError> {
    if let Some(k) = key {
        let lc = k.trim().to_ascii_lowercase();
        if lc.starts_with("sess:") || lc.starts_with("epay:") || lc.starts_with("epay-sess:") {
            return Err(ApiError::bad_request(
                "Idempotency-Key prefixes 'sess:', 'epay:', and 'epay-sess:' are reserved for internal flows",
            ));
        }
    }
    Ok(())
}

/// Releases newly claimed Solana pool addresses or treasury amount locks if `create_invoice_core`
/// is dropped/cancelled (e.g., request timeout or client disconnect) before DB commit.
struct AllocationCleanupGuard {
    storage: Storage,
    invoice_id: String,
    address_mode: AddressMode,
    sol_mode: Option<SolMode>,
    committed: bool,
}

impl Drop for AllocationCleanupGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let storage = self.storage.clone();
        let invoice_id = self.invoice_id.clone();
        let release_treasury = self.address_mode == AddressMode::TreasuryAmount;
        let release_sol = self.sol_mode == Some(SolMode::Derived);
        if !release_treasury && !release_sol {
            return;
        }
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if release_treasury {
                    let _ = storage.release_treasury_amount_lock(&invoice_id).await;
                }
                if release_sol {
                    let _ = storage.release_sol_pool_address(&invoice_id).await;
                }
            });
        }
    }
}

fn reject_reserved_metadata(meta: &Option<serde_json::Value>) -> Result<(), ApiError> {
    if let Some(serde_json::Value::Object(map)) = meta
        && map.keys().any(|k| k.starts_with('_'))
    {
        return Err(ApiError::bad_request(
            "metadata keys beginning with '_' are reserved for internal gateway use",
        ));
    }
    Ok(())
}

#[derive(Clone)]
pub struct AppState {
    pub cfg: AppConfig,
    pub storage: Storage,
    pub chains: ChainRegistry,
    pub pricing: PricingService,
    pub alerts: AlertService,
    pub rate_limiter: RateLimiter,
    pub auth_fail_limiter: RateLimiter,
    pub sse_tracker: SseTracker,
    pub health_cache: Arc<Mutex<Option<(Instant, HealthResponse)>>>,
    pub tx_events: broadcast::Sender<InvoiceBroadcast>,
    pub watcher_wakeup: Arc<Notify>,
    pub webhook_wakeup: Arc<Notify>,
}

const HEALTH_CACHE_TTL: Duration = Duration::from_secs(10);

pub fn build_router(state: AppState) -> Router {
    let sol_pool_route = Router::new()
        .route("/v1/admin/sol-pool", post(admin_import_sol_pool))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            pre_auth_admin_middleware,
        ));

    let api = Router::new()
        .route("/v1/health", get(public_health_handler))
        .route("/v1/admin/health", get(admin_health_handler))
        .route("/v1/assets", get(assets_handler))
        .route("/v1/rates", get(rates_handler))
        .route("/v1/invoices", post(create_invoice_handler))
        .route(
            "/v1/invoices/by-external/{external_id}",
            get(get_invoice_by_external_handler),
        )
        .route("/v1/invoices/{id}", get(get_invoice_handler))
        .route("/v1/invoices/{id}/cancel", post(cancel_invoice_handler))
        .route("/v1/invoices/{id}/events", get(invoice_sse_handler))
        .route(
            "/v1/checkout/sessions",
            post(create_checkout_session_handler),
        )
        .route(
            "/v1/checkout/sessions/{id}",
            get(get_checkout_session_handler),
        )
        .route(
            "/v1/checkout/sessions/{id}/select",
            post(select_checkout_session_handler),
        )
        .route("/v1/admin/invoices", get(admin_list_invoices))
        .route("/v1/admin/exceptions", get(admin_list_exceptions))
        .route(
            "/v1/admin/exceptions/{id}/resolve",
            post(admin_resolve_exception),
        )
        .route("/v1/admin/export/sweep", get(admin_export_sweep))
        .route("/v1/admin/audit-logs", get(admin_list_audit_logs))
        .route(
            "/v1/admin/invoices/{id}/reconcile-tx",
            post(admin_reconcile_tx),
        )
        .route(
            "/v1/admin/invoices/{id}/force-resolve",
            post(admin_force_resolve),
        )
        .route("/v1/admin/webhooks", get(admin_list_webhooks))
        .route("/v1/admin/webhooks/{id}/replay", post(admin_replay_webhook))
        .route(
            "/v1/admin/invoices/{id}/simulate-payment",
            post(admin_simulate_payment),
        )
        .merge(crate::payout_api::payout_routes())
        .layer(DefaultBodyLimit::max(64 * 1024))
        .merge(sol_pool_route)
        .with_state(state.clone());

    let mut router = api;
    if state.cfg.epay.enabled {
        info!(pid = %state.cfg.epay.pid, "EPay compatibility routes enabled (/submit.php, /mapi.php, /api.php)");
        router = router.merge(crate::epay::epay_routes().with_state(state.clone()));
    }

    if let Some(cors) = build_cors_layer(&state.cfg.server.cors_allowed_origins) {
        router = router.layer(cors);
    }
    router = router.layer(axum::middleware::from_fn(request_timeout_middleware));

    if state.cfg.server.headless {
        info!(
            "headless mode enabled: static UI disabled and all invoice/session/SSE endpoints require merchant auth"
        );
    } else if let Some(dir) = &state.cfg.server.static_dir {
        let static_path = PathBuf::from(dir);
        let index_path = static_path.join("index.html");
        if index_path.exists() {
            info!(static_dir = %static_path.display(), "serving static frontend assets");
            if !state.cfg.server.expose_admin_ui() {
                // Stealth mode: serve checkout SPA ONLY for `/pay/{id}` and `/checkout/{id}`, plus `/assets/*`;
                // reject `/`, `/index.html`, `/admin`, `/Admin`, and any other SPA fallback path with 404.
                router = router
                    .route_service("/pay/{id}", ServeFile::new(index_path.clone()))
                    .route_service("/checkout/{id}", ServeFile::new(index_path.clone()))
                    .nest_service("/assets", ServeDir::new(static_path.join("assets")))
                    .fallback(not_found_handler);
            } else {
                let spa = ServeDir::new(static_path).fallback(ServeFile::new(index_path));
                router = router.fallback_service(spa);
            }
        }
    }

    router
}

fn build_cors_layer(origins: &[String]) -> Option<CorsLayer> {
    if origins.is_empty() {
        return None;
    }
    if origins.iter().any(|o| o.trim() == "*") {
        return Some(CorsLayer::permissive());
    }
    let parsed: Vec<HeaderValue> = origins
        .iter()
        .filter_map(|o| HeaderValue::from_str(o.trim()).ok())
        .collect();
    if parsed.is_empty() {
        return None;
    }
    Some(
        CorsLayer::new()
            .allow_origin(parsed)
            .allow_methods(Any)
            .allow_headers(Any),
    )
}

#[derive(Debug)]
pub(crate) struct ApiError {
    pub(crate) status: StatusCode,
    pub(crate) message: String,
    pub(crate) retry_after: Option<u64>,
}

impl ApiError {
    pub(crate) fn bad_request(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            message: msg.into(),
            retry_after: None,
        }
    }

    pub(crate) fn unauthorized(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::UNAUTHORIZED,
            message: msg.into(),
            retry_after: None,
        }
    }

    pub(crate) fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::NOT_FOUND,
            message: msg.into(),
            retry_after: None,
        }
    }

    pub(crate) fn conflict(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::CONFLICT,
            message: msg.into(),
            retry_after: None,
        }
    }

    pub(crate) fn too_many_requests(msg: impl Into<String>, retry_after: Option<u64>) -> Self {
        Self {
            status: StatusCode::TOO_MANY_REQUESTS,
            message: msg.into(),
            retry_after,
        }
    }

    pub(crate) fn service_unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::SERVICE_UNAVAILABLE,
            message: msg.into(),
            retry_after: None,
        }
    }

    pub(crate) fn internal(msg: impl Into<String>) -> Self {
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            message: msg.into(),
            retry_after: None,
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.message });
        let mut resp = (self.status, Json(body)).into_response();
        if let Some(secs) = self.retry_after
            && let Ok(v) = HeaderValue::from_str(&secs.to_string())
        {
            resp.headers_mut().insert(header::RETRY_AFTER, v);
        }
        resp
    }
}

/// Enforces a 30-second per-request deadline on all non-SSE endpoints to mitigate slow-body / stalled-handler DoS.
async fn request_timeout_middleware(
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    if req.uri().path().ends_with("/events") {
        return next.run(req).await;
    }
    match tokio::time::timeout(Duration::from_secs(30), next.run(req)).await {
        Ok(resp) => resp,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            Json(serde_json::json!({ "error": "request timed out" })),
        )
            .into_response(),
    }
}

/// Pre-authentication middleware for large-body admin endpoints (e.g. 2 MiB SOL pool upload)
/// so unauthenticated callers are rejected and rate-limited BEFORE Axum buffers/parses the JSON body.
async fn pre_auth_admin_middleware(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Result<Response, ApiError> {
    check_admin_auth(peer, req.headers(), &state)?;
    Ok(next.run(req).await)
}

/// Parses an individual proxy header token as an IP, bracketed IPv6 (`[2001:db8::1]`), or `SocketAddr` (`203.0.113.1:54321`, `[::1]:8080`).
fn parse_proxy_ip_token(raw: &[u8]) -> Option<IpAddr> {
    let s = std::str::from_utf8(raw).ok()?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(crate::security::canonical_ip(ip));
    }
    if let Some(inner) = s.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
        && let Ok(ip) = inner.parse::<IpAddr>()
    {
        return Some(crate::security::canonical_ip(ip));
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(crate::security::canonical_ip(sa.ip()));
    }
    None
}

/// Resolves the caller's canonical bucket key for per-IP auth brute-force isolation, rate limiting, and SSE limits.
/// - Only trusts `X-Forwarded-For` / `X-Real-IP` when the TCP peer matches an explicit IP or CIDR in `server.trusted_proxies`.
/// - Parses `X-Forwarded-For` from raw bytes (splitting on `b','`) so RFC 7230 `obs-text` (`>= 0x80`) in a
///   client-controlled prefix can NEVER cause `to_str().ok()` to drop the trusted proxy's appended real IP.
/// - Walks right-to-left and STOPS immediately (failing closed) if an unparseable hop is encountered,
///   and NEVER falls back to `X-Real-IP` when any `X-Forwarded-For` header is present.
/// - Normalizes IPv6 clients to `/64` prefix via `rate_limit_ip_key`.
pub(crate) fn resolve_client_ip(
    peer: SocketAddr,
    headers: &HeaderMap,
    trusted_proxies: &[String],
) -> String {
    let peer_ip = crate::security::canonical_ip(peer.ip());
    let matches_trusted = |ip: IpAddr| {
        trusted_proxies
            .iter()
            .any(|p| crate::security::ip_matches_trusted_proxy(ip, p))
    };
    if matches_trusted(peer_ip) {
        let mut xff_headers = headers.get_all("x-forwarded-for").iter().peekable();
        if xff_headers.peek().is_some() {
            // Collect raw comma-separated byte tokens across all XFF headers in order, then walk right-to-left
            let mut tokens: Vec<&[u8]> = Vec::new();
            for hv in xff_headers {
                for part in hv.as_bytes().split(|&b| b == b',') {
                    tokens.push(part);
                }
            }
            let mut last_valid: Option<IpAddr> = None;
            for tok in tokens.into_iter().rev() {
                let Some(ip) = parse_proxy_ip_token(tok) else {
                    // Unparseable hop encountered walking right-to-left: stop immediately instead of
                    // skipping over a malformed proxy entry into attacker-supplied leftmost entries!
                    break;
                };
                last_valid = Some(ip);
                if !matches_trusted(ip) {
                    return crate::security::rate_limit_ip_key(ip);
                }
            }
            if let Some(ip) = last_valid {
                return crate::security::rate_limit_ip_key(ip);
            }
            // Any XFF header was present but yielded no valid rightmost IP: fail closed to peer_ip
            // (do NOT fall back to spoofable X-Real-IP).
            return crate::security::rate_limit_ip_key(peer_ip);
        }
        // Read the LAST X-Real-IP header (proxy-appended) rather than the first client-supplied one
        if let Some(real_ip) = headers
            .get_all("x-real-ip")
            .iter()
            .next_back()
            .and_then(|v| parse_proxy_ip_token(v.as_bytes()))
        {
            return crate::security::rate_limit_ip_key(real_ip);
        }
    }
    crate::security::rate_limit_ip_key(peer_ip)
}

pub(crate) fn check_merchant_auth(
    peer: SocketAddr,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<String, ApiError> {
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let fail_bucket = format!("auth_fail:{client_ip}");
    if let Some(retry_after) = state.auth_fail_limiter.is_limited(&fail_bucket) {
        return Err(ApiError::too_many_requests(
            "too many failed authentication attempts from this IP; retry later",
            Some(retry_after),
        ));
    }
    let provided = extract_key(headers, "x-api-key")
        .or_else(|| extract_key(headers, "x-admin-key"))
        .or_else(|| extract_bearer(headers));
    let Some(k) = provided else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return Err(ApiError::unauthorized("missing or invalid API key"));
    };
    let mut allowed = state.cfg.server.all_api_keys();
    allowed.extend(state.cfg.server.all_admin_keys());
    if constant_time_matches_any(&k, &allowed) {
        Ok(k)
    } else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        Err(ApiError::unauthorized("missing or invalid API key"))
    }
}

pub(crate) fn check_admin_auth(
    peer: SocketAddr,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(), ApiError> {
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let fail_bucket = format!("auth_fail:{client_ip}");
    if let Some(retry_after) = state.auth_fail_limiter.is_limited(&fail_bucket) {
        return Err(ApiError::too_many_requests(
            "too many failed authentication attempts from this IP; retry later",
            Some(retry_after),
        ));
    }
    let provided = extract_key(headers, "x-admin-key").or_else(|| extract_bearer(headers));
    let Some(k) = provided else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return Err(ApiError::unauthorized("missing or invalid admin key"));
    };
    let allowed = state.cfg.server.all_admin_keys();
    if constant_time_matches_any(&k, &allowed) {
        Ok(())
    } else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        Err(ApiError::unauthorized("missing or invalid admin key"))
    }
}

/// Strictly isolated authentication for `rivo signer` workers (`X-Signer-Key` only; never accepts api_key or admin_key).
pub(crate) fn check_signer_auth(
    peer: SocketAddr,
    headers: &HeaderMap,
    state: &AppState,
) -> Result<(), ApiError> {
    if !state.cfg.payouts.enabled {
        return Err(ApiError::service_unavailable("service unavailable"));
    }
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let fail_bucket = format!("auth_fail:{client_ip}");
    if let Some(retry_after) = state.auth_fail_limiter.is_limited(&fail_bucket) {
        return Err(ApiError::too_many_requests(
            "too many failed authentication attempts from this IP; retry later",
            Some(retry_after),
        ));
    }
    let provided = extract_key(headers, "x-signer-key");
    let Some(k) = provided else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return Err(ApiError::unauthorized("missing or invalid signer key"));
    };
    let allowed = state.cfg.payouts.all_signer_keys();
    if !allowed.is_empty() && constant_time_matches_any(&k, &allowed) {
        Ok(())
    } else {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        Err(ApiError::unauthorized("missing or invalid signer key"))
    }
}

pub(crate) fn extract_key(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn extract_bearer(headers: &HeaderMap) -> Option<String> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            s.strip_prefix("Bearer ")
                .or_else(|| s.strip_prefix("bearer "))
        })
        .map(str::trim)
        .map(ToOwned::to_owned)
}

pub(crate) fn rate_limit_bucket(api_key: &str) -> String {
    // Key authenticated endpoints by the verified API key so spoofed X-Forwarded-For headers cannot bypass rate limits
    format!("key:{api_key}")
}

#[derive(Clone, Serialize)]
pub struct HealthResponse {
    status: &'static str,
    network: Network,
    chains: Vec<ChainHealth>,
    sol_pool: SolPoolStats,
    timestamp: i64,
}

async fn not_found_handler() -> StatusCode {
    StatusCode::NOT_FOUND
}

async fn public_health_handler() -> Json<serde_json::Value> {
    Json(serde_json::json!({ "status": "ok" }))
}

async fn admin_health_handler(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<HealthResponse>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    // Single-flight + 10s TTL cache prevents repeated /v1/admin/health calls from exhausting upstream RPC quotas
    let mut cache = state.health_cache.lock().await;
    if let Some((fetched_at, ref cached)) = *cache
        && fetched_at.elapsed() < HEALTH_CACHE_TTL
    {
        return Ok(Json(cached.clone()));
    }

    let adapters = state.chains.all();
    let mut handles = Vec::with_capacity(adapters.len());
    for adapter in adapters {
        handles.push(tokio::spawn(async move { adapter.health_check().await }));
    }
    let mut chains = Vec::with_capacity(handles.len());
    for h in handles {
        if let Ok(item) = h.await {
            chains.push(item);
        }
    }
    chains.sort_by_key(|c| c.chain.as_str());

    let sol_pool = state
        .storage
        .sol_pool_stats(state.cfg.server.network)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let resp = HealthResponse {
        status: "ok",
        network: state.cfg.server.network,
        chains,
        sol_pool,
        timestamp: Utc::now().timestamp(),
    };
    *cache = Some((Instant::now(), resp.clone()));
    Ok(Json(resp))
}

#[derive(Serialize)]
struct AssetsResponse {
    network: Network,
    fiat_currencies: Vec<String>,
    sol_default_mode: SolMode,
    branding: BrandingConfig,
    assets: Vec<AssetSpec>,
}

async fn assets_handler(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Json<AssetsResponse>, ApiError> {
    if !state.cfg.server.expose_public_catalog() {
        check_merchant_auth(peer, &headers, &state)?;
    }
    Ok(Json(AssetsResponse {
        network: state.cfg.server.network,
        fiat_currencies: state.cfg.pricing.quote_fiat_currencies.clone(),
        sol_default_mode: state.cfg.chains.sol.default_mode,
        branding: state.cfg.branding.clone(),
        assets: state.cfg.enabled_assets(),
    }))
}

#[derive(Deserialize)]
struct RatesQuery {
    fiat: Option<String>,
}

#[derive(Serialize)]
struct RatesResponse {
    fiat: String,
    quotes: Vec<PriceQuote>,
}

async fn rates_handler(
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    State(state): State<AppState>,
    Query(q): Query<RatesQuery>,
) -> Result<Json<RatesResponse>, ApiError> {
    if !state.cfg.server.expose_public_catalog() {
        check_merchant_auth(peer, &headers, &state)?;
    }
    let fiat = q
        .fiat
        .unwrap_or_else(|| "USD".into())
        .trim()
        .to_ascii_uppercase();
    // Enforce configured fiat allowlist so anonymous callers cannot abuse CoinGecko quota or bloat pricing cache
    if !state
        .cfg
        .pricing
        .quote_fiat_currencies
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&fiat))
    {
        return Err(ApiError::bad_request(format!(
            "unsupported fiat currency: {fiat}"
        )));
    }

    let mut symbols: Vec<String> = state
        .cfg
        .enabled_assets()
        .into_iter()
        .map(|a| a.symbol)
        .collect();
    symbols.sort();
    symbols.dedup();

    let _ = tokio::time::timeout(
        Duration::from_secs(3),
        state.pricing.prefetch_rates(&symbols, &fiat),
    )
    .await;

    let futs = symbols.into_iter().map(|sym| {
        let pricing = state.pricing.clone();
        let fiat_c = fiat.clone();
        async move {
            tokio::time::timeout(Duration::from_secs(4), pricing.get_rate(&sym, &fiat_c))
                .await
                .ok()
                .and_then(Result::ok)
        }
    });
    let mut quotes: Vec<PriceQuote> = futures_util::future::join_all(futs)
        .await
        .into_iter()
        .flatten()
        .collect();
    if quotes.is_empty() {
        quotes = state.pricing.snapshot_for_fiat(&fiat).await;
    }
    Ok(Json(RatesResponse { fiat, quotes }))
}

pub(crate) struct CreateInvoiceInput {
    pub chain: Chain,
    pub asset: String,
    pub fiat_currency: Option<String>,
    pub fiat_amount: Option<String>,
    pub crypto_amount: Option<String>,
    pub sol_mode: Option<SolMode>,
    pub address_mode: Option<AddressMode>,
    pub external_id: Option<String>,
    pub webhook_url: Option<String>,
    pub return_url: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub ttl_secs: Option<i64>,
    pub idempotency_key: Option<String>,
    pub checkout_session_id: Option<String>,
}

#[derive(Deserialize)]
struct CreateInvoiceRequest {
    chain: Chain,
    asset: String,
    fiat_currency: Option<String>,
    fiat_amount: Option<String>,
    crypto_amount: Option<String>,
    sol_mode: Option<SolMode>,
    address_mode: Option<AddressMode>,
    external_id: Option<String>,
    webhook_url: Option<String>,
    return_url: Option<String>,
    metadata: Option<serde_json::Value>,
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
struct InvoiceView {
    id: String,
    external_id: Option<String>,
    network: Network,
    chain: Chain,
    chain_network: &'static str,
    evm_chain_id: Option<u64>,
    asset: String,
    contract: Option<String>,
    decimals: u8,
    fiat_currency: Option<String>,
    fiat_amount: Option<String>,
    locked_rate: Option<String>,
    expected_amount: String,
    received_amount: String,
    confirmed_amount: String,
    remaining_amount: String,
    overpaid_amount: String,
    is_overpaid: bool,
    expected_atomic: String,
    received_atomic: String,
    confirmed_atomic: String,
    deposit_address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    watch_address: Option<String>,
    payment_ref: Option<String>,
    payment_uri: String,
    sol_mode: Option<SolMode>,
    address_mode: AddressMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    derivation_index: Option<i64>,
    required_confirmations: u64,
    current_confirmations: u64,
    status: InvoiceStatus,
    return_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    metadata: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_at: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolved_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    refund_tx_hash: Option<String>,
    branding: BrandingConfig,
    expires_at: i64,
    watch_until: i64,
    created_at: i64,
    updated_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkout_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payments: Option<Vec<PaymentView>>,
}

#[derive(Serialize)]
struct PaymentView {
    tx_hash: String,
    output_index: i64,
    amount: String,
    amount_atomic: String,
    block_height: Option<i64>,
    confirmations: u64,
    status: String,
    observed_at: i64,
}

fn to_invoice_view(
    inv: &Invoice,
    payments: Option<Vec<PaymentRecord>>,
    cfg: &AppConfig,
) -> InvoiceView {
    let payments_view = payments.map(|list| {
        list.into_iter()
            .map(|p| PaymentView {
                tx_hash: p.tx_hash,
                output_index: p.output_index,
                amount: p.amount_atomic.format_decimal(inv.decimals),
                amount_atomic: p.amount_atomic.to_string(),
                block_height: p.block_height,
                confirmations: p.confirmations,
                status: p.status.as_str().to_string(),
                observed_at: p.observed_at,
            })
            .collect()
    });

    let remaining_atomic =
        AtomicAmount(inv.expected_atomic.0.saturating_sub(inv.received_atomic.0));
    let overpaid_atomic =
        AtomicAmount(inv.confirmed_atomic.0.saturating_sub(inv.expected_atomic.0));

    InvoiceView {
        id: inv.id.clone(),
        external_id: inv.external_id.clone(),
        network: inv.network,
        chain: inv.chain,
        chain_network: inv.network.chain_network_label(inv.chain),
        evm_chain_id: inv.chain.evm_chain_id(inv.network),
        asset: inv.asset.clone(),
        contract: inv.contract.clone(),
        decimals: inv.decimals,
        fiat_currency: inv.fiat_currency.clone(),
        fiat_amount: inv.fiat_amount.clone(),
        locked_rate: inv.locked_rate.clone(),
        expected_amount: inv.expected_atomic.format_decimal(inv.decimals),
        received_amount: inv.received_atomic.format_decimal(inv.decimals),
        confirmed_amount: inv.confirmed_atomic.format_decimal(inv.decimals),
        remaining_amount: remaining_atomic.format_decimal(inv.decimals),
        overpaid_amount: overpaid_atomic.format_decimal(inv.decimals),
        is_overpaid: overpaid_atomic.0 > 0,
        expected_atomic: inv.expected_atomic.to_string(),
        received_atomic: inv.received_atomic.to_string(),
        confirmed_atomic: inv.confirmed_atomic.to_string(),
        deposit_address: inv.deposit_address.clone(),
        watch_address: Some(inv.watch_address.clone()),
        payment_ref: inv.payment_ref.clone(),
        payment_uri: inv.payment_uri.clone(),
        sol_mode: inv.sol_mode,
        address_mode: inv.address_mode,
        derivation_index: inv.derivation_index,
        required_confirmations: inv.required_confirmations,
        current_confirmations: inv.current_confirmations,
        status: inv.status,
        return_url: crate::epay::maybe_sign_epay_return_url(inv, &cfg.epay),
        metadata: inv.metadata.clone(),
        resolved_at: inv.resolved_at,
        resolved_note: inv.resolved_note.clone(),
        refund_tx_hash: inv.refund_tx_hash.clone(),
        branding: cfg.branding.clone(),
        expires_at: inv.expires_at,
        watch_until: inv.watch_until,
        created_at: inv.created_at,
        updated_at: inv.updated_at,
        checkout_url: if cfg.server.headless {
            None
        } else {
            Some(format!("/pay/{}", inv.id))
        },
        payments: payments_view,
    }
}

/// Redacted view for unauthenticated public checkout & SSE endpoints:
/// strips internal operator notes, merchant metadata, watch_address, and derivation_index (prevents sales-volume inference).
fn to_public_invoice_view(
    inv: &Invoice,
    payments: Option<Vec<PaymentRecord>>,
    cfg: &AppConfig,
) -> InvoiceView {
    let mut view = to_invoice_view(inv, payments, cfg);
    view.watch_address = None;
    view.derivation_index = None;
    view.metadata = None;
    view.resolved_at = None;
    view.resolved_note = None;
    view.refund_tx_hash = None;
    view
}

async fn create_invoice_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateInvoiceRequest>,
) -> Result<(StatusCode, Json<InvoiceView>), ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let bucket = rate_limit_bucket(&key);
    if let Err(retry_after) = state.rate_limiter.check(&bucket) {
        return Err(ApiError::too_many_requests(
            "rate limit exceeded for invoice creation",
            Some(retry_after),
        ));
    }

    reject_reserved_metadata(&req.metadata)?;
    let idem_key = extract_key(&headers, "idempotency-key");
    reject_reserved_idempotency_key(&idem_key)?;
    let input = CreateInvoiceInput {
        chain: req.chain,
        asset: req.asset,
        fiat_currency: req.fiat_currency,
        fiat_amount: req.fiat_amount,
        crypto_amount: req.crypto_amount,
        sol_mode: req.sol_mode,
        address_mode: req.address_mode,
        external_id: req.external_id,
        webhook_url: req.webhook_url,
        return_url: req.return_url,
        metadata: req.metadata,
        ttl_secs: req.ttl_secs,
        idempotency_key: idem_key,
        checkout_session_id: None,
    };

    let (inv, created) = create_invoice_core(&state, input).await?;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    let payments = if created { Some(vec![]) } else { None };
    Ok((status, Json(to_invoice_view(&inv, payments, &state.cfg))))
}

fn validate_fiat_bounds(fiat_dec: Decimal, cfg: &AppConfig) -> Result<(), ApiError> {
    if fiat_dec <= Decimal::ZERO {
        return Err(ApiError::bad_request("fiat_amount must be > 0"));
    }
    if let Some(min_d) = cfg.server.parsed_min_fiat()
        && fiat_dec < min_d
    {
        return Err(ApiError::bad_request(format!(
            "fiat_amount {fiat_dec} is below minimum allowed {min_d}"
        )));
    }
    if let Some(max_d) = cfg.server.parsed_max_fiat()
        && fiat_dec > max_d
    {
        return Err(ApiError::bad_request(format!(
            "fiat_amount {fiat_dec} exceeds maximum allowed {max_d}"
        )));
    }
    Ok(())
}

fn verify_invoice_idempotency_match(
    existing: &Invoice,
    req: &CreateInvoiceInput,
    cfg: &AppConfig,
) -> Result<(), ApiError> {
    let req_asset = req.asset.trim();
    if existing.chain != req.chain || !existing.asset.eq_ignore_ascii_case(req_asset) {
        return Err(ApiError::conflict(
            "Idempotency-Key was already used with different chain or asset",
        ));
    }
    match (req.fiat_amount.as_deref(), req.crypto_amount.as_deref()) {
        (Some(fiat_str), None) => {
            let req_fiat_ccy = req
                .fiat_currency
                .as_deref()
                .unwrap_or("USD")
                .trim()
                .to_ascii_uppercase();
            let req_fiat_norm = Decimal::from_str(fiat_str.trim())
                .ok()
                .map(|d| d.normalize().to_string());
            if existing.fiat_currency.as_deref() != Some(req_fiat_ccy.as_str())
                || existing.fiat_amount != req_fiat_norm
            {
                return Err(ApiError::conflict(
                    "Idempotency-Key was already used with different fiat_currency or fiat_amount",
                ));
            }
        }
        (None, Some(crypto_str)) => {
            let Ok(req_atomic) = AtomicAmount::parse_decimal_ceil(crypto_str, existing.decimals)
            else {
                return Err(ApiError::bad_request(format!(
                    "invalid crypto_amount: {crypto_str}"
                )));
            };
            if existing.fiat_amount.is_some() {
                return Err(ApiError::conflict(
                    "Idempotency-Key was already used with a fiat-denominated invoice",
                ));
            }
            let amount_ok = if existing.address_mode == AddressMode::TreasuryAmount {
                // TreasuryAmount allocates a unique non-zero suffix `base + slot * step` (slot in 1..=500)
                let step = cfg
                    .amount_suffix_step_for(existing.chain, existing.decimals)
                    .max(1);
                let delta = existing.expected_atomic.0.checked_sub(req_atomic.0);
                delta.is_some_and(|d| d % step == 0 && (1..=500).contains(&(d / step)))
            } else {
                req_atomic == existing.expected_atomic
            };
            if !amount_ok {
                return Err(ApiError::conflict(
                    "Idempotency-Key was already used with different crypto_amount",
                ));
            }
        }
        _ => {
            return Err(ApiError::bad_request(
                "provide either fiat_amount (with optional fiat_currency) or crypto_amount, not both",
            ));
        }
    }
    if req.address_mode.is_some_and(|m| m != existing.address_mode)
        || req.sol_mode.is_some_and(|m| Some(m) != existing.sol_mode)
        || existing.external_id != req.external_id
        || existing.webhook_url != req.webhook_url
        || existing.return_url != req.return_url
        || existing.metadata != req.metadata
    {
        return Err(ApiError::conflict(
            "Idempotency-Key was already used with different invoice parameters",
        ));
    }
    Ok(())
}

fn verify_checkout_session_idempotency_match(
    existing: &CheckoutSession,
    req: &CreateCheckoutSessionInput,
) -> Result<(), ApiError> {
    let req_ccy = req.fiat_currency.trim().to_ascii_uppercase();
    let req_amt_norm = Decimal::from_str(req.fiat_amount.trim())
        .ok()
        .map(|d| d.normalize().to_string());
    let req_allowed_assets = req.allowed_assets.as_ref().map(|list| {
        list.iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    });
    if existing.fiat_currency != req_ccy
        || Some(existing.fiat_amount.clone()) != req_amt_norm
        || existing.allowed_chains != req.allowed_chains
        || existing.allowed_assets != req_allowed_assets
        || existing.external_id != req.external_id
        || existing.webhook_url != req.webhook_url
        || existing.return_url != req.return_url
        || existing.metadata != req.metadata
    {
        return Err(ApiError::conflict(
            "Idempotency-Key was already used with different checkout session parameters",
        ));
    }
    Ok(())
}

async fn validate_fiat_bounds_usd(
    fiat_ccy: &str,
    fiat_dec: Decimal,
    state: &AppState,
) -> Result<Decimal, ApiError> {
    if fiat_dec <= Decimal::ZERO {
        return Err(ApiError::bad_request("fiat_amount must be > 0"));
    }
    let usd_equiv = if fiat_ccy.eq_ignore_ascii_case("USD") {
        fiat_dec
    } else {
        match state.pricing.fiat_to_usd(fiat_ccy, fiat_dec).await {
            Ok(u) => u,
            Err(e) => {
                let has_usd_bounds = state.cfg.server.min_fiat_amount.is_some()
                    || state.cfg.server.max_fiat_amount.is_some()
                    || state
                        .cfg
                        .chains
                        .evm_configs()
                        .into_iter()
                        .any(|(_, c)| c.enabled && c.treasury_max_fiat.is_some())
                    || (state.cfg.chains.tron.enabled
                        && state.cfg.chains.tron.treasury_max_fiat.is_some())
                    || (state.cfg.chains.sol.enabled
                        && state.cfg.chains.sol.treasury_max_fiat.is_some());
                if has_usd_bounds {
                    warn!(
                        fiat = fiat_ccy,
                        error = %e,
                        "fiat_to_usd normalization unavailable while USD bounds/thresholds are configured; failing closed"
                    );
                    return Err(ApiError::service_unavailable(format!(
                        "FX normalization unavailable for {fiat_ccy}; cannot verify USD amount bounds"
                    )));
                }
                warn!(fiat = fiat_ccy, error = %e, "fiat_to_usd normalization unavailable (no USD bounds configured)");
                fiat_dec
            }
        }
    };
    validate_fiat_bounds(usd_equiv, &state.cfg)?;
    Ok(usd_equiv)
}

pub(crate) async fn create_invoice_core(
    state: &AppState,
    req: CreateInvoiceInput,
) -> Result<(Invoice, bool), ApiError> {
    if let Some(ref key) = req.idempotency_key
        && let Some(existing) = state
            .storage
            .find_invoice_by_idempotency(state.cfg.server.network, key)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
    {
        verify_invoice_idempotency_match(&existing, &req, &state.cfg)?;
        return Ok((existing, false));
    }

    if state.cfg.server.max_pending_invoices > 0 {
        let active_count = state
            .storage
            .count_active_invoices(state.cfg.server.network)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if active_count >= state.cfg.server.max_pending_invoices {
            return Err(ApiError::too_many_requests(
                format!(
                    "active pending invoice cap reached ({}/{})",
                    active_count, state.cfg.server.max_pending_invoices
                ),
                Some(30),
            ));
        }
    }

    if state.cfg.server.max_watchable_invoices > 0 {
        let watchable_count = state
            .storage
            .count_watchable_invoices(state.cfg.server.network, Utc::now().timestamp())
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        if watchable_count >= state.cfg.server.max_watchable_invoices {
            return Err(ApiError::too_many_requests(
                format!(
                    "watchable invoice cap reached ({}/{})",
                    watchable_count, state.cfg.server.max_watchable_invoices
                ),
                Some(60),
            ));
        }
    }

    let asset = state
        .cfg
        .resolve_asset(req.chain, &req.asset)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let adapter = state
        .chains
        .get(req.chain)
        .ok_or_else(|| ApiError::bad_request(format!("chain {} is not enabled", req.chain)))?;

    // Fiat conversion OR direct crypto amount (mutually exclusive)
    let (expected_atomic, fiat_currency, fiat_amount, locked_rate, usd_equiv_fiat) = match (
        req.fiat_amount.as_deref(),
        req.crypto_amount.as_deref(),
    ) {
        (Some(fiat_str), None) => {
            let fiat_ccy = req
                .fiat_currency
                .as_deref()
                .unwrap_or("USD")
                .trim()
                .to_ascii_uppercase();
            if !state
                .cfg
                .pricing
                .quote_fiat_currencies
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&fiat_ccy))
            {
                return Err(ApiError::bad_request(format!(
                    "unsupported fiat_currency: {fiat_ccy}"
                )));
            }
            let fiat_dec = Decimal::from_str(fiat_str.trim())
                .map_err(|_| ApiError::bad_request(format!("invalid fiat_amount: {fiat_str}")))?;
            let usd_equiv = validate_fiat_bounds_usd(&fiat_ccy, fiat_dec, state).await?;

            let quote = state
                .pricing
                .get_rate(&asset.symbol, &fiat_ccy)
                .await
                .map_err(|e| ApiError::service_unavailable(e.to_string()))?;
            let atomic = AtomicAmount::from_fiat_ceil(fiat_dec, quote.rate, asset.decimals)
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
            (
                atomic,
                Some(fiat_ccy),
                Some(fiat_dec.normalize().to_string()),
                Some(quote.rate.normalize().to_string()),
                Some(usd_equiv),
            )
        }
        (None, Some(crypto_str)) => {
            let atomic = AtomicAmount::parse_decimal_ceil(crypto_str, asset.decimals)
                .map_err(|e| ApiError::bad_request(e.to_string()))?;
            (atomic, None, None, None, None)
        }
        _ => {
            return Err(ApiError::bad_request(
                "provide either fiat_amount (with optional fiat_currency) or crypto_amount, not both",
            ));
        }
    };

    if let Some(ref url) = req.webhook_url {
        let policy = state.cfg.server.webhook_ssrf_policy();
        validate_webhook_url(url, &policy)
            .await
            .map_err(|e| ApiError::bad_request(format!("invalid webhook_url: {e}")))?;
    }

    if let Some(ref url) = req.return_url {
        parse_http_url(url)
            .map_err(|e| ApiError::bad_request(format!("invalid return_url: {e}")))?;
    }

    if let Some(ref meta) = req.metadata {
        let serialized = serde_json::to_string(meta)
            .map_err(|e| ApiError::bad_request(format!("invalid metadata JSON: {e}")))?;
        if serialized.len() > 4096 {
            return Err(ApiError::bad_request(
                "metadata serialized size must be <= 4096 bytes",
            ));
        }
    }

    let address_mode = state
        .cfg
        .resolve_address_mode(&asset, req.address_mode, usd_equiv_fiat)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    let now = Utc::now().timestamp();
    let ttl = req
        .ttl_secs
        .unwrap_or(state.cfg.server.invoice_ttl_secs)
        .clamp(60, 86_400);
    let expires_at = now + ttl;
    // For single-address `TreasuryAmount` mode, cap grace window to <= 30 min and align `treasury_amount_locks.expires_at == watch_until`
    // so two watchable invoices sharing one cold treasury address can NEVER hold the same exact amount simultaneously.
    let grace_secs = match address_mode {
        AddressMode::TreasuryAmount => (state.cfg.watcher.grace_window_hours * 3600).min(1_800),
        AddressMode::Derived => state.cfg.watcher.grace_window_hours * 3600,
    };
    let watch_until = expires_at + grace_secs;

    // Serialize concurrent duplicate Idempotency-Key allocations BEFORE bumping HD derivation counters
    // or claiming Solana pool addresses so duplicate retries burn 0 derivation indices.
    let _idem_guard = match req.idempotency_key.as_deref() {
        Some(key) => Some(invoice_idempotency_lock(state.cfg.server.network, key).lock().await),
        None => None,
    };
    if let Some(ref key) = req.idempotency_key
        && let Some(existing) = state
            .storage
            .find_invoice_by_idempotency(state.cfg.server.network, key)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
    {
        verify_invoice_idempotency_match(&existing, &req, &state.cfg)?;
        if let Some(ref sess_id) = req.checkout_session_id {
            let _ = state
                .storage
                .bind_invoice_to_checkout_session(sess_id, &existing.id, now)
                .await;
        }
        return Ok((existing, false));
    }

    let invoice_id = Uuid::new_v4().simple().to_string();
    // Arm cleanup guard BEFORE `allocate_target` so cancellation at ANY point before DB commit
    // releases uncommitted locks/pool rows (while SQL `NOT EXISTS (SELECT 1 FROM invoices ...)`
    // guarantees post-commit cancellation can NEVER release a live invoice's lock/address).
    let mut alloc_guard = AllocationCleanupGuard {
        storage: state.storage.clone(),
        invoice_id: invoice_id.clone(),
        address_mode,
        sol_mode: if asset.chain == Chain::Sol {
            Some(req.sol_mode.unwrap_or(state.cfg.chains.sol.default_mode))
        } else {
            None
        },
        committed: false,
    };
    let target = adapter
        .allocate_target(
            TargetAllocationRequest {
                invoice_id: &invoice_id,
                asset: &asset,
                expected: expected_atomic,
                address_mode,
                sol_mode: req.sol_mode,
                watch_until,
            },
            &state.storage,
        )
        .await
        .map_err(|e| {
            if e.is_transient() {
                ApiError::service_unavailable(e.to_string())
            } else {
                ApiError::bad_request(e.to_string())
            }
        })?;
    alloc_guard.address_mode = target.address_mode;
    alloc_guard.sol_mode = target.sol_mode;

    let final_expected_atomic = target.adjusted_expected_atomic.unwrap_or(expected_atomic);

    // Proactive low-watermark alert when allocating Solana derived-mode addresses
    if target.sol_mode == Some(SolMode::Derived)
        && let Ok(stats) = state.storage.sol_pool_stats(state.cfg.server.network).await
        && stats.available <= state.cfg.chains.sol.pool_low_watermark
    {
        state
            .alerts
            .notify_sol_pool_low(stats.available, state.cfg.chains.sol.pool_low_watermark);
    }

    let inv = Invoice {
        id: invoice_id,
        idempotency_key: req.idempotency_key,
        external_id: req.external_id,
        network: state.cfg.server.network,
        chain: asset.chain,
        asset: asset.symbol,
        contract: asset.contract,
        decimals: asset.decimals,
        fiat_currency,
        fiat_amount,
        locked_rate,
        expected_atomic: final_expected_atomic,
        received_atomic: AtomicAmount::ZERO,
        confirmed_atomic: AtomicAmount::ZERO,
        deposit_address: target.deposit_address,
        watch_address: target.watch_address,
        payment_ref: target.payment_ref,
        payment_uri: target.payment_uri,
        sol_mode: target.sol_mode,
        address_mode: target.address_mode,
        derivation_index: target.derivation_index,
        required_confirmations: asset.required_confirmations,
        current_confirmations: 0,
        status: InvoiceStatus::Pending,
        webhook_url: req.webhook_url,
        return_url: req.return_url,
        metadata: req.metadata,
        resolved_at: None,
        resolved_note: None,
        refund_tx_hash: None,
        cancelled_at: None,
        expires_at,
        watch_until,
        created_at: now,
        updated_at: now,
    };

    match state
        .storage
        .insert_invoice_checked(
            &inv,
            state.cfg.server.max_pending_invoices,
            state.cfg.server.max_watchable_invoices,
            req.checkout_session_id.as_deref(),
            now,
        )
        .await
    {
        Ok(InsertInvoiceOutcome::Inserted) => {
            alloc_guard.committed = true;
        }
        Ok(InsertInvoiceOutcome::ActiveCapReached(active_count)) => {
            if inv.address_mode == AddressMode::TreasuryAmount {
                let _ = state.storage.release_treasury_amount_lock(&inv.id).await;
            }
            if inv.sol_mode == Some(SolMode::Derived) {
                let _ = state.storage.release_sol_pool_address(&inv.id).await;
            }
            alloc_guard.committed = true;
            return Err(ApiError::too_many_requests(
                format!(
                    "active pending invoice cap reached ({}/{})",
                    active_count, state.cfg.server.max_pending_invoices
                ),
                Some(30),
            ));
        }
        Ok(InsertInvoiceOutcome::WatchableCapReached(watchable_count)) => {
            if inv.address_mode == AddressMode::TreasuryAmount {
                let _ = state.storage.release_treasury_amount_lock(&inv.id).await;
            }
            if inv.sol_mode == Some(SolMode::Derived) {
                let _ = state.storage.release_sol_pool_address(&inv.id).await;
            }
            alloc_guard.committed = true;
            return Err(ApiError::too_many_requests(
                format!(
                    "watchable invoice cap reached ({}/{})",
                    watchable_count, state.cfg.server.max_watchable_invoices
                ),
                Some(60),
            ));
        }
        Ok(InsertInvoiceOutcome::DuplicateIdempotency(existing)) => {
            if inv.address_mode == AddressMode::TreasuryAmount {
                let _ = state.storage.release_treasury_amount_lock(&inv.id).await;
            }
            if inv.sol_mode == Some(SolMode::Derived) {
                let _ = state.storage.release_sol_pool_address(&inv.id).await;
            }
            alloc_guard.committed = true;
            let crypto_amount_ok = if inv.fiat_amount.is_some() {
                true
            } else if existing.address_mode == AddressMode::TreasuryAmount {
                let step = state
                    .cfg
                    .amount_suffix_step_for(existing.chain, existing.decimals)
                    .max(1);
                let delta = existing.expected_atomic.0.checked_sub(expected_atomic.0);
                delta.is_some_and(|d| d % step == 0 && (1..=500).contains(&(d / step)))
            } else {
                existing.expected_atomic == inv.expected_atomic
            };
            if existing.chain != inv.chain
                || !existing.asset.eq_ignore_ascii_case(&inv.asset)
                || existing.fiat_currency != inv.fiat_currency
                || existing.fiat_amount != inv.fiat_amount
                || !crypto_amount_ok
                || existing.address_mode != inv.address_mode
                || existing.sol_mode != inv.sol_mode
                || existing.external_id != inv.external_id
                || existing.webhook_url != inv.webhook_url
                || existing.return_url != inv.return_url
                || existing.metadata != inv.metadata
            {
                return Err(ApiError::conflict(
                    "Idempotency-Key was already used with different invoice parameters",
                ));
            }
            if let Some(ref sess_id) = req.checkout_session_id {
                let _ = state
                    .storage
                    .bind_invoice_to_checkout_session(sess_id, &existing.id, now)
                    .await;
            }
            return Ok((*existing, false));
        }
        Err(insert_err) => {
            if inv.address_mode == AddressMode::TreasuryAmount {
                let _ = state.storage.release_treasury_amount_lock(&inv.id).await;
            }
            if inv.sol_mode == Some(SolMode::Derived) {
                let _ = state.storage.release_sol_pool_address(&inv.id).await;
            }
            alloc_guard.committed = true;
            warn!(invoice_id = %inv.id, error = %insert_err, "insert_invoice db error");
            return Err(ApiError::internal("failed to persist invoice"));
        }
    }

    state.watcher_wakeup.notify_one();

    Ok((inv, true))
}

async fn cancel_invoice_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_merchant_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    match state
        .storage
        .cancel_invoice(state.cfg.server.network, &id, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        CancelOutcome::Cancelled {
            invoice,
            webhook_queued,
        } => {
            let invoice = *invoice;
            let _ = state.tx_events.send(InvoiceBroadcast {
                invoice: invoice.clone(),
            });
            if webhook_queued {
                state.webhook_wakeup.notify_one();
            }
            Ok(Json(to_invoice_view(&invoice, Some(vec![]), &state.cfg)))
        }
        CancelOutcome::NotFound => Err(ApiError::not_found(format!("invoice {id} not found"))),
        CancelOutcome::Conflict(msg) => Err(ApiError::conflict(msg)),
    }
}

// ============================================================================
// Multi-Chain Checkout Sessions (M4)
// ============================================================================

pub(crate) struct CreateCheckoutSessionInput {
    pub fiat_currency: String,
    pub fiat_amount: String,
    pub allowed_chains: Option<Vec<Chain>>,
    pub allowed_assets: Option<Vec<String>>,
    pub external_id: Option<String>,
    pub webhook_url: Option<String>,
    pub return_url: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub ttl_secs: Option<i64>,
    pub idempotency_key: Option<String>,
}

#[derive(Deserialize)]
struct CreateCheckoutSessionRequest {
    fiat_currency: Option<String>,
    fiat_amount: String,
    allowed_chains: Option<Vec<Chain>>,
    allowed_assets: Option<Vec<String>>,
    external_id: Option<String>,
    webhook_url: Option<String>,
    return_url: Option<String>,
    metadata: Option<serde_json::Value>,
    ttl_secs: Option<i64>,
}

#[derive(Serialize)]
struct CheckoutOptionView {
    chain: Chain,
    chain_network: &'static str,
    asset: String,
    contract: Option<String>,
    decimals: u8,
    required_confirmations: u64,
    estimated_amount: Option<String>,
    indicative_rate: Option<String>,
}

#[derive(Serialize)]
struct CheckoutSessionView {
    id: String,
    external_id: Option<String>,
    network: Network,
    fiat_currency: String,
    fiat_amount: String,
    return_url: Option<String>,
    invoice_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invoice_checkout_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    checkout_url: Option<String>,
    branding: BrandingConfig,
    sol_default_mode: SolMode,
    sol_derived_available: bool,
    options: Vec<CheckoutOptionView>,
    expired: bool,
    expires_at: i64,
    created_at: i64,
}

pub(crate) async fn create_checkout_session_core(
    state: &AppState,
    req: CreateCheckoutSessionInput,
) -> Result<(CheckoutSession, bool), ApiError> {
    if let Some(ref key) = req.idempotency_key
        && let Some(existing) = state
            .storage
            .find_checkout_session_by_idempotency(state.cfg.server.network, key)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
    {
        verify_checkout_session_idempotency_match(&existing, &req)?;
        return Ok((existing, false));
    }

    let fiat_ccy = req.fiat_currency.trim().to_ascii_uppercase();
    if !state
        .cfg
        .pricing
        .quote_fiat_currencies
        .iter()
        .any(|c| c.eq_ignore_ascii_case(&fiat_ccy))
    {
        return Err(ApiError::bad_request(format!(
            "unsupported fiat_currency: {fiat_ccy}"
        )));
    }
    let fiat_dec = Decimal::from_str(req.fiat_amount.trim())
        .map_err(|_| ApiError::bad_request(format!("invalid fiat_amount: {}", req.fiat_amount)))?;
    let _ = validate_fiat_bounds_usd(&fiat_ccy, fiat_dec, state).await?;

    if let Some(ref url) = req.webhook_url {
        let policy = state.cfg.server.webhook_ssrf_policy();
        validate_webhook_url(url, &policy)
            .await
            .map_err(|e| ApiError::bad_request(format!("invalid webhook_url: {e}")))?;
    }
    if let Some(ref url) = req.return_url {
        parse_http_url(url)
            .map_err(|e| ApiError::bad_request(format!("invalid return_url: {e}")))?;
    }
    if let Some(ref meta) = req.metadata {
        let serialized = serde_json::to_string(meta)
            .map_err(|e| ApiError::bad_request(format!("invalid metadata JSON: {e}")))?;
        if serialized.len() > 4096 {
            return Err(ApiError::bad_request(
                "metadata serialized size must be <= 4096 bytes",
            ));
        }
    }

    let allowed_assets = req.allowed_assets.map(|list| {
        list.into_iter()
            .map(|s| s.trim().to_ascii_uppercase())
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
    });

    let matching = filter_session_assets(
        &state.cfg.enabled_assets(),
        req.allowed_chains.as_deref(),
        allowed_assets.as_deref(),
    );
    if matching.is_empty() {
        return Err(ApiError::bad_request(
            "no enabled chain/asset matches allowed_chains and allowed_assets",
        ));
    }

    let now = Utc::now().timestamp();
    let ttl = req
        .ttl_secs
        .unwrap_or(state.cfg.server.invoice_ttl_secs)
        .clamp(60, 86_400);

    let sess = CheckoutSession {
        id: Uuid::new_v4().simple().to_string(),
        idempotency_key: req.idempotency_key,
        external_id: req.external_id,
        network: state.cfg.server.network,
        fiat_currency: fiat_ccy,
        fiat_amount: fiat_dec.normalize().to_string(),
        allowed_chains: req.allowed_chains,
        allowed_assets,
        webhook_url: req.webhook_url,
        return_url: req.return_url,
        metadata: req.metadata,
        invoice_id: None,
        expires_at: now + ttl,
        created_at: now,
        updated_at: now,
    };

    if let Err(insert_err) = state.storage.insert_checkout_session(&sess).await {
        if let Some(ref key) = sess.idempotency_key
            && let Ok(Some(existing)) = state
                .storage
                .find_checkout_session_by_idempotency(state.cfg.server.network, key)
                .await
        {
            if existing.fiat_currency != sess.fiat_currency
                || existing.fiat_amount != sess.fiat_amount
                || existing.allowed_chains != sess.allowed_chains
                || existing.allowed_assets != sess.allowed_assets
                || existing.external_id != sess.external_id
                || existing.webhook_url != sess.webhook_url
                || existing.return_url != sess.return_url
                || existing.metadata != sess.metadata
            {
                return Err(ApiError::conflict(
                    "Idempotency-Key was already used with different checkout session parameters",
                ));
            }
            return Ok((existing, false));
        }
        warn!(session_id = %sess.id, error = %insert_err, "insert_checkout_session db error");
        return Err(ApiError::internal("failed to persist checkout session"));
    }

    Ok((sess, true))
}

fn filter_session_assets(
    enabled: &[AssetSpec],
    allowed_chains: Option<&[Chain]>,
    allowed_assets: Option<&[String]>,
) -> Vec<AssetSpec> {
    enabled
        .iter()
        .filter(|a| {
            let chain_ok = allowed_chains
                .map(|list| list.is_empty() || list.contains(&a.chain))
                .unwrap_or(true);
            let asset_ok = allowed_assets
                .map(|list| {
                    list.is_empty() || list.iter().any(|s| s.eq_ignore_ascii_case(&a.symbol))
                })
                .unwrap_or(true);
            chain_ok && asset_ok
        })
        .cloned()
        .collect()
}

async fn build_checkout_session_view(
    state: &AppState,
    sess: &CheckoutSession,
) -> CheckoutSessionView {
    let assets = filter_session_assets(
        &state.cfg.enabled_assets(),
        sess.allowed_chains.as_deref(),
        sess.allowed_assets.as_deref(),
    );

    let fiat_dec = Decimal::from_str(&sess.fiat_amount).ok();
    let mut unique_syms: Vec<String> = assets.iter().map(|a| a.symbol.clone()).collect();
    unique_syms.sort();
    unique_syms.dedup();

    let _ = tokio::time::timeout(
        Duration::from_secs(2),
        state
            .pricing
            .prefetch_rates(&unique_syms, &sess.fiat_currency),
    )
    .await;

    // Fetch indicative quotes in parallel with a tight timeout so a slow exchange never hangs the checkout page
    let futs = unique_syms.into_iter().map(|sym| {
        let pricing = state.pricing.clone();
        let fiat_ccy = sess.fiat_currency.clone();
        async move {
            let res =
                tokio::time::timeout(Duration::from_secs(3), pricing.get_rate(&sym, &fiat_ccy))
                    .await
                    .ok()
                    .and_then(Result::ok);
            (sym, res)
        }
    });
    let mut rate_map: HashMap<String, PriceQuote> = HashMap::new();
    for (sym, maybe_q) in futures_util::future::join_all(futs).await {
        if let Some(q) = maybe_q {
            rate_map.insert(sym, q);
        }
    }

    let options = assets
        .into_iter()
        .map(|a| {
            let (estimated_amount, indicative_rate) = match (fiat_dec, rate_map.get(&a.symbol)) {
                (Some(fiat), Some(q)) => {
                    let est = AtomicAmount::from_fiat_ceil(fiat, q.rate, a.decimals)
                        .ok()
                        .map(|amt| amt.format_decimal(a.decimals));
                    (est, Some(q.rate.normalize().to_string()))
                }
                _ => (None, None),
            };
            CheckoutOptionView {
                chain: a.chain,
                chain_network: sess.network.chain_network_label(a.chain),
                asset: a.symbol,
                contract: a.contract,
                decimals: a.decimals,
                required_confirmations: a.required_confirmations,
                estimated_amount,
                indicative_rate,
            }
        })
        .collect();

    let now = Utc::now().timestamp();
    let sol_derived_available = state.cfg.chains.sol.allow_checkout_derived
        && state
            .storage
            .sol_pool_stats(state.cfg.server.network)
            .await
            .map(|s| s.available > 0)
            .unwrap_or(false);
    let invoice_checkout_url = if state.cfg.server.headless {
        None
    } else {
        sess.invoice_id.as_ref().map(|id| format!("/pay/{id}"))
    };
    CheckoutSessionView {
        id: sess.id.clone(),
        external_id: sess.external_id.clone(),
        network: sess.network,
        fiat_currency: sess.fiat_currency.clone(),
        fiat_amount: sess.fiat_amount.clone(),
        return_url: sess.return_url.clone(),
        invoice_id: sess.invoice_id.clone(),
        invoice_checkout_url,
        checkout_url: if state.cfg.server.headless {
            None
        } else {
            Some(format!("/checkout/{}", sess.id))
        },
        branding: state.cfg.branding.clone(),
        sol_default_mode: state.cfg.chains.sol.default_mode,
        sol_derived_available,
        options,
        expired: sess.invoice_id.is_none() && now > sess.expires_at,
        expires_at: sess.expires_at,
        created_at: sess.created_at,
    }
}

async fn create_checkout_session_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreateCheckoutSessionRequest>,
) -> Result<(StatusCode, Json<CheckoutSessionView>), ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let bucket = rate_limit_bucket(&key);
    if let Err(retry_after) = state.rate_limiter.check(&bucket) {
        return Err(ApiError::too_many_requests(
            "rate limit exceeded for checkout session creation",
            Some(retry_after),
        ));
    }

    reject_reserved_metadata(&req.metadata)?;
    let idem_key = extract_key(&headers, "idempotency-key");
    reject_reserved_idempotency_key(&idem_key)?;
    let input = CreateCheckoutSessionInput {
        fiat_currency: req.fiat_currency.unwrap_or_else(|| "USD".into()),
        fiat_amount: req.fiat_amount,
        allowed_chains: req.allowed_chains,
        allowed_assets: req.allowed_assets,
        external_id: req.external_id,
        webhook_url: req.webhook_url,
        return_url: req.return_url,
        metadata: req.metadata,
        ttl_secs: req.ttl_secs,
        idempotency_key: idem_key,
    };

    let (sess, created) = create_checkout_session_core(&state, input).await?;
    let view = build_checkout_session_view(&state, &sess).await;
    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(view)))
}

async fn get_checkout_session_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<CheckoutSessionView>, ApiError> {
    if state.cfg.server.headless {
        check_merchant_auth(peer, &headers, &state)?;
    }
    let sess = state
        .storage
        .get_checkout_session(&id)
        .await
        .map_err(|e| {
            warn!(session_id = %id, error = %e, "get_checkout_session db error");
            ApiError::internal("internal server error")
        })?
        .filter(|s| s.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("checkout session {id} not found")))?;

    Ok(Json(build_checkout_session_view(&state, &sess).await))
}

#[derive(Deserialize)]
struct SelectCheckoutOptionRequest {
    chain: Chain,
    asset: String,
    sol_mode: Option<SolMode>,
}

async fn select_checkout_session_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SelectCheckoutOptionRequest>,
) -> Result<Json<InvoiceView>, ApiError> {
    if state.cfg.server.headless {
        check_merchant_auth(peer, &headers, &state)?;
    } else {
        let client_ip = resolve_client_ip(peer, &headers, &state.cfg.server.trusted_proxies);
        if let Err(retry_after) = state
            .rate_limiter
            .check_public(&format!("checkout_select:{client_ip}"))
        {
            return Err(ApiError::too_many_requests(
                "rate limit exceeded for checkout selection",
                Some(retry_after),
            ));
        }
    }

    // Serialize concurrent `/select` requests for the same checkout session so parallel bursts
    // can never allocate & orphan multiple SOL pool addresses or burn HD derivation indices.
    let _session_guard = checkout_select_lock(&id).lock().await;

    let sess = state
        .storage
        .get_checkout_session(&id)
        .await
        .map_err(|e| {
            warn!(session_id = %id, error = %e, "select_checkout_session db error");
            ApiError::internal("internal server error")
        })?
        .filter(|s| s.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("checkout session {id} not found")))?;

    // Already selected -> return the bound invoice idempotently
    if let Some(ref inv_id) = sess.invoice_id
        && let Some(inv) = state
            .storage
            .get_invoice(inv_id)
            .await
            .map_err(|e| {
                warn!(invoice_id = %inv_id, error = %e, "get_invoice db error");
                ApiError::internal("internal server error")
            })?
            .filter(|i| i.network == state.cfg.server.network)
    {
        let payments = state
            .storage
            .list_payments_for_invoice(&inv.id)
            .await
            .map_err(|e| {
                warn!(invoice_id = %inv.id, error = %e, "list_payments db error");
                ApiError::internal("internal server error")
            })?;
        return Ok(Json(to_public_invoice_view(
            &inv,
            Some(payments),
            &state.cfg,
        )));
    }

    let now = Utc::now().timestamp();
    // Self-heal if a prior selection created the `sess:{id}` invoice before binding `checkout_sessions.invoice_id`
    let sess_idem_key = format!("sess:{}", sess.id);
    if let Some(existing_inv) = state
        .storage
        .find_invoice_by_idempotency(state.cfg.server.network, &sess_idem_key)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        state
            .storage
            .bind_invoice_to_checkout_session(&sess.id, &existing_inv.id, now)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        let payments = state
            .storage
            .list_payments_for_invoice(&existing_inv.id)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?;
        return Ok(Json(to_public_invoice_view(
            &existing_inv,
            Some(payments),
            &state.cfg,
        )));
    }

    if now > sess.expires_at {
        return Err(ApiError::conflict("checkout session has expired"));
    }

    let effective_sol_mode = if req.chain == Chain::Sol && !state.cfg.chains.sol.allow_checkout_derived {
        if req.sol_mode == Some(SolMode::Derived) {
            return Err(ApiError::bad_request(
                "solana derived mode is disabled for public checkout sessions",
            ));
        }
        if req.sol_mode.is_none() && state.cfg.chains.sol.default_mode == SolMode::Derived {
            Some(SolMode::Reference)
        } else {
            req.sol_mode
        }
    } else {
        req.sol_mode
    };

    let asset_up = req.asset.trim().to_ascii_uppercase();
    let allowed = filter_session_assets(
        &state.cfg.enabled_assets(),
        sess.allowed_chains.as_deref(),
        sess.allowed_assets.as_deref(),
    );
    if !allowed
        .iter()
        .any(|a| a.chain == req.chain && a.symbol == asset_up)
    {
        return Err(ApiError::bad_request(format!(
            "{} / {} is not available for this checkout session",
            req.chain, asset_up
        )));
    }

    let input = CreateInvoiceInput {
        chain: req.chain,
        asset: asset_up,
        fiat_currency: Some(sess.fiat_currency.clone()),
        fiat_amount: Some(sess.fiat_amount.clone()),
        crypto_amount: None,
        sol_mode: effective_sol_mode,
        address_mode: None,
        external_id: sess.external_id.clone(),
        webhook_url: sess.webhook_url.clone(),
        return_url: sess.return_url.clone(),
        metadata: sess.metadata.clone(),
        ttl_secs: None, // Fresh price-lock TTL begins when the buyer selects their chain & asset
        idempotency_key: Some(sess_idem_key),
        checkout_session_id: Some(sess.id.clone()),
    };

    let (inv, _) = create_invoice_core(&state, input).await?;
    // Ensure binding is persisted even if `create_invoice_core` returned a pre-existing invoice on fast path
    state
        .storage
        .bind_invoice_to_checkout_session(&sess.id, &inv.id, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let payments = state
        .storage
        .list_payments_for_invoice(&inv.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_public_invoice_view(
        &inv,
        Some(payments),
        &state.cfg,
    )))
}

// ============================================================================
// Public Invoice Lookup & SSE
// ============================================================================

async fn get_invoice_by_external_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(external_id): Path<String>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_merchant_auth(peer, &headers, &state)?;
    let inv = state
        .storage
        .find_invoice_by_external_id(state.cfg.server.network, &external_id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::not_found(format!("invoice for external_id '{external_id}' not found"))
        })?;

    let payments = state
        .storage
        .list_payments_for_invoice(&inv.id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_invoice_view(&inv, Some(payments), &state.cfg)))
}

async fn get_invoice_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<InvoiceView>, ApiError> {
    if state.cfg.server.headless {
        check_merchant_auth(peer, &headers, &state)?;
    }
    let inv = state
        .storage
        .get_invoice(&id)
        .await
        .map_err(|e| {
            warn!(invoice_id = %id, error = %e, "get_invoice db error");
            ApiError::internal("internal server error")
        })?
        .filter(|i| i.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("invoice {id} not found")))?;

    let payments = state
        .storage
        .list_payments_for_invoice(&id)
        .await
        .map_err(|e| {
            warn!(invoice_id = %id, error = %e, "list_payments db error");
            ApiError::internal("internal server error")
        })?;

    let view = if state.cfg.server.headless {
        to_invoice_view(&inv, Some(payments), &state.cfg)
    } else {
        to_public_invoice_view(&inv, Some(payments), &state.cfg)
    };
    Ok(Json(view))
}

struct GuardedStream<S: ?Sized> {
    inner: Pin<Box<S>>,
    _guard: SseGuard,
}

impl<S: Stream + ?Sized> Stream for GuardedStream<S> {
    type Item = S::Item;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.inner.as_mut().poll_next(cx)
    }
}

async fn invoice_sse_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Sse<impl Stream<Item = Result<Event, Infallible>>>, ApiError> {
    if state.cfg.server.headless {
        check_merchant_auth(peer, &headers, &state)?;
    }
    let client_ip = resolve_client_ip(peer, &headers, &state.cfg.server.trusted_proxies);
    // Subscribe BEFORE fetching the initial DB snapshot so a transition occurring between read
    // and subscribe is never missed.
    let rx = state.tx_events.subscribe();
    let initial = state
        .storage
        .get_invoice(&id)
        .await
        .map_err(|e| {
            warn!(invoice_id = %id, error = %e, "invoice_sse db error");
            ApiError::internal("internal server error")
        })?
        .filter(|i| i.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("invoice {id} not found")))?;

    let guard = state
        .sse_tracker
        .try_acquire_for_ip(&id, Some(&client_ip))
        .map_err(|msg| ApiError::too_many_requests(msg, Some(10)))?;

    let cfg = state.cfg.clone();
    let first_view = if cfg.server.headless {
        to_invoice_view(&initial, None, &cfg)
    } else {
        to_public_invoice_view(&initial, None, &cfg)
    };
    let first_json = serde_json::to_string(&first_view).unwrap_or_default();
    let initial_stream = tokio_stream::once(Ok::<Event, Infallible>(
        Event::default().event("invoice").data(first_json),
    ));

    // Close immediately after emitting snapshot for already-terminal, expired/cancelled,
    // or past-watch-window Underpaid invoices so historical IDs cannot hold SSE slots open.
    let now_ts = Utc::now().timestamp();
    let close_immediately = initial.status.is_terminal()
        || matches!(initial.status, InvoiceStatus::Expired | InvoiceStatus::Cancelled)
        || (initial.status == InvoiceStatus::Underpaid && now_ts > initial.watch_until);

    let combined: Pin<Box<dyn Stream<Item = Result<Event, Infallible>> + Send>> = if close_immediately
    {
        drop(rx);
        Box::pin(initial_stream)
    } else {
        let target_id = id.clone();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1_800);
        // Actively race `rx.recv()` against `sleep_until(deadline)` so idle SSE connections ALWAYS
        // terminate after 30 minutes (releasing `SseGuard` and socket) and ALSO close immediately
        // after forwarding a terminal/expired/cancelled invoice transition.
        let updates = futures_util::stream::unfold(
            (rx, false, target_id, cfg),
            move |(mut rx, finished, target_id, cfg)| async move {
                if finished {
                    return None;
                }
                loop {
                    let msg = tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => return None,
                        res = rx.recv() => res,
                    };
                    match msg {
                        Ok(update) => {
                            if update.invoice.id != target_id {
                                continue;
                            }
                            let is_done = update.invoice.status.is_terminal()
                                || matches!(
                                    update.invoice.status,
                                    InvoiceStatus::Expired | InvoiceStatus::Cancelled
                                );
                            let view = if cfg.server.headless {
                                to_invoice_view(&update.invoice, None, &cfg)
                            } else {
                                to_public_invoice_view(&update.invoice, None, &cfg)
                            };
                            let Ok(data) = serde_json::to_string(&view) else {
                                continue;
                            };
                            let ev = Ok::<Event, Infallible>(
                                Event::default().event("invoice").data(data),
                            );
                            return Some((ev, (rx, is_done, target_id, cfg)));
                        }
                        Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                        Err(tokio::sync::broadcast::error::RecvError::Closed) => return None,
                    }
                }
            },
        );
        Box::pin(initial_stream.chain(updates))
    };

    let guarded = GuardedStream {
        inner: combined,
        _guard: guard,
    };
    Ok(Sse::new(guarded).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    ))
}

// ============================================================================
// Admin Endpoints: Invoices, Exceptions, Sweep Export, Audit Logs, Recovery
// ============================================================================

#[derive(Deserialize)]
struct AdminListQuery {
    status: Option<InvoiceStatus>,
    limit: Option<i64>,
}

async fn admin_list_invoices(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<AdminListQuery>,
) -> Result<Json<Vec<InvoiceView>>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let list = state
        .storage
        .list_invoices(state.cfg.server.network, q.status, limit)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        list.iter()
            .map(|inv| to_invoice_view(inv, None, &state.cfg))
            .collect(),
    ))
}

async fn admin_list_webhooks(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<WebhookOutboxItem>>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let list = state
        .storage
        .list_webhooks(state.cfg.server.network, 100)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list))
}

async fn admin_replay_webhook(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    let ok = state
        .storage
        .replay_webhook(state.cfg.server.network, &id, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    if !ok {
        return Err(ApiError::not_found(format!("webhook {id} not found")));
    }
    let _ = state
        .storage
        .record_audit_log(
            None,
            "replay_webhook",
            Some(serde_json::json!({ "webhook_id": id })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(serde_json::json!({ "replayed": true, "id": id })))
}

#[derive(Deserialize)]
struct ImportSolPoolRequest {
    entries: Vec<SolPoolEntryInput>,
}

#[derive(Deserialize)]
struct SolPoolEntryInput {
    derivation_index: i64,
    address: String,
}

#[derive(Serialize)]
struct ImportSolPoolResponse {
    inserted: u64,
    stats: SolPoolStats,
}

async fn admin_import_sol_pool(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<ImportSolPoolRequest>,
) -> Result<Json<ImportSolPoolResponse>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    if req.entries.is_empty() {
        return Err(ApiError::bad_request("entries cannot be empty"));
    }

    let mut pairs = Vec::with_capacity(req.entries.len());
    for e in req.entries {
        if !validate_sol_address(&e.address) {
            return Err(ApiError::bad_request(format!(
                "invalid solana public address: {}",
                e.address
            )));
        }
        pairs.push((e.derivation_index, e.address));
    }

    let inserted = state
        .storage
        .import_sol_pool_addresses(state.cfg.server.network, &pairs, Utc::now().timestamp())
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let stats = state
        .storage
        .sol_pool_stats(state.cfg.server.network)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(ImportSolPoolResponse { inserted, stats }))
}

#[derive(Deserialize)]
struct SimulatePaymentRequest {
    amount: Option<String>,
    confirmations: Option<u64>,
    tx_hash: Option<String>,
}

/// Testnet-only local integration helper to simulate an on-chain deposit and exercise the full SSE + Webhook pipeline
async fn admin_simulate_payment(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SimulatePaymentRequest>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    if state.cfg.server.network != Network::Testnet {
        return Err(ApiError::bad_request(
            "simulate-payment is strictly disabled on mainnet",
        ));
    }

    let inv = state
        .storage
        .get_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .filter(|i| i.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("invoice {id} not found")))?;

    let amount = match req.amount {
        Some(s) => AtomicAmount::parse_decimal_ceil(&s, inv.decimals)
            .map_err(|e| ApiError::bad_request(e.to_string()))?,
        None => inv.expected_atomic,
    };
    let confs = req.confirmations.unwrap_or(inv.required_confirmations);
    let tx_hash = req
        .tx_hash
        .unwrap_or_else(|| format!("sim_{}", Uuid::new_v4().simple()));

    let transfer = ObservedTransfer {
        tx_hash,
        output_index: 0,
        amount,
        block_height: if confs > 0 { Some(1_000_000) } else { None },
        block_hash: if confs > 0 {
            Some("0xsimulated".into())
        } else {
            None
        },
        confirmations: confs,
        is_confirmed: confs >= inv.required_confirmations,
        stealth_key: None,
    };

    let (updated, event) = state
        .storage
        .apply_observations_and_transition(
            &inv,
            &[transfer],
            false,
            Utc::now().timestamp(),
            state.cfg.server.tolerance_bps,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let _ = state.tx_events.send(InvoiceBroadcast {
        invoice: updated.clone(),
    });
    if let Some(ev) = event {
        state.alerts.notify_invoice_event(&updated, ev);
        state.webhook_wakeup.notify_one();
    }

    let payments = state
        .storage
        .list_payments_for_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_invoice_view(&updated, Some(payments), &state.cfg)))
}

#[derive(Deserialize)]
struct ExceptionsQuery {
    #[serde(default)]
    include_resolved: bool,
}

#[derive(Serialize)]
struct ExceptionsResponse {
    underpaid: Vec<InvoiceView>,
    late_paid: Vec<InvoiceView>,
    overpaid: Vec<InvoiceView>,
    dead_letter_webhooks: Vec<WebhookOutboxItem>,
}

/// Exception queue: aggregates unresolved underpaid, late-paid, overpaid invoices and dead-letter webhooks
async fn admin_list_exceptions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ExceptionsQuery>,
) -> Result<Json<ExceptionsResponse>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let all = state
        .storage
        .list_exception_invoices(state.cfg.server.network, q.include_resolved, 200)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let mut underpaid = Vec::new();
    let mut late_paid = Vec::new();
    let mut overpaid = Vec::new();
    for inv in &all {
        if inv.status == InvoiceStatus::Underpaid {
            underpaid.push(to_invoice_view(inv, None, &state.cfg));
        } else if inv.status == InvoiceStatus::LatePaid {
            late_paid.push(to_invoice_view(inv, None, &state.cfg));
        }
        if inv.confirmed_atomic.0 > inv.expected_atomic.0 {
            overpaid.push(to_invoice_view(inv, None, &state.cfg));
        }
    }

    let dead_letter_webhooks = state
        .storage
        .list_dead_letter_webhooks(state.cfg.server.network, 200)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(ExceptionsResponse {
        underpaid,
        late_paid,
        overpaid,
        dead_letter_webhooks,
    }))
}

#[derive(Deserialize)]
struct ResolveExceptionRequest {
    note: String,
    refund_tx_hash: Option<String>,
}

/// Mark an exception (underpaid / late_paid / overpaid) as handled offline (e.g. refunded or manually fulfilled)
async fn admin_resolve_exception(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ResolveExceptionRequest>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let note = req.note.trim();
    if note.is_empty() {
        return Err(ApiError::bad_request(
            "note is required when resolving an exception",
        ));
    }
    let refund_tx = req
        .refund_tx_hash
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let updated = state
        .storage
        .resolve_exception(
            state.cfg.server.network,
            &id,
            note,
            refund_tx,
            Utc::now().timestamp(),
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::conflict)?
        .ok_or_else(|| ApiError::not_found(format!("invoice {id} not found")))?;

    let payments = state
        .storage
        .list_payments_for_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_invoice_view(&updated, Some(payments), &state.cfg)))
}

#[derive(Deserialize)]
struct SweepExportQuery {
    format: Option<String>,
    chain: Option<Chain>,
    #[serde(default)]
    include_unconfirmed: bool,
    since: Option<i64>,
    until: Option<i64>,
    limit: Option<i64>,
}

async fn admin_export_sweep(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<SweepExportQuery>,
) -> Result<Response, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let limit = q.limit.unwrap_or(1_000).clamp(1, 10_000);
    let rows = state
        .storage
        .list_sweep_export(
            state.cfg.server.network,
            q.chain,
            q.include_unconfirmed,
            q.since,
            q.until,
            limit,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let fmt = q.format.as_deref().unwrap_or("json").to_ascii_lowercase();
    if fmt == "csv" {
        let csv = format_sweep_csv(&rows);
        let mut resp = (StatusCode::OK, csv).into_response();
        resp.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/csv; charset=utf-8"),
        );
        resp.headers_mut().insert(
            header::CONTENT_DISPOSITION,
            HeaderValue::from_static("attachment; filename=\"sweep-export.csv\""),
        );
        return Ok(resp);
    }

    Ok(Json(rows).into_response())
}

pub fn format_sweep_csv(rows: &[SweepExportRow]) -> String {
    let mut out = String::from(
        "invoice_id,external_id,network,chain,chain_network,asset,contract,address_mode,deposit_address,derivation_index,sol_mode,status,expected_amount,confirmed_amount,confirmed_atomic,received_amount,fiat_currency,fiat_amount,locked_rate,tx_hashes,resolved_at,resolved_note,refund_tx_hash,created_at\n",
    );
    for r in rows {
        let fields = [
            r.invoice_id.clone(),
            r.external_id.clone().unwrap_or_default(),
            r.network.as_str().to_string(),
            r.chain.as_str().to_string(),
            r.chain_network.clone(),
            r.asset.clone(),
            r.contract.clone().unwrap_or_default(),
            r.address_mode.as_str().to_string(),
            r.deposit_address.clone(),
            r.derivation_index
                .map(|i| i.to_string())
                .unwrap_or_default(),
            r.sol_mode
                .map(|m| m.as_str().to_string())
                .unwrap_or_default(),
            r.status.as_str().to_string(),
            r.expected_amount.clone(),
            r.confirmed_amount.clone(),
            r.confirmed_atomic.clone(),
            r.received_amount.clone(),
            r.fiat_currency.clone().unwrap_or_default(),
            r.fiat_amount.clone().unwrap_or_default(),
            r.locked_rate.clone().unwrap_or_default(),
            r.tx_hashes.join(";"),
            r.resolved_at.map(|t| t.to_string()).unwrap_or_default(),
            r.resolved_note.clone().unwrap_or_default(),
            r.refund_tx_hash.clone().unwrap_or_default(),
            r.created_at.to_string(),
        ];
        for (i, f) in fields.iter().enumerate() {
            if i > 0 {
                out.push(',');
            }
            out.push_str(&csv_escape(f));
        }
        out.push('\n');
    }
    out
}

/// RFC 4180 CSV escaping with spreadsheet formula-injection neutralization.
/// Checks first non-whitespace character across ALL whitespace (including `\n`, `\r`, `\t`, `\x0b`, `\x0c`, BOM)
/// as well as leading control/delimiter chars (`=`, `+`, `-`, `@`, `|`, `\t`, `\r`, `\n`).
fn csv_escape(field: &str) -> String {
    let trimmed_start = field.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}');
    let needs_formula_guard = trimmed_start
        .chars()
        .next()
        .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '|'))
        || field.starts_with(['\t', '\r', '\n', '\x0b', '\x0c']);
    let safe = if needs_formula_guard {
        format!("'{field}")
    } else {
        field.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

async fn admin_list_audit_logs(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<AuditLogEntry>>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let list = state
        .storage
        .list_audit_logs(100)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list))
}

#[derive(Deserialize)]
struct ReconcileTxRequest {
    tx_hash: String,
}

/// Recovery path 1: verify an on-chain tx_hash directly against chain RPC and credit the invoice
async fn admin_reconcile_tx(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ReconcileTxRequest>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let tx_hash = req.tx_hash.trim();
    if tx_hash.is_empty() {
        return Err(ApiError::bad_request("tx_hash cannot be empty"));
    }

    let inv = state
        .storage
        .get_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .filter(|i| i.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("invoice {id} not found")))?;

    let adapter = state
        .chains
        .get(inv.chain)
        .ok_or_else(|| ApiError::bad_request(format!("chain {} is not enabled", inv.chain)))?;

    let transfers = adapter
        .verify_tx_for_invoice(&inv, tx_hash)
        .await
        .map_err(|e| {
            if e.is_transient() {
                ApiError::service_unavailable(e.to_string())
            } else {
                ApiError::bad_request(e.to_string())
            }
        })?;

    // Prevent duplicate claims: the same on-chain output must never be credited to two different invoices
    for t in &transfers {
        if let Some(existing_owner) = state
            .storage
            .find_payment_owner(inv.chain, inv.network, &t.tx_hash, t.output_index)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
            && existing_owner != inv.id
        {
            return Err(ApiError::conflict(format!(
                "tx {} (output {}) was already claimed by invoice {}",
                t.tx_hash, t.output_index, existing_owner
            )));
        }
    }

    tracing::warn!(
        invoice_id = %inv.id,
        chain = %inv.chain,
        tx_hash,
        matched_outputs = transfers.len(),
        "admin reconciled on-chain tx for invoice"
    );

    let now = Utc::now().timestamp();
    let (updated, event) = state
        .storage
        .apply_observations_and_transition(
            &inv,
            &transfers,
            false,
            now,
            state.cfg.server.tolerance_bps,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    let _ = state
        .storage
        .record_audit_log(
            Some(&inv.id),
            "reconcile_tx",
            Some(serde_json::json!({
                "tx_hash": tx_hash,
                "matched_outputs": transfers.len(),
                "new_status": updated.status.as_str(),
            })),
            now,
        )
        .await;

    let _ = state.tx_events.send(InvoiceBroadcast {
        invoice: updated.clone(),
    });
    if let Some(ev) = event {
        state.alerts.notify_invoice_event(&updated, ev);
        state.webhook_wakeup.notify_one();
    }

    let payments = state
        .storage
        .list_payments_for_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_invoice_view(&updated, Some(payments), &state.cfg)))
}

#[derive(Deserialize)]
struct ForceResolveRequest {
    reason: String,
    amount: Option<String>,
}

/// Recovery path 2: audited manual settlement by admin
async fn admin_force_resolve(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<ForceResolveRequest>,
) -> Result<Json<InvoiceView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request("reason is required for audit trail"));
    }

    let now = Utc::now().timestamp();
    let (updated, event) = match state
        .storage
        .force_resolve_invoice(
            state.cfg.server.network,
            &id,
            reason,
            req.amount.as_deref(),
            now,
            state.cfg.server.tolerance_bps,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        ForceResolveOutcome::NotFound => {
            return Err(ApiError::not_found(format!("invoice {id} not found")));
        }
        ForceResolveOutcome::Conflict(msg) => return Err(ApiError::conflict(msg)),
        ForceResolveOutcome::BadRequest(msg) => return Err(ApiError::bad_request(msg)),
        ForceResolveOutcome::Resolved {
            invoice,
            event,
            credit_amount,
        } => {
            tracing::warn!(
                invoice_id = %invoice.id,
                reason,
                credit_atomic = %credit_amount,
                "admin force-resolved invoice"
            );
            (*invoice, event)
        }
    };

    let _ = state.tx_events.send(InvoiceBroadcast {
        invoice: updated.clone(),
    });
    if let Some(ev) = event {
        state.alerts.notify_invoice_event(&updated, ev);
        state.webhook_wakeup.notify_one();
    }

    let payments = state
        .storage
        .list_payments_for_invoice(&id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(to_invoice_view(&updated, Some(payments), &state.cfg)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[tokio::test]
    async fn end_to_end_m1_m2_m4_http_flow() {
        let raw = include_str!("../config.testnet.toml");
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.server.allow_private_webhooks = Some(false);
        cfg.server.min_fiat_amount = Some("5.00".into());
        cfg.server.create_invoice_rpm = 10;
        cfg.server.api_keys = vec!["rotated-api-key".into()];
        cfg.server.trusted_proxies = vec!["127.0.0.1".into()];
        cfg.chains.base.enabled = true;
        cfg.validate().unwrap();

        let storage = Storage::connect(":memory:").await.unwrap();
        let http = reqwest::Client::new();
        let chains = ChainRegistry::build(&cfg, http.clone()).unwrap();
        let pricing = PricingService::new(http.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http.clone(), cfg.alerts.clone(), cfg.server.network);
        let rate_limiter = RateLimiter::new(cfg.server.create_invoice_rpm);
        let auth_fail_limiter = RateLimiter::new(5);
        let sse_tracker = SseTracker::new(
            cfg.server.max_sse_connections,
            cfg.server.max_sse_per_invoice,
        );
        let (tx_events, _) = broadcast::channel(32);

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
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router(state);
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");

        // 1. M1: SSRF guard blocks metadata/loopback webhook_url
        let ssrf_resp = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "rotated-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "10.00",
                "webhook_url": "http://169.254.169.254/latest/meta-data/"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ssrf_resp.status(), StatusCode::BAD_REQUEST);

        // 2. M1: min_fiat_amount rejects dust invoice
        let dust_resp = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "rotated-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "1.00"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(dust_resp.status(), StatusCode::BAD_REQUEST);

        // 3. M4: Create Checkout Session -> Select Base Sepolia USDC -> binds invoice with evm_chain_id=84532 & derivation_index=0
        let sess_resp = http
            .post(format!("{base}/v1/checkout/sessions"))
            .header("X-Api-Key", "rotated-api-key")
            .json(&serde_json::json!({
                "fiat_currency": "USD",
                "fiat_amount": "25.00",
                "allowed_chains": ["base", "eth"],
                "external_id": "ORD-E2E-1"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sess_resp.status(), StatusCode::CREATED);
        let sess: Value = sess_resp.json().await.unwrap();
        let sess_id = sess["id"].as_str().unwrap();

        let sel_resp = http
            .post(format!("{base}/v1/checkout/sessions/{sess_id}/select"))
            .json(&serde_json::json!({ "chain": "base", "asset": "USDC" }))
            .send()
            .await
            .unwrap();
        assert_eq!(sel_resp.status(), StatusCode::OK);
        let inv1: Value = sel_resp.json().await.unwrap();
        assert_eq!(inv1["chain"], "base");
        assert_eq!(inv1["evm_chain_id"], 84532);
        // Public select response must redact internal derivation_index / metadata / watch_address
        assert!(inv1.get("derivation_index").is_none());
        assert!(inv1.get("watch_address").is_none());
        let inv1_id = inv1["id"].as_str().unwrap().to_string();

        // Authenticated external lookup DOES expose derivation_index = 0
        let inv1_priv: Value = http
            .get(format!("{base}/v1/invoices/by-external/ORD-E2E-1"))
            .header("X-Api-Key", "rotated-api-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv1_priv["derivation_index"], 0);

        // 4. M4: Next ETH invoice shares global EVM counter -> derivation_index=1 (no cross-chain address collision!)
        let inv2_resp = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "12.00"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(inv2_resp.status(), StatusCode::CREATED);
        let inv2: Value = inv2_resp.json().await.unwrap();
        assert_eq!(inv2["derivation_index"], 1);
        assert_ne!(inv1["deposit_address"], inv2["deposit_address"]);

        // 5. M2: Cancel pending invoice -> simulate late payment -> LatePaid -> appears in exceptions -> resolve -> disappears
        let cancel_resp = http
            .post(format!("{base}/v1/invoices/{inv1_id}/cancel"))
            .header("X-Api-Key", "dev-api-key")
            .send()
            .await
            .unwrap();
        assert_eq!(cancel_resp.status(), StatusCode::OK);
        let cancelled: Value = cancel_resp.json().await.unwrap();
        assert_eq!(cancelled["status"], "cancelled");

        let sim_resp = http
            .post(format!(
                "{base}/v1/admin/invoices/{inv1_id}/simulate-payment"
            ))
            .header("X-Admin-Key", "dev-admin-key")
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(sim_resp.status(), StatusCode::OK);
        let late: Value = sim_resp.json().await.unwrap();
        assert_eq!(late["status"], "late_paid");

        let ex1: Value = http
            .get(format!("{base}/v1/admin/exceptions"))
            .header("X-Admin-Key", "dev-admin-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ex1["late_paid"].as_array().unwrap().len(), 1);

        let res_resp = http
            .post(format!("{base}/v1/admin/exceptions/{inv1_id}/resolve"))
            .header("X-Admin-Key", "dev-admin-key")
            .json(&serde_json::json!({
                "note": "refunded buyer manually",
                "refund_tx_hash": "0xrefund999"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res_resp.status(), StatusCode::OK);

        let ex2: Value = http
            .get(format!("{base}/v1/admin/exceptions"))
            .header("X-Admin-Key", "dev-admin-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(ex2["late_paid"].as_array().unwrap().len(), 0);

        // 6. M2: Sweep CSV export & Audit logs
        let csv_text = http
            .get(format!("{base}/v1/admin/export/sweep?format=csv"))
            .header("X-Admin-Key", "dev-admin-key")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(csv_text.contains("derivation_index"));
        assert!(csv_text.contains(&inv1_id));
        assert!(csv_text.contains("0xrefund999"));

        let logs: Vec<Value> = http
            .get(format!("{base}/v1/admin/audit-logs"))
            .header("X-Admin-Key", "dev-admin-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(logs.len() >= 2);

        // 7. Concurrent double-click on /v1/checkout/sessions/{id}/select must be 100% idempotent (zero 500s)
        let sess2_resp = http
            .post(format!("{base}/v1/checkout/sessions"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "fiat_currency": "USD",
                "fiat_amount": "15.00",
                "allowed_chains": ["base"]
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sess2_resp.status(), StatusCode::CREATED);
        let sess2_id = sess2_resp.json::<Value>().await.unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();

        let (r1, r2) = tokio::join!(
            http.post(format!("{base}/v1/checkout/sessions/{sess2_id}/select"))
                .json(&serde_json::json!({ "chain": "base", "asset": "USDC" }))
                .send(),
            http.post(format!("{base}/v1/checkout/sessions/{sess2_id}/select"))
                .json(&serde_json::json!({ "chain": "base", "asset": "USDC" }))
                .send(),
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(r1.status(), StatusCode::OK);
        assert_eq!(r2.status(), StatusCode::OK);
        let v1: Value = r1.json().await.unwrap();
        let v2: Value = r2.json().await.unwrap();
        assert_eq!(v1["id"], v2["id"]);

        // 8. Rate limit cannot be bypassed by spoofing X-Forwarded-For on each request
        let mut saw_429 = false;
        for i in 0..12 {
            let resp = http
                .post(format!("{base}/v1/invoices"))
                .header("X-Api-Key", "dev-api-key")
                .header("X-Forwarded-For", format!("203.0.113.{}", i + 1))
                .json(&serde_json::json!({
                    "chain": "eth",
                    "asset": "USDT",
                    "fiat_currency": "USD",
                    "fiat_amount": "10.00"
                }))
                .send()
                .await
                .unwrap();
            if resp.status() == StatusCode::TOO_MANY_REQUESTS {
                assert!(resp.headers().contains_key(header::RETRY_AFTER));
                saw_429 = true;
                break;
            }
        }
        assert!(
            saw_429,
            "expected 429 rate limit even with spoofed X-Forwarded-For"
        );

        // 9. Public /v1/rates rejects unlisted fiat currencies (prevents CoinGecko quota exhaustion)
        let bad_fiat = http
            .get(format!("{base}/v1/rates?fiat=FAKE99"))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_fiat.status(), StatusCode::BAD_REQUEST);

        // 10. Public GET /v1/invoices/{id} redacts internal resolved_note, refund_tx_hash, derivation_index, metadata
        let pub_inv: Value = http
            .get(format!("{base}/v1/invoices/{inv1_id}"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(pub_inv.get("resolved_note").is_none());
        assert!(pub_inv.get("refund_tx_hash").is_none());
        assert!(pub_inv.get("derivation_index").is_none());
        assert!(pub_inv.get("metadata").is_none());
        assert!(pub_inv.get("watch_address").is_none());

        // 11. Per-IP auth brute-force lockout returns 429 for attacker IP ONLY — legitimate merchant IP is unaffected!
        let mut saw_auth_429 = false;
        for _ in 0..8 {
            let r = http
                .get(format!("{base}/v1/admin/invoices"))
                .header("X-Forwarded-For", "203.0.113.99")
                .header("X-Admin-Key", "wrong-guess")
                .send()
                .await
                .unwrap();
            if r.status() == StatusCode::TOO_MANY_REQUESTS {
                saw_auth_429 = true;
                break;
            }
        }
        assert!(
            saw_auth_429,
            "expected auth brute-force lockout 429 for attacker IP"
        );

        let legit_resp = http
            .get(format!("{base}/v1/admin/invoices"))
            .header("X-Forwarded-For", "198.51.100.10")
            .header("X-Admin-Key", "dev-admin-key")
            .send()
            .await
            .unwrap();
        assert_eq!(legit_resp.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn end_to_end_treasury_amount_and_isolated_payout_signer_flow() {
        let raw = include_str!("../config.testnet.toml");
        let mut cfg: AppConfig = toml::from_str(raw).unwrap();
        cfg.chains.eth.treasury_address = Some("0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into());
        cfg.chains.eth.treasury_max_fiat = Some("25".into());
        cfg.payouts.enabled = true;
        cfg.payouts.signer_key = "dev-signer-key-isolated".into();
        cfg.payouts.policy.destination_allowlist = vec![
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8".into(),
            "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC".into(),
        ];
        cfg.payouts.policy.require_allowlist = true;
        cfg.payouts
            .policy
            .max_single_amount
            .insert("USDT".into(), "100".into());
        cfg.payouts
            .policy
            .auto_approve_max_amount
            .insert("USDT".into(), "20".into());
        cfg.validate().unwrap();

        let storage = Storage::connect(":memory:").await.unwrap();
        let http_client = reqwest::Client::new();
        let chains = ChainRegistry::build(&cfg, http_client.clone()).unwrap();
        let pricing = PricingService::new(http_client.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http_client.clone(), cfg.alerts.clone(), cfg.server.network);
        let (tx_events, _) = broadcast::channel(32);

        let state = AppState {
            cfg: cfg.clone(),
            storage: storage.clone(),
            chains,
            pricing,
            alerts,
            rate_limiter: RateLimiter::new(100),
            auth_fail_limiter: RateLimiter::new(20),
            sse_tracker: SseTracker::new(64, 8),
            health_cache: Arc::new(Mutex::new(None)),
            tx_events,
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });

        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. Two small-order (10 USD <= 25) ETH USDT invoices auto-route to single treasury with unique exact amounts
        let inv_a: Value = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "10.00"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_b: Value = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "10.00"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();

        assert_eq!(inv_a["address_mode"], "treasury_amount");
        assert_eq!(inv_b["address_mode"], "treasury_amount");
        assert_eq!(
            inv_a["deposit_address"],
            "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
        );
        assert_eq!(inv_a["deposit_address"], inv_b["deposit_address"]);
        let amt_a = Decimal::from_str(inv_a["expected_amount"].as_str().unwrap()).unwrap();
        let amt_b = Decimal::from_str(inv_b["expected_amount"].as_str().unwrap()).unwrap();
        assert!(
            amt_a > Decimal::from(10) && amt_a <= Decimal::from_str("10.05").unwrap(),
            "TreasuryAmount must allocate a random non-zero suffix in (10, 10.05], got {amt_a}"
        );
        assert!(
            amt_b > Decimal::from(10) && amt_b <= Decimal::from_str("10.05").unwrap(),
            "TreasuryAmount must allocate a random non-zero suffix in (10, 10.05], got {amt_b}"
        );
        assert_ne!(amt_a, amt_b);
        assert!(inv_a.get("derivation_index").is_none());

        // 2. Larger order (50 USD > 25) stays on per-order watch-only HD derived address
        let inv_big: Value = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "fiat_currency": "USD",
                "fiat_amount": "50.00"
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(inv_big["address_mode"], "derived");
        assert!(inv_big["derivation_index"].as_i64().is_some());

        // 3. Explicit treasury_amount on native ETH returns 400 Bad Request
        let bad_native = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "ETH",
                "crypto_amount": "0.1",
                "address_mode": "treasury_amount"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_native.status(), StatusCode::BAD_REQUEST);

        // 4. Signer endpoint rejects api_key and admin_key (strict privilege separation)
        let unauth_signer = http
            .post(format!("{base}/v1/signer/lease"))
            .header("X-Admin-Key", "dev-admin-key")
            .json(&serde_json::json!({ "worker_id": "w1" }))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_signer.status(), StatusCode::UNAUTHORIZED);

        // 5. Policy violation: non-allowlisted destination rejected
        let bad_dest = http
            .post(format!("{base}/v1/payouts"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "to_address": "0x000000000000000000000000000000000000dEaD",
                "amount": "5"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_dest.status(), StatusCode::BAD_REQUEST);

        // 6. Simulate overpayment on inv_big and trigger one-click Admin Refund (50 USDT > auto-approve 20 -> pending_approval)
        let inv_big_id = inv_big["id"].as_str().unwrap();
        let sim_resp = http
            .post(format!(
                "{base}/v1/admin/invoices/{inv_big_id}/simulate-payment"
            ))
            .header("X-Admin-Key", "dev-admin-key")
            .json(&serde_json::json!({ "amount": "75.00" }))
            .send()
            .await
            .unwrap();
        assert_eq!(sim_resp.status(), StatusCode::OK);

        let refund_resp = http
            .post(format!("{base}/v1/admin/invoices/{inv_big_id}/refund"))
            .header("X-Admin-Key", "dev-admin-key")
            .header("Idempotency-Key", "refund-inv-big-1")
            .json(&serde_json::json!({
                "to_address": "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(refund_resp.status(), StatusCode::CREATED);
        let refund: Value = refund_resp.json().await.unwrap();
        assert_eq!(refund["kind"], "refund");
        assert_eq!(refund["amount"], "25"); // Automatically defaulted to overpaid excess (75 - 50 = 25)!
        assert_eq!(refund["status"], "pending_approval");
        let refund_id = refund["id"].as_str().unwrap();

        // 7. Admin approves refund -> Signer leases atomically -> Second concurrent lease gets null
        let approved: Value = http
            .post(format!("{base}/v1/admin/payouts/{refund_id}/approve"))
            .header("X-Admin-Key", "dev-admin-key")
            .json(&serde_json::json!({ "approved_by": "ops@test" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(approved["status"], "approved");

        let lease1: Value = http
            .post(format!("{base}/v1/signer/lease"))
            .header("X-Signer-Key", "dev-signer-key-isolated")
            .json(&serde_json::json!({ "worker_id": "signer-1", "chains": ["eth"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(lease1["payout"]["id"], refund_id);
        let lease_token = lease1["payout"]["lease_token"]
            .as_str()
            .unwrap()
            .to_string();

        let lease2: Value = http
            .post(format!("{base}/v1/signer/lease"))
            .header("X-Signer-Key", "dev-signer-key-isolated")
            .json(&serde_json::json!({ "worker_id": "signer-2", "chains": ["eth"] }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            lease2["payout"].is_null(),
            "concurrent signer must not double-lease"
        );

        // 8. Signer reports broadcasted & confirmed -> automatically backfills invoice.refund_tx_hash & resolves exception!
        let bcast = http
            .post(format!("{base}/v1/signer/payouts/{refund_id}/broadcasted"))
            .header("X-Signer-Key", "dev-signer-key-isolated")
            .json(&serde_json::json!({
                "lease_token": lease_token,
                "tx_hash": "0xrefundtxhash0000000000000000000000000000000000000000000000000001"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bcast.status(), StatusCode::OK);

        let conf = http
            .post(format!("{base}/v1/signer/payouts/{refund_id}/confirmed"))
            .header("X-Signer-Key", "dev-signer-key-isolated")
            .json(&serde_json::json!({
                "lease_token": lease_token,
                "fee_atomic": "21000000000000"
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(conf.status(), StatusCode::OK);

        let inv_after = storage.get_invoice(inv_big_id).await.unwrap().unwrap();
        assert_eq!(
            inv_after.refund_tx_hash.as_deref(),
            Some("0xrefundtxhash0000000000000000000000000000000000000000000000000001")
        );
        assert!(inv_after.resolved_at.is_some());
    }

    #[tokio::test]
    async fn stealth_hardening_hides_metadata_gates_catalog_admin_ui_and_uses_opaque_ids() {
        let mut cfg = AppConfig::load("config.testnet.toml").unwrap();
        let db_file = tempfile::NamedTempFile::new().unwrap();
        cfg.server.db_path = db_file.path().to_string_lossy().to_string();
        cfg.server.expose_admin_ui = Some(false);
        cfg.server.expose_public_catalog = Some(false);

        let static_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            static_dir.path().join("index.html"),
            "<!doctype html><title>Checkout</title>",
        )
        .unwrap();
        cfg.server.static_dir = Some(static_dir.path().to_string_lossy().to_string());

        let storage = Storage::connect(&cfg.server.db_path).await.unwrap();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let chains = ChainRegistry::build(&cfg, http_client.clone()).unwrap();
        let pricing = PricingService::new(http_client.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http_client.clone(), cfg.alerts.clone(), cfg.server.network);
        let (tx_events, _) = broadcast::channel(16);
        let state = AppState {
            cfg: cfg.clone(),
            storage,
            chains,
            pricing,
            alerts,
            rate_limiter: RateLimiter::new(0),
            auth_fail_limiter: RateLimiter::new(100),
            sse_tracker: SseTracker::new(0, 0),
            health_cache: Arc::new(Mutex::new(None)),
            tx_events,
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. Public /v1/health returns minimal {"status":"ok"} with zero network/chain/pool metadata
        let health: Value = http
            .get(format!("{base}/v1/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(health, serde_json::json!({ "status": "ok" }));

        // 2. /v1/admin/health requires X-Admin-Key
        let unauth_health = http
            .get(format!("{base}/v1/admin/health"))
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_health.status(), StatusCode::UNAUTHORIZED);

        // 3. expose_public_catalog = false blocks anonymous /v1/assets and /v1/rates, allows authenticated callers
        let unauth_assets = http.get(format!("{base}/v1/assets")).send().await.unwrap();
        assert_eq!(unauth_assets.status(), StatusCode::UNAUTHORIZED);
        let auth_assets = http
            .get(format!("{base}/v1/assets"))
            .header("X-Api-Key", "dev-api-key")
            .send()
            .await
            .unwrap();
        assert_eq!(auth_assets.status(), StatusCode::OK);

        // 4. expose_admin_ui = false returns 404 on / and /admin while still serving /pay/<id>
        assert_eq!(
            http.get(format!("{base}/")).send().await.unwrap().status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            http.get(format!("{base}/admin"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        let checkout_html = http
            .get(format!("{base}/pay/deadbeef"))
            .send()
            .await
            .unwrap();
        assert_eq!(checkout_html.status(), StatusCode::OK);

        // 5. Created invoice & checkout session IDs are pure 32-char opaque hex (no inv_ / cs_ prefix)
        let inv: Value = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "crypto_amount": "10",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_id = inv["id"].as_str().unwrap();
        assert_eq!(inv_id.len(), 32);
        assert!(inv_id.chars().all(|c| c.is_ascii_hexdigit()));

        let sess: Value = http
            .post(format!("{base}/v1/checkout/sessions"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "fiat_currency": "USD",
                "fiat_amount": "15.00",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sess_id = sess["id"].as_str().unwrap();
        assert_eq!(sess_id.len(), 32);
        assert!(sess_id.chars().all(|c| c.is_ascii_hexdigit()));
    }

    #[tokio::test]
    async fn headless_mode_locks_down_all_endpoints_and_disables_static_ui() {
        let mut cfg = AppConfig::load("config.testnet.toml").unwrap();
        let db_file = tempfile::NamedTempFile::new().unwrap();
        cfg.server.db_path = db_file.path().to_string_lossy().to_string();
        cfg.server.headless = true;

        let static_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            static_dir.path().join("index.html"),
            "<!doctype html><title>ShouldNeverBeServed</title>",
        )
        .unwrap();
        cfg.server.static_dir = Some(static_dir.path().to_string_lossy().to_string());

        let storage = Storage::connect(&cfg.server.db_path).await.unwrap();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let chains = ChainRegistry::build(&cfg, http_client.clone()).unwrap();
        let pricing = PricingService::new(http_client.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http_client.clone(), cfg.alerts.clone(), cfg.server.network);
        let (tx_events, _) = broadcast::channel(16);
        let state = AppState {
            cfg: cfg.clone(),
            storage,
            chains,
            pricing,
            alerts,
            rate_limiter: RateLimiter::new(0),
            auth_fail_limiter: RateLimiter::new(100),
            sse_tracker: SseTracker::new(0, 0),
            health_cache: Arc::new(Mutex::new(None)),
            tx_events,
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });

        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. All UI routes return 404 even when static_dir is populated
        for path in ["/", "/admin", "/pay/abc", "/checkout/abc"] {
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND,
                "expected 404 for {path} in headless mode"
            );
        }

        // 2. Create invoice -> checkout_url is omitted in headless mode
        let inv: Value = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "crypto_amount": "12.50",
                "metadata": { "sku": "VIP" },
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let inv_id = inv["id"].as_str().unwrap();
        assert!(inv.get("checkout_url").is_none());

        // 3. Anonymous reads on invoice, SSE, session, assets, rates all return 401
        assert_eq!(
            http.get(format!("{base}/v1/invoices/{inv_id}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(format!("{base}/v1/invoices/{inv_id}/events"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.get(format!("{base}/v1/assets"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        // 4. Authenticated backend reads succeed and include full merchant fields (metadata)
        let fetched: Value = http
            .get(format!("{base}/v1/invoices/{inv_id}"))
            .header("X-Api-Key", "dev-api-key")
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(fetched["metadata"]["sku"], "VIP");
        assert!(fetched.get("checkout_url").is_none());

        // 5. Checkout session also omits checkout_url and enforces auth on GET & /select
        let sess: Value = http
            .post(format!("{base}/v1/checkout/sessions"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "fiat_currency": "USD",
                "fiat_amount": "20.00",
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let sess_id = sess["id"].as_str().unwrap();
        assert!(sess.get("checkout_url").is_none());
        assert_eq!(
            http.get(format!("{base}/v1/checkout/sessions/{sess_id}"))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            http.post(format!("{base}/v1/checkout/sessions/{sess_id}/select"))
                .json(&serde_json::json!({ "chain": "eth", "asset": "USDT" }))
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        let auth_sess = http
            .get(format!("{base}/v1/checkout/sessions/{sess_id}"))
            .header("X-Api-Key", "dev-api-key")
            .send()
            .await
            .unwrap();
        assert_eq!(auth_sess.status(), StatusCode::OK);
    }

    #[test]
    fn xff_right_to_left_parsing_and_csv_formula_neutralization() {
        // Spoofed leftmost X-Forwarded-For must be ignored; rightmost untrusted hop wins
        let mut headers = HeaderMap::new();
        headers.append(
            "x-forwarded-for",
            "1.2.3.4, 198.51.100.22, 10.0.0.5".parse().unwrap(),
        );
        let peer: SocketAddr = "127.0.0.1:44321".parse().unwrap();
        let trusted = vec!["127.0.0.1".to_string(), "10.0.0.5".to_string()];
        assert_eq!(resolve_client_ip(peer, &headers, &trusted), "198.51.100.22");

        // Untrusted direct peer cannot spoof XFF at all
        assert_eq!(
            resolve_client_ip("203.0.113.9:12345".parse().unwrap(), &headers, &trusted),
            "203.0.113.9"
        );

        // CSV formula injection prefixes must be neutralized with leading single quote
        assert_eq!(csv_escape("=CMD|' /C calc'!A0"), "'=CMD|' /C calc'!A0");
        assert_eq!(csv_escape("+1+1"), "'+1+1");
        assert_eq!(csv_escape("-2+3"), "'-2+3");
        assert_eq!(csv_escape("@SUM(A1:A2)"), "'@SUM(A1:A2)");
        assert_eq!(csv_escape("normal_order_123"), "normal_order_123");
    }

    #[tokio::test]
    async fn rest_api_rejects_reserved_metadata_and_stealth_blocks_index_html() {
        let mut cfg: AppConfig = toml::from_str(include_str!("../config.testnet.toml")).unwrap();
        cfg.server.db_path = ":memory:".into();
        cfg.server.expose_admin_ui = Some(false);
        cfg.payouts.enabled = true;
        let static_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            static_dir.path().join("index.html"),
            "<!doctype html><title>AdminUI</title>",
        )
        .unwrap();
        cfg.server.static_dir = Some(static_dir.path().to_string_lossy().to_string());

        let storage = Storage::connect(&cfg.server.db_path).await.unwrap();
        let http_client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let chains = ChainRegistry::build(&cfg, http_client.clone()).unwrap();
        let pricing = PricingService::new(http_client.clone(), cfg.pricing.clone());
        let alerts = AlertService::new(http_client.clone(), cfg.alerts.clone(), cfg.server.network);
        let (tx_events, _) = broadcast::channel(16);
        let state = AppState {
            cfg: cfg.clone(),
            storage,
            chains,
            pricing,
            alerts,
            rate_limiter: RateLimiter::new(0),
            auth_fail_limiter: RateLimiter::new(100),
            sse_tracker: SseTracker::new(0, 0),
            health_cache: Arc::new(Mutex::new(None)),
            tx_events,
            watcher_wakeup: Arc::new(Notify::new()),
            webhook_wakeup: Arc::new(Notify::new()),
        };

        let app = build_router(state);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await;
        });
        let base = format!("http://{addr}");
        let http = reqwest::Client::new();

        // 1. Reserved `_epay` metadata key injection must be rejected on REST invoice creation
        let resp = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "crypto_amount": "10",
                "metadata": { "_epay": { "notify_url": "https://evil.test/cb" } }
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 2. When expose_admin_ui = false, `/index.html`, `/admin`, and `/Admin` must all 404
        for path in ["/index.html", "/admin", "/Admin"] {
            assert_eq!(
                http.get(format!("{base}{path}"))
                    .send()
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND,
                "expected 404 for {path} when expose_admin_ui = false"
            );
        }

        // 3. Conflicting Idempotency-Key parameters on POST /v1/invoices must return 409 Conflict
        let ok_idem = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .header("Idempotency-Key", "idem-conflict-1")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "crypto_amount": "10",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(ok_idem.status(), StatusCode::CREATED);
        let bad_idem = http
            .post(format!("{base}/v1/invoices"))
            .header("X-Api-Key", "dev-api-key")
            .header("Idempotency-Key", "idem-conflict-1")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "crypto_amount": "99",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(bad_idem.status(), StatusCode::CONFLICT);

        // 4. Pre-auth middleware rejects unauthenticated POST /v1/admin/sol-pool with 401 even on malformed JSON
        let unauth_pool = http
            .post(format!("{base}/v1/admin/sol-pool"))
            .header("Content-Type", "application/json")
            .body("{not-even-valid-json")
            .send()
            .await
            .unwrap();
        assert_eq!(unauth_pool.status(), StatusCode::UNAUTHORIZED);

        // 5. Merchant api_key must NOT be able to view or cancel an admin-created Sweep payout
        let sweep_resp = http
            .post(format!("{base}/v1/payouts"))
            .header("X-Api-Key", "dev-admin-key")
            .json(&serde_json::json!({
                "chain": "eth",
                "asset": "USDT",
                "kind": "sweep",
                "to_address": "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
                "amount": "20",
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(sweep_resp.status(), StatusCode::CREATED);
        let sweep_body: Value = sweep_resp.json().await.unwrap();
        let sweep_id = sweep_body["id"].as_str().unwrap();

        assert_eq!(
            http.get(format!("{base}/v1/payouts/{sweep_id}"))
                .header("X-Api-Key", "dev-api-key")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            http.post(format!("{base}/v1/payouts/{sweep_id}/cancel"))
                .header("X-Api-Key", "dev-api-key")
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }

    #[test]
    fn resolve_client_ip_resists_obs_text_and_xff_spoofing_and_csv_blocks_lf_formula() {
        use axum::http::HeaderValue;
        let peer: SocketAddr = "10.0.0.5:43210".parse().unwrap();
        let trusted = vec!["10.0.0.0/8".to_string()];

        // 1. obs-text byte (0x80) in attacker prefix MUST NOT drop proxy-appended real IP or fall back to X-Real-IP
        let mut h1 = HeaderMap::new();
        h1.insert(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\x80evil, 198.51.100.77").unwrap(),
        );
        h1.insert("x-real-ip", HeaderValue::from_static("1.1.1.1"));
        assert_eq!(resolve_client_ip(peer, &h1, &trusted), "198.51.100.77");

        // 2. Multiple XFF headers where last header has obs-text + real IP: real IP wins, not spoofed first header
        let mut h2 = HeaderMap::new();
        h2.append("x-forwarded-for", HeaderValue::from_static("2.2.2.2"));
        h2.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(b"\x80bad, 198.51.100.88:55555").unwrap(),
        );
        assert_eq!(resolve_client_ip(peer, &h2, &trusted), "198.51.100.88");

        // 3. Unparseable rightmost XFF hop fails closed to peer IP (never trusts earlier spoofed entry or X-Real-IP)
        let mut h3 = HeaderMap::new();
        h3.insert("x-forwarded-for", HeaderValue::from_static("2.2.2.2, garbage"));
        h3.insert("x-real-ip", HeaderValue::from_static("3.3.3.3"));
        assert_eq!(resolve_client_ip(peer, &h3, &trusted), "10.0.0.5");

        // 4. Multiple X-Real-IP headers use the LAST (proxy-appended) value, and bracketed IPv6 works
        let mut h4 = HeaderMap::new();
        h4.append("x-real-ip", HeaderValue::from_static("9.9.9.9"));
        h4.append("x-real-ip", HeaderValue::from_static("[2001:db8:1:2::99]"));
        assert_eq!(resolve_client_ip(peer, &h4, &trusted), "2001:db8:1:2::/64");

        // 5. CSV formula injection guard catches LF + formula and pipe prefixes
        assert!(csv_escape("\n=HYPERLINK(\"http://evil\")").starts_with("\"'"));
        assert!(csv_escape("  |cmd").starts_with('\''));
    }
}
