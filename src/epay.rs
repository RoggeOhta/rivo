use crate::api::{
    AppState, CreateCheckoutSessionInput, CreateInvoiceInput, create_checkout_session_core,
    create_invoice_core, resolve_client_ip,
};
use crate::config::EpayConfig;
use crate::domain::{Invoice, InvoiceStatus, Network};
use crate::security::{constant_time_eq, parse_http_url};
use crate::storage::Storage;
use rust_decimal::Decimal;
use std::str::FromStr;
use axum::extract::{ConnectInfo, DefaultBodyLimit, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Form, Json, Router};
use md5::{Digest, Md5};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::net::SocketAddr;
use std::sync::OnceLock;
use std::time::Duration;

fn epay_order_lock(out_trade_no: &str) -> &'static tokio::sync::Mutex<()> {
    static STRIPES: OnceLock<[tokio::sync::Mutex<()>; 64]> = OnceLock::new();
    let stripes = STRIPES.get_or_init(|| std::array::from_fn(|_| tokio::sync::Mutex::new(())));
    let mut h = std::collections::hash_map::DefaultHasher::new();
    out_trade_no.hash(&mut h);
    &stripes[(h.finish() as usize) % stripes.len()]
}

/// RAII guard that releases a newly reserved `epay_orders` slot if the request is dropped/cancelled
/// before the invoice or checkout session commits (safe because `release_epay_order_slot` checks
/// that neither invoice nor session exists before deleting the slot).
struct EpayOrderSlotGuard {
    storage: Storage,
    network: Network,
    out_trade_no: String,
    slot_token: String,
    committed: bool,
}

impl Drop for EpayOrderSlotGuard {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        let storage = self.storage.clone();
        let network = self.network;
        let out_trade_no = self.out_trade_no.clone();
        let slot_token = self.slot_token.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = storage
                    .release_epay_order_slot(network, &out_trade_no, &slot_token)
                    .await;
            });
        }
    }
}

fn validate_epay_basic_params(
    money: &str,
    notify_url: Option<&str>,
    return_url: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    let dec = Decimal::from_str(money.trim())
        .map_err(|_| (StatusCode::BAD_REQUEST, format!("invalid money: {money}")))?;
    if dec <= Decimal::ZERO {
        return Err((StatusCode::BAD_REQUEST, "money must be > 0".into()));
    }
    if let Some(u) = notify_url {
        parse_http_url(u)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid notify_url: {e}")))?;
    }
    if let Some(u) = return_url {
        parse_http_url(u)
            .map_err(|e| (StatusCode::BAD_REQUEST, format!("invalid return_url: {e}")))?;
    }
    Ok(())
}

pub const EPAY_EVENT_TYPE: &str = "epay.notify";
const MAX_EPAY_PARAMS: usize = 32;
const ALLOWED_EPAY_KEYS: &[&str] = &[
    "pid",
    "type",
    "out_trade_no",
    "notify_url",
    "return_url",
    "name",
    "money",
    "param",
    "sitename",
    "clientip",
    "device",
    "sign",
    "sign_type",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpayMeta {
    pub pid: String,
    pub pay_type: String,
    pub name: String,
    pub money: String,
    #[serde(default)]
    pub param: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EpayNotifyPayload {
    pub pid: String,
    pub trade_no: String,
    pub out_trade_no: String,
    pub pay_type: String,
    pub name: String,
    pub money: String,
    #[serde(default)]
    pub param: Option<String>,
}

pub fn epay_routes() -> Router<AppState> {
    Router::new()
        .route("/submit.php", get(submit_get).post(submit_post))
        .route("/mapi.php", get(mapi_get).post(mapi_post))
        .route("/api.php", get(api_query))
        .layer(DefaultBodyLimit::max(16 * 1024))
}

/// Standard EPay MD5 signature: filter empty values, `sign`, and `sign_type`, sort keys in ASCII order, join as `k=v&...`, then append the merchant secret key
pub fn epay_md5_sign(params: &BTreeMap<String, String>, key: &str) -> String {
    let mut query = String::new();
    for (k, v) in params {
        if k == "sign" || k == "sign_type" || v.is_empty() {
            continue;
        }
        if !query.is_empty() {
            query.push('&');
        }
        query.push_str(k);
        query.push('=');
        query.push_str(v);
    }
    query.push_str(key);

    let mut hasher = Md5::new();
    hasher.update(query.as_bytes());
    hex::encode(hasher.finalize())
}

pub fn verify_epay_sign(params: &BTreeMap<String, String>, key: &str) -> bool {
    let Some(provided) = params.get("sign") else {
        return false;
    };
    let expected = epay_md5_sign(params, key);
    constant_time_eq_ascii_ignore_case(provided.trim().as_bytes(), expected.as_bytes())
}

fn constant_time_eq_ascii_ignore_case(a: &[u8], b: &[u8]) -> bool {
    let a_lc: Vec<u8> = a.iter().map(u8::to_ascii_lowercase).collect();
    let b_lc: Vec<u8> = b.iter().map(u8::to_ascii_lowercase).collect();
    constant_time_eq(&a_lc, &b_lc)
}

/// Validates incoming EPay parameters against MD5 delimiter smuggling (`&` / `=` merging/splitting
/// adjacent sorted keys without knowing `epay.key`) and excessive parameter flooding.
fn validate_epay_params(raw: &HashMap<String, String>) -> Result<BTreeMap<String, String>, (StatusCode, String)> {
    if raw.len() > MAX_EPAY_PARAMS {
        return Err((StatusCode::BAD_REQUEST, "too many epay parameters".into()));
    }
    let mut params = BTreeMap::new();
    for (k, v) in raw {
        if !ALLOWED_EPAY_KEYS.contains(&k.as_str()) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("unsupported epay parameter '{k}'"),
            ));
        }
        // Only URL/opaque passthrough fields may legally contain query characters, and even those
        // must not smuggle adjacent EPay signing keys (e.g. `&money=`, `&notify_url=`, `&type=`).
        let is_url_or_param = matches!(k.as_str(), "notify_url" | "return_url" | "param");
        if !is_url_or_param && (v.contains('&') || v.contains('=')) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("epay parameter '{k}' contains forbidden delimiter characters"),
            ));
        }
        if is_url_or_param {
            let lower = v.to_ascii_lowercase();
            // Dynamically guard against smuggling ANY known EPay signing key (including `&sitename=`,
            // `&money=`, `&notify_url=`, `&return_url=`, etc.) inside query-bearing values.
            for key in ALLOWED_EPAY_KEYS {
                let pattern = format!("&{key}=");
                if lower.contains(&pattern) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("epay parameter '{k}' contains forbidden parameter smuggling sequence"),
                    ));
                }
            }
        }
        params.insert(k.clone(), v.clone());
    }
    Ok(params)
}

pub fn extract_epay_meta(invoice: &Invoice) -> Option<EpayMeta> {
    let val = invoice.metadata.as_ref()?.get("_epay")?;
    serde_json::from_value(val.clone()).ok()
}

pub fn build_epay_notify_payload(invoice: &Invoice) -> Option<EpayNotifyPayload> {
    let meta = extract_epay_meta(invoice)?;
    let out_trade_no = invoice
        .external_id
        .clone()
        .unwrap_or_else(|| invoice.id.clone());
    Some(EpayNotifyPayload {
        pid: meta.pid,
        trade_no: invoice.id.clone(),
        out_trade_no,
        pay_type: meta.pay_type,
        name: meta.name,
        money: meta.money,
        param: meta.param,
    })
}

pub fn build_signed_epay_url(
    base_url: &str,
    payload: &EpayNotifyPayload,
    key: &str,
) -> Result<String, String> {
    let mut params = BTreeMap::new();
    params.insert("pid".into(), payload.pid.clone());
    params.insert("trade_no".into(), payload.trade_no.clone());
    params.insert("out_trade_no".into(), payload.out_trade_no.clone());
    params.insert("type".into(), payload.pay_type.clone());
    params.insert("name".into(), payload.name.clone());
    params.insert("money".into(), payload.money.clone());
    params.insert("trade_status".into(), "TRADE_SUCCESS".into());
    if let Some(ref p) = payload.param
        && !p.is_empty()
    {
        params.insert("param".into(), p.clone());
    }

    let sign = epay_md5_sign(&params, key);
    let mut url =
        Url::parse(base_url).map_err(|e| format!("invalid epay url '{base_url}': {e}"))?;
    {
        let mut pairs = url.query_pairs_mut();
        for (k, v) in &params {
            pairs.append_pair(k, v);
        }
        pairs.append_pair("sign", &sign);
        pairs.append_pair("sign_type", "MD5");
    }
    Ok(url.into())
}

/// If the invoice originated from EPay and is settled on time (`Paid`), construct a server-side MD5-signed synchronous return_url.
/// Never signs `LatePaid` (expired/cancelled invoices) as `TRADE_SUCCESS` to prevent 24h free price-option abuse.
pub fn maybe_sign_epay_return_url(invoice: &Invoice, cfg: &EpayConfig) -> Option<String> {
    if !cfg.enabled || invoice.status != InvoiceStatus::Paid {
        return invoice.return_url.clone();
    }
    let raw_return = invoice.return_url.as_deref()?;
    let Some(payload) = build_epay_notify_payload(invoice) else {
        return Some(raw_return.to_string());
    };
    build_signed_epay_url(raw_return, &payload, &cfg.key)
        .ok()
        .or_else(|| Some(raw_return.to_string()))
}

/// Deliver an EPay async notification (HTTP GET, expecting `success` in the response body)
pub async fn deliver_epay_notify(
    http: &Client,
    notify_url: &str,
    payload_json: &str,
    epay_key: &str,
) -> Result<(), String> {
    let payload: EpayNotifyPayload = serde_json::from_str(payload_json)
        .map_err(|e| format!("invalid epay outbox payload: {e}"))?;
    let signed_url = build_signed_epay_url(notify_url, &payload, epay_key)?;
    let mut resp = http
        .get(signed_url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.without_url().to_string())?;
    let status = resp.status();

    // Stream at most 4 KiB to prevent OOM from malicious/misconfigured huge responses
    const MAX_EPAY_BODY: usize = 4096;
    let mut buf = Vec::with_capacity(256);
    while let Ok(Some(chunk)) = resp.chunk().await {
        let remaining = MAX_EPAY_BODY.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        if buf.len() >= MAX_EPAY_BODY {
            break;
        }
    }
    let body = String::from_utf8_lossy(&buf);
    if status.is_success() && body.trim().eq_ignore_ascii_case("success") {
        Ok(())
    } else {
        // Do not persist or alert raw upstream response body to prevent SSRF data exfiltration
        Err(format!(
            "epay notify rejected (HTTP {status}; expected 'success' body)"
        ))
    }
}

async fn submit_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(raw): Query<HashMap<String, String>>,
) -> Response {
    handle_submit(state, peer, headers, raw).await
}

async fn submit_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(raw): Form<HashMap<String, String>>,
) -> Response {
    handle_submit(state, peer, headers, raw).await
}

async fn handle_submit(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
    raw: HashMap<String, String>,
) -> Response {
    if state.cfg.epay.use_checkout_session {
        let pay_type = raw
            .get("type")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let should_session =
            pay_type == "crypto" || !state.cfg.epay.channels.contains_key(&pay_type);
        if should_session {
            return match create_epay_checkout_session(&state, peer, &headers, raw).await {
                Ok(session_id) => Redirect::to(&format!("/checkout/{session_id}")).into_response(),
                Err((status, msg)) => {
                    (status, Json(serde_json::json!({ "code": -1, "msg": msg }))).into_response()
                }
            };
        }
    }

    match create_epay_invoice(&state, peer, &headers, raw).await {
        Ok(inv) => Redirect::to(&format!("/pay/{}", inv.id)).into_response(),
        Err((status, msg)) => {
            (status, Json(serde_json::json!({ "code": -1, "msg": msg }))).into_response()
        }
    }
}

fn check_epay_signed_auth(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    raw: &HashMap<String, String>,
) -> Result<(BTreeMap<String, String>, String), (StatusCode, String)> {
    let epay = &state.cfg.epay;
    if !epay.enabled {
        return Err((StatusCode::NOT_FOUND, "epay adapter is disabled".into()));
    }
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let fail_bucket = format!("auth_fail:{client_ip}");
    if state.auth_fail_limiter.is_limited(&fail_bucket).is_some() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many failed authentication attempts from this IP; retry later".into(),
        ));
    }
    let params = validate_epay_params(raw)?;
    let pid = params.get("pid").map(String::as_str).unwrap_or_default();
    if !constant_time_eq(pid.as_bytes(), epay.pid.as_bytes()) {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return Err((StatusCode::UNAUTHORIZED, "invalid epay pid".into()));
    }
    if !verify_epay_sign(&params, &epay.key) {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid epay MD5 signature".into(),
        ));
    }
    let pid_owned = pid.to_string();
    Ok((params, pid_owned))
}

async fn create_epay_checkout_session(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    raw: HashMap<String, String>,
) -> Result<String, (StatusCode, String)> {
    let (params, pid) = check_epay_signed_auth(state, peer, headers, &raw)?;
    let epay = &state.cfg.epay;
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let ip_bucket = format!("epay_submit:{client_ip}");
    if state.rate_limiter.check_public(&ip_bucket).is_err() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for epay checkout".into(),
        ));
    }
    let out_trade_no = params
        .get("out_trade_no")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing out_trade_no".into()))?
        .to_string();
    let money = params
        .get("money")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing money".into()))?
        .to_string();
    let pay_type = params
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "crypto".into());
    let name = params
        .get("name")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| out_trade_no.clone());
    let notify_url = params.get("notify_url").cloned().filter(|s| !s.is_empty());
    let return_url = params.get("return_url").cloned().filter(|s| !s.is_empty());
    let param = params.get("param").cloned().filter(|s| !s.is_empty());
    validate_epay_basic_params(&money, notify_url.as_deref(), return_url.as_deref())?;

    // Fast read-only short-circuit when global `epay:{pid}` bucket is already saturated:
    // avoids acquiring SQLite BEGIN IMMEDIATE write locks twice (INSERT + DELETE) on rejected bursts.
    if state.rate_limiter.is_limited(&format!("epay:{pid}")).is_some() {
        let exists = state
            .storage
            .find_checkout_session_by_idempotency(
                state.cfg.server.network,
                &format!("epay-sess:{out_trade_no}"),
            )
            .await
            .ok()
            .flatten()
            .is_some();
        if !exists {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded for epay checkout".into(),
            ));
        }
    }

    let epay_meta = EpayMeta {
        pid: pid.to_string(),
        pay_type,
        name,
        money: money.clone(),
        param,
    };

    let _epay_guard = epay_order_lock(&out_trade_no).lock().await;

    // Atomically reserve `out_trade_no` in `epay_orders` inside BEGIN IMMEDIATE so concurrent
    // `/submit.php` and `/mapi.php` calls can NEVER race to create duplicate active price locks.
    let now_ts = chrono::Utc::now().timestamp();
    let slot_token = format!("sess:{}", uuid::Uuid::new_v4().simple());
    let mut slot_guard = EpayOrderSlotGuard {
        storage: state.storage.clone(),
        network: state.cfg.server.network,
        out_trade_no: out_trade_no.clone(),
        slot_token: slot_token.clone(),
        committed: true,
    };
    let reserved_new = match state
        .storage
        .reserve_epay_order_slot(
            state.cfg.server.network,
            &out_trade_no,
            "session",
            &slot_token,
            now_ts,
        )
        .await
    {
        Ok(None) => {
            slot_guard.committed = false;
            true
        }
        Ok(Some((existing_kind, _))) if existing_kind == "session" => false,
        Ok(Some((existing_kind, _))) => {
            return Err((
                StatusCode::CONFLICT,
                format!("out_trade_no '{out_trade_no}' was already reserved as '{existing_kind}'"),
            ));
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("epay order reservation failed: {e}"),
            ));
        }
    };
    // Only charge the global `epay:{pid}` bucket when creating a brand-new order so a single buyer
    // replaying one valid signed `/submit.php` URL cannot exhaust the merchant's global rate limit.
    if reserved_new && state.rate_limiter.check(&format!("epay:{pid}")).is_err() {
        let _ = state
            .storage
            .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
            .await;
        slot_guard.committed = true;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for epay checkout".into(),
        ));
    }

    // Legacy backward-compatibility check for orders created before migration 007
    if let Ok(Some(_)) = state
        .storage
        .find_invoice_by_idempotency(state.cfg.server.network, &format!("epay:{out_trade_no}"))
        .await
    {
        if reserved_new {
            let _ = state
                .storage
                .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
                .await;
            slot_guard.committed = true;
        }
        return Err((
            StatusCode::CONFLICT,
            format!("out_trade_no '{out_trade_no}' was already used as a direct invoice"),
        ));
    }

    let input = CreateCheckoutSessionInput {
        fiat_currency: epay.fiat_currency.clone(),
        fiat_amount: money,
        allowed_chains: None,
        allowed_assets: None,
        external_id: Some(out_trade_no.clone()),
        webhook_url: notify_url,
        return_url,
        metadata: Some(serde_json::json!({ "_epay": epay_meta })),
        ttl_secs: None,
        idempotency_key: Some(format!("epay-sess:{out_trade_no}")),
    };

    match create_checkout_session_core(state, input).await {
        Ok((sess, _)) => {
            slot_guard.committed = true;
            Ok(sess.id)
        }
        Err(e) => {
            if reserved_new {
                let _ = state
                    .storage
                    .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
                    .await;
                slot_guard.committed = true;
            }
            Err((e.status, e.message))
        }
    }
}

async fn mapi_get(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(raw): Query<HashMap<String, String>>,
) -> Response {
    handle_mapi(state, peer, headers, raw).await
}

async fn mapi_post(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Form(raw): Form<HashMap<String, String>>,
) -> Response {
    handle_mapi(state, peer, headers, raw).await
}

async fn handle_mapi(
    state: AppState,
    peer: SocketAddr,
    headers: HeaderMap,
    raw: HashMap<String, String>,
) -> Response {
    match create_epay_invoice(&state, peer, &headers, raw).await {
        Ok(inv) => {
            let base = state.cfg.epay.public_base_url.trim_end_matches('/');
            let payurl = if base.is_empty() {
                format!("/pay/{}", inv.id)
            } else {
                format!("{base}/pay/{}", inv.id)
            };
            Json(serde_json::json!({
                "code": 1,
                "msg": "success",
                "trade_no": inv.id,
                "payurl": payurl,
                "qrcode": inv.payment_uri,
            }))
            .into_response()
        }
        Err((status, msg)) => {
            (status, Json(serde_json::json!({ "code": -1, "msg": msg }))).into_response()
        }
    }
}

async fn create_epay_invoice(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    raw: HashMap<String, String>,
) -> Result<Invoice, (StatusCode, String)> {
    let (params, pid) = check_epay_signed_auth(state, peer, headers, &raw)?;
    let epay = &state.cfg.epay;
    let client_ip = resolve_client_ip(peer, headers, &state.cfg.server.trusted_proxies);
    let ip_bucket = format!("epay_mapi:{client_ip}");
    if state.rate_limiter.check_public(&ip_bucket).is_err() {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for epay order creation".into(),
        ));
    }

    let out_trade_no = params
        .get("out_trade_no")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing out_trade_no".into()))?
        .to_string();
    let money = params
        .get("money")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "missing money".into()))?
        .to_string();
    let pay_type = params
        .get("type")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "default".into());
    let name = params
        .get("name")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| out_trade_no.clone());
    let notify_url = params.get("notify_url").cloned().filter(|s| !s.is_empty());
    let return_url = params.get("return_url").cloned().filter(|s| !s.is_empty());
    let param = params.get("param").cloned().filter(|s| !s.is_empty());
    validate_epay_basic_params(&money, notify_url.as_deref(), return_url.as_deref())?;

    let target = epay
        .channels
        .get(&pay_type)
        .or(epay.default_channel.as_ref())
        .ok_or_else(|| {
            (
                StatusCode::BAD_REQUEST,
                format!("unsupported epay type '{pay_type}'"),
            )
        })?;

    if state.rate_limiter.is_limited(&format!("epay:{pid}")).is_some() {
        let exists = state
            .storage
            .find_invoice_by_idempotency(state.cfg.server.network, &format!("epay:{out_trade_no}"))
            .await
            .ok()
            .flatten()
            .is_some();
        if !exists {
            return Err((
                StatusCode::TOO_MANY_REQUESTS,
                "rate limit exceeded for epay order creation".into(),
            ));
        }
    }

    let epay_meta = EpayMeta {
        pid: pid.to_string(),
        pay_type,
        name,
        money: money.clone(),
        param,
    };

    // When checkout sessions are enabled for multi-currency selection and the caller uses a generic/unmapped
    // type (falling back to `default_channel`), refuse cross-endpoint replay of `/submit.php` links on `/mapi.php`
    // unless the channel is explicitly mapped in `epay.channels`.
    if epay.use_checkout_session && !epay.channels.contains_key(&epay_meta.pay_type) {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "epay.use_checkout_session is enabled; generic type '{}' must use /submit.php rather than /mapi.php",
                epay_meta.pay_type
            ),
        ));
    }

    let _epay_guard = epay_order_lock(&out_trade_no).lock().await;

    // Atomically reserve `out_trade_no` in `epay_orders` inside BEGIN IMMEDIATE
    let now_ts = chrono::Utc::now().timestamp();
    let slot_token = format!("inv:{}", uuid::Uuid::new_v4().simple());
    let mut slot_guard = EpayOrderSlotGuard {
        storage: state.storage.clone(),
        network: state.cfg.server.network,
        out_trade_no: out_trade_no.clone(),
        slot_token: slot_token.clone(),
        committed: true,
    };
    let reserved_new = match state
        .storage
        .reserve_epay_order_slot(
            state.cfg.server.network,
            &out_trade_no,
            "invoice",
            &slot_token,
            now_ts,
        )
        .await
    {
        Ok(None) => {
            slot_guard.committed = false;
            true
        }
        Ok(Some((existing_kind, _))) if existing_kind == "invoice" => false,
        Ok(Some((existing_kind, _))) => {
            return Err((
                StatusCode::CONFLICT,
                format!("out_trade_no '{out_trade_no}' was already reserved as '{existing_kind}'"),
            ));
        }
        Err(e) => {
            return Err((
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("epay order reservation failed: {e}"),
            ));
        }
    };
    if reserved_new && state.rate_limiter.check(&format!("epay:{pid}")).is_err() {
        let _ = state
            .storage
            .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
            .await;
        slot_guard.committed = true;
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "rate limit exceeded for epay order creation".into(),
        ));
    }

    // Legacy backward-compatibility check for sessions created before migration 007
    if let Ok(Some(_)) = state
        .storage
        .find_checkout_session_by_idempotency(
            state.cfg.server.network,
            &format!("epay-sess:{out_trade_no}"),
        )
        .await
    {
        if reserved_new {
            let _ = state
                .storage
                .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
                .await;
            slot_guard.committed = true;
        }
        return Err((
            StatusCode::CONFLICT,
            format!("out_trade_no '{out_trade_no}' was already used as a checkout session"),
        ));
    }

    let input = CreateInvoiceInput {
        chain: target.chain,
        asset: target.asset.clone(),
        fiat_currency: Some(epay.fiat_currency.clone()),
        fiat_amount: Some(money),
        crypto_amount: None,
        sol_mode: target.sol_mode,
        address_mode: None,
        external_id: Some(out_trade_no.clone()),
        webhook_url: notify_url,
        return_url,
        metadata: Some(serde_json::json!({ "_epay": epay_meta })),
        ttl_secs: None,
        idempotency_key: Some(format!("epay:{out_trade_no}")),
        checkout_session_id: None,
    };

    match create_invoice_core(state, input).await {
        Ok((inv, _)) => {
            slot_guard.committed = true;
            Ok(inv)
        }
        Err(e) => {
            if reserved_new {
                let _ = state
                    .storage
                    .release_epay_order_slot(state.cfg.server.network, &out_trade_no, &slot_token)
                    .await;
                slot_guard.committed = true;
            }
            Err((e.status, e.message))
        }
    }
}

async fn api_query(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Response {
    let epay = &state.cfg.epay;
    if !epay.enabled {
        return (
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "code": -1, "msg": "epay adapter is disabled" })),
        )
            .into_response();
    }

    let client_ip = resolve_client_ip(peer, &headers, &state.cfg.server.trusted_proxies);
    let fail_bucket = format!("auth_fail:{client_ip}");
    if state.auth_fail_limiter.is_limited(&fail_bucket).is_some() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "code": -1, "msg": "too many failed authentication attempts" })),
        )
            .into_response();
    }

    let act = q.get("act").map(String::as_str).unwrap_or_default();
    if act != "order" {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "code": -1, "msg": "only act=order is supported" })),
        )
            .into_response();
    }
    let pid = q.get("pid").map(String::as_str).unwrap_or_default();
    let key = q.get("key").map(String::as_str).unwrap_or_default();
    if !constant_time_eq(pid.as_bytes(), epay.pid.as_bytes())
        || !constant_time_eq(key.as_bytes(), epay.key.as_bytes())
    {
        let _ = state.auth_fail_limiter.check(&fail_bucket);
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "code": -1, "msg": "invalid pid or key" })),
        )
            .into_response();
    }
    if state
        .rate_limiter
        .check_public(&format!("epay_query:{client_ip}"))
        .is_err()
    {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({ "code": -1, "msg": "rate limit exceeded" })),
        )
            .into_response();
    }

    let inv_res = if let Some(trade_no) = q.get("trade_no").filter(|s| !s.is_empty()) {
        let direct = state
            .storage
            .get_invoice(trade_no)
            .await
            .map(|opt| opt.filter(|i| i.network == state.cfg.server.network));
        match direct {
            Ok(Some(i)) => Ok(Some(i)),
            Ok(None) => {
                // `trade_no` may be a CheckoutSession ID returned before the buyer selected a chain
                if let Ok(Some(sess)) = state.storage.get_checkout_session(trade_no).await
                    && sess.network == state.cfg.server.network
                {
                    if let Some(ref inv_id) = sess.invoice_id {
                        state
                            .storage
                            .get_invoice(inv_id)
                            .await
                            .map(|opt| opt.filter(|i| i.network == state.cfg.server.network))
                    } else if let Some(meta) = sess
                        .metadata
                        .as_ref()
                        .and_then(|m| m.get("_epay"))
                        .and_then(|v| serde_json::from_value::<EpayMeta>(v.clone()).ok())
                    {
                        return Json(serde_json::json!({
                            "code": 1,
                            "msg": "succ",
                            "trade_no": sess.id,
                            "out_trade_no": sess.external_id.unwrap_or_default(),
                            "type": meta.pay_type,
                            "pid": epay.pid,
                            "name": meta.name,
                            "money": meta.money,
                            "status": 0,
                            "param": meta.param.unwrap_or_default(),
                        }))
                        .into_response();
                    } else {
                        Ok(None)
                    }
                } else {
                    Ok(None)
                }
            }
            Err(e) => Err(e),
        }
    } else if let Some(out_trade_no) = q.get("out_trade_no").filter(|s| !s.is_empty()) {
        // Resolve strictly by EPay idempotency namespaces (`epay:{out_trade_no}` / `epay-sess:{out_trade_no}`)
        // so an unrelated REST invoice sharing the same `external_id` can never shadow an EPay order.
        match state
            .storage
            .find_invoice_by_idempotency(state.cfg.server.network, &format!("epay:{out_trade_no}"))
            .await
        {
            Ok(Some(i)) => Ok(Some(i)),
            Ok(None) => match state
                .storage
                .find_checkout_session_by_idempotency(
                    state.cfg.server.network,
                    &format!("epay-sess:{out_trade_no}"),
                )
                .await
            {
                Ok(Some(sess)) => {
                    if let Some(ref inv_id) = sess.invoice_id {
                        state
                            .storage
                            .get_invoice(inv_id)
                            .await
                            .map(|opt| opt.filter(|i| i.network == state.cfg.server.network))
                    } else if let Some(meta) = sess
                        .metadata
                        .as_ref()
                        .and_then(|m| m.get("_epay"))
                        .and_then(|v| serde_json::from_value::<EpayMeta>(v.clone()).ok())
                    {
                        // Return unpaid status: 0 directly from the authoritative `epay-sess:{out_trade_no}`
                        // row so a newer REST checkout session sharing `external_id` can never shadow it.
                        return Json(serde_json::json!({
                            "code": 1,
                            "msg": "succ",
                            "trade_no": sess.id,
                            "out_trade_no": out_trade_no,
                            "type": meta.pay_type,
                            "pid": epay.pid,
                            "name": meta.name,
                            "money": meta.money,
                            "status": 0,
                            "param": meta.param.unwrap_or_default(),
                        }))
                        .into_response();
                    } else {
                        Ok(None)
                    }
                }
                Ok(None) => state
                    .storage
                    .find_invoice_by_external_id(state.cfg.server.network, out_trade_no)
                    .await,
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        }
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "code": -1, "msg": "missing trade_no or out_trade_no" })),
        )
            .into_response();
    };

    let inv = match inv_res {
        Ok(Some(i)) if extract_epay_meta(&i).is_some() => i,
        Ok(Some(_)) | Ok(None) => {
            // When use_checkout_session = true, buyer may not have selected a chain yet; return unpaid status: 0 instead of 404
            if let Some(out_trade_no) = q.get("out_trade_no").filter(|s| !s.is_empty())
                && let Ok(Some(sess)) = state
                    .storage
                    .find_checkout_session_by_external_id(state.cfg.server.network, out_trade_no)
                    .await
                && let Some(meta) = sess
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("_epay"))
                    .and_then(|v| serde_json::from_value::<EpayMeta>(v.clone()).ok())
            {
                return Json(serde_json::json!({
                    "code": 1,
                    "msg": "succ",
                    "trade_no": sess.id,
                    "out_trade_no": out_trade_no,
                    "type": meta.pay_type,
                    "pid": epay.pid,
                    "name": meta.name,
                    "money": meta.money,
                    "status": 0,
                    "param": meta.param.unwrap_or_default(),
                }))
                .into_response();
            }
            return (
                StatusCode::NOT_FOUND,
                Json(serde_json::json!({ "code": -1, "msg": "order not found" })),
            )
                .into_response();
        }
        Err(e) => {
            tracing::warn!(error = %e, "epay api_query database lookup failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "code": -1, "msg": "internal server error" })),
            )
                .into_response();
        }
    };

    let meta = extract_epay_meta(&inv);
    // Only report timely `Paid` as status=1; `LatePaid` (expired/cancelled) requires manual review
    let paid_flag = i32::from(inv.status == InvoiceStatus::Paid);

    Json(serde_json::json!({
        "code": 1,
        "msg": "succ",
        "trade_no": inv.id,
        "out_trade_no": inv.external_id.unwrap_or_default(),
        "type": meta.as_ref().map(|m| m.pay_type.as_str()).unwrap_or(inv.chain.as_str()),
        "pid": epay.pid,
        "name": meta.as_ref().map(|m| m.name.as_str()).unwrap_or(&inv.asset),
        "money": meta.as_ref().map(|m| m.money.as_str()).or(inv.fiat_amount.as_deref()).unwrap_or("0"),
        "status": paid_flag,
        "param": meta.and_then(|m| m.param).unwrap_or_default(),
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epay_md5_sign_matches_standard_spec_and_roundtrips_callback_url() {
        let mut p = BTreeMap::new();
        p.insert("pid".into(), "1001".into());
        p.insert("type".into(), "tron_usdt".into());
        p.insert("out_trade_no".into(), "ORD2026001".into());
        p.insert("money".into(), "19.99".into());
        p.insert("name".into(), "VIP Monthly Pass".into());
        p.insert("empty_field".into(), "".into());
        p.insert("sign_type".into(), "MD5".into());

        let sig = epay_md5_sign(&p, "my_secret");
        p.insert("sign".into(), sig.clone());
        assert!(verify_epay_sign(&p, "my_secret"));
        assert!(!verify_epay_sign(&p, "wrong_secret"));

        // Verify async callback URL assembly and signature round-trip with spaces/symbols and param
        let payload = EpayNotifyPayload {
            pid: "1001".into(),
            trade_no: "inv_123".into(),
            out_trade_no: "ORD2026001".into(),
            pay_type: "tron_usdt".into(),
            name: "VIP Pass #1".into(),
            money: "19.99".into(),
            param: Some("sku=vip".into()),
        };
        let url_str =
            build_signed_epay_url("https://shop.test/notify", &payload, "my_secret").unwrap();
        let parsed = Url::parse(&url_str).unwrap();
        let decoded: BTreeMap<String, String> = parsed
            .query_pairs()
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
        assert_eq!(
            decoded.get("trade_status").map(String::as_str),
            Some("TRADE_SUCCESS")
        );
        assert_eq!(decoded.get("name").map(String::as_str), Some("VIP Pass #1"));
        assert!(verify_epay_sign(&decoded, "my_secret"));
    }

    #[test]
    fn epay_rejects_delimiter_smuggling_unknown_params_and_late_paid_return_url() {
        // Smuggling `&money=0.01` inside `name` must be rejected before MD5 signing
        let mut smuggled = HashMap::new();
        smuggled.insert("pid".into(), "1001".into());
        smuggled.insert("name".into(), "VIP&money=0.01".into());
        assert!(validate_epay_params(&smuggled).is_err());

        // Unknown parameter rejected
        let mut unknown = HashMap::new();
        unknown.insert("pid".into(), "1001".into());
        unknown.insert("evil_key".into(), "1".into());
        assert!(validate_epay_params(&unknown).is_err());

        // Valid params accepted
        let mut clean = HashMap::new();
        clean.insert("pid".into(), "1001".into());
        clean.insert("out_trade_no".into(), "ORD-1".into());
        clean.insert("money".into(), "19.99".into());
        assert!(validate_epay_params(&clean).is_ok());

        // LatePaid invoice must NOT produce a TRADE_SUCCESS signed return_url
        let inv = Invoice {
            id: "inv_late".into(),
            idempotency_key: None,
            external_id: Some("ORD-LATE".into()),
            network: crate::domain::Network::Testnet,
            chain: crate::domain::Chain::Tron,
            asset: "USDT".into(),
            contract: None,
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("10.00".into()),
            locked_rate: Some("1".into()),
            expected_atomic: crate::domain::AtomicAmount(10_000_000),
            received_atomic: crate::domain::AtomicAmount(10_000_000),
            confirmed_atomic: crate::domain::AtomicAmount(10_000_000),
            deposit_address: "TAddr".into(),
            watch_address: "TAddr".into(),
            payment_ref: None,
            payment_uri: String::new(),
            sol_mode: None,
            address_mode: crate::domain::AddressMode::Derived,
            derivation_index: Some(0),
            required_confirmations: 19,
            current_confirmations: 19,
            status: InvoiceStatus::LatePaid,
            webhook_url: None,
            return_url: Some("https://shop.test/return".into()),
            metadata: Some(serde_json::json!({
                "_epay": {
                    "pid": "1001",
                    "out_trade_no": "ORD-LATE",
                    "pay_type": "tron_usdt",
                    "name": "VIP",
                    "money": "10.00",
                    "notify_url": "https://shop.test/notify",
                    "return_url": "https://shop.test/return"
                }
            })),
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            expires_at: 1000,
            watch_until: 2000,
            created_at: 100,
            updated_at: 1500,
        };
        let epay_cfg = crate::config::EpayConfig {
            enabled: true,
            pid: "1001".into(),
            key: "epay_secret".into(),
            ..Default::default()
        };
        let ret = maybe_sign_epay_return_url(&inv, &epay_cfg).unwrap();
        assert_eq!(ret, "https://shop.test/return");
        assert!(!ret.contains("TRADE_SUCCESS"));
        assert!(!ret.contains("sign="));
    }
}
