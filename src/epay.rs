use crate::api::{
    AppState, CreateCheckoutSessionInput, CreateInvoiceInput, create_checkout_session_core,
    create_invoice_core,
};
use crate::config::EpayConfig;
use crate::domain::{Invoice, InvoiceStatus};
use crate::security::constant_time_eq;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::get;
use axum::{Form, Json, Router};
use md5::{Digest, Md5};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

pub const EPAY_EVENT_TYPE: &str = "epay.notify";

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
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x.to_ascii_lowercase() ^ y.to_ascii_lowercase();
    }
    diff == 0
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

/// If the invoice originated from EPay and is settled, construct a server-side MD5-signed synchronous return_url (never exposes epay.key to the browser)
pub fn maybe_sign_epay_return_url(invoice: &Invoice, cfg: &EpayConfig) -> Option<String> {
    if !cfg.enabled
        || !matches!(
            invoice.status,
            InvoiceStatus::Paid | InvoiceStatus::LatePaid
        )
    {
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
        .map_err(|e| e.to_string())?;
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
        Err(format!(
            "epay notify rejected (HTTP {status}): {}",
            body.trim().chars().take(120).collect::<String>()
        ))
    }
}

async fn submit_get(
    State(state): State<AppState>,
    Query(raw): Query<HashMap<String, String>>,
) -> Response {
    handle_submit(state, raw).await
}

async fn submit_post(
    State(state): State<AppState>,
    Form(raw): Form<HashMap<String, String>>,
) -> Response {
    handle_submit(state, raw).await
}

async fn handle_submit(state: AppState, raw: HashMap<String, String>) -> Response {
    if state.cfg.epay.use_checkout_session {
        let pay_type = raw
            .get("type")
            .map(|s| s.trim().to_ascii_lowercase())
            .unwrap_or_default();
        let should_session =
            pay_type == "crypto" || !state.cfg.epay.channels.contains_key(&pay_type);
        if should_session {
            return match create_epay_checkout_session(&state, raw).await {
                Ok(session_id) => Redirect::to(&format!("/checkout/{session_id}")).into_response(),
                Err((status, msg)) => {
                    (status, Json(serde_json::json!({ "code": -1, "msg": msg }))).into_response()
                }
            };
        }
    }

    match create_epay_invoice(&state, raw).await {
        Ok(inv) => Redirect::to(&format!("/pay/{}", inv.id)).into_response(),
        Err((status, msg)) => {
            (status, Json(serde_json::json!({ "code": -1, "msg": msg }))).into_response()
        }
    }
}

async fn create_epay_checkout_session(
    state: &AppState,
    raw: HashMap<String, String>,
) -> Result<String, (StatusCode, String)> {
    let epay = &state.cfg.epay;
    if !epay.enabled {
        return Err((StatusCode::NOT_FOUND, "epay adapter is disabled".into()));
    }
    let params: BTreeMap<String, String> = raw.into_iter().collect();
    let pid = params.get("pid").map(String::as_str).unwrap_or_default();
    if !constant_time_eq(pid.as_bytes(), epay.pid.as_bytes()) {
        return Err((StatusCode::UNAUTHORIZED, "invalid epay pid".into()));
    }
    if !verify_epay_sign(&params, &epay.key) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid epay MD5 signature".into(),
        ));
    }
    if state.rate_limiter.check(&format!("epay:{pid}")).is_err() {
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

    let epay_meta = EpayMeta {
        pid: pid.to_string(),
        pay_type,
        name,
        money: money.clone(),
        param,
    };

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

    create_checkout_session_core(state, input)
        .await
        .map(|(sess, _)| sess.id)
        .map_err(|e| (e.status, e.message))
}

async fn mapi_get(
    State(state): State<AppState>,
    Query(raw): Query<HashMap<String, String>>,
) -> Response {
    handle_mapi(state, raw).await
}

async fn mapi_post(
    State(state): State<AppState>,
    Form(raw): Form<HashMap<String, String>>,
) -> Response {
    handle_mapi(state, raw).await
}

async fn handle_mapi(state: AppState, raw: HashMap<String, String>) -> Response {
    match create_epay_invoice(&state, raw).await {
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
    raw: HashMap<String, String>,
) -> Result<Invoice, (StatusCode, String)> {
    let epay = &state.cfg.epay;
    if !epay.enabled {
        return Err((StatusCode::NOT_FOUND, "epay adapter is disabled".into()));
    }

    let params: BTreeMap<String, String> = raw.into_iter().collect();
    let pid = params.get("pid").map(String::as_str).unwrap_or_default();
    if !constant_time_eq(pid.as_bytes(), epay.pid.as_bytes()) {
        return Err((StatusCode::UNAUTHORIZED, "invalid epay pid".into()));
    }
    if !verify_epay_sign(&params, &epay.key) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "invalid epay MD5 signature".into(),
        ));
    }
    if state.rate_limiter.check(&format!("epay:{pid}")).is_err() {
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

    let epay_meta = EpayMeta {
        pid: pid.to_string(),
        pay_type,
        name,
        money: money.clone(),
        param,
    };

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
    };

    create_invoice_core(state, input)
        .await
        .map(|(inv, _)| inv)
        .map_err(|e| (e.status, e.message))
}

async fn api_query(
    State(state): State<AppState>,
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
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "code": -1, "msg": "invalid pid or key" })),
        )
            .into_response();
    }

    let inv_res = if let Some(trade_no) = q.get("trade_no").filter(|s| !s.is_empty()) {
        state.storage.get_invoice(trade_no).await
    } else if let Some(out_trade_no) = q.get("out_trade_no").filter(|s| !s.is_empty()) {
        state
            .storage
            .find_invoice_by_external_id(state.cfg.server.network, out_trade_no)
            .await
    } else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "code": -1, "msg": "missing trade_no or out_trade_no" })),
        )
            .into_response();
    };

    let inv = match inv_res {
        Ok(Some(i)) => i,
        Ok(None) => {
            // When use_checkout_session = true, buyer may not have selected a chain yet; return unpaid status: 0 instead of 404
            if let Some(out_trade_no) = q.get("out_trade_no").filter(|s| !s.is_empty())
                && let Ok(Some(sess)) = state
                    .storage
                    .find_checkout_session_by_external_id(state.cfg.server.network, out_trade_no)
                    .await
            {
                let meta: Option<EpayMeta> = sess
                    .metadata
                    .as_ref()
                    .and_then(|m| m.get("_epay"))
                    .and_then(|v| serde_json::from_value(v.clone()).ok());
                return Json(serde_json::json!({
                    "code": 1,
                    "msg": "succ",
                    "trade_no": sess.id,
                    "out_trade_no": out_trade_no,
                    "type": meta.as_ref().map(|m| m.pay_type.as_str()).unwrap_or("crypto"),
                    "pid": epay.pid,
                    "name": meta.as_ref().map(|m| m.name.as_str()).unwrap_or("Checkout"),
                    "money": meta.as_ref().map(|m| m.money.as_str()).unwrap_or(&sess.fiat_amount),
                    "status": 0,
                    "param": meta.and_then(|m| m.param).unwrap_or_default(),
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
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "code": -1, "msg": e.to_string() })),
            )
                .into_response();
        }
    };

    let meta = extract_epay_meta(&inv);
    let paid_flag = i32::from(matches!(
        inv.status,
        InvoiceStatus::Paid | InvoiceStatus::LatePaid
    ));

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
}
