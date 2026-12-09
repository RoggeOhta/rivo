use crate::api::{
    ApiError, AppState, check_admin_auth, check_merchant_auth, check_signer_auth, extract_key,
    rate_limit_bucket,
};
use crate::domain::{AtomicAmount, Chain, Network, Payout, PayoutKind, PayoutStatus};
use crate::security::validate_webhook_url;
use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use tracing::warn;
use uuid::Uuid;

pub fn payout_routes() -> Router<AppState> {
    Router::new()
        .route(
            "/v1/payouts",
            post(create_payout_handler).get(list_payouts_handler),
        )
        .route("/v1/payouts/{id}", get(get_payout_handler))
        .route("/v1/payouts/{id}/cancel", post(cancel_payout_handler))
        .route("/v1/admin/payouts", get(admin_list_payouts))
        .route("/v1/admin/payouts/{id}/approve", post(admin_approve_payout))
        .route("/v1/admin/payouts/{id}/reject", post(admin_reject_payout))
        .route("/v1/admin/payouts/{id}/requeue", post(admin_requeue_payout))
        .route("/v1/admin/invoices/{id}/refund", post(admin_refund_invoice))
        .route("/v1/signer/lease", post(signer_lease_payout))
        .route("/v1/signer/broadcasted", get(signer_list_broadcasted))
        .route(
            "/v1/signer/payouts/{id}/broadcasted",
            post(signer_report_broadcasted),
        )
        .route(
            "/v1/signer/payouts/{id}/uncertain",
            post(signer_report_broadcast_uncertain),
        )
        .route(
            "/v1/signer/payouts/{id}/confirmed",
            post(signer_report_confirmed),
        )
        .route("/v1/signer/payouts/{id}/failed", post(signer_report_failed))
        .route(
            "/v1/signer/payouts/{id}/release",
            post(signer_release_lease),
        )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PayoutView {
    pub id: String,
    pub external_id: Option<String>,
    pub invoice_id: Option<String>,
    pub network: Network,
    pub chain: Chain,
    pub chain_network: String,
    pub asset: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub kind: PayoutKind,
    pub to_address: String,
    pub amount: String,
    pub amount_atomic: String,
    pub status: PayoutStatus,
    pub policy_decision: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<i64>,
    pub rejected_reason: Option<String>,
    pub lease_owner: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub tx_hash: Option<String>,
    pub fee_atomic: Option<String>,
    pub error_message: Option<String>,
    pub attempts: i64,
    pub metadata: Option<serde_json::Value>,
    pub created_at: i64,
    pub updated_at: i64,
}

fn to_payout_view(p: &Payout, include_lease_token: bool) -> PayoutView {
    PayoutView {
        id: p.id.clone(),
        external_id: p.external_id.clone(),
        invoice_id: p.invoice_id.clone(),
        network: p.network,
        chain: p.chain,
        chain_network: p.network.chain_network_label(p.chain).to_string(),
        asset: p.asset.clone(),
        contract: p.contract.clone(),
        decimals: p.decimals,
        kind: p.kind,
        to_address: p.to_address.clone(),
        amount: p.amount_atomic.format_decimal(p.decimals),
        amount_atomic: p.amount_atomic.to_string(),
        status: p.status,
        policy_decision: p.policy_decision.clone(),
        approved_by: p.approved_by.clone(),
        approved_at: p.approved_at,
        rejected_reason: p.rejected_reason.clone(),
        lease_owner: p.lease_owner.clone(),
        lease_token: if include_lease_token {
            p.lease_token.clone()
        } else {
            None
        },
        lease_expires_at: p.lease_expires_at,
        tx_hash: p.tx_hash.clone(),
        fee_atomic: p.fee_atomic.map(|f| f.to_string()),
        error_message: p.error_message.clone(),
        attempts: p.attempts,
        metadata: p.metadata.clone(),
        created_at: p.created_at,
        updated_at: p.updated_at,
    }
}

#[derive(Deserialize)]
struct CreatePayoutRequest {
    chain: Chain,
    asset: String,
    to_address: String,
    amount: String,
    #[serde(default)]
    kind: Option<PayoutKind>,
    invoice_id: Option<String>,
    external_id: Option<String>,
    webhook_url: Option<String>,
    metadata: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct ListPayoutsQuery {
    status: Option<PayoutStatus>,
    limit: Option<i64>,
}

#[derive(Deserialize)]
struct ApprovePayoutRequest {
    #[serde(default)]
    approved_by: Option<String>,
}

#[derive(Deserialize)]
struct RejectPayoutRequest {
    reason: String,
}

#[derive(Deserialize)]
struct AdminRefundInvoiceRequest {
    to_address: String,
    /// Optional human decimal amount; defaults to overpaid amount if overpaid, else confirmed amount
    amount: Option<String>,
    webhook_url: Option<String>,
    metadata: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct SignerLeaseRequest {
    worker_id: String,
    #[serde(default)]
    chains: Vec<Chain>,
    lease_ttl_secs: Option<i64>,
}

#[derive(Serialize)]
struct SignerLeaseResponse {
    payout: Option<PayoutView>,
}

#[derive(Deserialize)]
struct SignerBroadcastedRequest {
    lease_token: String,
    tx_hash: String,
    fee_atomic: Option<String>,
}

#[derive(Deserialize)]
struct SignerUncertainRequest {
    lease_token: String,
    tx_hash: Option<String>,
    error_message: String,
}

#[derive(Deserialize)]
struct SignerConfirmedRequest {
    lease_token: String,
    tx_hash: Option<String>,
    fee_atomic: Option<String>,
}

#[derive(Deserialize)]
struct SignerFailedRequest {
    lease_token: String,
    error_message: String,
    #[serde(default)]
    retryable: bool,
}

#[derive(Deserialize)]
struct SignerReleaseRequest {
    lease_token: String,
    note: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn create_payout_core(
    state: &AppState,
    chain: Chain,
    asset_sym: &str,
    to_address: &str,
    amount_str: &str,
    kind: PayoutKind,
    invoice_id: Option<String>,
    external_id: Option<String>,
    webhook_url: Option<String>,
    metadata: Option<serde_json::Value>,
    idempotency_key: Option<String>,
    actor: &str,
) -> Result<(Payout, bool), ApiError> {
    if !state.cfg.payouts.enabled {
        return Err(ApiError::service_unavailable("payouts are disabled"));
    }

    let asset = state
        .cfg
        .resolve_asset(chain, asset_sym)
        .map_err(|e| ApiError::bad_request(e.to_string()))?;

    // Outgoing payouts require exact atomic precision (never silently round UP and overpay)
    let amount_atomic = AtomicAmount::parse_decimal_exact(amount_str.trim(), asset.decimals)
        .map_err(|e| ApiError::bad_request(format!("invalid payout amount: {e}")))?;

    if let Some(ref key) = idempotency_key
        && let Some(existing) = state
            .storage
            .find_payout_by_idempotency(state.cfg.server.network, key)
            .await
            .map_err(|e| ApiError::internal(e.to_string()))?
    {
        let same_dest = if existing.chain.is_evm() {
            existing.to_address.eq_ignore_ascii_case(to_address.trim())
        } else {
            existing.to_address == to_address.trim()
        };
        if existing.chain != chain
            || !existing.asset.eq_ignore_ascii_case(&asset.symbol)
            || existing.kind != kind
            || existing.amount_atomic != amount_atomic
            || existing.invoice_id != invoice_id
            || !same_dest
        {
            return Err(ApiError::conflict(
                "Idempotency-Key was already used with different payout parameters",
            ));
        }
        return Ok((existing, false));
    }

    if let Some(ref url) = webhook_url {
        let policy = state.cfg.server.webhook_ssrf_policy();
        validate_webhook_url(url, &policy)
            .await
            .map_err(|e| ApiError::bad_request(format!("invalid webhook_url: {e}")))?;
    }

    if let Some(ref meta) = metadata {
        let serialized = serde_json::to_string(meta)
            .map_err(|e| ApiError::bad_request(format!("invalid metadata JSON: {e}")))?;
        if serialized.len() > 4096 {
            return Err(ApiError::bad_request(
                "metadata serialized size must be <= 4096 bytes",
            ));
        }
    }

    let now = Utc::now().timestamp();
    let draft = Payout {
        id: Uuid::new_v4().simple().to_string(),
        idempotency_key,
        external_id,
        invoice_id: invoice_id.clone(),
        network: state.cfg.server.network,
        chain,
        asset: asset.symbol,
        contract: asset.contract,
        decimals: asset.decimals,
        kind,
        to_address: to_address.trim().to_string(),
        amount_atomic,
        status: PayoutStatus::PendingApproval,
        policy_decision: None,
        approved_by: None,
        approved_at: None,
        rejected_reason: None,
        lease_owner: None,
        lease_token: None,
        lease_expires_at: None,
        tx_hash: None,
        fee_atomic: None,
        error_message: None,
        attempts: 0,
        webhook_url,
        metadata,
        created_at: now,
        updated_at: now,
    };

    let payout = match state
        .storage
        .create_payout_checked(draft.clone(), &state.cfg.payouts.policy)
        .await
    {
        Ok(Ok(p)) => p,
        Ok(Err(policy_err)) => {
            if policy_err.contains("Idempotency-Key") {
                return Err(ApiError::conflict(policy_err));
            }
            return Err(ApiError::bad_request(format!(
                "payout policy violation: {policy_err}"
            )));
        }
        Err(err) => {
            if let Some(ref key) = draft.idempotency_key
                && let Ok(Some(existing)) = state
                    .storage
                    .find_payout_by_idempotency(state.cfg.server.network, key)
                    .await
            {
                let same_dest = if existing.chain.is_evm() {
                    existing
                        .to_address
                        .eq_ignore_ascii_case(&draft.to_address)
                } else {
                    existing.to_address == draft.to_address
                };
                if existing.chain != draft.chain
                    || !existing.asset.eq_ignore_ascii_case(&draft.asset)
                    || existing.kind != draft.kind
                    || existing.amount_atomic != draft.amount_atomic
                    || existing.invoice_id != draft.invoice_id
                    || !same_dest
                {
                    return Err(ApiError::conflict(
                        "Idempotency-Key was already used with different payout parameters",
                    ));
                }
                return Ok((existing, false));
            }
            warn!(payout_id = %draft.id, error = %err, "create_payout_checked db error");
            return Err(ApiError::internal("failed to persist payout"));
        }
    };

    let _ = state
        .storage
        .record_audit_log(
            invoice_id.as_deref(),
            "payout_created",
            Some(serde_json::json!({
                "payout_id": payout.id,
                "kind": payout.kind.as_str(),
                "chain": payout.chain.as_str(),
                "asset": payout.asset,
                "to_address": payout.to_address,
                "amount": payout.amount_atomic.format_decimal(payout.decimals),
                "status": payout.status.as_str(),
                "actor": actor,
            })),
            now,
        )
        .await;

    state.webhook_wakeup.notify_one();
    Ok((payout, true))
}

async fn create_payout_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<CreatePayoutRequest>,
) -> Result<(StatusCode, Json<PayoutView>), ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let bucket = format!("payout:{}", rate_limit_bucket(&key));
    if let Err(retry_after) = state.rate_limiter.check(&bucket) {
        return Err(ApiError::too_many_requests(
            "rate limit exceeded for payout creation",
            Some(retry_after),
        ));
    }

    let kind = req.kind.unwrap_or(PayoutKind::Withdrawal);
    // Restrict `refund` and `sweep` kinds to admin credentials so a merchant API key cannot
    // lock out admin invoice refunds or initiate treasury sweeps.
    let is_admin = crate::security::constant_time_matches_any(&key, &state.cfg.server.all_admin_keys());
    if kind != PayoutKind::Withdrawal && !is_admin {
        return Err(ApiError::unauthorized(
            "refund and sweep payouts require admin credentials (use POST /v1/admin/invoices/{id}/refund for refunds)",
        ));
    }
    let invoice_id = if kind == PayoutKind::Withdrawal {
        None
    } else {
        req.invoice_id
    };
    let (payout, created) = create_payout_core(
        &state,
        req.chain,
        &req.asset,
        &req.to_address,
        &req.amount,
        kind,
        invoice_id,
        req.external_id,
        req.webhook_url,
        req.metadata,
        extract_key(&headers, "idempotency-key"),
        if is_admin { "admin_api" } else { "merchant_api" },
    )
    .await?;

    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(to_payout_view(&payout, false))))
}

async fn list_payouts_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListPayoutsQuery>,
) -> Result<Json<Vec<PayoutView>>, ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let is_admin =
        crate::security::constant_time_matches_any(&key, &state.cfg.server.all_admin_keys());
    let list = state
        .storage
        .list_payouts(state.cfg.server.network, q.status, q.limit.unwrap_or(50))
        .await
        .map_err(|e| {
            warn!(error = %e, "list_payouts db error");
            ApiError::internal("internal server error")
        })?;
    Ok(Json(
        list.iter()
            .filter(|p| is_admin || p.kind == PayoutKind::Withdrawal)
            .map(|p| to_payout_view(p, false))
            .collect(),
    ))
}

async fn get_payout_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<PayoutView>, ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let is_admin =
        crate::security::constant_time_matches_any(&key, &state.cfg.server.all_admin_keys());
    let payout = state
        .storage
        .get_payout(&id)
        .await
        .map_err(|e| {
            warn!(payout_id = %id, error = %e, "get_payout db error");
            ApiError::internal("internal server error")
        })?
        .filter(|p| p.network == state.cfg.server.network)
        .filter(|p| is_admin || p.kind == PayoutKind::Withdrawal)
        .ok_or_else(|| ApiError::not_found(format!("payout {id} not found")))?;
    Ok(Json(to_payout_view(&payout, false)))
}

async fn cancel_payout_handler(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<PayoutView>, ApiError> {
    let key = check_merchant_auth(peer, &headers, &state)?;
    let is_admin =
        crate::security::constant_time_matches_any(&key, &state.cfg.server.all_admin_keys());
    let existing = state
        .storage
        .get_payout(&id)
        .await
        .map_err(|e| {
            warn!(payout_id = %id, error = %e, "cancel_payout get db error");
            ApiError::internal("internal server error")
        })?
        .filter(|p| p.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("payout {id} not found")))?;
    if existing.kind != PayoutKind::Withdrawal && !is_admin {
        return Err(ApiError::unauthorized(
            "cancelling refund or sweep payouts requires admin credentials",
        ));
    }
    if !matches!(
        existing.status,
        PayoutStatus::PendingApproval | PayoutStatus::Approved
    ) {
        return Err(ApiError::conflict(format!(
            "cannot cancel payout in status {}",
            existing.status
        )));
    }
    let now = Utc::now().timestamp();
    let payout = state
        .storage
        .cancel_payout(state.cfg.server.network, &id, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| ApiError::not_found(format!("payout {id} not found")))?;
    if payout.status != PayoutStatus::Cancelled {
        return Err(ApiError::conflict(format!(
            "cannot cancel payout in status {}",
            payout.status
        )));
    }
    let _ = state
        .storage
        .record_audit_log(
            payout.invoice_id.as_deref(),
            "payout_cancelled",
            Some(serde_json::json!({ "payout_id": payout.id })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&payout, false)))
}

async fn admin_list_payouts(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(q): Query<ListPayoutsQuery>,
) -> Result<Json<Vec<PayoutView>>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let list = state
        .storage
        .list_payouts(state.cfg.server.network, q.status, q.limit.unwrap_or(100))
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(
        list.iter().map(|p| to_payout_view(p, false)).collect(),
    ))
}

async fn admin_approve_payout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    body: Option<Json<ApprovePayoutRequest>>,
) -> Result<Json<PayoutView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let approved_by = body
        .and_then(|b| b.0.approved_by)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "admin".to_string());
    let now = Utc::now().timestamp();
    let payout = match state
        .storage
        .approve_payout(
            state.cfg.server.network,
            &id,
            &approved_by,
            &state.cfg.payouts.policy,
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
    {
        Ok(Some(p)) => p,
        Ok(None) => return Err(ApiError::not_found(format!("payout {id} not found"))),
        Err(reason) => {
            if reason.contains("cannot be approved") || reason.contains("concurrently") {
                return Err(ApiError::conflict(reason));
            }
            return Err(ApiError::bad_request(format!(
                "payout policy violation on approval: {reason}"
            )));
        }
    };
    let _ = state
        .storage
        .record_audit_log(
            payout.invoice_id.as_deref(),
            "payout_approved",
            Some(serde_json::json!({ "payout_id": payout.id, "approved_by": approved_by })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&payout, false)))
}

async fn admin_reject_payout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<RejectPayoutRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let reason = req.reason.trim();
    if reason.is_empty() {
        return Err(ApiError::bad_request("reason is required"));
    }
    let now = Utc::now().timestamp();
    let payout = state
        .storage
        .reject_payout(state.cfg.server.network, &id, reason, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict(format!(
                "payout {id} not found or cannot be rejected in its current status"
            ))
        })?;
    let _ = state
        .storage
        .record_audit_log(
            payout.invoice_id.as_deref(),
            "payout_rejected",
            Some(serde_json::json!({ "payout_id": payout.id, "reason": reason })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&payout, false)))
}

/// Audited operator recovery: explicitly requeue an expired `leased` payout ONLY after verifying on-chain that no tx was broadcasted.
async fn admin_requeue_payout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<PayoutView>, ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    let payout = state
        .storage
        .requeue_expired_leased_payout(
            state.cfg.server.network,
            &id,
            &state.cfg.payouts.policy,
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .map_err(ApiError::conflict)?
        .ok_or_else(|| {
            ApiError::conflict(format!(
                "payout {id} not found or cannot be requeued (must be expired `leased` with no tx_hash)"
            ))
        })?;
    let _ = state
        .storage
        .record_audit_log(
            payout.invoice_id.as_deref(),
            "payout_requeued",
            Some(serde_json::json!({ "payout_id": payout.id })),
            now,
        )
        .await;
    Ok(Json(to_payout_view(&payout, false)))
}

async fn admin_refund_invoice(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(invoice_id): Path<String>,
    Json(req): Json<AdminRefundInvoiceRequest>,
) -> Result<(StatusCode, Json<PayoutView>), ApiError> {
    check_admin_auth(peer, &headers, &state)?;
    let inv = state
        .storage
        .get_invoice(&invoice_id)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .filter(|i| i.network == state.cfg.server.network)
        .ok_or_else(|| ApiError::not_found(format!("invoice {invoice_id} not found")))?;

    let refund_amount_str = match req
        .amount
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(explicit) => explicit.to_string(),
        None => {
            let overpaid = inv.confirmed_atomic.0.saturating_sub(inv.expected_atomic.0);
            let chosen = if overpaid > 0 {
                AtomicAmount(overpaid)
            } else if inv.confirmed_atomic.0 > 0 {
                inv.confirmed_atomic
            } else {
                return Err(ApiError::bad_request(
                    "invoice has 0 confirmed funds; specify explicit refund amount if intended",
                ));
            };
            chosen.format_decimal(inv.decimals)
        }
    };

    // Only inherit native REST webhook_url; never POST JSON payout webhooks to an EPay GET notify_url
    let is_epay = inv.metadata.as_ref().and_then(|m| m.get("_epay")).is_some();
    let inherited_webhook = if is_epay {
        None
    } else {
        inv.webhook_url.clone()
    };

    let (payout, created) = create_payout_core(
        &state,
        inv.chain,
        &inv.asset,
        &req.to_address,
        &refund_amount_str,
        PayoutKind::Refund,
        Some(inv.id.clone()),
        inv.external_id.clone(),
        req.webhook_url.or(inherited_webhook),
        req.metadata,
        extract_key(&headers, "idempotency-key"),
        "admin_refund",
    )
    .await?;

    let status = if created {
        StatusCode::CREATED
    } else {
        StatusCode::OK
    };
    Ok((status, Json(to_payout_view(&payout, false))))
}

async fn signer_lease_payout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(req): Json<SignerLeaseRequest>,
) -> Result<Json<SignerLeaseResponse>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let worker_id = req.worker_id.trim();
    if worker_id.is_empty() {
        return Err(ApiError::bad_request("worker_id must not be empty"));
    }
    let ttl = req
        .lease_ttl_secs
        .unwrap_or(state.cfg.payouts.lease_ttl_secs)
        .clamp(30, 600);
    let now = Utc::now().timestamp();
    let leased = state
        .storage
        .lease_next_payout(state.cfg.server.network, worker_id, ttl, &req.chains, now)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;

    Ok(Json(SignerLeaseResponse {
        payout: leased.as_ref().map(|p| to_payout_view(p, true)),
    }))
}

async fn signer_list_broadcasted(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Result<Json<Vec<PayoutView>>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let list = state
        .storage
        .list_broadcasted_payouts(state.cfg.server.network, 100)
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(Json(list.iter().map(|p| to_payout_view(p, true)).collect()))
}

async fn signer_report_broadcasted(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SignerBroadcastedRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let tx_hash = req.tx_hash.trim();
    if tx_hash.is_empty() {
        return Err(ApiError::bad_request("tx_hash must not be empty"));
    }
    let fee = match req.fee_atomic.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(
            AtomicAmount::parse_atomic_str(s.trim())
                .map_err(|e| ApiError::bad_request(format!("invalid fee_atomic: {e}")))?,
        ),
        _ => None,
    };
    let now = Utc::now().timestamp();
    let updated = state
        .storage
        .mark_payout_broadcasted(
            state.cfg.server.network,
            &id,
            req.lease_token.trim(),
            tx_hash,
            fee,
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict("payout not found, lease_token mismatch, or invalid state")
        })?;
    let _ = state
        .storage
        .record_audit_log(
            updated.invoice_id.as_deref(),
            "payout_broadcasted",
            Some(serde_json::json!({
                "payout_id": updated.id,
                "tx_hash": tx_hash,
                "worker": updated.lease_owner,
            })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&updated, true)))
}

async fn signer_report_broadcast_uncertain(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SignerUncertainRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    let updated = state
        .storage
        .mark_payout_broadcast_uncertain(
            state.cfg.server.network,
            &id,
            req.lease_token.trim(),
            req.tx_hash.as_deref(),
            req.error_message.trim(),
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict("payout not found, lease_token mismatch, or invalid state")
        })?;
    let _ = state
        .storage
        .record_audit_log(
            updated.invoice_id.as_deref(),
            "payout_broadcast_uncertain",
            Some(serde_json::json!({
                "payout_id": updated.id,
                "tx_hash": updated.tx_hash,
                "error": req.error_message,
                "worker": updated.lease_owner,
            })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&updated, true)))
}

async fn signer_report_confirmed(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SignerConfirmedRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let fee = match req.fee_atomic.as_deref() {
        Some(s) if !s.trim().is_empty() => Some(
            AtomicAmount::parse_atomic_str(s.trim())
                .map_err(|e| ApiError::bad_request(format!("invalid fee_atomic: {e}")))?,
        ),
        _ => None,
    };
    let now = Utc::now().timestamp();
    let updated = state
        .storage
        .mark_payout_confirmed(
            state.cfg.server.network,
            &id,
            req.lease_token.trim(),
            req.tx_hash
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty()),
            fee,
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict("payout not found, lease_token mismatch, or invalid state")
        })?;
    let _ = state
        .storage
        .record_audit_log(
            updated.invoice_id.as_deref(),
            "payout_confirmed",
            Some(serde_json::json!({
                "payout_id": updated.id,
                "tx_hash": updated.tx_hash,
                "worker": updated.lease_owner,
            })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&updated, false)))
}

async fn signer_report_failed(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SignerFailedRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    let updated = state
        .storage
        .mark_payout_failed(
            state.cfg.server.network,
            &id,
            req.lease_token.trim(),
            req.error_message.trim(),
            req.retryable,
            state.cfg.payouts.max_attempts,
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict("payout not found, lease_token mismatch, or invalid state")
        })?;
    let _ = state
        .storage
        .record_audit_log(
            updated.invoice_id.as_deref(),
            "payout_failed",
            Some(serde_json::json!({
                "payout_id": updated.id,
                "error": req.error_message,
                "retryable": req.retryable,
                "next_status": updated.status.as_str(),
            })),
            now,
        )
        .await;
    state.webhook_wakeup.notify_one();
    Ok(Json(to_payout_view(&updated, false)))
}

async fn signer_release_lease(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(req): Json<SignerReleaseRequest>,
) -> Result<Json<PayoutView>, ApiError> {
    check_signer_auth(peer, &headers, &state)?;
    let now = Utc::now().timestamp();
    let updated = state
        .storage
        .release_payout_lease(
            state.cfg.server.network,
            &id,
            req.lease_token.trim(),
            req.note.as_deref().map(str::trim).filter(|s| !s.is_empty()),
            now,
        )
        .await
        .map_err(|e| ApiError::internal(e.to_string()))?
        .ok_or_else(|| {
            ApiError::conflict("payout not found, lease_token mismatch, or not releasable")
        })?;
    Ok(Json(to_payout_view(&updated, false)))
}
