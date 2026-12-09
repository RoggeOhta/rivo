use crate::alerts::AlertService;
use crate::security::{
    WebhookSsrfPolicy, build_pinned_webhook_client, resolve_and_validate_webhook_url,
    sanitize_url_for_log,
};
use crate::storage::{Storage, WebhookOutboxItem};
use chrono::Utc;
use futures_util::stream::{self, StreamExt};
use hmac::{Hmac, Mac};
use reqwest::Client;
use sha2::Sha256;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, watch};
use tracing::{info, warn};

type HmacSha256 = Hmac<Sha256>;

const MAX_ATTEMPTS: i64 = 8;

pub fn sign_webhook_payload(secret: &str, timestamp: i64, body: &str) -> String {
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).expect("HMAC accepts key of any length");
    mac.update(format!("{timestamp}.{body}").as_bytes());
    let sig = hex::encode(mac.finalize().into_bytes());
    format!("v1={sig}")
}

/// Signs with all configured secrets (primary + secondary for zero-downtime secret rotation).
/// When only a single secret is configured, returns `v1=<hex>` identically to `sign_webhook_payload`.
pub fn sign_webhook_payload_multi(secrets: &[String], timestamp: i64, body: &str) -> String {
    secrets
        .iter()
        .filter(|s| !s.is_empty())
        .map(|s| sign_webhook_payload(s, timestamp, body))
        .collect::<Vec<_>>()
        .join(",")
}

#[allow(clippy::too_many_arguments)]
pub async fn run_webhook_dispatcher(
    network: crate::domain::Network,
    storage: Storage,
    http: Client,
    webhook_secrets: Vec<String>,
    header_prefix: String,
    user_agent: String,
    epay_key: String,
    ssrf_policy: WebhookSsrfPolicy,
    alerts: AlertService,
    wakeup: Arc<Notify>,
    mut shutdown: watch::Receiver<bool>,
) {
    info!(network = %network, "webhook outbox dispatcher started");

    loop {
        if *shutdown.borrow() {
            info!("webhook outbox dispatcher shutting down cleanly");
            break;
        }
        let now = Utc::now().timestamp();
        let due = match storage.claim_due_webhooks(network, now, 20, 60).await {
            Ok(items) => items,
            Err(e) => {
                warn!(error = %e, "failed to fetch due webhooks");
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                }
                continue;
            }
        };

        if due.is_empty() {
            tokio::select! {
                _ = shutdown.changed() => {
                    info!("webhook outbox dispatcher shutting down cleanly");
                    break;
                }
                _ = wakeup.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            continue;
        }

        // Bounded concurrent delivery prevents one slow/dead endpoint from head-of-line blocking healthy merchants
        stream::iter(due)
            .for_each_concurrent(8, |item| {
                let storage = &storage;
                let http = &http;
                let webhook_secrets = &webhook_secrets;
                let header_prefix = &header_prefix;
                let user_agent = &user_agent;
                let epay_key = &epay_key;
                let ssrf_policy = &ssrf_policy;
                let alerts = &alerts;
                async move {
                    deliver_one(
                        storage,
                        http,
                        webhook_secrets,
                        header_prefix,
                        user_agent,
                        epay_key,
                        ssrf_policy,
                        alerts,
                        &item,
                    )
                    .await;
                }
            })
            .await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn deliver_one(
    storage: &Storage,
    http: &Client,
    secrets: &[String],
    header_prefix: &str,
    user_agent: &str,
    epay_key: &str,
    ssrf_policy: &WebhookSsrfPolicy,
    alerts: &AlertService,
    item: &WebhookOutboxItem,
) {
    let now = Utc::now().timestamp();

    // Resolve and validate SSRF right before delivery, then pin the validated IP(s) on a fail-closed
    // no-redirect, no-proxy outbound client to eliminate DNS-rebinding TOCTOU and trailing-dot bypasses.
    let resolved = match resolve_and_validate_webhook_url(&item.webhook_url, ssrf_policy).await {
        Ok(target) => target,
        Err(err_msg) => {
            schedule_retry(storage, alerts, item, &err_msg, now).await;
            return;
        }
    };
    let pinned_http = match build_pinned_webhook_client(&resolved, http, user_agent) {
        Ok(c) => c,
        Err(err_msg) => {
            schedule_retry(storage, alerts, item, &err_msg, now).await;
            return;
        }
    };
    let safe_url = sanitize_url_for_log(&item.webhook_url);

    if item.event_type == crate::epay::EPAY_EVENT_TYPE {
        match crate::epay::deliver_epay_notify(
            &pinned_http,
            &item.webhook_url,
            &item.payload_json,
            epay_key,
        )
        .await
        {
            Ok(()) => {
                if let Err(e) = storage
                    .mark_webhook_delivered_leased(&item.id, item.lease_token.as_deref(), now)
                    .await
                {
                    warn!(outbox_id = %item.id, error = %e, "failed to mark epay notify delivered");
                } else {
                    info!(outbox_id = %item.id, url = %safe_url, "epay notify delivered");
                }
            }
            Err(err_msg) => {
                schedule_retry(storage, alerts, item, &err_msg, now).await;
            }
        }
        return;
    }

    let sig = sign_webhook_payload_multi(secrets, now, &item.payload_json);
    let prefix = header_prefix.trim().trim_end_matches('-');
    let prefix = if prefix.is_empty() {
        "X-Webhook"
    } else {
        prefix
    };

    let res = pinned_http
        .post(&item.webhook_url)
        .timeout(Duration::from_secs(10))
        .header("Content-Type", "application/json")
        .header(format!("{prefix}-Event-Id"), &item.id)
        .header(format!("{prefix}-Event-Type"), &item.event_type)
        .header(format!("{prefix}-Timestamp"), now.to_string())
        .header(format!("{prefix}-Signature"), sig)
        .body(item.payload_json.clone())
        .send()
        .await;

    match res {
        Ok(resp) if resp.status().is_success() => {
            if let Err(e) = storage
                .mark_webhook_delivered_leased(&item.id, item.lease_token.as_deref(), now)
                .await
            {
                warn!(outbox_id = %item.id, error = %e, "failed to mark webhook delivered");
            } else {
                info!(outbox_id = %item.id, event = %item.event_type, url = %safe_url, "webhook delivered");
            }
        }
        Ok(resp) => {
            let err_msg = format!("HTTP {}", resp.status());
            schedule_retry(storage, alerts, item, &err_msg, now).await;
        }
        Err(e) => {
            schedule_retry(storage, alerts, item, &e.without_url().to_string(), now).await;
        }
    }
}

async fn schedule_retry(
    storage: &Storage,
    alerts: &AlertService,
    item: &WebhookOutboxItem,
    err_msg: &str,
    now: i64,
) {
    let next_attempts = item.attempts + 1;
    let dead_letter = next_attempts >= MAX_ATTEMPTS;
    // Exponential backoff: 10s, 20s, 40s, 80s, 160s, 320s, 640s...
    let backoff_secs = 10i64.saturating_mul(1i64 << (item.attempts.min(8) as u32));
    let next_retry_at = now + backoff_secs;

    warn!(
        outbox_id = %item.id,
        event = %item.event_type,
        attempts = next_attempts,
        dead_letter,
        error = err_msg,
        "webhook delivery failed"
    );

    let updated = match storage
        .mark_webhook_retry_leased(
            &item.id,
            item.lease_token.as_deref(),
            next_attempts,
            next_retry_at,
            dead_letter,
            err_msg,
            now,
        )
        .await
    {
        Ok(u) => u,
        Err(e) => {
            warn!(outbox_id = %item.id, error = %e, "failed to update webhook retry state");
            false
        }
    };

    if dead_letter && updated {
        let entity_id = item
            .invoice_id
            .as_deref()
            .or(item.payout_id.as_deref())
            .unwrap_or(&item.id);
        let safe_url = sanitize_url_for_log(&item.webhook_url);
        alerts.notify_webhook_dead_letter(
            &item.id,
            entity_id,
            &item.event_type,
            &safe_url,
            err_msg,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn webhook_hmac_signature_is_deterministic_and_supports_rotation() {
        let sig1 = sign_webhook_payload("whsec_test", 1_700_000_000, r#"{"ok":true}"#);
        let sig2 = sign_webhook_payload("whsec_test", 1_700_000_000, r#"{"ok":true}"#);
        let sig3 = sign_webhook_payload("whsec_other", 1_700_000_000, r#"{"ok":true}"#);
        assert!(sig1.starts_with("v1="));
        assert_eq!(sig1.len(), 3 + 64);
        assert_eq!(sig1, sig2);
        assert_ne!(sig1, sig3);

        let single =
            sign_webhook_payload_multi(&["whsec_test".into()], 1_700_000_000, r#"{"ok":true}"#);
        assert_eq!(single, sig1);

        let rotated = sign_webhook_payload_multi(
            &["whsec_test".into(), "whsec_other".into()],
            1_700_000_000,
            r#"{"ok":true}"#,
        );
        assert_eq!(rotated, format!("{sig1},{sig3}"));
    }
}
