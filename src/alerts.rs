use crate::config::AlertsConfig;
use crate::domain::{Chain, Invoice, Network, WebhookEventType};
use crate::security::{
    WebhookSsrfPolicy, build_pinned_webhook_client, resolve_and_validate_webhook_url,
};
use chrono::Utc;
use reqwest::Client;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;
use tracing::warn;

const MAX_INFLIGHT_ALERTS: usize = 16;

#[derive(Clone)]
pub struct AlertService {
    http: Client,
    cfg: AlertsConfig,
    network: Network,
    ssrf_policy: WebhookSsrfPolicy,
    user_agent: String,
    cooldowns: Arc<Mutex<HashMap<String, i64>>>,
    inflight: Arc<Semaphore>,
}

impl AlertService {
    pub fn new(http: Client, cfg: AlertsConfig, network: Network) -> Self {
        let ssrf_policy = WebhookSsrfPolicy {
            allow_private_webhooks: network == Network::Testnet,
            allowed_hosts: Vec::new(),
        };
        Self::new_with_policy(http, cfg, network, ssrf_policy, "Mozilla/5.0 (compatible)".into())
    }

    pub fn new_with_policy(
        http: Client,
        cfg: AlertsConfig,
        network: Network,
        ssrf_policy: WebhookSsrfPolicy,
        user_agent: String,
    ) -> Self {
        // Ensure alert webhook requests never follow HTTP redirects or ambient HTTP_PROXY env vars
        let no_redirect_http = Client::builder()
            .timeout(Duration::from_secs(8))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .user_agent(&user_agent)
            .build()
            .unwrap_or(http);
        Self {
            http: no_redirect_http,
            cfg,
            network,
            ssrf_policy,
            user_agent,
            cooldowns: Arc::new(Mutex::new(HashMap::new())),
            inflight: Arc::new(Semaphore::new(MAX_INFLIGHT_ALERTS)),
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.cfg.enabled
            && ((!self.cfg.telegram_bot_token.trim().is_empty()
                && !self.cfg.telegram_chat_id.trim().is_empty())
                || !self.cfg.webhook_url.trim().is_empty())
    }

    pub fn notify_invoice_event(&self, inv: &Invoice, event: WebhookEventType) {
        if !self.is_enabled() {
            return;
        }
        let is_overpaid = inv.confirmed_atomic.0 > inv.expected_atomic.0;
        let should_send = match event {
            WebhookEventType::InvoiceUnderpaid
            | WebhookEventType::InvoiceLatePaid
            | WebhookEventType::InvoiceReorged => true,
            WebhookEventType::InvoicePaid => self.cfg.notify_on_paid || is_overpaid,
            _ => false,
        };
        if !should_send {
            return;
        }

        let severity = match event {
            WebhookEventType::InvoicePaid if !is_overpaid => "info",
            _ => "warning",
        };
        let title = if is_overpaid && event == WebhookEventType::InvoicePaid {
            "invoice.overpaid"
        } else {
            event.as_str()
        };
        let expected = inv.expected_atomic.format_decimal(inv.decimals);
        let confirmed = inv.confirmed_atomic.format_decimal(inv.decimals);
        let received = inv.received_atomic.format_decimal(inv.decimals);
        let msg = format!(
            "[Gateway/{net}] {title}\nInvoice: {id}{ext}\nChain: {chain} · {asset}\nExpected: {expected} | Received: {received} | Confirmed: {confirmed}\nAddress: {addr}",
            net = self.network,
            id = inv.id,
            ext = inv
                .external_id
                .as_deref()
                .map(|e| format!(" (ext: {e})"))
                .unwrap_or_default(),
            chain = inv.chain.as_str().to_uppercase(),
            asset = inv.asset,
            addr = inv.deposit_address,
        );

        let payload = serde_json::json!({
            "type": title,
            "severity": severity,
            "network": self.network.as_str(),
            "invoice_id": inv.id,
            "external_id": inv.external_id,
            "chain": inv.chain.as_str(),
            "asset": inv.asset,
            "status": inv.status.as_str(),
            "expected_amount": expected,
            "received_amount": received,
            "confirmed_amount": confirmed,
            "is_overpaid": is_overpaid,
            "deposit_address": inv.deposit_address,
            "message": msg,
            "timestamp": Utc::now().timestamp(),
        });

        self.dispatch_async(title.to_string(), msg, payload);
    }

    pub fn notify_webhook_dead_letter(
        &self,
        outbox_id: &str,
        invoice_id: &str,
        event_type: &str,
        webhook_url: &str,
        error: &str,
    ) {
        if !self.is_enabled() {
            return;
        }
        let msg = format!(
            "[Gateway/{net}] webhook.dead_letter\nOutbox: {outbox_id}\nInvoice: {invoice_id}\nEvent: {event_type}\nURL: {webhook_url}\nError: {error}",
            net = self.network,
        );
        let payload = serde_json::json!({
            "type": "webhook.dead_letter",
            "severity": "error",
            "network": self.network.as_str(),
            "outbox_id": outbox_id,
            "invoice_id": invoice_id,
            "event_type": event_type,
            "webhook_url": webhook_url,
            "error": error,
            "message": msg,
            "timestamp": Utc::now().timestamp(),
        });
        self.dispatch_async("webhook.dead_letter".into(), msg, payload);
    }

    pub fn notify_sol_pool_low(&self, available: i64, watermark: i64) {
        if !self.is_enabled() || !self.check_cooldown("sol_pool_low", 1800) {
            return;
        }
        let msg = format!(
            "[Gateway/{net}] sol_pool.low\nAvailable derived addresses: {available} (watermark: {watermark})\nImport a fresh offline-generated public key pool.",
            net = self.network,
        );
        let payload = serde_json::json!({
            "type": "sol_pool.low",
            "severity": "warning",
            "network": self.network.as_str(),
            "available": available,
            "watermark": watermark,
            "message": msg,
            "timestamp": Utc::now().timestamp(),
        });
        self.dispatch_async("sol_pool.low".into(), msg, payload);
    }

    pub fn notify_chain_unhealthy(&self, chain: Chain, error: &str) {
        if !self.is_enabled() {
            return;
        }
        let key = format!("chain_unhealthy:{}", chain.as_str());
        if !self.check_cooldown(&key, 900) {
            return;
        }
        let msg = format!(
            "[Gateway/{net}] chain.unhealthy\nChain: {chain}\nError: {error}",
            net = self.network,
            chain = chain.as_str().to_uppercase(),
        );
        let payload = serde_json::json!({
            "type": "chain.unhealthy",
            "severity": "error",
            "network": self.network.as_str(),
            "chain": chain.as_str(),
            "error": error,
            "message": msg,
            "timestamp": Utc::now().timestamp(),
        });
        self.dispatch_async("chain.unhealthy".into(), msg, payload);
    }

    fn check_cooldown(&self, key: &str, cooldown_secs: i64) -> bool {
        let now = Utc::now().timestamp();
        let mut map = self.cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(&last) = map.get(key)
            && now - last < cooldown_secs
        {
            return false;
        }
        map.insert(key.to_string(), now);
        true
    }

    fn dispatch_async(&self, kind: String, text: String, json_payload: serde_json::Value) {
        let Ok(permit) = self.inflight.clone().try_acquire_owned() else {
            warn!(alert = %kind, "dropping alert because in-flight alert concurrency limit was reached");
            return;
        };
        let http = self.http.clone();
        let cfg = self.cfg.clone();
        let ssrf_policy = self.ssrf_policy.clone();
        let user_agent = self.user_agent.clone();

        tokio::spawn(async move {
            let _permit = permit;
            if !cfg.telegram_bot_token.trim().is_empty() && !cfg.telegram_chat_id.trim().is_empty()
            {
                let url = format!(
                    "https://api.telegram.org/bot{}/sendMessage",
                    cfg.telegram_bot_token.trim()
                );
                let body = serde_json::json!({
                    "chat_id": cfg.telegram_chat_id.trim(),
                    "text": text,
                    "disable_web_page_preview": true,
                });
                if let Err(e) = http
                    .post(url)
                    .timeout(Duration::from_secs(8))
                    .json(&body)
                    .send()
                    .await
                    .and_then(|r| r.error_for_status())
                {
                    // Strip URL so `telegram_bot_token` is never leaked into logs
                    warn!(alert = %kind, error = %e.without_url(), "failed to send Telegram alert");
                }
            }

            let alert_url = cfg.webhook_url.trim();
            if !alert_url.is_empty() {
                match resolve_and_validate_webhook_url(alert_url, &ssrf_policy).await {
                    Ok(target) => {
                        match build_pinned_webhook_client(&target, &http, &user_agent) {
                            Ok(pinned) => {
                                if let Err(e) = pinned
                                    .post(alert_url)
                                    .timeout(Duration::from_secs(8))
                                    .json(&json_payload)
                                    .send()
                                    .await
                                    .and_then(|r| r.error_for_status())
                                {
                                    warn!(alert = %kind, error = %e.without_url(), "failed to send generic alert webhook");
                                }
                            }
                            Err(err) => {
                                warn!(alert = %kind, error = %err, "failed to build pinned alert webhook client");
                            }
                        }
                    }
                    Err(err) => {
                        warn!(alert = %kind, error = %err, "blocked alert webhook by SSRF policy");
                    }
                }
            }
        });
    }
}
