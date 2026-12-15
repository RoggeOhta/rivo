use crate::alerts::AlertService;
use crate::chains::ChainRegistry;
use crate::config::{AppConfig, WatcherConfig};
use crate::domain::{Chain, Invoice};
use crate::security::jittered_duration;
use crate::storage::Storage;
use chrono::Utc;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Notify, broadcast, watch};
use tracing::{debug, info, warn};

#[derive(Debug, Clone)]
pub struct InvoiceBroadcast {
    pub invoice: Invoice,
}

pub struct WatcherContext {
    pub cfg: AppConfig,
    pub storage: Storage,
    pub chains: ChainRegistry,
    pub alerts: AlertService,
    pub tx_events: broadcast::Sender<InvoiceBroadcast>,
    pub wakeup: Arc<Notify>,
    pub webhook_wakeup: Arc<Notify>,
}

pub async fn run_watcher_loop(ctx: Arc<WatcherContext>, mut shutdown: watch::Receiver<bool>) {
    let wcfg: &WatcherConfig = &ctx.cfg.watcher;
    let active_interval = Duration::from_secs(wcfg.active_poll_secs.max(2));
    let mut last_grace_check = 0i64;

    info!(
        network = %ctx.cfg.server.network,
        active_poll_secs = wcfg.active_poll_secs,
        grace_poll_secs = wcfg.grace_poll_secs,
        "invoice watcher started (active-invoice driven)"
    );

    loop {
        if *shutdown.borrow() {
            info!("invoice watcher shutting down cleanly");
            break;
        }
        let now = Utc::now().timestamp();
        let watchable = match ctx
            .storage
            .list_watchable_invoices(ctx.cfg.server.network, now)
            .await
        {
            Ok(list) => list,
            Err(e) => {
                warn!(error = %e, "failed to load watchable invoices");
                tokio::select! {
                    _ = shutdown.changed() => break,
                    _ = tokio::time::sleep(jittered_duration(active_interval, 25)) => {}
                }
                continue;
            }
        };

        if watchable.is_empty() {
            debug!("no active invoices; watcher sleeping until new invoice arrives");
            tokio::select! {
                _ = shutdown.changed() => break,
                _ = ctx.wakeup.notified() => {}
                _ = tokio::time::sleep(jittered_duration(Duration::from_secs(60), 25)) => {}
            }
            continue;
        }

        let grace_threshold =
            jittered_duration(Duration::from_secs(wcfg.grace_poll_secs.max(10)), 20).as_secs()
                as i64;
        let include_grace = now - last_grace_check >= grace_threshold;
        if include_grace {
            last_grace_check = now;
        }

        let mut by_chain: HashMap<Chain, Vec<Invoice>> = HashMap::new();
        for inv in watchable {
            // Keep pre-expiry Underpaid invoices on the active poll cadence so customer top-ups
            // arriving within minutes of `expires_at` are not delayed into LatePaid by grace_poll_secs.
            let is_active_poll = inv.status.is_active()
                || (inv.status == crate::domain::InvoiceStatus::Underpaid && now <= inv.expires_at);
            if is_active_poll || include_grace {
                by_chain.entry(inv.chain).or_default().push(inv);
            }
        }

        if !by_chain.is_empty() {
            let mut handles = Vec::new();
            for (chain, invs) in by_chain {
                let Some(adapter) = ctx.chains.get(chain) else {
                    continue;
                };
                let ctx_clone = ctx.clone();
                handles.push((chain, tokio::spawn(async move {
                    // Per-chain timeout prevents a single degraded RPC or deep scan from head-of-line
                    // blocking polling for all other healthy chains.
                    let poll_res = tokio::time::timeout(
                        Duration::from_secs(45),
                        adapter.check_invoices_detailed(&invs),
                    )
                    .await;
                    let (report, scan_ok) = match poll_res {
                        Ok(Ok(rep)) => (rep, true),
                        Ok(Err(e)) => {
                            let err_str = e.to_string();
                            warn!(chain = %chain, error = %err_str, "chain poll failed; keeping existing state");
                            ctx_clone.alerts.notify_chain_unhealthy(chain, &err_str);
                            (crate::chains::CheckInvoicesReport::default(), false)
                        }
                        Err(_) => {
                            let err_str = "chain poll timed out after 45s".to_string();
                            warn!(chain = %chain, error = %err_str, "chain poll timed out; keeping existing state");
                            ctx_clone.alerts.notify_chain_unhealthy(chain, &err_str);
                            (crate::chains::CheckInvoicesReport::default(), false)
                        }
                    };
                    let check_now = Utc::now().timestamp();
                    for inv in invs {
                        let transfers = report
                            .observations
                            .get(&inv.id)
                            .map(Vec::as_slice)
                            .unwrap_or(&[]);
                        let authoritative = scan_ok && !report.incomplete_ids.contains(&inv.id);
                        let scan_floor = report.scan_floor_heights.get(&inv.id).copied();
                        match ctx_clone
                            .storage
                            .apply_observations_and_transition_with_scan_floor(
                                &inv,
                                transfers,
                                authoritative,
                                scan_floor,
                                check_now,
                                ctx_clone.cfg.server.tolerance_bps,
                            )
                            .await
                        {
                            Ok((updated, event)) => {
                                let changed = updated.status != inv.status
                                    || updated.received_atomic != inv.received_atomic
                                    || updated.current_confirmations != inv.current_confirmations;
                                if let Some(ev) = event {
                                    ctx_clone.alerts.notify_invoice_event(&updated, ev);
                                    ctx_clone.webhook_wakeup.notify_one();
                                }
                                if changed {
                                    let _ = ctx_clone
                                        .tx_events
                                        .send(InvoiceBroadcast { invoice: updated });
                                }
                            }
                            Err(e) => {
                                warn!(invoice_id = %inv.id, error = %e, "failed to apply invoice state transition");
                            }
                        }
                    }
                })));
            }
            for (chain, h) in handles {
                if let Err(join_err) = h.await {
                    let msg = format!("chain watcher task panicked/aborted: {join_err}");
                    warn!(chain = %chain, error = %msg, "watcher task failed");
                    ctx.alerts.notify_chain_unhealthy(chain, &msg);
                }
            }
        }

        tokio::select! {
            _ = shutdown.changed() => {
                info!("invoice watcher shutting down cleanly");
                break;
            }
            _ = ctx.wakeup.notified() => {}
            _ = tokio::time::sleep(jittered_duration(active_interval, 25)) => {}
        }
    }
}
