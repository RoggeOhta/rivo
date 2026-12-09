use crate::config::SignerAppConfig;
use crate::domain::{AtomicAmount, Chain, evaluate_payout_policy};
use crate::payout_api::PayoutView;
use crate::security::jittered_duration;
use crate::tx_signer::evm::{
    check_evm_tx_confirmation, evm_address_from_key, sign_and_broadcast_evm,
};
use crate::tx_signer::sol::{
    check_sol_tx_confirmation, sign_and_broadcast_sol, sol_address_from_key,
};
use crate::tx_signer::tron::{
    check_tron_tx_confirmation, sign_and_broadcast_tron, tron_address_from_key,
};
use crate::tx_signer::{
    SecretKeyBytes, SignedTxReceipt, SignerError, TransferIntent, TxConfirmation,
    parse_hex_privkey, parse_sol_privkey,
};
use chrono::Utc;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;
use tracing::{error, info, warn};

/// In-memory key ring held ONLY inside the isolated `rivo signer` worker process.
/// Keys are automatically zeroized on drop.
pub struct SignerKeyRing {
    pub evm: Option<SecretKeyBytes>,
    pub tron: Option<SecretKeyBytes>,
    pub sol: Option<SecretKeyBytes>,
}

impl SignerKeyRing {
    pub fn from_env() -> Result<Self, SignerError> {
        let evm = match std::env::var("RIVO_SIGNER_EVM_KEY") {
            Ok(v) if !v.trim().is_empty() => Some(parse_hex_privkey(&v)?),
            _ => None,
        };
        let tron = match std::env::var("RIVO_SIGNER_TRON_KEY") {
            Ok(v) if !v.trim().is_empty() => Some(parse_hex_privkey(&v)?),
            _ => None,
        };
        let sol = match std::env::var("RIVO_SIGNER_SOL_KEY") {
            Ok(v) if !v.trim().is_empty() => Some(parse_sol_privkey(&v)?),
            _ => None,
        };
        Ok(Self { evm, tron, sol })
    }

    pub fn enabled_chains(&self, cfg: &SignerAppConfig) -> Vec<Chain> {
        let mut out = Vec::new();
        if self.evm.is_some() {
            for c in [
                Chain::Eth,
                Chain::Bsc,
                Chain::Base,
                Chain::Arbitrum,
                Chain::Polygon,
            ] {
                if !cfg.rpc.urls_for(c).is_empty()
                    && (cfg.policy.allowed_chains.is_empty()
                        || cfg.policy.allowed_chains.contains(&c))
                {
                    out.push(c);
                }
            }
        }
        if self.tron.is_some()
            && !cfg.rpc.tron.is_empty()
            && (cfg.policy.allowed_chains.is_empty()
                || cfg.policy.allowed_chains.contains(&Chain::Tron))
        {
            out.push(Chain::Tron);
        }
        if self.sol.is_some()
            && !cfg.rpc.sol.is_empty()
            && (cfg.policy.allowed_chains.is_empty()
                || cfg.policy.allowed_chains.contains(&Chain::Sol))
        {
            out.push(Chain::Sol);
        }
        out
    }

    pub fn log_loaded_addresses(&self) {
        if let Some(ref k) = self.evm
            && let Ok(addr) = evm_address_from_key(k)
        {
            info!(chain = "evm", hot_wallet = %addr, "loaded isolated EVM hot-wallet key");
        }
        if let Some(ref k) = self.tron
            && let Ok(addr) = tron_address_from_key(k)
        {
            info!(chain = "tron", hot_wallet = %addr, "loaded isolated TRON hot-wallet key");
        }
        if let Some(ref k) = self.sol {
            let addr = sol_address_from_key(k);
            info!(chain = "sol", hot_wallet = %addr, "loaded isolated Solana hot-wallet key");
        }
    }
}

#[derive(Deserialize)]
struct LeaseResp {
    payout: Option<PayoutView>,
}

#[derive(Serialize, Deserialize)]
struct SpendLogEntry {
    ts: i64,
    chain: Chain,
    asset: String,
    amount_atomic: String,
}

/// Local rolling 24h spend ledger inside the signer process (Defense-in-Depth against compromised gateway).
/// Optionally persisted to a local JSONL file (`spend_log_path`) so 24h caps survive signer restarts.
struct LocalSpendLedger {
    entries: Vec<(i64, Chain, String, AtomicAmount)>,
    path: Option<PathBuf>,
}

impl LocalSpendLedger {
    fn load(path: Option<&str>) -> Self {
        let path_buf = path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mut entries = Vec::new();
        if let Some(ref p) = path_buf
            && let Ok(content) = std::fs::read_to_string(p)
        {
            let cutoff = Utc::now().timestamp() - 86_400;
            for line in content.lines() {
                if let Ok(item) = serde_json::from_str::<SpendLogEntry>(line)
                    && item.ts >= cutoff
                    && let Ok(amt) = AtomicAmount::parse_atomic_str(&item.amount_atomic)
                {
                    entries.push((item.ts, item.chain, item.asset, amt));
                }
            }
        }
        Self {
            entries,
            path: path_buf,
        }
    }

    fn prune_and_sum(&mut self, chain: Chain, asset: &str, now_ts: i64) -> AtomicAmount {
        let cutoff = now_ts - 86_400;
        self.entries.retain(|(ts, _, _, _)| *ts >= cutoff);
        self.entries
            .iter()
            .filter(|(_, c, a, _)| *c == chain && a.eq_ignore_ascii_case(asset))
            .fold(AtomicAmount::ZERO, |acc, (_, _, _, amt)| {
                acc.saturating_add(*amt)
            })
    }

    fn record(&mut self, now_ts: i64, chain: Chain, asset: String, amount: AtomicAmount) {
        self.entries.push((now_ts, chain, asset.clone(), amount));
        if let Some(ref p) = self.path {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                let _ = std::fs::create_dir_all(parent);
            }
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(p)
            {
                let rec = SpendLogEntry {
                    ts: now_ts,
                    chain,
                    asset,
                    amount_atomic: amount.to_string(),
                };
                if let Ok(line) = serde_json::to_string(&rec) {
                    let _ = writeln!(f, "{line}");
                }
            }
        }
    }
}

pub async fn run_signer_worker(
    cfg: SignerAppConfig,
    keys: SignerKeyRing,
    dry_run_override: bool,
    run_once: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let dry_run = cfg.dry_run || dry_run_override;
    let enabled_chains = keys.enabled_chains(&cfg);
    if enabled_chains.is_empty() {
        return Err(
            "no signable chains configured: set RIVO_SIGNER_{EVM,TRON,SOL}_KEY env vars and matching [rpc] URLs"
                .into(),
        );
    }

    keys.log_loaded_addresses();
    info!(
        worker_id = %cfg.worker_id,
        network = %cfg.network,
        gateway = %cfg.gateway_url,
        chains = ?enabled_chains,
        dry_run,
        "isolated rivo signer worker started (watch-only gateway remains zero-key)"
    );

    let ua = cfg.http_user_agent.trim();
    let ua = if ua.is_empty() {
        "Mozilla/5.0 (compatible)"
    } else {
        ua
    };
    let http = Client::builder()
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(4)
        .user_agent(ua)
        .build()?;

    let mut ledger = LocalSpendLedger::load(cfg.spend_log_path.as_deref());
    let mut last_confirm_poll = 0i64;
    let mut chain_confs: HashMap<Chain, u64> = HashMap::new();
    chain_confs.insert(Chain::Eth, 3);
    chain_confs.insert(Chain::Base, 3);
    chain_confs.insert(Chain::Arbitrum, 3);
    chain_confs.insert(Chain::Bsc, 6);
    chain_confs.insert(Chain::Polygon, 6);

    loop {
        let now = Utc::now().timestamp();

        // 1. Poll & lease next approved payout
        match lease_one(&http, &cfg, &enabled_chains).await {
            Ok(Some(payout)) => {
                process_leased_payout(&http, &cfg, &keys, &mut ledger, &payout, dry_run).await;
            }
            Ok(None) => {}
            Err(e) => {
                warn!(error = %e, "failed to poll gateway /v1/signer/lease");
            }
        }

        // 2. Periodically track confirmation status of broadcasted payouts
        if now - last_confirm_poll >= cfg.confirm_poll_secs as i64 || run_once {
            last_confirm_poll = now;
            if let Err(e) = poll_broadcasted_confirmations(&http, &cfg, &chain_confs).await {
                warn!(error = %e, "failed to poll broadcasted payout confirmations");
            }
        }

        if run_once {
            info!("signer worker --once cycle complete");
            break;
        }

        let base_sleep = Duration::from_secs(if dry_run {
            cfg.poll_interval_secs.max(15)
        } else {
            cfg.poll_interval_secs.max(2)
        });
        tokio::select! {
            _ = signer_shutdown_signal() => {
                info!("signer worker received shutdown signal");
                break;
            }
            _ = tokio::time::sleep(jittered_duration(base_sleep, 25)) => {}
        }
    }

    Ok(())
}

async fn signer_shutdown_signal() {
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

async fn lease_one(
    http: &Client,
    cfg: &SignerAppConfig,
    chains: &[Chain],
) -> Result<Option<PayoutView>, String> {
    let url = format!("{}/v1/signer/lease", cfg.gateway_url.trim_end_matches('/'));
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "worker_id": cfg.worker_id,
            "chains": chains,
            "lease_ttl_secs": cfg.lease_ttl_secs,
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        let status = resp.status();
        let txt = resp.text().await.unwrap_or_default();
        return Err(format!("HTTP {status}: {txt}"));
    }
    let parsed: LeaseResp = resp.json().await.map_err(|e| e.to_string())?;
    Ok(parsed.payout)
}

async fn process_leased_payout(
    http: &Client,
    cfg: &SignerAppConfig,
    keys: &SignerKeyRing,
    ledger: &mut LocalSpendLedger,
    payout: &PayoutView,
    dry_run: bool,
) {
    let Some(lease_token) = payout.lease_token.as_deref() else {
        warn!(payout_id = %payout.id, "leased payout missing lease_token");
        return;
    };

    // Defense-in-Depth Check #1: strict network isolation
    if payout.network != cfg.network {
        let msg = format!(
            "signer network mismatch: expected {}, gateway sent {}",
            cfg.network, payout.network
        );
        error!(payout_id = %payout.id, %msg, "refusing to sign payout");
        let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
        return;
    }

    let amount_atomic = match AtomicAmount::parse_atomic_str(&payout.amount_atomic) {
        Ok(a) => a,
        Err(e) => {
            let msg = format!("invalid payout amount_atomic: {e}");
            let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
            return;
        }
    };

    // Defense-in-Depth Check #2: independent local PayoutPolicy verification (protects against compromised public gateway!)
    let now = Utc::now().timestamp();
    let local_daily_spent = ledger.prune_and_sum(payout.chain, &payout.asset, now);
    if let Err(violation) = evaluate_payout_policy(
        &cfg.policy,
        payout.chain,
        &payout.asset,
        payout.decimals,
        payout.kind,
        &payout.to_address,
        amount_atomic,
        local_daily_spent,
    ) {
        let msg = format!("signer local policy rejected payout: {violation}");
        error!(payout_id = %payout.id, %msg, "refusing to sign payout");
        let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
        return;
    }

    let intent = TransferIntent {
        chain: payout.chain,
        network: payout.network,
        asset: payout.asset.clone(),
        contract: payout.contract.clone(),
        decimals: payout.decimals,
        to_address: payout.to_address.clone(),
        amount_atomic,
    };

    info!(
        payout_id = %payout.id,
        kind = %payout.kind,
        chain = %payout.chain,
        asset = %payout.asset,
        amount = %payout.amount,
        to = %payout.to_address,
        dry_run,
        "signing leased payout"
    );

    let sign_res: Result<SignedTxReceipt, SignerError> = if payout.chain.is_evm() {
        match &keys.evm {
            Some(k) => {
                sign_and_broadcast_evm(http, cfg.rpc.urls_for(payout.chain), &intent, k, dry_run)
                    .await
            }
            None => Err(SignerError::Permanent(
                "missing RIVO_SIGNER_EVM_KEY for EVM payout".into(),
            )),
        }
    } else if payout.chain == Chain::Tron {
        match &keys.tron {
            Some(k) => {
                sign_and_broadcast_tron(
                    http,
                    &cfg.rpc.tron,
                    &cfg.rpc.tron_api_key,
                    &intent,
                    k,
                    dry_run,
                )
                .await
            }
            None => Err(SignerError::Permanent(
                "missing RIVO_SIGNER_TRON_KEY for TRON payout".into(),
            )),
        }
    } else if payout.chain == Chain::Sol {
        match &keys.sol {
            Some(k) => sign_and_broadcast_sol(http, &cfg.rpc.sol, &intent, k, k, dry_run).await,
            None => Err(SignerError::Permanent(
                "missing RIVO_SIGNER_SOL_KEY for Solana payout".into(),
            )),
        }
    } else {
        Err(SignerError::Permanent(format!(
            "unsupported signer chain: {}",
            payout.chain
        )))
    };

    match sign_res {
        Ok(receipt) if !receipt.broadcasted => {
            info!(
                payout_id = %payout.id,
                tx_hash = %receipt.tx_hash,
                from = %receipt.from_address,
                raw_tx_len = receipt.raw_tx.len(),
                fee_atomic = ?receipt.estimated_fee_atomic.map(|f| f.to_string()),
                "DRY-RUN: payout signed & verified locally (not broadcasted; releasing lease cleanly without consuming attempts)"
            );
            let _ = report_release(
                http,
                cfg,
                &payout.id,
                lease_token,
                Some(&format!(
                    "dry-run verified locally (preview tx_hash={})",
                    receipt.tx_hash
                )),
            )
            .await;
        }
        Ok(receipt) => {
            ledger.record(now, payout.chain, payout.asset.clone(), amount_atomic);
            info!(
                payout_id = %payout.id,
                tx_hash = %receipt.tx_hash,
                from = %receipt.from_address,
                "payout signed and broadcasted"
            );
            // Retry reporting broadcasted tx_hash with exponential backoff so brief gateway restarts never lose the tx_hash
            let mut reported = false;
            for attempt in 0..5u32 {
                match report_broadcasted(
                    http,
                    cfg,
                    &payout.id,
                    lease_token,
                    &receipt.tx_hash,
                    receipt.estimated_fee_atomic,
                )
                .await
                {
                    Ok(()) => {
                        reported = true;
                        break;
                    }
                    Err(e) => {
                        let delay = 1u64 << attempt;
                        warn!(
                            payout_id = %payout.id,
                            tx_hash = %receipt.tx_hash,
                            attempt = attempt + 1,
                            delay_secs = delay,
                            error = %e,
                            "failed reporting broadcasted tx_hash to gateway; retrying"
                        );
                        tokio::time::sleep(Duration::from_secs(delay)).await;
                    }
                }
            }
            if !reported {
                error!(
                    payout_id = %payout.id,
                    tx_hash = %receipt.tx_hash,
                    "CRITICAL: payout broadcasted on-chain but failed to report tx_hash after 5 retries"
                );
            }
        }
        Err(err) => {
            if let Some(uncertain_hash) = err.uncertain_tx_hash() {
                // Pessimistically record uncertain broadcast in local spend ledger so daily cap cannot be exceeded if tx lands
                ledger.record(now, payout.chain, payout.asset.clone(), amount_atomic);
                error!(
                    payout_id = %payout.id,
                    tx_hash = %uncertain_hash,
                    error = %err,
                    "CRITICAL: broadcast outcome uncertain; NOT retrying to prevent double-spend"
                );
            } else {
                warn!(
                    payout_id = %payout.id,
                    retryable = err.is_transient(),
                    error = %err,
                    "payout signing/broadcast failed"
                );
            }
            let _ = report_failed(
                http,
                cfg,
                &payout.id,
                lease_token,
                &err.to_string(),
                err.is_transient(),
            )
            .await;
        }
    }
}

async fn poll_broadcasted_confirmations(
    http: &Client,
    cfg: &SignerAppConfig,
    chain_confs: &HashMap<Chain, u64>,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/broadcasted",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .get(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    let list: Vec<PayoutView> = resp.json().await.map_err(|e| e.to_string())?;

    for p in list {
        if p.network != cfg.network {
            continue;
        }
        let (Some(tx_hash), Some(lease_token)) = (p.tx_hash.as_deref(), p.lease_token.as_deref())
        else {
            continue;
        };
        let urls = cfg.rpc.urls_for(p.chain);
        if urls.is_empty() {
            continue;
        }

        let check: Result<TxConfirmation, SignerError> = if p.chain.is_evm() {
            let req_confs = chain_confs.get(&p.chain).copied().unwrap_or(3);
            check_evm_tx_confirmation(http, urls, tx_hash, req_confs).await
        } else if p.chain == Chain::Tron {
            check_tron_tx_confirmation(http, urls, &cfg.rpc.tron_api_key, tx_hash).await
        } else if p.chain == Chain::Sol {
            check_sol_tx_confirmation(http, urls, tx_hash).await
        } else {
            continue;
        };

        match check {
            Ok(c) if c.confirmed => {
                info!(payout_id = %p.id, tx_hash, "broadcasted payout confirmed on-chain");
                let _ =
                    report_confirmed(http, cfg, &p.id, lease_token, Some(tx_hash), c.fee_atomic)
                        .await;
            }
            Ok(c) if c.failed_on_chain => {
                let err_msg = c
                    .error
                    .unwrap_or_else(|| "transaction reverted/failed on-chain".into());
                warn!(payout_id = %p.id, tx_hash, %err_msg, "broadcasted payout failed on-chain");
                let _ = report_failed(http, cfg, &p.id, lease_token, &err_msg, false).await;
            }
            Ok(_) => {}
            Err(e) => {
                warn!(payout_id = %p.id, tx_hash, error = %e, "failed checking payout tx confirmation");
            }
        }
    }
    Ok(())
}

async fn report_broadcasted(
    http: &Client,
    cfg: &SignerAppConfig,
    id: &str,
    lease_token: &str,
    tx_hash: &str,
    fee_atomic: Option<AtomicAmount>,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/payouts/{id}/broadcasted",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "lease_token": lease_token,
            "tx_hash": tx_hash,
            "fee_atomic": fee_atomic.map(|f| f.to_string()),
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    Ok(())
}

async fn report_confirmed(
    http: &Client,
    cfg: &SignerAppConfig,
    id: &str,
    lease_token: &str,
    tx_hash: Option<&str>,
    fee_atomic: Option<AtomicAmount>,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/payouts/{id}/confirmed",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "lease_token": lease_token,
            "tx_hash": tx_hash,
            "fee_atomic": fee_atomic.map(|f| f.to_string()),
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    Ok(())
}

async fn report_failed(
    http: &Client,
    cfg: &SignerAppConfig,
    id: &str,
    lease_token: &str,
    error_message: &str,
    retryable: bool,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/payouts/{id}/failed",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "lease_token": lease_token,
            "error_message": error_message,
            "retryable": retryable,
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    Ok(())
}

async fn report_release(
    http: &Client,
    cfg: &SignerAppConfig,
    id: &str,
    lease_token: &str,
    note: Option<&str>,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/payouts/{id}/release",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "lease_token": lease_token,
            "note": note,
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status()));
    }
    Ok(())
}
