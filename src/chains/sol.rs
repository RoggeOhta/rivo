use crate::chains::{ChainAdapter, ChainHealth, TargetAllocationRequest};
use crate::config::{SolChainConfig, default_amount_suffix_step};
use crate::crypto::{
    build_sol_pay_uri, derive_solana_ata, generate_sol_reference_pubkey, validate_sol_address,
};
use crate::domain::{
    AddressMode, AtomicAmount, Chain, ChainError, DepositTarget, Invoice, Network,
    ObservedTransfer, SolMode,
};
use crate::storage::Storage;
use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::warn;

const MAX_SOL_TX_CACHE: usize = 2048;
const MAX_SOL_TREASURY_PAGES: usize = 10;
const MAX_SOL_DERIVED_PAGES: usize = 5;
pub(crate) const SOL_MAINNET_GENESIS: &str = "5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d";

type FinalizedTxCacheKey = (String, String, Option<String>);

#[derive(Default)]
struct FinalizedTxCache {
    map: HashMap<FinalizedTxCacheKey, Option<(u128, i64)>>,
    order: VecDeque<FinalizedTxCacheKey>,
}

impl FinalizedTxCache {
    fn get(&self, key: &FinalizedTxCacheKey) -> Option<Option<(u128, i64)>> {
        self.map.get(key).copied()
    }

    fn insert(&mut self, key: FinalizedTxCacheKey, val: Option<(u128, i64)>) {
        if let std::collections::hash_map::Entry::Occupied(mut occ) = self.map.entry(key.clone()) {
            occ.insert(val);
            return;
        }
        while self.map.len() >= MAX_SOL_TX_CACHE {
            if let Some(oldest) = self.order.pop_front() {
                self.map.remove(&oldest);
            } else {
                self.map.clear();
                break;
            }
        }
        self.order.push_back(key.clone());
        self.map.insert(key, val);
    }
}

pub struct SolAdapter {
    network: Network,
    cfg: SolChainConfig,
    http: Client,
    /// Cache parsed finalized signature results so underpaid invoices don't waste RPC quota repeating getTransaction every poll
    finalized_cache: Arc<RwLock<FinalizedTxCache>>,
    /// Per-URL verified genesis cache so wrong-network RPC endpoints are rejected fail-closed
    verified_urls: Arc<RwLock<HashSet<String>>>,
}

impl SolAdapter {
    pub fn new(network: Network, cfg: SolChainConfig, http: Client) -> Self {
        Self {
            network,
            cfg,
            http,
            finalized_cache: Arc::new(RwLock::new(FinalizedTxCache::default())),
            verified_urls: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    async fn verify_endpoint_network(&self, url: &str) -> Result<(), String> {
        if self.verified_urls.read().await.contains(url) {
            return Ok(());
        }
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "getGenesisHash",
            "params": [],
        });
        let resp = self
            .http
            .post(url)
            .json(&body)
            .send()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?
            .error_for_status()
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let parsed: Value = resp
            .json()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let genesis = parsed
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| "getGenesisHash missing string result".to_string())?;
        let ok = match self.network {
            Network::Mainnet => genesis == SOL_MAINNET_GENESIS,
            Network::Testnet => !genesis.is_empty() && genesis != SOL_MAINNET_GENESIS,
        };
        if !ok {
            return Err(format!(
                "Solana RPC genesis hash mismatch for network {}: got {genesis}",
                self.network
            ));
        }
        self.verified_urls.write().await.insert(url.to_string());
        Ok(())
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, url) in self.cfg.rpc_urls.iter().enumerate() {
            if let Err(e) = self.verify_endpoint_network(url).await {
                last_err = e;
                if i + 1 < self.cfg.rpc_urls.len() {
                    let safe_url = crate::tx_signer::sanitize_url_for_log(url);
                    warn!(chain = "sol", method, url = %safe_url, error = %last_err, "sol rpc network check failed, failing over");
                }
                continue;
            }
            let body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            });
            match self.http.post(url).json(&body).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<Value>().await {
                        Ok(parsed) => {
                            if let Some(err_obj) = parsed.get("error").filter(|v| !v.is_null()) {
                                let code = err_obj.get("code").and_then(Value::as_i64).unwrap_or(-1);
                                let msg = err_obj
                                    .get("message")
                                    .and_then(Value::as_str)
                                    .unwrap_or("unknown sol rpc error");
                                last_err = format!("sol rpc {code}: {msg}");
                            } else if let Some(result) = parsed.get("result") {
                                // Properly preserves `"result": null` (e.g. unindexed getTransaction slot) instead of aborting the whole chain scan
                                return Ok(result.clone());
                            } else {
                                last_err = "empty sol rpc result".into();
                            }
                        }
                        Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                    },
                    Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
            }
            if i + 1 < self.cfg.rpc_urls.len() {
                let safe_url = crate::tx_signer::sanitize_url_for_log(url);
                warn!(chain = "sol", method, url = %safe_url, error = %last_err, "sol rpc failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "sol rpc {method} failed: {last_err}"
        )))
    }

    async fn get_slot(&self) -> Result<u64, ChainError> {
        let v = self
            .rpc_call("getSlot", json!([{"commitment": "finalized"}]))
            .await?;
        v.as_u64()
            .ok_or_else(|| ChainError::Transient("invalid getSlot response".into()))
    }

    async fn fetch_signature_pages(
        &self,
        watch_address: &str,
        oldest_min_ts: i64,
        limit: usize,
        max_pages: usize,
    ) -> Result<Vec<SigInfo>, ChainError> {
        let mut all = Vec::new();
        let mut before: Option<String> = None;

        for _ in 0..max_pages.max(1) {
            let mut opts = json!({ "limit": limit, "commitment": "confirmed" });
            if let Some(ref cursor) = before {
                opts["before"] = json!(cursor);
            }
            let sigs_val = self
                .rpc_call("getSignaturesForAddress", json!([watch_address, opts]))
                .await?;
            let page: Vec<SigInfo> = serde_json::from_value(sigs_val)
                .map_err(|e| ChainError::Transient(format!("parse sol sigs: {e}")))?;
            let page_len = page.len();
            let last_sig = page.last().map(|s| s.signature.clone());
            let oldest_bt = page.last().and_then(|s| s.block_time);
            all.extend(page);

            if page_len < limit || oldest_bt.is_some_and(|bt| bt < oldest_min_ts) {
                break;
            }
            match last_sig {
                Some(sig) => before = Some(sig),
                None => break,
            }
        }
        Ok(all)
    }
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SigInfo {
    signature: String,
    slot: u64,
    err: Option<Value>,
    block_time: Option<i64>,
    confirmation_status: Option<String>,
}

#[async_trait]
impl ChainAdapter for SolAdapter {
    async fn allocate_target(
        &self,
        req: TargetAllocationRequest<'_>,
        storage: &Storage,
    ) -> Result<DepositTarget, ChainError> {
        if req.address_mode == AddressMode::TreasuryAmount {
            if !validate_sol_address(&self.cfg.treasury_address) {
                return Err(ChainError::Permanent(
                    "invalid chains.sol.treasury_address".into(),
                ));
            }
            let step = self
                .cfg
                .amount_suffix_step_atomic
                .map(u128::from)
                .unwrap_or_else(|| default_amount_suffix_step(req.asset.decimals));
            let now_ts = chrono::Utc::now().timestamp();
            let adjusted = storage
                .reserve_unique_treasury_amount(
                    self.network,
                    Chain::Sol,
                    &req.asset.symbol,
                    &self.cfg.treasury_address,
                    req.expected,
                    step,
                    req.invoice_id,
                    now_ts,
                    req.watch_until,
                )
                .await
                .map_err(|e| ChainError::Transient(format!("reserve sol treasury amount: {e}")))?
                .ok_or_else(|| {
                    ChainError::Transient(
                        "solana treasury_amount slot pool exhausted; retry shortly or use derived/reference mode".into(),
                    )
                })?;

            let watch_address = match &req.asset.contract {
                Some(mint) => derive_solana_ata(&self.cfg.treasury_address, mint)
                    .map_err(|e| ChainError::Permanent(e.to_string()))?,
                None => self.cfg.treasury_address.clone(),
            };
            let expected_dec = adjusted.format_decimal(req.asset.decimals);
            let payment_uri = build_sol_pay_uri(
                &self.cfg.treasury_address,
                &expected_dec,
                req.asset.contract.as_deref(),
                None,
            );
            return Ok(DepositTarget {
                deposit_address: self.cfg.treasury_address.clone(),
                watch_address,
                payment_ref: None,
                payment_uri,
                sol_mode: None,
                address_mode: AddressMode::TreasuryAmount,
                adjusted_expected_atomic: Some(adjusted),
                derivation_index: None,
            });
        }

        let mode = req.sol_mode.unwrap_or(self.cfg.default_mode);
        let expected_dec = req.expected.format_decimal(req.asset.decimals);

        match mode {
            SolMode::Reference => {
                if !validate_sol_address(&self.cfg.treasury_address) {
                    return Err(ChainError::Permanent(
                        "invalid chains.sol.treasury_address".into(),
                    ));
                }
                let reference = generate_sol_reference_pubkey();
                let payment_uri = build_sol_pay_uri(
                    &self.cfg.treasury_address,
                    &expected_dec,
                    req.asset.contract.as_deref(),
                    Some(&reference),
                );
                Ok(DepositTarget {
                    deposit_address: self.cfg.treasury_address.clone(),
                    watch_address: reference.clone(),
                    payment_ref: Some(reference),
                    payment_uri,
                    sol_mode: Some(SolMode::Reference),
                    address_mode: AddressMode::Derived,
                    adjusted_expected_atomic: None,
                    derivation_index: None,
                })
            }
            SolMode::Derived => {
                let Some((pool_addr, idx)) = storage
                    .claim_sol_pool_address(self.network, req.invoice_id)
                    .await
                    .map_err(|e| ChainError::Transient(format!("claim sol pool: {e}")))?
                else {
                    return Err(ChainError::Permanent(
                        "solana derived address pool is exhausted; import more watch-only addresses via POST /v1/admin/sol-pool or use sol_mode=reference".into(),
                    ));
                };

                // Check address pool low-watermark alert
                if let Ok(stats) = storage.sol_pool_stats(self.network).await
                    && stats.available <= self.cfg.pool_low_watermark
                {
                    warn!(
                        network = %self.network,
                        available = stats.available,
                        watermark = self.cfg.pool_low_watermark,
                        "solana watch-only address pool running low"
                    );
                }

                let watch_address = match &req.asset.contract {
                    Some(mint) => derive_solana_ata(&pool_addr, mint)
                        .map_err(|e| ChainError::Permanent(e.to_string()))?,
                    None => pool_addr.clone(),
                };
                let payment_uri = build_sol_pay_uri(
                    &pool_addr,
                    &expected_dec,
                    req.asset.contract.as_deref(),
                    None,
                );

                Ok(DepositTarget {
                    deposit_address: pool_addr,
                    watch_address,
                    payment_ref: None,
                    payment_uri,
                    sol_mode: Some(SolMode::Derived),
                    address_mode: AddressMode::Derived,
                    adjusted_expected_atomic: None,
                    derivation_index: Some(idx),
                })
            }
        }
    }

    async fn check_invoices(
        &self,
        invoices: &[Invoice],
    ) -> Result<HashMap<String, Vec<ObservedTransfer>>, ChainError> {
        let mut results: HashMap<String, Vec<ObservedTransfer>> = HashMap::new();
        // Per-poll RPC deduplication caches so N concurrent TreasuryAmount invoices on one cold treasury ATA
        // make bounded paginated `getSignaturesForAddress` calls and 1 `getTransaction` call per signature instead of N×.
        let mut sigs_cache: HashMap<String, Vec<SigInfo>> = HashMap::new();
        let mut tx_cache: HashMap<String, Value> = HashMap::new();

        let mut oldest_min_ts: HashMap<String, i64> = HashMap::new();
        for inv in invoices {
            let skew = if inv.address_mode == AddressMode::TreasuryAmount {
                5
            } else {
                30
            };
            let min_ts = inv.created_at.saturating_sub(skew);
            oldest_min_ts
                .entry(inv.watch_address.clone())
                .and_modify(|cur| *cur = (*cur).min(min_ts))
                .or_insert(min_ts);
        }

        for inv in invoices {
            let (limit, max_pages) = if inv.address_mode == AddressMode::TreasuryAmount {
                (200usize, MAX_SOL_TREASURY_PAGES)
            } else {
                (100usize, MAX_SOL_DERIVED_PAGES)
            };
            if !sigs_cache.contains_key(&inv.watch_address) {
                let min_ts = *oldest_min_ts
                    .get(&inv.watch_address)
                    .unwrap_or(&inv.created_at);
                let sigs = self
                    .fetch_signature_pages(&inv.watch_address, min_ts, limit, max_pages)
                    .await?;
                sigs_cache.insert(inv.watch_address.clone(), sigs);
            }

            let mut transfers = Vec::new();
            for sig in &sigs_cache[&inv.watch_address] {
                if sig.err.is_some() {
                    continue;
                }
                // Filter historical txs predating invoice creation; zero retroactive lookback
                // for TreasuryAmount so pre-existing unmatched deposits cannot be hijacked.
                if inv.address_mode == AddressMode::TreasuryAmount {
                    let Some(bt) = sig.block_time else {
                        continue;
                    };
                    // Strict `bt > inv.created_at` prevents same-second 400ms-slot already-mined hijacks
                    if bt <= inv.created_at {
                        continue;
                    }
                } else if let Some(bt) = sig.block_time
                    && bt < inv.created_at - 30
                {
                    continue;
                }

                let is_finalized = sig.confirmation_status.as_deref() == Some("finalized");
                // Key finalized cache by `(sig, deposit_address, contract)` instead of `(inv.id, sig)` so
                // N concurrent TreasuryAmount invoices sharing one treasury ATA store M entries (not N*M).
                let cache_key = (
                    sig.signature.clone(),
                    inv.deposit_address.clone(),
                    inv.contract.clone(),
                );
                let credit_opt = if is_finalized
                    && let Some(cached) = self.finalized_cache.read().await.get(&cache_key)
                {
                    cached
                } else {
                    let tx_val = if let Some(cached_tx) = tx_cache.get(&sig.signature) {
                        cached_tx.clone()
                    } else {
                        let fetched = self
                            .rpc_call(
                                "getTransaction",
                                json!([
                                    sig.signature,
                                    {
                                        "encoding": "jsonParsed",
                                        "commitment": "confirmed",
                                        "maxSupportedTransactionVersion": 0
                                    }
                                ]),
                            )
                            .await?;
                        tx_cache.insert(sig.signature.clone(), fetched.clone());
                        fetched
                    };
                    if tx_val.is_null() {
                        continue;
                    }

                    let (credited, output_index) = extract_sol_credit_with_index(
                        &tx_val,
                        &inv.deposit_address,
                        inv.contract.as_deref(),
                    );
                    let extracted = if credited > 0 {
                        Some((credited, output_index))
                    } else {
                        None
                    };
                    if is_finalized {
                        self.finalized_cache
                            .write()
                            .await
                            .insert(cache_key, extracted);
                    }
                    extracted
                };

                if let Some((credited, output_index)) = credit_opt {
                    let matches_amount = inv.address_mode != AddressMode::TreasuryAmount
                        || credited == inv.expected_atomic.0;
                    if matches_amount {
                        transfers.push(ObservedTransfer {
                            tx_hash: sig.signature.clone(),
                            output_index,
                            amount: AtomicAmount(credited),
                            block_height: Some(sig.slot as i64),
                            block_hash: None,
                            confirmations: if is_finalized { 1 } else { 0 },
                            is_confirmed: is_finalized,
                            stealth_key: None,
                        });
                    }
                }
            }

            if !transfers.is_empty() {
                results.insert(inv.id.clone(), transfers);
            }
        }

        Ok(results)
    }

    /// Manual tx verification (especially useful for rescuing Solana Pay transfers sent to the treasury without the reference key)
    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError> {
        let tx_sig = tx_hash.trim();
        let tx_val = self
            .rpc_call(
                "getTransaction",
                json!([
                    tx_sig,
                    {
                        "encoding": "jsonParsed",
                        "commitment": "finalized",
                        "maxSupportedTransactionVersion": 0
                    }
                ]),
            )
            .await?;
        if tx_val.is_null() {
            return Err(ChainError::Permanent(
                "Solana transaction not found or not yet finalized".into(),
            ));
        }
        // Guard BOTH shared-treasury modes (`TreasuryAmount` and `SolMode::Reference`) against
        // historical pre-invoice deposits to the shared treasury address.
        if invoice.address_mode == AddressMode::TreasuryAmount
            || invoice.sol_mode == Some(SolMode::Reference)
        {
            let Some(bt) = tx_val.get("blockTime").and_then(Value::as_i64) else {
                return Err(ChainError::Permanent(
                    "Solana transaction missing blockTime for shared-treasury verification".into(),
                ));
            };
            let predates = if invoice.address_mode == AddressMode::TreasuryAmount {
                bt <= invoice.created_at
            } else {
                bt < invoice.created_at - 30
            };
            if predates {
                return Err(ChainError::Permanent(
                    "Solana transaction predates this shared-treasury invoice".into(),
                ));
            }
        }
        let (credited, output_index) = extract_sol_credit_with_index(
            &tx_val,
            &invoice.deposit_address,
            invoice.contract.as_deref(),
        );
        if credited == 0
            || (invoice.address_mode == AddressMode::TreasuryAmount
                && credited != invoice.expected_atomic.0)
        {
            return Err(ChainError::Permanent(
                "Solana transaction does not credit this invoice's recipient/mint/amount".into(),
            ));
        }
        let slot = tx_val.get("slot").and_then(Value::as_u64).unwrap_or(0) as i64;
        Ok(vec![ObservedTransfer {
            tx_hash: tx_sig.to_string(),
            output_index,
            amount: AtomicAmount(credited),
            block_height: Some(slot),
            block_hash: None,
            confirmations: 1,
            is_confirmed: true,
            stealth_key: None,
        }])
    }

    async fn health_check(&self) -> ChainHealth {
        let label = self.network.chain_network_label(Chain::Sol).to_string();
        match self.get_slot().await {
            Ok(slot) => ChainHealth {
                chain: Chain::Sol,
                network: label,
                enabled: true,
                healthy: true,
                tip_height: Some(slot),
                error: None,
            },
            Err(e) => ChainHealth {
                chain: Chain::Sol,
                network: label,
                enabled: true,
                healthy: false,
                tip_height: None,
                error: Some(e.to_string()),
            },
        }
    }
}

/// Extract the exact net atomic credit to a recipient from Solana jsonParsed pre/post balances (supports both native SOL and SPL tokens)
/// Builds the complete ordered Solana account key list for both legacy and v0 (ALT) transactions:
/// static `/transaction/message/accountKeys` followed by `/meta/loadedAddresses/writable` and `readonly`.
fn collect_all_sol_account_keys<'a>(tx: &'a Value, meta: &'a Value) -> Vec<&'a str> {
    let mut keys = Vec::new();
    if let Some(static_keys) = tx
        .pointer("/transaction/message/accountKeys")
        .and_then(Value::as_array)
    {
        for k in static_keys {
            if let Some(s) = k.as_str().or_else(|| k.get("pubkey").and_then(Value::as_str)) {
                keys.push(s);
            }
        }
    }
    for ptr in [
        "/loadedAddresses/writable",
        "/loadedAddresses/readonly",
    ] {
        if let Some(arr) = meta.pointer(ptr).and_then(Value::as_array) {
            for k in arr {
                if let Some(s) = k.as_str().or_else(|| k.get("pubkey").and_then(Value::as_str)) {
                    keys.push(s);
                }
            }
        }
    }
    keys
}

/// Extracts credited amount and unique per-recipient/per-ATA `accountIndex` (`output_index`)
/// so batched CEX withdrawals crediting multiple invoices in one Solana tx never collide on `output_index = 0`.
fn extract_sol_credit_with_index(
    tx: &Value,
    recipient_owner: &str,
    mint: Option<&str>,
) -> (u128, i64) {
    let Some(meta) = tx.get("meta") else {
        return (0, 0);
    };
    if !meta.get("err").is_none_or(Value::is_null) {
        return (0, 0);
    }

    let all_keys = collect_all_sol_account_keys(tx, meta);

    match mint {
        None => {
            let Some(i) = all_keys.iter().position(|k| *k == recipient_owner) else {
                return (0, 0);
            };
            // Fail-closed: both preBalances[i] and postBalances[i] MUST be present valid u64 values
            let Some(pre) = meta
                .pointer(&format!("/preBalances/{i}"))
                .and_then(Value::as_u64)
            else {
                return (0, 0);
            };
            let Some(post) = meta
                .pointer(&format!("/postBalances/{i}"))
                .and_then(Value::as_u64)
            else {
                return (0, 0);
            };
            (u128::from(post.saturating_sub(pre)), i as i64)
        }
        Some(mint_addr) => {
            const CLASSIC_SPL_TOKEN_PROGRAM: &str = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
            // Fail-closed: canonical ATA derivation MUST succeed and accountIndex MUST resolve to it
            let Ok(expected_ata) = derive_solana_ata(recipient_owner, mint_addr) else {
                return (0, 0);
            };
            if all_keys.is_empty() {
                return (0, 0);
            }
            let Some(ata_account_index) = all_keys.iter().position(|k| *k == expected_ata) else {
                return (0, 0);
            };
            // Fail-closed: require both preTokenBalances and postTokenBalances arrays to be present
            let Some(pre_list) = meta.get("preTokenBalances").and_then(Value::as_array) else {
                return (0, 0);
            };
            let Some(post_list) = meta.get("postTokenBalances").and_then(Value::as_array) else {
                return (0, 0);
            };

            let sum_for = |entries: &[Value]| -> Option<u128> {
                let mut total = 0u128;
                for e in entries {
                    if e.get("mint").and_then(Value::as_str) != Some(mint_addr)
                        || e.get("owner").and_then(Value::as_str) != Some(recipient_owner)
                    {
                        continue;
                    }
                    if let Some(pid) = e.get("programId").and_then(Value::as_str)
                        && pid != CLASSIC_SPL_TOKEN_PROGRAM
                    {
                        continue;
                    }
                    let Some(acct_idx) = e.get("accountIndex").and_then(Value::as_u64) else {
                        continue;
                    };
                    let Some(&acct_pubkey) = all_keys.get(acct_idx as usize) else {
                        continue;
                    };
                    if acct_pubkey != expected_ata {
                        continue;
                    }
                    // Matching ATA balance entry MUST have a valid u128 amount; fail closed on malformed RPC data
                    let amt = e
                        .pointer("/uiTokenAmount/amount")
                        .and_then(Value::as_str)
                        .and_then(|s| s.parse::<u128>().ok())?;
                    total = total.checked_add(amt)?;
                }
                Some(total)
            };
            let (Some(pre_sum), Some(post_sum)) = (sum_for(pre_list), sum_for(post_list)) else {
                return (0, 0);
            };
            (
                post_sum.saturating_sub(pre_sum),
                ata_account_index as i64,
            )
        }
    }
}

#[cfg(test)]
fn extract_sol_credit(tx: &Value, recipient_owner: &str, mint: Option<&str>) -> u128 {
    extract_sol_credit_with_index(tx, recipient_owner, mint).0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_spl_and_native_sol_credit_deltas() {
        let native_tx = json!({
            "transaction": {
                "message": {
                    "accountKeys": [
                        { "pubkey": "Sender111" },
                        { "pubkey": "Treasury111" }
                    ]
                }
            },
            "meta": {
                "err": null,
                "preBalances": [10_000_000_000u64, 5_000_000_000u64],
                "postBalances": [8_999_995_000u64, 6_000_000_000u64]
            }
        });
        assert_eq!(
            extract_sol_credit(&native_tx, "Treasury111", None),
            1_000_000_000
        );

        let owner = "11111111111111111111111111111112";
        let mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let canonical_ata = derive_solana_ata(owner, mint).unwrap();
        let spl_tx = json!({
            "transaction": { "message": { "accountKeys": ["Sender111", canonical_ata] } },
            "meta": {
                "err": null,
                "preTokenBalances": [
                    { "accountIndex": 1, "owner": owner, "mint": mint, "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "uiTokenAmount": { "amount": "5000000" } }
                ],
                "postTokenBalances": [
                    { "accountIndex": 1, "owner": owner, "mint": mint, "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "uiTokenAmount": { "amount": "15500000" } }
                ]
            }
        });
        assert_eq!(extract_sol_credit(&spl_tx, owner, Some(mint)), 10_500_000);

        // v0 transaction with Address Lookup Table (ALT): non-ATA auxiliary token account MUST be rejected (0 credit),
        // while canonical ATA loaded via ALT MUST be accepted!
        let alt_non_ata_tx = json!({
            "transaction": { "message": { "accountKeys": ["Sender111"] } },
            "meta": {
                "err": null,
                "loadedAddresses": {
                    "writable": ["So11111111111111111111111111111111111111112"],
                    "readonly": []
                },
                "preTokenBalances": [],
                "postTokenBalances": [
                    { "accountIndex": 1, "owner": owner, "mint": mint, "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "uiTokenAmount": { "amount": "9999999" } }
                ]
            }
        });
        assert_eq!(
            extract_sol_credit(&alt_non_ata_tx, owner, Some(mint)),
            0,
            "ALT-loaded non-ATA token account must be rejected fail-closed"
        );

        let alt_canonical_ata_tx = json!({
            "transaction": { "message": { "accountKeys": ["Sender111"] } },
            "meta": {
                "err": null,
                "loadedAddresses": {
                    "writable": [canonical_ata],
                    "readonly": []
                },
                "preTokenBalances": [],
                "postTokenBalances": [
                    { "accountIndex": 1, "owner": owner, "mint": mint, "programId": "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA", "uiTokenAmount": { "amount": "7500000" } }
                ]
            }
        });
        assert_eq!(
            extract_sol_credit(&alt_canonical_ata_tx, owner, Some(mint)),
            7_500_000,
            "ALT-loaded canonical ATA must be credited accurately"
        );
    }

    #[tokio::test]
    async fn sol_signature_pagination_follows_before_cursor_until_cutoff() {
        use axum::{Json, Router, routing::post};

        let app = Router::new().route(
            "/",
            post(|Json(body): Json<Value>| async move {
                if body.get("method").and_then(Value::as_str) == Some("getGenesisHash") {
                    return Json(json!({ "jsonrpc": "2.0", "id": 1, "result": SOL_MAINNET_GENESIS }));
                }
                let before = body
                    .pointer("/params/1/before")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let res = match before.as_deref() {
                    None => json!([
                        { "signature": "sig1", "slot": 102, "err": null, "blockTime": 1_700_000_200, "confirmationStatus": "finalized" },
                        { "signature": "sig2", "slot": 101, "err": null, "blockTime": 1_700_000_150, "confirmationStatus": "finalized" }
                    ]),
                    Some("sig2") => json!([
                        { "signature": "sig3", "slot": 100, "err": null, "blockTime": 1_700_000_100, "confirmationStatus": "finalized" },
                        { "signature": "sig4", "slot": 99, "err": null, "blockTime": 1_699_999_900, "confirmationStatus": "finalized" }
                    ]),
                    _ => json!([]),
                };
                Json(json!({ "jsonrpc": "2.0", "id": 1, "result": res }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let adapter = SolAdapter::new(
            Network::Mainnet,
            SolChainConfig {
                enabled: true,
                rpc_urls: vec![format!("http://{addr}")],
                default_mode: SolMode::Reference,
                allow_checkout_derived: true,
                treasury_address: "11111111111111111111111111111111".into(),
                address_mode: AddressMode::TreasuryAmount,
                treasury_max_fiat: None,
                amount_suffix_step_atomic: None,
                pool_low_watermark: 20,
                tokens: vec![],
            },
            Client::new(),
        );

        let sigs = adapter
            .fetch_signature_pages("TreasuryATA", 1_700_000_000, 2, 5)
            .await
            .unwrap();
        assert_eq!(sigs.len(), 4);
        assert_eq!(sigs[2].signature, "sig3");
        assert_eq!(sigs[3].signature, "sig4");

        server.abort();
    }

    #[test]
    fn round3_sol_fail_closed_balance_extraction() {
        let owner = "9B5XszUGdMaxCZ7uSQhPzdks5ZQSmWxrmzCSvtJ6Ns6g";
        let mint = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
        let ata = derive_solana_ata(owner, mint).unwrap();

        // Missing preBalances for native SOL fails closed to (0, 0)
        let missing_pre_sol = json!({
            "transaction": { "message": { "accountKeys": [owner] } },
            "meta": { "err": null, "postBalances": [5_000_000_000u64] }
        });
        assert_eq!(extract_sol_credit_with_index(&missing_pre_sol, owner, None), (0, 0));

        // Missing preTokenBalances array for SPL fails closed to (0, 0)
        let missing_pre_spl = json!({
            "transaction": { "message": { "accountKeys": [owner, ata] } },
            "meta": {
                "err": null,
                "postTokenBalances": [{
                    "accountIndex": 1,
                    "mint": mint,
                    "owner": owner,
                    "uiTokenAmount": { "amount": "1000000" }
                }]
            }
        });
        assert_eq!(
            extract_sol_credit_with_index(&missing_pre_spl, owner, Some(mint)),
            (0, 0)
        );

        // Malformed preTokenBalances amount fails closed to (0, 0) instead of treating pre=0
        let malformed_pre_spl = json!({
            "transaction": { "message": { "accountKeys": [owner, ata] } },
            "meta": {
                "err": null,
                "preTokenBalances": [{
                    "accountIndex": 1,
                    "mint": mint,
                    "owner": owner,
                    "uiTokenAmount": { "amount": "NaN" }
                }],
                "postTokenBalances": [{
                    "accountIndex": 1,
                    "mint": mint,
                    "owner": owner,
                    "uiTokenAmount": { "amount": "1000000" }
                }]
            }
        });
        assert_eq!(
            extract_sol_credit_with_index(&malformed_pre_spl, owner, Some(mint)),
            (0, 0)
        );

        // Overflowing postTokenBalances fails closed to (0, 0) without panicking
        let overflow_spl = json!({
            "transaction": { "message": { "accountKeys": [owner, ata] } },
            "meta": {
                "err": null,
                "preTokenBalances": [],
                "postTokenBalances": [
                    { "accountIndex": 1, "mint": mint, "owner": owner, "uiTokenAmount": { "amount": u128::MAX.to_string() } },
                    { "accountIndex": 1, "mint": mint, "owner": owner, "uiTokenAmount": { "amount": "1" } }
                ]
            }
        });
        assert_eq!(
            extract_sol_credit_with_index(&overflow_spl, owner, Some(mint)),
            (0, 0)
        );
    }
}
