use crate::chains::{ChainAdapter, ChainHealth, CheckInvoicesReport, TargetAllocationRequest};
use crate::config::{EvmChainConfig, default_amount_suffix_step};
use crate::crypto::{build_evm_uri, derive_eth_address, eth_address_to_topic32};
use crate::domain::{
    AddressMode, AtomicAmount, Chain, ChainError, DepositTarget, Invoice, Network, ObservedTransfer,
};
use crate::storage::Storage;
use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use tokio::sync::RwLock;
use tracing::warn;

const ERC20_TRANSFER_TOPIC: &str =
    "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_ETH_LOG_CHUNK: u64 = 1_000;
const LOG_CHUNK_RECOVERY_SECS: i64 = 900;
const MAX_ETH_TOPIC_BATCH: usize = 100;

pub struct EvmAdapter {
    chain: Chain,
    network: Network,
    cfg: EvmChainConfig,
    http: Client,
    configured_log_chunk: u64,
    effective_log_chunk: AtomicU64,
    last_chunk_shrink_ts: AtomicI64,
    verified_urls: Arc<RwLock<HashSet<String>>>,
}

impl EvmAdapter {
    pub fn new(chain: Chain, network: Network, cfg: EvmChainConfig, http: Client) -> Self {
        let initial_chunk = cfg.log_chunk_size.unwrap_or(DEFAULT_ETH_LOG_CHUNK).max(1);
        Self {
            chain,
            network,
            cfg,
            http,
            configured_log_chunk: initial_chunk,
            effective_log_chunk: AtomicU64::new(initial_chunk),
            last_chunk_shrink_ts: AtomicI64::new(0),
            verified_urls: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    fn current_log_chunk(&self, now_ts: i64) -> u64 {
        let eff = self.effective_log_chunk.load(Ordering::Relaxed).max(1);
        if eff < self.configured_log_chunk {
            let last_shrink = self.last_chunk_shrink_ts.load(Ordering::Relaxed);
            if last_shrink > 0 && now_ts - last_shrink >= LOG_CHUNK_RECOVERY_SECS {
                self.effective_log_chunk
                    .store(self.configured_log_chunk, Ordering::Relaxed);
                self.last_chunk_shrink_ts.store(0, Ordering::Relaxed);
                return self.configured_log_chunk;
            }
        }
        eff
    }

    fn default_block_timing_ms(&self) -> (u64, u64) {
        let (def_ms, def_max) = match self.chain {
            Chain::Eth => (12_000, 10_000),
            Chain::Bsc => (750, 60_000),
            Chain::Base => (2_000, 48_000),
            Chain::Polygon => (2_000, 48_000),
            Chain::Arbitrum => (250, 120_000),
            _ => (12_000, 10_000),
        };
        (
            self.cfg
                .block_time_secs
                .map(|s| s.saturating_mul(1_000))
                .unwrap_or(def_ms)
                .max(100),
            self.cfg.max_lookback_blocks.unwrap_or(def_max).max(64),
        )
    }

    async fn verify_endpoint_chain_id(&self, url: &str) -> Result<(), String> {
        if self.verified_urls.read().await.contains(url) {
            return Ok(());
        }
        let Some(expected) = self.chain.evm_chain_id(self.network) else {
            return Err(format!("unsupported EVM chain {}", self.chain));
        };
        let body = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "eth_chainId",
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
        let hex_id = parsed
            .get("result")
            .and_then(Value::as_str)
            .ok_or_else(|| "eth_chainId missing hex string result".to_string())?;
        let got = parse_hex_u64(hex_id).map_err(|e| e.to_string())?;
        if got != expected {
            return Err(format!(
                "EVM RPC chainId mismatch for {} {}: expected {expected}, got {got}",
                self.chain, self.network
            ));
        }
        self.verified_urls.write().await.insert(url.to_string());
        Ok(())
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, url) in self.cfg.rpc_urls.iter().enumerate() {
            if let Err(e) = self.verify_endpoint_chain_id(url).await {
                last_err = e;
                if i + 1 < self.cfg.rpc_urls.len() {
                    let safe_url = crate::tx_signer::sanitize_url_for_log(url);
                    warn!(chain = %self.chain, method, url = %safe_url, error = %last_err, "evm rpc chainId check failed, failing over");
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
                                    .unwrap_or("unknown rpc error");
                                last_err = format!("rpc error {code}: {msg}");
                            } else if let Some(result) = parsed.get("result") {
                                // Properly preserves `"result": null` (e.g. unmined receipt) instead of treating it as RPC failure
                                return Ok(result.clone());
                            } else {
                                last_err = "empty rpc result".into();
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
                warn!(chain = %self.chain, method, url = %safe_url, error = %last_err, "evm rpc failed, failing over to next endpoint");
            }
        }
        Err(ChainError::Transient(format!(
            "{} rpc {method} failed across all endpoints: {last_err}",
            self.chain
        )))
    }

    async fn fetch_logs_adaptive(
        &self,
        contract: &str,
        topic_batch: &[String],
        from_block: u64,
        to_block: u64,
    ) -> Result<(Vec<EthLog>, u64), ChainError> {
        let mut end = to_block;
        loop {
            let filter = json!([{
                "fromBlock": format!("0x{from_block:x}"),
                "toBlock": format!("0x{end:x}"),
                "address": contract,
                "topics": [ERC20_TRANSFER_TOPIC, Value::Null, topic_batch]
            }]);
            match self.rpc_call("eth_getLogs", filter).await {
                Ok(raw_logs) => {
                    let logs: Vec<EthLog> = serde_json::from_value(raw_logs)
                        .map_err(|e| ChainError::Transient(format!("parse eth_getLogs: {e}")))?;
                    return Ok((logs, end));
                }
                Err(e) => {
                    let span = end.saturating_sub(from_block).saturating_add(1);
                    let msg = e.to_string();
                    if span > 1 && is_log_range_error(&msg) {
                        let reduced = (span / 2).max(1);
                        self.effective_log_chunk
                            .fetch_min(reduced, Ordering::Relaxed);
                        self.last_chunk_shrink_ts
                            .store(chrono::Utc::now().timestamp(), Ordering::Relaxed);
                        warn!(
                            chain = %self.chain,
                            old_span = span,
                            new_chunk = reduced,
                            error = %msg,
                            "evm eth_getLogs hit RPC range/size limit; adaptively shrinking log chunk size"
                        );
                        end = from_block.saturating_add(reduced.saturating_sub(1));
                        continue;
                    }
                    return Err(e);
                }
            }
        }
    }

    async fn block_number(&self) -> Result<u64, ChainError> {
        let v = self.rpc_call("eth_blockNumber", json!([])).await?;
        parse_hex_u64(v.as_str().unwrap_or_default())
    }

    async fn balance_at(&self, addr: &str, block_tag: &str) -> Result<u128, ChainError> {
        let v = self
            .rpc_call("eth_getBalance", json!([addr, block_tag]))
            .await?;
        parse_hex_u128(v.as_str().unwrap_or_default())
    }

    async fn block_timestamp(&self, block_num: u64) -> Result<i64, ChainError> {
        let tag = format!("0x{block_num:x}");
        let v = self
            .rpc_call("eth_getBlockByNumber", json!([tag, false]))
            .await?;
        let ts_hex = v.get("timestamp").and_then(Value::as_str).ok_or_else(|| {
            ChainError::Transient(format!("missing timestamp for block {block_num}"))
        })?;
        let ts = parse_hex_u64(ts_hex)?;
        Ok(ts as i64)
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct EthLog {
    #[serde(default)]
    address: Option<String>,
    transaction_hash: String,
    log_index: String,
    block_number: String,
    block_hash: Option<String>,
    topics: Vec<String>,
    data: String,
    #[serde(default)]
    removed: bool,
}

#[async_trait]
impl ChainAdapter for EvmAdapter {
    async fn allocate_target(
        &self,
        req: TargetAllocationRequest<'_>,
        storage: &Storage,
    ) -> Result<DepositTarget, ChainError> {
        let chain_id = self.chain.evm_chain_id(self.network).unwrap_or(1);

        if req.address_mode == AddressMode::TreasuryAmount {
            if req.asset.contract.is_none() {
                return Err(ChainError::Permanent(
                    "treasury_amount mode on EVM chains requires an ERC-20 token asset".into(),
                ));
            }
            let treasury = self
                .cfg
                .treasury_address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ChainError::Permanent(format!(
                        "chains.{}.treasury_address is not configured",
                        self.chain
                    ))
                })?
                .to_string();
            let step = self
                .cfg
                .amount_suffix_step_atomic
                .map(u128::from)
                .unwrap_or_else(|| default_amount_suffix_step(req.asset.decimals));
            let now_ts = chrono::Utc::now().timestamp();
            let adjusted = storage
                .reserve_unique_treasury_amount(
                    self.network,
                    self.chain,
                    &req.asset.symbol,
                    &treasury,
                    req.expected,
                    step,
                    req.invoice_id,
                    now_ts,
                    req.watch_until,
                )
                .await
                .map_err(|e| ChainError::Transient(format!("reserve treasury amount: {e}")))?
                .ok_or_else(|| {
                    ChainError::Transient(
                        "treasury_amount concurrent slot pool exhausted; retry shortly or use derived mode".into(),
                    )
                })?;
            let payment_uri =
                build_evm_uri(&treasury, req.asset.contract.as_deref(), adjusted, chain_id);
            return Ok(DepositTarget {
                watch_address: treasury.clone(),
                deposit_address: treasury,
                payment_ref: None,
                payment_uri,
                sol_mode: None,
                address_mode: AddressMode::TreasuryAmount,
                adjusted_expected_atomic: Some(adjusted),
                derivation_index: None,
            });
        }

        let idx = storage
            .reserve_next_derivation_index(self.chain, self.network, 0)
            .await
            .map_err(|e| ChainError::Transient(format!("reserve {} index: {e}", self.chain)))?;
        let idx_u32 = u32::try_from(idx)
            .map_err(|_| ChainError::Permanent("evm derivation index overflow".into()))?;
        let address = derive_eth_address(&self.cfg.xpub, idx_u32)
            .map_err(|e| ChainError::Permanent(e.to_string()))?;
        let payment_uri = build_evm_uri(
            &address,
            req.asset.contract.as_deref(),
            req.expected,
            chain_id,
        );

        Ok(DepositTarget {
            watch_address: address.clone(),
            deposit_address: address,
            payment_ref: None,
            payment_uri,
            sol_mode: None,
            address_mode: AddressMode::Derived,
            adjusted_expected_atomic: None,
            derivation_index: Some(idx),
        })
    }

    async fn check_invoices(
        &self,
        invoices: &[Invoice],
    ) -> Result<HashMap<String, Vec<ObservedTransfer>>, ChainError> {
        let report = self.check_invoices_detailed(invoices).await?;
        Ok(report.observations)
    }

    async fn check_invoices_checked(
        &self,
        invoices: &[Invoice],
    ) -> Result<(HashMap<String, Vec<ObservedTransfer>>, HashSet<String>), ChainError> {
        let report = self.check_invoices_detailed(invoices).await?;
        Ok((report.observations, report.incomplete_ids))
    }

    async fn check_invoices_detailed(
        &self,
        invoices: &[Invoice],
    ) -> Result<CheckInvoicesReport, ChainError> {
        let mut results: HashMap<String, Vec<ObservedTransfer>> = HashMap::new();
        let mut incomplete_ids: HashSet<String> = HashSet::new();
        let mut scan_floor_heights: HashMap<String, u64> = HashMap::new();
        if invoices.is_empty() {
            return Ok(CheckInvoicesReport {
                observations: results,
                incomplete_ids,
                scan_floor_heights,
            });
        }

        let tip = self.block_number().await?;
        let now_ts = chrono::Utc::now().timestamp();

        // 1. Group ERC-20 invoices by contract, dynamically look back to the oldest invoice, and paginate eth_getLogs in 1000-block chunks (fresh invoices still take 1 RPC)
        let mut by_contract: HashMap<String, Vec<&Invoice>> = HashMap::new();
        let mut native_invoices = Vec::new();
        for inv in invoices {
            if let Some(contract) = &inv.contract {
                by_contract
                    .entry(contract.to_ascii_lowercase())
                    .or_default()
                    .push(inv);
            } else {
                native_invoices.push(inv);
            }
        }

        for (contract, invs) in by_contract {
            let mut topic_to_invoices: HashMap<String, Vec<&Invoice>> = HashMap::new();
            let mut topics_to: Vec<String> = Vec::with_capacity(invs.len());
            let mut oldest_created = now_ts;
            for inv in &invs {
                oldest_created = oldest_created.min(inv.created_at);
                if let Ok(topic) = eth_address_to_topic32(&inv.watch_address) {
                    let entry = topic_to_invoices.entry(topic.clone()).or_default();
                    if entry.is_empty() {
                        topics_to.push(topic);
                    }
                    entry.push(*inv);
                }
            }
            if topics_to.is_empty() {
                continue;
            }

            let (block_ms, max_lookback) = self.default_block_timing_ms();
            let age_ms = (now_ts.saturating_sub(oldest_created).max(0) as u64).saturating_mul(1_000);
            // Add 25% safety margin + 32 blocks so faster-than-nominal block cadence never causes
            // confirmed partial deposits to drift past `scan_start` and trigger false reorgs.
            let needed_blocks = ((age_ms.saturating_mul(5) / (block_ms.saturating_mul(4))) + 32)
                .clamp(64, max_lookback);
            let scan_start = tip.saturating_sub(needed_blocks);
            for inv in &invs {
                scan_floor_heights.insert(inv.id.clone(), scan_start);
            }
            let mut block_ts_cache: HashMap<u64, i64> = HashMap::new();

            // Chunk topics_to into <= 100 addresses per call; iterate blocks per batch so adaptive shrinking in one batch never re-scans another batch
            for topic_batch in topics_to.chunks(MAX_ETH_TOPIC_BATCH) {
                let mut chunk_start = scan_start;
                while chunk_start <= tip {
                    let chunk_size = self.current_log_chunk(now_ts);
                    let planned_end = chunk_start
                        .saturating_add(chunk_size.saturating_sub(1))
                        .min(tip);
                    let (logs, used_end) = self
                        .fetch_logs_adaptive(&contract, topic_batch, chunk_start, planned_end)
                        .await?;

                    for log in logs {
                        // Defense-in-depth: independently re-verify contract address, topic count (3), and Transfer topic0
                        if log.removed || log.topics.len() != 3 {
                            continue;
                        }
                        if !log.topics[0].eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC) {
                            continue;
                        }
                        if !log
                            .address
                            .as_deref()
                            .is_some_and(|a| a.eq_ignore_ascii_case(&contract))
                        {
                            continue;
                        }
                        let to_topic = log.topics[2].to_ascii_lowercase();
                        let Some(candidates) = topic_to_invoices.get(&to_topic) else {
                            continue;
                        };
                        let amount = parse_hex_u128(&log.data).unwrap_or(0);
                        if amount == 0 {
                            continue;
                        }
                        let Ok(block_num) = parse_hex_u64(&log.block_number) else {
                            continue;
                        };
                        let confs = if tip >= block_num {
                            tip.saturating_sub(block_num).saturating_add(1)
                        } else {
                            0
                        };
                        let Ok(log_idx_u64) = parse_hex_u64(&log.log_index) else {
                            continue;
                        };
                        let log_idx = log_idx_u64 as i64;
                        let canon_hash = log.transaction_hash.to_ascii_lowercase();

                        for inv in candidates {
                            // TreasuryAmount shares one cold address across concurrent orders -> match strictly on unique exact atomic amount AND block timestamp >= invoice creation
                            if inv.address_mode == AddressMode::TreasuryAmount {
                                if amount != inv.expected_atomic.0 {
                                    continue;
                                }
                                let blk_ts = match block_ts_cache.get(&block_num) {
                                    Some(&ts) => ts,
                                    None => {
                                        let ts = self.block_timestamp(block_num).await?;
                                        block_ts_cache.insert(block_num, ts);
                                        ts
                                    }
                                };
                                // Strict `blk_ts > inv.created_at` prevents hijacking pre-existing
                                // same-second already-mined unmatched deposits on fast chains (BSC/Arbitrum).
                                if blk_ts <= inv.created_at {
                                    continue;
                                }
                            }
                            results
                                .entry(inv.id.clone())
                                .or_default()
                                .push(ObservedTransfer {
                                    tx_hash: canon_hash.clone(),
                                    output_index: log_idx,
                                    amount: AtomicAmount(amount),
                                    block_height: Some(block_num as i64),
                                    block_hash: log.block_hash.clone(),
                                    confirmations: confs,
                                    is_confirmed: confs >= inv.required_confirmations,
                                    stealth_key: None,
                                });
                        }
                    }

                    if used_end >= tip {
                        break;
                    }
                    chunk_start = used_end + 1;
                }
            }
        }

        // 2. Native ETH invoices: low-overhead balance delta between latest and safe_block (tip - required_confirmations)
        // Avoids full block scanning and natively supports smart-contract internal transfers.
        // Per-invoice errors are logged and skipped so one failing native lookup never discards ERC-20 results.
        for inv in native_invoices {
            let latest_bal = match self.balance_at(&inv.watch_address, "latest").await {
                Ok(bal) => bal,
                Err(e) => {
                    warn!(
                        chain = %self.chain,
                        invoice_id = %inv.id,
                        error = %e,
                        "evm native latest balance_at failed; marking invoice scan non-authoritative"
                    );
                    incomplete_ids.insert(inv.id.clone());
                    continue;
                }
            };
            if latest_bal == 0 {
                continue;
            }
            let safe_block = tip.saturating_sub(inv.required_confirmations.saturating_sub(1));
            let safe_tag = format!("0x{safe_block:x}");
            let confirmed_bal = match self.balance_at(&inv.watch_address, &safe_tag).await {
                Ok(bal) => bal.min(latest_bal),
                Err(e) => {
                    warn!(
                        chain = %self.chain,
                        invoice_id = %inv.id,
                        safe_block,
                        error = %e,
                        "evm historical balance_at(safe_block) failed; marking invoice scan non-authoritative"
                    );
                    incomplete_ids.insert(inv.id.clone());
                    continue;
                }
            };

            let bal_hash = format!(
                "{}_balance:{}",
                self.chain.as_str(),
                inv.watch_address.to_ascii_lowercase()
            );
            let entry = results.entry(inv.id.clone()).or_default();
            if confirmed_bal > 0 {
                entry.push(ObservedTransfer {
                    tx_hash: bal_hash.clone(),
                    output_index: 0,
                    amount: AtomicAmount(confirmed_bal),
                    block_height: Some(tip as i64),
                    block_hash: None,
                    confirmations: inv.required_confirmations,
                    is_confirmed: true,
                    stealth_key: None,
                });
                // Surface any unconfirmed top-up above confirmed_bal so 1-wei confirmed dust
                // cannot blind timely customer payments before `expires_at`.
                let unconfirmed_delta = latest_bal.saturating_sub(confirmed_bal);
                if unconfirmed_delta > 0 {
                    entry.push(ObservedTransfer {
                        tx_hash: bal_hash,
                        output_index: 1,
                        amount: AtomicAmount(unconfirmed_delta),
                        block_height: Some(tip as i64),
                        block_hash: None,
                        confirmations: 1,
                        is_confirmed: inv.required_confirmations <= 1,
                        stealth_key: None,
                    });
                }
            } else {
                entry.push(ObservedTransfer {
                    tx_hash: bal_hash,
                    output_index: 0,
                    amount: AtomicAmount(latest_bal),
                    block_height: Some(tip as i64),
                    block_hash: None,
                    confirmations: 1,
                    is_confirmed: inv.required_confirmations <= 1,
                    stealth_key: None,
                });
            }
        }

        Ok(CheckInvoicesReport {
            observations: results,
            incomplete_ids,
            scan_floor_heights,
        })
    }

    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError> {
        let stripped = tx_hash
            .trim()
            .strip_prefix("0x")
            .or_else(|| tx_hash.trim().strip_prefix("0X"))
            .ok_or_else(|| {
                ChainError::Permanent("invalid EVM tx_hash: must start with 0x".into())
            })?;
        if stripped.len() != 64 || !stripped.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ChainError::Permanent(
                "invalid EVM tx_hash: expected 64 hex chars".into(),
            ));
        }
        let canon_hash = format!("0x{}", stripped.to_ascii_lowercase());

        let receipt = self
            .rpc_call("eth_getTransactionReceipt", json!([&canon_hash]))
            .await?;
        if receipt.is_null() {
            return Err(ChainError::Permanent(
                "transaction receipt not found (unconfirmed or unknown tx_hash)".into(),
            ));
        }
        if receipt.get("status").and_then(Value::as_str) != Some("0x1") {
            return Err(ChainError::Permanent(format!(
                "{} transaction reverted on-chain (status != 0x1)",
                self.chain.as_str().to_uppercase()
            )));
        }

        let tip = self.block_number().await?;
        let blk_num = receipt
            .get("blockNumber")
            .and_then(Value::as_str)
            .map(parse_hex_u64)
            .transpose()?
            .ok_or_else(|| ChainError::Transient("receipt missing blockNumber".into()))?;
        let blk_hash = receipt
            .get("blockHash")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        let confs = if tip >= blk_num {
            tip.saturating_sub(blk_num).saturating_add(1)
        } else {
            0
        };

        if invoice.address_mode == AddressMode::TreasuryAmount {
            let blk_ts = self.block_timestamp(blk_num).await?;
            if blk_ts <= invoice.created_at {
                return Err(ChainError::Permanent(
                    "transaction predates or coincides with this treasury_amount invoice creation".into(),
                ));
            }
        }

        let mut matched = Vec::new();
        if let Some(contract) = &invoice.contract {
            let expected_topic = eth_address_to_topic32(&invoice.deposit_address)
                .map_err(|e| ChainError::Permanent(e.to_string()))?;
            let contract_lc = contract.to_ascii_lowercase();
            let logs = receipt
                .get("logs")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            for raw_log in logs {
                let addr_ok = raw_log
                    .get("address")
                    .and_then(Value::as_str)
                    .is_some_and(|a| a.to_ascii_lowercase() == contract_lc);
                if !addr_ok {
                    continue;
                }
                let Ok(log) = serde_json::from_value::<EthLog>(raw_log) else {
                    continue;
                };
                if log.removed || log.topics.len() != 3 {
                    continue;
                }
                if !log.topics[0].eq_ignore_ascii_case(ERC20_TRANSFER_TOPIC)
                    || log.topics[2].to_ascii_lowercase() != expected_topic
                {
                    continue;
                }
                let amount = parse_hex_u128(&log.data).unwrap_or(0);
                if amount == 0 {
                    continue;
                }
                if invoice.address_mode == AddressMode::TreasuryAmount
                    && amount != invoice.expected_atomic.0
                {
                    continue;
                }
                let Ok(log_idx_u64) = parse_hex_u64(&log.log_index) else {
                    continue;
                };
                let log_idx = log_idx_u64 as i64;
                matched.push(ObservedTransfer {
                    tx_hash: canon_hash.clone(),
                    output_index: log_idx,
                    amount: AtomicAmount(amount),
                    block_height: Some(blk_num as i64),
                    block_hash: blk_hash.clone(),
                    confirmations: confs,
                    is_confirmed: confs >= invoice.required_confirmations,
                    stealth_key: None,
                });
            }
        } else {
            let tx = self
                .rpc_call("eth_getTransactionByHash", json!([&canon_hash]))
                .await?;
            let to_ok = tx
                .get("to")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case(&invoice.deposit_address));
            if to_ok {
                let tx_value = tx
                    .get("value")
                    .and_then(Value::as_str)
                    .map(parse_hex_u128)
                    .transpose()?
                    .unwrap_or(0);
                if tx_value > 0 {
                    // Use the SAME synthetic `{chain}_balance:{addr_lc}` key as `check_invoices` (re-reading
                    // canonical on-chain balance) so reconciling a native EVM tx can NEVER 2x double-count
                    // alongside the watcher's balance snapshot row.
                    let latest_bal = self.balance_at(&invoice.watch_address, "latest").await?;
                    let safe_block =
                        tip.saturating_sub(invoice.required_confirmations.saturating_sub(1));
                    let safe_tag = format!("0x{safe_block:x}");
                    let raw_confirmed_bal =
                        self.balance_at(&invoice.watch_address, &safe_tag).await?;
                    let confirmed_bal = if latest_bal > 0 {
                        raw_confirmed_bal.min(latest_bal)
                    } else {
                        raw_confirmed_bal
                    };
                    let bal_hash = format!(
                        "{}_balance:{}",
                        self.chain.as_str(),
                        invoice.watch_address.to_ascii_lowercase()
                    );
                    if confirmed_bal > 0 {
                        matched.push(ObservedTransfer {
                            tx_hash: bal_hash.clone(),
                            output_index: 0,
                            amount: AtomicAmount(confirmed_bal),
                            block_height: Some(blk_num as i64),
                            block_hash: blk_hash.clone(),
                            confirmations: invoice.required_confirmations,
                            is_confirmed: true,
                            stealth_key: None,
                        });
                        // Mirror check_invoices_detailed: surface unconfirmed delta on output_index=1
                        // so manual reconciliation never deletes an active unconfirmed top-up row.
                        let unconfirmed_delta = latest_bal.saturating_sub(confirmed_bal);
                        if unconfirmed_delta > 0 {
                            matched.push(ObservedTransfer {
                                tx_hash: bal_hash,
                                output_index: 1,
                                amount: AtomicAmount(unconfirmed_delta),
                                block_height: Some(tip as i64),
                                block_hash: None,
                                confirmations: 1,
                                is_confirmed: invoice.required_confirmations <= 1,
                                stealth_key: None,
                            });
                        }
                    } else if latest_bal > 0 {
                        // confirmed_bal == 0 means current balance arrived after safe_block and is NOT confirmed yet
                        matched.push(ObservedTransfer {
                            tx_hash: bal_hash,
                            output_index: 0,
                            amount: AtomicAmount(latest_bal),
                            block_height: Some(blk_num as i64),
                            block_hash: blk_hash,
                            confirmations: 1,
                            is_confirmed: invoice.required_confirmations <= 1,
                            stealth_key: None,
                        });
                    } else {
                        matched.push(ObservedTransfer {
                            tx_hash: bal_hash,
                            output_index: 0,
                            amount: AtomicAmount(tx_value),
                            block_height: Some(blk_num as i64),
                            block_hash: blk_hash,
                            confirmations: confs,
                            is_confirmed: confs >= invoice.required_confirmations,
                            stealth_key: None,
                        });
                    }
                }
            }
        }

        if matched.is_empty() {
            return Err(ChainError::Permanent(format!(
                "{} transaction does not credit this invoice's deposit address/asset",
                self.chain.as_str().to_uppercase()
            )));
        }
        Ok(matched)
    }

    async fn health_check(&self) -> ChainHealth {
        let label = self.network.chain_network_label(self.chain).to_string();
        match self.block_number().await {
            Ok(tip) => ChainHealth {
                chain: self.chain,
                network: label,
                enabled: true,
                healthy: true,
                tip_height: Some(tip),
                error: None,
            },
            Err(e) => ChainHealth {
                chain: self.chain,
                network: label,
                enabled: true,
                healthy: false,
                tip_height: None,
                error: Some(e.to_string()),
            },
        }
    }
}

fn is_log_range_error(msg: &str) -> bool {
    let lc = msg.to_ascii_lowercase();
    // Never shrink chunk size on rate-limit / quota / HTTP 429 errors (shrinking would multiply RPC calls)
    if lc.contains("rate limit")
        || lc.contains("too many requests")
        || lc.contains("429")
        || lc.contains("quota")
        || lc.contains("compute units")
    {
        return false;
    }
    lc.contains("block range")
        || lc.contains("log response size")
        || lc.contains("query returned more than")
        || lc.contains("more than 10000")
        || lc.contains("max range")
        || lc.contains("range is too")
        || lc.contains("too many results")
        || lc.contains("response size exceeded")
        || lc.contains("exceed maximum block")
        || lc.contains("exceeds max")
        || lc.contains("block distance")
        || lc.contains("limit exceeded")
}

fn parse_hex_u64(s: &str) -> Result<u64, ChainError> {
    let trimmed = s.strip_prefix("0x").unwrap_or(s);
    u64::from_str_radix(trimmed, 16)
        .map_err(|e| ChainError::Transient(format!("invalid hex u64 '{s}': {e}")))
}

fn parse_hex_u128(s: &str) -> Result<u128, ChainError> {
    let trimmed = s.strip_prefix("0x").unwrap_or(s).trim_start_matches('0');
    if trimmed.is_empty() {
        return Ok(0);
    }
    u128::from_str_radix(trimmed, 16)
        .map_err(|e| ChainError::Transient(format!("invalid hex u128 '{s}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_range_error_classifier_matches_range_limits_and_skips_rate_limits() {
        assert!(is_log_range_error(
            "rpc error -32005: query returned more than 10000 results"
        ));
        assert!(is_log_range_error(
            "rpc error -32602: exceed maximum block range: 500"
        ));
        assert!(is_log_range_error("rpc error -32005: limit exceeded"));
        assert!(!is_log_range_error("429 Too Many Requests"));
        assert!(!is_log_range_error("rpc error -32005: rate limit exceeded"));
        assert!(!is_log_range_error(
            "compute units per second capacity exceeded"
        ));
    }

    #[tokio::test]
    async fn evm_adaptive_log_chunk_shrinks_on_range_limit_and_recovers() {
        use axum::{Json, Router, routing::post};

        let app = Router::new().route(
            "/",
            post(|Json(body): Json<Value>| async move {
                if body.get("method").and_then(Value::as_str) == Some("eth_chainId") {
                    return Json(json!({ "jsonrpc": "2.0", "id": 1, "result": "0x1" }));
                }
                let from = parse_hex_u64(
                    body.pointer("/params/0/fromBlock")
                        .and_then(Value::as_str)
                        .unwrap_or("0x0"),
                )
                .unwrap();
                let to = parse_hex_u64(
                    body.pointer("/params/0/toBlock")
                        .and_then(Value::as_str)
                        .unwrap_or("0x0"),
                )
                .unwrap();
                let span = to.saturating_sub(from) + 1;
                if span > 10 {
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": { "code": -32602, "message": "exceed maximum block range: 10" }
                    }))
                } else {
                    Json(json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": [{
                            "transactionHash": "0xabc",
                            "logIndex": "0x0",
                            "blockNumber": format!("0x{from:x}"),
                            "blockHash": "0xdef",
                            "topics": [ERC20_TRANSFER_TOPIC, "0x0", "0x0"],
                            "data": "0x0f4240",
                            "removed": false
                        }]
                    }))
                }
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let adapter = EvmAdapter::new(
            Chain::Eth,
            Network::Mainnet,
            EvmChainConfig {
                enabled: true,
                rpc_urls: vec![format!("http://{addr}")],
                confirmations: 12,
                xpub: String::new(),
                log_chunk_size: Some(40),
                ..Default::default()
            },
            Client::new(),
        );

        let (logs, used_end) = adapter
            .fetch_logs_adaptive("0xdac17f958d2ee523a2206206994597c13d831ec7", &[], 100, 139)
            .await
            .unwrap();
        assert_eq!(logs.len(), 1);
        assert!(used_end <= 109);
        assert!(adapter.effective_log_chunk.load(Ordering::Relaxed) <= 10);

        // After the cooldown window elapses, current_log_chunk automatically recovers back to configured_log_chunk
        let shrink_ts = adapter.last_chunk_shrink_ts.load(Ordering::Relaxed);
        assert!(shrink_ts > 0);
        assert!(adapter.current_log_chunk(shrink_ts + 60) <= 10);
        assert_eq!(
            adapter.current_log_chunk(shrink_ts + LOG_CHUNK_RECOVERY_SECS + 1),
            40
        );

        server.abort();
    }
}
