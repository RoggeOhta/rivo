use crate::chains::{ChainAdapter, ChainHealth, CheckInvoicesReport, TargetAllocationRequest};
use crate::config::XmrChainConfig;
use crate::crypto::build_xmr_uri;
use crate::domain::{
    AddressMode, AtomicAmount, Chain, ChainError, DepositTarget, Invoice, Network, ObservedTransfer,
};
use crate::storage::Storage;
use crate::xmr_crypto::{
    ParsedOutput, XmrViewKeys, decode_hex32, scan_tx_outputs_with_vout_count,
};
use async_trait::async_trait;
use reqwest::Client;
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, warn};

const MAX_BLOCK_CACHE: usize = 128;

#[derive(Clone)]
struct CachedTx {
    tx_hash: String,
    extra: Vec<u8>,
    total_vouts: usize,
    outputs: Vec<OwnedOutput>,
}

#[derive(Clone)]
struct OwnedOutput {
    index: usize,
    target_key: [u8; 32],
    view_tag: Option<u8>,
    plain_amount: u64,
    encrypted_amount8: Option<[u8; 8]>,
    commitment: Option<[u8; 32]>,
    rct_type: u8,
}

pub struct XmrAdapter {
    network: Network,
    cfg: XmrChainConfig,
    keys: XmrViewKeys,
    http: Client,
    /// Lightweight in-memory block cache (height -> parsed non-coinbase txs) to avoid re-fetching the same block from remote monerod
    block_cache: Arc<RwLock<BTreeMap<u64, Vec<CachedTx>>>>,
    verified_urls: Arc<RwLock<HashSet<String>>>,
}

impl XmrAdapter {
    pub fn new(network: Network, cfg: XmrChainConfig, http: Client) -> Result<Self, ChainError> {
        let keys = XmrViewKeys::from_hex(&cfg.public_spend_key, &cfg.private_view_key)
            .map_err(|e| ChainError::Permanent(e.to_string()))?;
        Ok(Self {
            network,
            cfg,
            keys,
            http,
            block_cache: Arc::new(RwLock::new(BTreeMap::new())),
            verified_urls: Arc::new(RwLock::new(HashSet::new())),
        })
    }

    async fn verify_daemon_network(&self, base: &str) -> Result<(), String> {
        if self.verified_urls.read().await.contains(base) {
            return Ok(());
        }
        let url = format!("{}/json_rpc", base.trim_end_matches('/'));
        let body = json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": "get_info",
            "params": {},
        });
        let resp = self
            .http
            .post(&url)
            .json(&body)
            .send()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?
            .error_for_status()
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let parsed: DaemonRpcResp = resp
            .json()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let info = parsed
            .result
            .ok_or_else(|| "monerod get_info missing result".to_string())?;
        let is_mainnet = info.get("mainnet").and_then(Value::as_bool).unwrap_or(false);
        let is_stagenet = info
            .get("stagenet")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let is_testnet = info
            .get("testnet")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let ok = match self.network {
            Network::Mainnet => is_mainnet && !is_stagenet && !is_testnet,
            // `XmrViewKeys::derive_subaddress` uses Stagenet prefixes (24/36, '5'/'7'); reject testnet daemons
            Network::Testnet => is_stagenet && !is_mainnet && !is_testnet,
        };
        if !ok {
            return Err(format!(
                "monerod network mismatch for {}: mainnet={is_mainnet}, stagenet={is_stagenet}, testnet={is_testnet}",
                self.network
            ));
        }
        self.verified_urls.write().await.insert(base.to_string());
        Ok(())
    }

    async fn daemon_json_rpc(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let body = json!({
            "jsonrpc": "2.0",
            "id": "0",
            "method": method,
            "params": params,
        });
        let mut last_err = String::new();
        for (i, base) in self.cfg.daemon_urls.iter().enumerate() {
            if let Err(e) = self.verify_daemon_network(base).await {
                last_err = e;
                if i + 1 < self.cfg.daemon_urls.len() {
                    let safe_base = crate::tx_signer::sanitize_url_for_log(base);
                    warn!(chain = "xmr", method, url = %safe_base, error = %last_err, "monerod network check failed, failing over");
                }
                continue;
            }
            let url = format!("{}/json_rpc", base.trim_end_matches('/'));
            match self.http.post(&url).json(&body).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<DaemonRpcResp>().await {
                        Ok(parsed) => {
                            if let Some(err) = parsed.error {
                                last_err = format!("monerod error {}: {}", err.code, err.message);
                            } else if let Some(result) = parsed.result {
                                return Ok(result);
                            } else {
                                last_err = "empty monerod result".into();
                            }
                        }
                        Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                    },
                    Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
            }
            if i + 1 < self.cfg.daemon_urls.len() {
                let safe_url = crate::tx_signer::sanitize_url_for_log(&url);
                warn!(chain = "xmr", method, url = %safe_url, error = %last_err, "monerod json_rpc failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "monerod {method} failed: {last_err}"
        )))
    }

    async fn daemon_post(&self, endpoint: &str, body: Value) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, base) in self.cfg.daemon_urls.iter().enumerate() {
            if let Err(e) = self.verify_daemon_network(base).await {
                last_err = e;
                if i + 1 < self.cfg.daemon_urls.len() {
                    let safe_base = crate::tx_signer::sanitize_url_for_log(base);
                    warn!(chain = "xmr", endpoint, url = %safe_base, error = %last_err, "monerod network check failed, failing over");
                }
                continue;
            }
            let url = format!("{}{endpoint}", base.trim_end_matches('/'));
            match self.http.post(&url).json(&body).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<Value>().await {
                        Ok(val) => {
                            // Restricted monerod nodes return HTTP 200 with {"status": "Too many transactions requested"} or "BUSY"
                            match val.get("status").and_then(Value::as_str) {
                                Some("OK") => return Ok(val),
                                Some(other) => {
                                    last_err = format!("monerod {endpoint} non-OK status: {other}");
                                }
                                None => {
                                    last_err = format!("monerod {endpoint} missing status field");
                                }
                            }
                        }
                        Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                    },
                    Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
            }
            if i + 1 < self.cfg.daemon_urls.len() {
                let safe_url = crate::tx_signer::sanitize_url_for_log(&url);
                warn!(chain = "xmr", endpoint, url = %safe_url, error = %last_err, "monerod endpoint failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "monerod {endpoint} failed: {last_err}"
        )))
    }

    async fn tip_height(&self) -> Result<u64, ChainError> {
        let v = self.daemon_json_rpc("get_block_count", json!({})).await?;
        let count = v
            .get("count")
            .and_then(Value::as_u64)
            .ok_or_else(|| ChainError::Transient("missing count in get_block_count".into()))?;
        Ok(count.saturating_sub(1))
    }

    async fn load_block_txs(&self, height: u64, tip: u64) -> Result<Vec<CachedTx>, ChainError> {
        // Never cache blocks near the chain tip; short Monero reorgs could otherwise serve stale double-spent txs as confirmed
        let safe_depth = self.cfg.confirmations.max(10);
        let cacheable = tip.saturating_sub(height) >= safe_depth;

        if cacheable && let Some(hit) = self.block_cache.read().await.get(&height).cloned() {
            return Ok(hit);
        }

        let blk = self
            .daemon_json_rpc("get_block", json!({ "height": height }))
            .await?;
        let tx_hashes: Vec<String> = blk
            .get("tx_hashes")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                    .collect()
            })
            .unwrap_or_default();

        let parsed_txs = if tx_hashes.is_empty() {
            Vec::new()
        } else {
            self.fetch_and_parse_txs(&tx_hashes, height).await?
        };

        if cacheable {
            let mut cache = self.block_cache.write().await;
            cache.insert(height, parsed_txs.clone());
            while cache.len() > MAX_BLOCK_CACHE {
                if let Some(oldest) = cache.keys().next().copied() {
                    cache.remove(&oldest);
                } else {
                    break;
                }
            }
        }

        Ok(parsed_txs)
    }

    async fn fetch_and_parse_txs(
        &self,
        hashes: &[String],
        expected_height: u64,
    ) -> Result<Vec<CachedTx>, ChainError> {
        // Restricted monerod RPC enforces RESTRICTED_TRANSACTIONS_COUNT = 100; chunk at 50 to prevent
        // HTTP 200 "Too many transactions requested" silent block loss and block_cache poisoning.
        const MAX_XMR_TX_BATCH: usize = 50;
        let mut out = Vec::with_capacity(hashes.len());
        for chunk in hashes.chunks(MAX_XMR_TX_BATCH) {
            let raw = self
                .daemon_post(
                    "/get_transactions",
                    json!({
                        "txs_hashes": chunk,
                        "decode_as_json": true,
                    }),
                )
                .await?;

            if let Some(missed) = raw.get("missed_tx").and_then(Value::as_array)
                && !missed.is_empty()
            {
                return Err(ChainError::Transient(format!(
                    "monerod /get_transactions missed {} transactions",
                    missed.len()
                )));
            }

            let txs = raw
                .get("txs")
                .and_then(Value::as_array)
                .ok_or_else(|| {
                    ChainError::Transient("monerod /get_transactions missing txs array".into())
                })?;

            if txs.len() != chunk.len() {
                return Err(ChainError::Transient(format!(
                    "monerod /get_transactions returned {} txs for {} requested hashes",
                    txs.len(),
                    chunk.len()
                )));
            }

            let expected_hashes: std::collections::HashSet<String> =
                chunk.iter().map(|h| h.to_ascii_lowercase()).collect();
            let mut seen_hashes: std::collections::HashSet<String> =
                std::collections::HashSet::with_capacity(chunk.len());

            for entry in txs {
                // Verify each transaction actually belongs to `expected_height` and is neither in txpool
                // nor flagged as a double-spend (guards against reorg/failover split between get_block & get_transactions).
                if entry
                    .get("in_pool")
                    .and_then(Value::as_bool)
                    .unwrap_or(false)
                    || entry
                        .get("double_spend_seen")
                        .and_then(Value::as_bool)
                        .unwrap_or(false)
                {
                    return Err(ChainError::Transient(format!(
                        "monerod returned in_pool or double-spent tx for block {expected_height}"
                    )));
                }
                if entry.get("block_height").and_then(Value::as_u64) != Some(expected_height) {
                    return Err(ChainError::Transient(format!(
                        "monerod tx block_height mismatch for requested block {expected_height}"
                    )));
                }
                // Fail-closed on missing tx_hash / as_json or mismatched hash so degraded nodes never poison block_cache
                let tx_hash = entry
                    .get("tx_hash")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ChainError::Transient(format!(
                            "monerod /get_transactions entry missing tx_hash for block {expected_height}"
                        ))
                    })?;
                let tx_hash_lc = tx_hash.to_ascii_lowercase();
                if !expected_hashes.contains(&tx_hash_lc) || !seen_hashes.insert(tx_hash_lc) {
                    return Err(ChainError::Transient(format!(
                        "monerod /get_transactions returned unexpected or duplicate tx_hash for block {expected_height}"
                    )));
                }
                let as_json = entry
                    .get("as_json")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ChainError::Transient(format!(
                            "monerod /get_transactions entry missing as_json for block {expected_height}"
                        ))
                    })?;
                match parse_monero_tx_json(tx_hash, as_json) {
                    Ok(Some(cached)) => out.push(cached),
                    Ok(None) => {}
                    Err(e) => {
                        return Err(ChainError::Transient(format!(
                            "monerod /get_transactions malformed as_json for block {expected_height}: {e}"
                        )));
                    }
                }
            }
        }
        Ok(out)
    }

    async fn fetch_txpool_txs(&self) -> Vec<CachedTx> {
        let Ok(raw) = self.daemon_post("/get_transaction_pool", json!({})).await else {
            debug!("monerod /get_transaction_pool unavailable on this node; skipping 0-conf pool");
            return Vec::new();
        };
        let Some(txs) = raw.get("transactions").and_then(Value::as_array) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for entry in txs {
            if entry
                .get("double_spend_seen")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                continue;
            }
            let Some(tx_hash) = entry.get("id_hash").and_then(Value::as_str) else {
                continue;
            };
            let Some(tx_json) = entry.get("tx_json").and_then(Value::as_str) else {
                continue;
            };
            if let Ok(Some(cached)) = parse_monero_tx_json(tx_hash, tx_json) {
                out.push(cached);
            }
        }
        out
    }
}

#[derive(Deserialize)]
struct DaemonRpcResp {
    result: Option<Value>,
    error: Option<DaemonRpcErr>,
}

#[derive(Deserialize)]
struct DaemonRpcErr {
    code: i64,
    message: String,
}

#[derive(Deserialize)]
struct MoneroTxJson {
    #[serde(default)]
    unlock_time: u64,
    #[serde(default)]
    vin: Vec<Value>,
    #[serde(default)]
    vout: Vec<MoneroVout>,
    #[serde(default)]
    extra: Vec<u8>,
    rct_signatures: Option<MoneroRctSig>,
}

#[derive(Deserialize)]
struct MoneroVout {
    #[serde(default)]
    amount: u64,
    target: MoneroTarget,
}

#[derive(Deserialize)]
struct MoneroTarget {
    key: Option<String>,
    tagged_key: Option<MoneroTaggedKey>,
}

#[derive(Deserialize)]
struct MoneroTaggedKey {
    key: String,
    view_tag: String,
}

#[derive(Deserialize)]
struct MoneroRctSig {
    #[serde(rename = "type", default)]
    rct_type: u8,
    #[serde(rename = "ecdhInfo", default)]
    ecdh_info: Vec<MoneroEcdhInfo>,
    #[serde(rename = "outPk", default)]
    out_pk: Vec<String>,
}

#[derive(Deserialize)]
struct MoneroEcdhInfo {
    amount: Option<String>,
}

fn parse_monero_tx_json(tx_hash: &str, as_json: &str) -> Result<Option<CachedTx>, String> {
    let parsed: MoneroTxJson =
        serde_json::from_str(as_json).map_err(|e| format!("invalid tx JSON: {e}"))?;
    // CRITICAL: Reject locked outputs (`unlock_time != 0`) so an attacker cannot pay with funds frozen for centuries
    if parsed.unlock_time != 0 {
        return Ok(None);
    }
    // CRITICAL: Reject coinbase (miner) transactions (60-block maturity, non-RingCT plain amounts)
    if parsed
        .vin
        .iter()
        .any(|v| v.get("gen").is_some())
    {
        return Ok(None);
    }
    let rct_type = parsed
        .rct_signatures
        .as_ref()
        .map(|r| r.rct_type)
        .unwrap_or(0);
    let total_vouts = parsed.vout.len();

    let mut outputs = Vec::with_capacity(total_vouts);
    for (idx, vout) in parsed.vout.into_iter().enumerate() {
        let (key_hex, view_tag) = if let Some(tk) = vout.target.tagged_key {
            let vt = u8::from_str_radix(tk.view_tag.trim(), 16).ok();
            (tk.key, vt)
        } else if let Some(k) = vout.target.key {
            (k, None)
        } else {
            continue;
        };

        let Ok(target_key) = decode_hex32(&key_hex, "vout.key") else {
            continue;
        };

        let encrypted_amount8 = parsed
            .rct_signatures
            .as_ref()
            .and_then(|r| r.ecdh_info.get(idx))
            .and_then(|e| e.amount.as_deref())
            .and_then(|h| hex::decode(h.trim()).ok())
            .and_then(|b| <[u8; 8]>::try_from(b).ok());

        let commitment = parsed
            .rct_signatures
            .as_ref()
            .and_then(|r| r.out_pk.get(idx))
            .and_then(|h| decode_hex32(h, "outPk").ok());

        outputs.push(OwnedOutput {
            index: idx,
            target_key,
            view_tag,
            plain_amount: vout.amount,
            encrypted_amount8,
            commitment,
            rct_type,
        });
    }

    Ok(Some(CachedTx {
        tx_hash: tx_hash.to_ascii_lowercase(),
        extra: parsed.extra,
        total_vouts,
        outputs,
    }))
}

fn scan_cached_tx(
    keys: &XmrViewKeys,
    tx: &CachedTx,
    watched_spend_keys: &HashMap<[u8; 32], String>,
) -> Vec<(String, i64, u64, String)> {
    let borrowed: Vec<ParsedOutput<'_>> = tx
        .outputs
        .iter()
        .map(|o| ParsedOutput {
            index: o.index,
            target_key: o.target_key,
            view_tag: o.view_tag,
            plain_amount: o.plain_amount,
            encrypted_amount8: o.encrypted_amount8,
            commitment: o.commitment,
            rct_type: o.rct_type,
            _marker: std::marker::PhantomData,
        })
        .collect();

    scan_tx_outputs_with_vout_count(keys, &tx.extra, &borrowed, tx.total_vouts, watched_spend_keys)
        .into_iter()
        .map(|m| {
            (
                m.invoice_id,
                m.output_index,
                m.amount_piconero,
                hex::encode(m.target_key),
            )
        })
        .collect()
}

#[async_trait]
impl ChainAdapter for XmrAdapter {
    async fn allocate_target(
        &self,
        req: TargetAllocationRequest<'_>,
        storage: &Storage,
    ) -> Result<DepositTarget, ChainError> {
        if req.address_mode == AddressMode::TreasuryAmount {
            return Err(ChainError::Permanent(
                "treasury_amount mode is not applicable on Monero (subaddresses are already zero-sweep)".into(),
            ));
        }
        // Atomically increment minor index starting at 1 (guarantees subaddress allocation with no gaps or collisions)
        let minor_i64 = storage
            .reserve_next_derivation_index(Chain::Xmr, self.network, 1)
            .await
            .map_err(|e| ChainError::Transient(format!("reserve xmr subaddr index: {e}")))?;
        let minor_u32 = u32::try_from(minor_i64)
            .map_err(|_| ChainError::Permanent("xmr subaddress minor index overflow".into()))?;

        let (subaddr, spend_d_hex) = self
            .keys
            .derive_subaddress(self.network, self.cfg.account_index, minor_u32)
            .map_err(|e| ChainError::Permanent(e.to_string()))?;

        let expected_dec = req.expected.format_decimal(req.asset.decimals);
        let payment_uri = build_xmr_uri(&subaddr, &expected_dec);

        Ok(DepositTarget {
            deposit_address: subaddr,
            watch_address: spend_d_hex,
            payment_ref: None,
            payment_uri,
            sol_mode: None,
            address_mode: AddressMode::Derived,
            adjusted_expected_atomic: None,
            derivation_index: Some(minor_i64),
        })
    }

    async fn check_invoices(
        &self,
        invoices: &[Invoice],
    ) -> Result<HashMap<String, Vec<ObservedTransfer>>, ChainError> {
        let report = self.check_invoices_detailed(invoices).await?;
        Ok(report.observations)
    }

    async fn check_invoices_detailed(
        &self,
        invoices: &[Invoice],
    ) -> Result<CheckInvoicesReport, ChainError> {
        let mut results: HashMap<String, Vec<ObservedTransfer>> = HashMap::new();
        let mut scan_floor_heights: HashMap<String, u64> = HashMap::new();
        if invoices.is_empty() {
            return Ok(CheckInvoicesReport {
                observations: results,
                incomplete_ids: std::collections::HashSet::new(),
                scan_floor_heights,
            });
        }

        let mut watched_spend_keys: HashMap<[u8; 32], String> =
            HashMap::with_capacity(invoices.len());
        let mut invoice_req_confs: HashMap<String, u64> = HashMap::with_capacity(invoices.len());
        let mut oldest_created = i64::MAX;

        for inv in invoices {
            if let Ok(d_bytes) = decode_hex32(&inv.watch_address, "watch_address") {
                watched_spend_keys.insert(d_bytes, inv.id.clone());
                invoice_req_confs.insert(inv.id.clone(), inv.required_confirmations);
                oldest_created = oldest_created.min(inv.created_at);
            }
        }
        if watched_spend_keys.is_empty() {
            return Ok(CheckInvoicesReport {
                observations: results,
                incomplete_ids: std::collections::HashSet::new(),
                scan_floor_heights,
            });
        }

        let tip = self.tip_height().await?;
        // Estimate block lookback with 2x PoW variance headroom + 12 blocks (Monero ~120s/block), capped by lookback_blocks
        let age_secs = chrono::Utc::now()
            .timestamp()
            .saturating_sub(oldest_created)
            .max(0) as u64;
        let needed_blocks = ((age_secs / 60).saturating_add(12))
            .clamp(12, self.cfg.lookback_blocks.max(12));
        let start_height = tip.saturating_sub(needed_blocks);
        for inv_id in watched_spend_keys.values() {
            scan_floor_heights.insert(inv_id.clone(), start_height);
        }

        // 1. Scan recent mined blocks (only deep blocks >= max(confs, 10) use block_cache to prevent reorg poisoning)
        for height in start_height..=tip {
            let txs = self.load_block_txs(height, tip).await?;
            let confs = tip.saturating_sub(height).saturating_add(1);
            for tx in &txs {
                for (inv_id, out_idx, amount, target_key_hex) in
                    scan_cached_tx(&self.keys, tx, &watched_spend_keys)
                {
                    let req_conf = invoice_req_confs
                        .get(&inv_id)
                        .copied()
                        .unwrap_or(self.cfg.confirmations);
                    results.entry(inv_id).or_default().push(ObservedTransfer {
                        tx_hash: tx.tx_hash.clone(),
                        output_index: out_idx,
                        amount: AtomicAmount(u128::from(amount)),
                        block_height: Some(height as i64),
                        block_hash: None,
                        confirmations: confs,
                        is_confirmed: confs >= req_conf,
                        stealth_key: Some(target_key_hex),
                    });
                }
            }
        }

        // 2. Best-effort txpool scan (0-conf fast detection; silently skipped on restricted public nodes)
        let pool_txs = self.fetch_txpool_txs().await;
        for tx in &pool_txs {
            for (inv_id, out_idx, amount, target_key_hex) in
                scan_cached_tx(&self.keys, tx, &watched_spend_keys)
            {
                results.entry(inv_id).or_default().push(ObservedTransfer {
                    tx_hash: tx.tx_hash.clone(),
                    output_index: out_idx,
                    amount: AtomicAmount(u128::from(amount)),
                    block_height: None,
                    block_hash: None,
                    confirmations: 0,
                    is_confirmed: false,
                    stealth_key: Some(target_key_hex),
                });
            }
        }

        Ok(CheckInvoicesReport {
            observations: results,
            incomplete_ids: std::collections::HashSet::new(),
            scan_floor_heights,
        })
    }

    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError> {
        let canon_hash = tx_hash
            .trim()
            .strip_prefix("0x")
            .or_else(|| tx_hash.trim().strip_prefix("0X"))
            .unwrap_or(tx_hash.trim())
            .to_ascii_lowercase();
        if canon_hash.len() != 64 || !canon_hash.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(ChainError::Permanent(
                "invalid XMR tx_hash: expected 64 hex chars".into(),
            ));
        }
        let d_bytes = decode_hex32(&invoice.watch_address, "watch_address")
            .map_err(|e| ChainError::Permanent(e.to_string()))?;
        let mut watched = HashMap::new();
        watched.insert(d_bytes, invoice.id.clone());

        let raw = self
            .daemon_post(
                "/get_transactions",
                json!({ "txs_hashes": [&canon_hash], "decode_as_json": true }),
            )
            .await?;
        let entry = raw
            .get("txs")
            .and_then(Value::as_array)
            .and_then(|a| a.first())
            .ok_or_else(|| ChainError::Permanent("XMR transaction not found on daemon".into()))?;
        if !entry
            .get("tx_hash")
            .and_then(Value::as_str)
            .is_some_and(|h| h.eq_ignore_ascii_case(&canon_hash))
        {
            return Err(ChainError::Transient(
                "XMR daemon returned tx_hash mismatch for requested transaction".into(),
            ));
        }
        if entry
            .get("double_spend_seen")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            return Err(ChainError::Permanent(
                "XMR transaction flagged as double_spend_seen by daemon".into(),
            ));
        }
        let as_json = entry
            .get("as_json")
            .and_then(Value::as_str)
            .ok_or_else(|| ChainError::Permanent("missing XMR tx as_json".into()))?;
        let blk_height = entry.get("block_height").and_then(Value::as_i64);
        // Fail-closed: default missing `in_pool` to `true` and reject genesis/unmined `block_height <= 0`
        let in_pool = entry
            .get("in_pool")
            .and_then(Value::as_bool)
            .unwrap_or(true);
        let mut confs = if in_pool {
            0
        } else {
            entry
                .get("confirmations")
                .and_then(Value::as_u64)
                .unwrap_or(0)
        };
        let valid_blk_height = if in_pool {
            None
        } else {
            blk_height.filter(|&h| h > 0)
        };
        if !in_pool && confs == 0 && let Some(bh) = valid_blk_height {
            let tip = self.tip_height().await?;
            if tip >= bh as u64 {
                confs = tip.saturating_sub(bh as u64).saturating_add(1);
            }
        }

        let cached = match parse_monero_tx_json(&canon_hash, as_json) {
            Ok(Some(c)) => c,
            Ok(None) => {
                return Err(ChainError::Permanent(
                    "XMR transaction rejected (locked unlock_time != 0 or coinbase)".into(),
                ));
            }
            Err(e) => {
                return Err(ChainError::Transient(format!(
                    "XMR daemon returned malformed tx as_json: {e}"
                )));
            }
        };
        let hits = scan_cached_tx(&self.keys, &cached, &watched);
        if hits.is_empty() {
            return Err(ChainError::Permanent(
                "XMR transaction outputs do not match this invoice's subaddress".into(),
            ));
        }

        Ok(hits
            .into_iter()
            .map(|(_, out_idx, amt, target_key_hex)| ObservedTransfer {
                tx_hash: canon_hash.clone(),
                output_index: out_idx,
                amount: AtomicAmount(u128::from(amt)),
                block_height: valid_blk_height,
                block_hash: None,
                confirmations: confs,
                is_confirmed: !in_pool
                    && valid_blk_height.is_some()
                    && confs >= invoice.required_confirmations,
                stealth_key: Some(target_key_hex),
            })
            .collect())
    }

    async fn health_check(&self) -> ChainHealth {
        let label = self.network.chain_network_label(Chain::Xmr).to_string();
        match self.tip_height().await {
            Ok(tip) => ChainHealth {
                chain: Chain::Xmr,
                network: label,
                enabled: true,
                healthy: true,
                tip_height: Some(tip),
                error: None,
            },
            Err(e) => ChainHealth {
                chain: Chain::Xmr,
                network: label,
                enabled: true,
                healthy: false,
                tip_height: None,
                error: Some(e.to_string()),
            },
        }
    }
}
