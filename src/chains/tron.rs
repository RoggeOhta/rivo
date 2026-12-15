use crate::chains::{ChainAdapter, ChainHealth, TargetAllocationRequest};
use crate::config::{TronChainConfig, default_amount_suffix_step};
use crate::crypto::{build_tron_uri, derive_tron_address};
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
use tokio::sync::RwLock;
use tracing::warn;

const TRC20_TRANSFER_TOPIC_HEX: &str =
    "ddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const MAX_TRON_TREASURY_PAGES: usize = 10;
const MAX_TRON_DERIVED_PAGES: usize = 5;
pub(crate) const TRON_MAINNET_GENESIS_BLOCK_ID: &str =
    "00000000000000001ebf88508a03865c71d452e25f4d51194196a1d22b6653dc";

/// Deterministic TRC-20 output index combining `(contract, recipient)` fingerprint + per-tx ordinal.
/// Ensures multi-contract router transactions (e.g. USDT + USDC or TRC-20 + native TRX in one tx)
/// never collide on `output_index = 0` while remaining identical between `check_invoices` and `verify_tx_for_invoice`.
fn trc20_scoped_output_index(contract: &str, recipient: &str, ordinal: i64) -> i64 {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(contract.trim().as_bytes());
    hasher.update(b":");
    hasher.update(recipient.trim().as_bytes());
    let digest = hasher.finalize();
    let tag = ((u64::from(digest[0]) << 24)
        | (u64::from(digest[1]) << 16)
        | (u64::from(digest[2]) << 8)
        | u64::from(digest[3]))
        .max(1); // >= 1 so TRC-20 indices never collide with native TRX TransferContract indices (0..N)
    ((tag as i64) << 16) | (ordinal & 0xFFFF)
}

pub struct TronAdapter {
    network: Network,
    cfg: TronChainConfig,
    http: Client,
    verified_urls: Arc<RwLock<HashSet<String>>>,
}

impl TronAdapter {
    pub fn new(network: Network, cfg: TronChainConfig, http: Client) -> Self {
        Self {
            network,
            cfg,
            http,
            verified_urls: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    async fn verify_endpoint_network(&self, base: &str) -> Result<(), String> {
        if self.verified_urls.read().await.contains(base) {
            return Ok(());
        }
        let url = format!("{}/wallet/getblockbynum", base.trim_end_matches('/'));
        let mut req = self.http.post(&url).json(&json!({ "num": 0 }));
        if !self.cfg.api_key.is_empty() {
            req = req.header("TRON-PRO-API-KEY", &self.cfg.api_key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?
            .error_for_status()
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let val: Value = resp
            .json()
            .await
            .map_err(|e| crate::tx_signer::sanitize_reqwest_error(&e))?;
        let block_id = val
            .get("blockID")
            .and_then(Value::as_str)
            .ok_or_else(|| "TRON getblockbynum(0) missing blockID".to_string())?
            .to_ascii_lowercase();
        let ok = match self.network {
            Network::Mainnet => block_id == TRON_MAINNET_GENESIS_BLOCK_ID,
            Network::Testnet => !block_id.is_empty() && block_id != TRON_MAINNET_GENESIS_BLOCK_ID,
        };
        if !ok {
            return Err(format!(
                "TRON API genesis blockID mismatch for network {}: got {block_id}",
                self.network
            ));
        }
        self.verified_urls.write().await.insert(base.to_string());
        Ok(())
    }

    async fn get_json(&self, path: &str) -> Result<Value, ChainError> {
        self.get_json_query(path, &[]).await
    }

    async fn get_json_query(
        &self,
        path: &str,
        query: &[(&str, String)],
    ) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, base) in self.cfg.api_urls.iter().enumerate() {
            if let Err(e) = self.verify_endpoint_network(base).await {
                last_err = e;
                if i + 1 < self.cfg.api_urls.len() {
                    let safe_base = crate::tx_signer::sanitize_url_for_log(base);
                    warn!(chain = "tron", url = %safe_base, error = %last_err, "tron api network check failed, failing over");
                }
                continue;
            }
            let url = format!("{}{}", base.trim_end_matches('/'), path);
            let mut req = self.http.get(&url);
            if !query.is_empty() {
                req = req.query(query);
            }
            if !self.cfg.api_key.is_empty() {
                req = req.header("TRON-PRO-API-KEY", &self.cfg.api_key);
            }
            match req.send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<Value>().await {
                        Ok(val) => return Ok(val),
                        Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                    },
                    Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
            }
            if i + 1 < self.cfg.api_urls.len() {
                let safe_url = crate::tx_signer::sanitize_url_for_log(&url);
                warn!(chain = "tron", url = %safe_url, error = %last_err, "tron api failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "tron api {path} failed: {last_err}"
        )))
    }

    async fn post_json(&self, path: &str, body: Value) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, base) in self.cfg.api_urls.iter().enumerate() {
            if let Err(e) = self.verify_endpoint_network(base).await {
                last_err = e;
                if i + 1 < self.cfg.api_urls.len() {
                    let safe_base = crate::tx_signer::sanitize_url_for_log(base);
                    warn!(chain = "tron", url = %safe_base, error = %last_err, "tron post api network check failed, failing over");
                }
                continue;
            }
            let url = format!("{}{}", base.trim_end_matches('/'), path);
            let mut req = self.http.post(&url).json(&body);
            if !self.cfg.api_key.is_empty() {
                req = req.header("TRON-PRO-API-KEY", &self.cfg.api_key);
            }
            match req.send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<Value>().await {
                        Ok(val) => return Ok(val),
                        Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                    },
                    Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
                },
                Err(e) => last_err = crate::tx_signer::sanitize_reqwest_error(&e),
            }
            if i + 1 < self.cfg.api_urls.len() {
                let safe_url = crate::tx_signer::sanitize_url_for_log(&url);
                warn!(chain = "tron", url = %safe_url, error = %last_err, "tron post api failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "tron post api {path} failed: {last_err}"
        )))
    }

    async fn fetch_trc20_pages(
        &self,
        address: &str,
        contract: &str,
        min_ts_ms: i64,
        only_confirmed: bool,
        limit: usize,
        max_pages: usize,
    ) -> Result<Vec<Trc20Tx>, ChainError> {
        let conf_key = if only_confirmed {
            "only_confirmed"
        } else {
            "only_unconfirmed"
        };
        let base_path = format!("/v1/accounts/{address}/transactions/trc20");
        let mut out = Vec::new();
        let mut fingerprint: Option<String> = None;

        for _ in 0..max_pages.max(1) {
            let mut query: Vec<(&str, String)> = vec![
                ("only_to", "true".into()),
                (conf_key, "true".into()),
                ("contract_address", contract.into()),
                ("min_timestamp", min_ts_ms.to_string()),
                ("limit", limit.to_string()),
            ];
            if let Some(ref fp) = fingerprint {
                query.push(("fingerprint", fp.clone()));
            }
            let raw = self.get_json_query(&base_path, &query).await?;
            let parsed: Trc20Resp = serde_json::from_value(raw)
                .map_err(|e| ChainError::Transient(format!("parse tron trc20: {e}")))?;
            let page_len = parsed.data.len();
            let oldest_ts = parsed.data.last().map(|t| t.block_timestamp);
            out.extend(parsed.data);

            let next_fp = parsed
                .meta
                .and_then(|m| m.fingerprint)
                .filter(|s| !s.trim().is_empty());
            if page_len < limit || oldest_ts.is_some_and(|ts| ts > 0 && ts < min_ts_ms) {
                break;
            }
            match next_fp {
                Some(fp) => fingerprint = Some(fp),
                None => break,
            }
        }
        Ok(out)
    }

    async fn fetch_native_pages(
        &self,
        address: &str,
        min_ts_ms: i64,
        limit: usize,
        max_pages: usize,
    ) -> Result<Vec<TronNativeTx>, ChainError> {
        let base_path = format!("/v1/accounts/{address}/transactions");
        let mut out = Vec::new();
        let mut fingerprint: Option<String> = None;

        for _ in 0..max_pages.max(1) {
            let mut query: Vec<(&str, String)> = vec![
                ("only_to", "true".into()),
                ("only_confirmed", "true".into()),
                ("min_timestamp", min_ts_ms.to_string()),
                ("limit", limit.to_string()),
            ];
            if let Some(ref fp) = fingerprint {
                query.push(("fingerprint", fp.clone()));
            }
            let raw = self.get_json_query(&base_path, &query).await?;
            let parsed: NativeTxResp = serde_json::from_value(raw)
                .map_err(|e| ChainError::Transient(format!("parse tron native txs: {e}")))?;
            let page_len = parsed.data.len();
            let oldest_ts = parsed.data.last().map(|t| t.block_timestamp);
            out.extend(parsed.data);

            let next_fp = parsed
                .meta
                .and_then(|m| m.fingerprint)
                .filter(|s| !s.trim().is_empty());
            if page_len < limit || oldest_ts.is_some_and(|ts| ts > 0 && ts < min_ts_ms) {
                break;
            }
            match next_fp {
                Some(fp) => fingerprint = Some(fp),
                None => break,
            }
        }
        Ok(out)
    }

    async fn solidified_block_height(&self) -> Result<u64, ChainError> {
        let v = self.get_json("/walletsolidity/getnowblock").await?;
        v.pointer("/block_header/raw_data/number")
            .and_then(|n| n.as_u64())
            .ok_or_else(|| ChainError::Transient("missing tron block number".into()))
    }
}

#[derive(Clone, Deserialize)]
struct TronPageMeta {
    #[serde(default)]
    fingerprint: Option<String>,
}

#[derive(Clone, Deserialize)]
struct Trc20Resp {
    #[serde(default)]
    data: Vec<Trc20Tx>,
    #[serde(default)]
    meta: Option<TronPageMeta>,
}

#[derive(Clone, Deserialize)]
struct Trc20TokenInfo {
    #[serde(default)]
    address: String,
}

#[derive(Clone, Deserialize)]
struct Trc20Tx {
    transaction_id: String,
    #[serde(rename = "type", default)]
    tx_type: Option<String>,
    #[serde(default)]
    token_info: Option<Trc20TokenInfo>,
    to: String,
    value: String,
    #[serde(default)]
    block_timestamp: i64,
}

#[derive(Clone, Deserialize)]
struct NativeTxResp {
    #[serde(default)]
    data: Vec<TronNativeTx>,
    #[serde(default)]
    meta: Option<TronPageMeta>,
}

#[derive(Clone, Deserialize)]
struct TronNativeTx {
    #[serde(rename = "txID")]
    tx_id: String,
    #[serde(rename = "blockNumber")]
    block_number: Option<i64>,
    #[serde(default)]
    block_timestamp: i64,
    #[serde(default)]
    ret: Vec<TronRet>,
    raw_data: Option<TronRawData>,
}

#[derive(Clone, Deserialize)]
struct TronRet {
    #[serde(rename = "contractRet")]
    contract_ret: Option<String>,
}

#[derive(Clone, Deserialize)]
struct TronRawData {
    #[serde(default)]
    contract: Vec<TronContract>,
}

#[derive(Clone, Deserialize)]
struct TronContract {
    #[serde(rename = "type")]
    kind: String,
    parameter: Option<TronContractParam>,
}

#[derive(Clone, Deserialize)]
struct TronContractParam {
    value: Option<TronTransferValue>,
}

#[derive(Clone, Deserialize)]
struct TronTransferValue {
    amount: Option<u128>,
    to_address: Option<String>,
}

/// Decodes a Base58Check TRON address (`T...`) into its 20-byte lowercase hex payload (excluding the leading `0x41` prefix).
fn tron_b58_to_addr20_hex(b58: &str) -> Option<String> {
    let decoded = bs58::decode(b58.trim()).with_check(None).into_vec().ok()?;
    if decoded.len() != 21 || decoded[0] != 0x41 {
        return None;
    }
    Some(hex::encode(&decoded[1..21]))
}

fn parse_u128_hex(s: &str) -> Option<u128> {
    let trimmed = s
        .trim()
        .strip_prefix("0x")
        .or_else(|| s.trim().strip_prefix("0X"))
        .unwrap_or(s.trim())
        .trim_start_matches('0');
    if trimmed.is_empty() {
        return Some(0);
    }
    u128::from_str_radix(trimmed, 16).ok()
}

/// Parses TRC-20 Transfer logs from a TRON `/wallet/gettransactioninfobyid` response for a specific contract & recipient.
fn parse_tron_tx_info_trc20_logs(
    info: &Value,
    tx_hash: &str,
    expected_contract_b58: &str,
    expected_recipient_b58: &str,
    solid_tip: u64,
    required_confirmations: u64,
) -> Result<Vec<ObservedTransfer>, ChainError> {
    let Some(contract_20) = tron_b58_to_addr20_hex(expected_contract_b58) else {
        return Err(ChainError::Permanent(format!(
            "invalid TRON contract address: {expected_contract_b58}"
        )));
    };
    let Some(recipient_20) = tron_b58_to_addr20_hex(expected_recipient_b58) else {
        return Err(ChainError::Permanent(format!(
            "invalid TRON recipient address: {expected_recipient_b58}"
        )));
    };

    // Strictly require receipt.result == "SUCCESS" (reject missing or non-SUCCESS receipts)
    let receipt_res = info.pointer("/receipt/result").and_then(Value::as_str);
    if receipt_res != Some("SUCCESS") {
        return Err(ChainError::Permanent(format!(
            "TRON smart contract execution did not succeed (receipt.result={})",
            receipt_res.unwrap_or("missing")
        )));
    }

    let blk_num = info.get("blockNumber").and_then(Value::as_u64);
    let is_confirmed = blk_num.is_some_and(|b| solid_tip >= b);
    let confs = if is_confirmed {
        required_confirmations
    } else if blk_num.is_some() {
        1
    } else {
        0
    };

    let logs = info
        .get("log")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut matched = Vec::new();
    for log in &logs {
        let Some(raw_addr) = log.get("address").and_then(Value::as_str) else {
            continue;
        };
        let norm_addr = raw_addr
            .trim()
            .strip_prefix("0x")
            .or_else(|| raw_addr.trim().strip_prefix("0X"))
            .unwrap_or(raw_addr.trim())
            .to_ascii_lowercase();
        let addr_20 = if norm_addr.len() == 42 && norm_addr.starts_with("41") {
            &norm_addr[2..]
        } else {
            norm_addr.as_str()
        };
        if addr_20 != contract_20 {
            continue;
        }
        let Some(topics) = log.get("topics").and_then(Value::as_array) else {
            continue;
        };
        if topics.len() != 3 {
            continue;
        }
        let topic0 = topics[0]
            .as_str()
            .unwrap_or_default()
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase();
        if topic0 != TRC20_TRANSFER_TOPIC_HEX {
            continue;
        }
        let topic_to = topics[2]
            .as_str()
            .unwrap_or_default()
            .trim()
            .trim_start_matches("0x")
            .trim_start_matches("0X")
            .to_ascii_lowercase();
        if !topic_to.is_ascii()
            || topic_to.len() != 64
            || !topic_to.starts_with("000000000000000000000000")
            || topic_to[24..] != *recipient_20
        {
            continue;
        }
        let data_hex = log.get("data").and_then(Value::as_str).unwrap_or_default();
        let amount = parse_u128_hex(data_hex).unwrap_or(0);
        if amount == 0 {
            continue;
        }
        let ordinal = matched.len() as i64;
        let output_index = trc20_scoped_output_index(expected_contract_b58, expected_recipient_b58, ordinal);
        matched.push(ObservedTransfer {
            tx_hash: tx_hash.to_ascii_lowercase(),
            output_index,
            amount: AtomicAmount(amount),
            block_height: blk_num.map(|b| b as i64),
            block_hash: None,
            confirmations: confs,
            is_confirmed,
            stealth_key: None,
        });
    }
    Ok(matched)
}

/// Verifies a TRON TransferContract `to_address` (41-prefixed 42-char hex or Base58Check `T...`) matches the expected watch address.
fn tron_address_matches(raw_to: &str, expected_b58: &str) -> bool {
    let trimmed = raw_to.trim();
    if trimmed == expected_b58 {
        return true;
    }
    let Ok(decoded) = bs58::decode(expected_b58).with_check(None).into_vec() else {
        return false;
    };
    if decoded.len() != 21 || decoded[0] != 0x41 {
        return false;
    }
    let expected_hex = hex::encode(decoded);
    trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed)
        .eq_ignore_ascii_case(&expected_hex)
}

#[async_trait]
impl ChainAdapter for TronAdapter {
    async fn allocate_target(
        &self,
        req: TargetAllocationRequest<'_>,
        storage: &Storage,
    ) -> Result<DepositTarget, ChainError> {
        if req.address_mode == AddressMode::TreasuryAmount {
            let treasury = self
                .cfg
                .treasury_address
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ChainError::Permanent("chains.tron.treasury_address is not configured".into())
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
                    Chain::Tron,
                    &req.asset.symbol,
                    &treasury,
                    req.expected,
                    step,
                    req.invoice_id,
                    now_ts,
                    req.watch_until,
                )
                .await
                .map_err(|e| ChainError::Transient(format!("reserve tron treasury amount: {e}")))?
                .ok_or_else(|| {
                    ChainError::Transient(
                        "tron treasury_amount slot pool exhausted; retry shortly or use derived mode".into(),
                    )
                })?;
            let expected_dec = adjusted.format_decimal(req.asset.decimals);
            let payment_uri = build_tron_uri(&treasury, &expected_dec, &req.asset.symbol);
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
            .reserve_next_derivation_index(Chain::Tron, self.network, 0)
            .await
            .map_err(|e| ChainError::Transient(format!("reserve tron index: {e}")))?;
        let idx_u32 = u32::try_from(idx)
            .map_err(|_| ChainError::Permanent("tron derivation index overflow".into()))?;
        let address = derive_tron_address(&self.cfg.xpub, idx_u32)
            .map_err(|e| ChainError::Permanent(e.to_string()))?;
        let expected_dec = req.expected.format_decimal(req.asset.decimals);
        let payment_uri = build_tron_uri(&address, &expected_dec, &req.asset.symbol);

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
        let (obs, _) = self.check_invoices_checked(invoices).await?;
        Ok(obs)
    }

    async fn check_invoices_checked(
        &self,
        invoices: &[Invoice],
    ) -> Result<(HashMap<String, Vec<ObservedTransfer>>, HashSet<String>), ChainError> {
        let mut results: HashMap<String, Vec<ObservedTransfer>> = HashMap::new();
        let mut incomplete_ids: HashSet<String> = HashSet::new();
        if invoices.is_empty() {
            return Ok((results, incomplete_ids));
        }

        // Propagate transient error instead of falling back to 0 so confirmed native TRX txs are never silently downgraded
        let solid_tip = self.solidified_block_height().await?;

        // Per-poll cache keyed by (watch_address, contract) so N concurrent TreasuryAmount invoices on one cold treasury make 1 TronGrid query instead of N
        let mut trc20_cache: HashMap<(String, String), (Vec<Trc20Tx>, Vec<Trc20Tx>)> =
            HashMap::new();
        let mut native_cache: HashMap<String, Vec<TronNativeTx>> = HashMap::new();

        // Compute oldest min_ts_ms per (watch_address, contract) so cached pages cover every active invoice sharing that treasury.
        // For TreasuryAmount, add +1s (`(created_at + 1) * 1000`) because TRON block timestamps have millisecond precision
        // while `inv.created_at` is truncated to whole seconds (preventing 0..999ms already-mined hijacks).
        let mut oldest_min_ts: HashMap<(String, Option<String>), i64> = HashMap::new();
        for inv in invoices {
            let ts = if inv.address_mode == AddressMode::TreasuryAmount {
                inv.created_at.saturating_add(1) * 1000
            } else {
                inv.created_at.saturating_sub(60) * 1000
            };
            oldest_min_ts
                .entry((inv.watch_address.clone(), inv.contract.clone()))
                .and_modify(|cur| *cur = (*cur).min(ts))
                .or_insert(ts);
        }

        let mut tx_info_cache: HashMap<String, Value> = HashMap::new();

        for inv in invoices {
            let min_ts_ms = if inv.address_mode == AddressMode::TreasuryAmount {
                inv.created_at.saturating_add(1) * 1000
            } else {
                inv.created_at.saturating_sub(60) * 1000
            };
            let query_min_ts = *oldest_min_ts
                .get(&(inv.watch_address.clone(), inv.contract.clone()))
                .unwrap_or(&min_ts_ms);
            let (limit, max_pages) = if inv.address_mode == AddressMode::TreasuryAmount {
                (200usize, MAX_TRON_TREASURY_PAGES)
            } else {
                (50usize, MAX_TRON_DERIVED_PAGES)
            };

            if let Some(contract) = &inv.contract {
                let cache_key = (inv.watch_address.clone(), contract.clone());
                if !trc20_cache.contains_key(&cache_key) {
                    // Propagate errors on confirmed queries so rate-limits/timeouts are never mistaken for vanished/reorged txs
                    let confirmed_list = self
                        .fetch_trc20_pages(
                            &inv.watch_address,
                            contract,
                            query_min_ts,
                            true,
                            limit,
                            max_pages,
                        )
                        .await?;

                    let unconfirmed_list = match self
                        .fetch_trc20_pages(
                            &inv.watch_address,
                            contract,
                            query_min_ts,
                            false,
                            limit,
                            4,
                        )
                        .await
                    {
                        Ok(list) => list,
                        Err(e) => {
                            warn!(chain = "tron", invoice_id = %inv.id, error = %e, "tron unconfirmed trc20 poll failed (keeping confirmed view)");
                            Vec::new()
                        }
                    };
                    trc20_cache.insert(cache_key.clone(), (confirmed_list, unconfirmed_list));
                }

                let (confirmed_data, unconfirmed_data) = &trc20_cache[&cache_key];
                // Count how many Transfer events each tx_id emits to `(inv.watch_address, contract)`
                // AND track whether at least one event matches `inv.expected_atomic.0` so TreasuryAmount
                // dust multi-transfer spam never triggers `/wallet/gettransactioninfobyid` storms.
                let mut confirmed_multi = HashMap::<String, (usize, bool)>::new();
                for tx in confirmed_data {
                    if tx.tx_type.as_deref() == Some("Transfer")
                        && tx
                            .token_info
                            .as_ref()
                            .is_some_and(|ti| ti.address == *contract)
                        && tx.to == inv.watch_address
                        && tx.block_timestamp >= min_ts_ms
                        && let Ok(a) = tx.value.parse::<u128>()
                        && a > 0
                    {
                        let entry = confirmed_multi
                            .entry(tx.transaction_id.to_ascii_lowercase())
                            .or_insert((0, false));
                        entry.0 += 1;
                        if a == inv.expected_atomic.0 {
                            entry.1 = true;
                        }
                    }
                }
                let mut unconfirmed_multi = HashMap::<String, (usize, bool)>::new();
                for tx in unconfirmed_data {
                    if tx.tx_type.as_deref() == Some("Transfer")
                        && tx
                            .token_info
                            .as_ref()
                            .is_some_and(|ti| ti.address == *contract)
                        && tx.to == inv.watch_address
                        && tx.block_timestamp >= min_ts_ms
                        && let Ok(a) = tx.value.parse::<u128>()
                        && a > 0
                    {
                        let cid = tx.transaction_id.to_ascii_lowercase();
                        if !confirmed_multi.contains_key(&cid) {
                            let entry = unconfirmed_multi.entry(cid).or_insert((0, false));
                            entry.0 += 1;
                            if a == inv.expected_atomic.0 {
                                entry.1 = true;
                            }
                        }
                    }
                }

                let mut seen = HashMap::<(String, i64), ObservedTransfer>::new();
                let mut handled_multi = HashSet::<String>::new();
                for tx in confirmed_data {
                    // CRITICAL: TronGrid `/transactions/trc20` returns BOTH "Transfer" AND "Approval" events!
                    // Fail-closed: require explicit "Transfer" AND non-empty token_info.address == contract.
                    if tx.tx_type.as_deref() != Some("Transfer") {
                        continue;
                    }
                    if tx
                        .token_info
                        .as_ref()
                        .is_none_or(|ti| ti.address != *contract)
                    {
                        continue;
                    }
                    if tx.to != inv.watch_address || tx.block_timestamp < min_ts_ms {
                        continue;
                    }
                    let Ok(amt) = tx.value.parse::<u128>() else {
                        continue;
                    };
                    if amt == 0 {
                        continue;
                    }
                    let canon_id = tx.transaction_id.to_ascii_lowercase();
                    let (multi_count, has_matching_amt) =
                        confirmed_multi.get(&canon_id).copied().unwrap_or((0, false));
                    if multi_count > 1 {
                        if inv.address_mode == AddressMode::TreasuryAmount && !has_matching_amt {
                            continue;
                        }
                        if handled_multi.insert(canon_id.clone()) {
                            let info_raw = if let Some(cached) = tx_info_cache.get(&canon_id) {
                                cached.clone()
                            } else {
                                match self
                                    .post_json(
                                        "/wallet/gettransactioninfobyid",
                                        json!({ "value": &canon_id }),
                                    )
                                    .await
                                {
                                    Ok(fetched) => {
                                        tx_info_cache.insert(canon_id.clone(), fetched.clone());
                                        fetched
                                    }
                                    Err(e) => {
                                        warn!(chain = "tron", invoice_id = %inv.id, tx_id = %canon_id, error = %e, "tron multi-transfer confirmed gettransactioninfobyid failed; marking invoice incomplete");
                                        incomplete_ids.insert(inv.id.clone());
                                        continue;
                                    }
                                }
                            };
                            match parse_tron_tx_info_trc20_logs(
                                &info_raw,
                                &canon_id,
                                contract,
                                &inv.watch_address,
                                solid_tip,
                                inv.required_confirmations,
                            ) {
                                Ok(parsed) => {
                                    for obs in parsed {
                                        if inv.address_mode == AddressMode::TreasuryAmount
                                            && obs.amount.0 != inv.expected_atomic.0
                                        {
                                            continue;
                                        }
                                        seen.insert((obs.tx_hash.clone(), obs.output_index), obs);
                                    }
                                }
                                Err(e) => {
                                    warn!(chain = "tron", invoice_id = %inv.id, tx_id = %canon_id, error = %e, "tron multi-transfer confirmed receipt not ready/invalid; marking invoice incomplete");
                                    incomplete_ids.insert(inv.id.clone());
                                }
                            }
                        }
                        continue;
                    }
                    let scoped_idx =
                        trc20_scoped_output_index(contract, &inv.watch_address, 0);
                    if inv.address_mode == AddressMode::TreasuryAmount
                        && amt != inv.expected_atomic.0
                    {
                        continue;
                    }
                    seen.insert(
                        (canon_id.clone(), scoped_idx),
                        ObservedTransfer {
                            tx_hash: canon_id,
                            output_index: scoped_idx,
                            amount: AtomicAmount(amt),
                            block_height: Some(solid_tip as i64),
                            block_hash: None,
                            confirmations: inv.required_confirmations,
                            is_confirmed: true,
                            stealth_key: None,
                        },
                    );
                }

                for tx in unconfirmed_data {
                    if tx.tx_type.as_deref() != Some("Transfer") {
                        continue;
                    }
                    if tx
                        .token_info
                        .as_ref()
                        .is_none_or(|ti| ti.address != *contract)
                    {
                        continue;
                    }
                    let canon_id = tx.transaction_id.to_ascii_lowercase();
                    if tx.to != inv.watch_address
                        || tx.block_timestamp < min_ts_ms
                        || confirmed_multi.contains_key(&canon_id)
                    {
                        continue;
                    }
                    let Ok(amt) = tx.value.parse::<u128>() else {
                        continue;
                    };
                    if amt == 0 {
                        continue;
                    }
                    let (multi_count, has_matching_amt) = unconfirmed_multi
                        .get(&canon_id)
                        .copied()
                        .unwrap_or((0, false));
                    if multi_count > 1 {
                        if inv.address_mode == AddressMode::TreasuryAmount && !has_matching_amt {
                            continue;
                        }
                        if handled_multi.insert(canon_id.clone()) {
                            let info_raw = if let Some(cached) = tx_info_cache.get(&canon_id) {
                                cached.clone()
                            } else {
                                match self
                                    .post_json(
                                        "/wallet/gettransactioninfobyid",
                                        json!({ "value": &canon_id }),
                                    )
                                    .await
                                {
                                    Ok(fetched) => {
                                        tx_info_cache.insert(canon_id.clone(), fetched.clone());
                                        fetched
                                    }
                                    Err(e) => {
                                        warn!(chain = "tron", invoice_id = %inv.id, tx_id = %canon_id, error = %e, "tron multi-transfer unconfirmed gettransactioninfobyid failed; marking invoice incomplete");
                                        incomplete_ids.insert(inv.id.clone());
                                        continue;
                                    }
                                }
                            };
                            match parse_tron_tx_info_trc20_logs(
                                &info_raw,
                                &canon_id,
                                contract,
                                &inv.watch_address,
                                solid_tip,
                                inv.required_confirmations,
                            ) {
                                Ok(parsed) => {
                                    for obs in parsed {
                                        if inv.address_mode == AddressMode::TreasuryAmount
                                            && obs.amount.0 != inv.expected_atomic.0
                                        {
                                            continue;
                                        }
                                        seen.insert((obs.tx_hash.clone(), obs.output_index), obs);
                                    }
                                }
                                Err(e) => {
                                    warn!(chain = "tron", invoice_id = %inv.id, tx_id = %canon_id, error = %e, "tron multi-transfer unconfirmed receipt not yet indexed; marking invoice incomplete");
                                    incomplete_ids.insert(inv.id.clone());
                                }
                            }
                        }
                        continue;
                    }
                    let scoped_idx =
                        trc20_scoped_output_index(contract, &inv.watch_address, 0);
                    if inv.address_mode == AddressMode::TreasuryAmount
                        && amt != inv.expected_atomic.0
                    {
                        continue;
                    }
                    seen.insert(
                        (canon_id.clone(), scoped_idx),
                        ObservedTransfer {
                            tx_hash: canon_id,
                            output_index: scoped_idx,
                            amount: AtomicAmount(amt),
                            block_height: None,
                            block_hash: None,
                            confirmations: 1,
                            is_confirmed: false,
                            stealth_key: None,
                        },
                    );
                }

                if !seen.is_empty() {
                    results.insert(inv.id.clone(), seen.into_values().collect());
                }
            } else {
                // Native TRX deposits (cached per watch_address within this poll)
                if !native_cache.contains_key(&inv.watch_address) {
                    let list = self
                        .fetch_native_pages(&inv.watch_address, query_min_ts, limit, max_pages)
                        .await?;
                    native_cache.insert(inv.watch_address.clone(), list);
                }
                let mut list = Vec::new();
                for tx in &native_cache[&inv.watch_address] {
                    let ok =
                        tx.ret.first().and_then(|r| r.contract_ret.as_deref()) == Some("SUCCESS");
                    if !ok {
                        continue;
                    }
                    let Some(ref raw_data) = tx.raw_data else {
                        continue;
                    };
                    // Use consensus `block_timestamp` (never client-controlled `raw_data.timestamp`)
                    if inv.address_mode == AddressMode::TreasuryAmount
                        && tx.block_timestamp < min_ts_ms
                    {
                        continue;
                    }
                    for (idx, c) in raw_data.contract.iter().enumerate() {
                        if c.kind != "TransferContract" {
                            continue;
                        }
                        let Some(val) = c.parameter.as_ref().and_then(|p| p.value.as_ref()) else {
                            continue;
                        };
                        let to_ok = val
                            .to_address
                            .as_deref()
                            .is_some_and(|to| tron_address_matches(to, &inv.watch_address));
                        if !to_ok {
                            continue;
                        }
                        let amt = val.amount.unwrap_or(0);
                        if amt == 0
                            || (inv.address_mode == AddressMode::TreasuryAmount
                                && amt != inv.expected_atomic.0)
                        {
                            continue;
                        }
                        // Missing block_number means unmined/unconfirmed (never default to solid_tip!)
                        let (confs, is_confirmed) = match tx.block_number {
                            Some(blk) if blk >= 0 && solid_tip >= blk as u64 => {
                                (inv.required_confirmations, true)
                            }
                            Some(_) => (1, false),
                            None => (0, false),
                        };
                        list.push(ObservedTransfer {
                            tx_hash: tx.tx_id.to_ascii_lowercase(),
                            output_index: idx as i64,
                            amount: AtomicAmount(amt),
                            block_height: tx.block_number,
                            block_hash: None,
                            confirmations: confs,
                            is_confirmed,
                            stealth_key: None,
                        });
                    }
                }
                if !list.is_empty() {
                    results.insert(inv.id.clone(), list);
                }
            }
        }

        Ok((results, incomplete_ids))
    }

    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError> {
        let trimmed_hash = tx_hash.trim();
        let clean_hash = trimmed_hash
            .strip_prefix("0x")
            .or_else(|| trimmed_hash.strip_prefix("0X"))
            .unwrap_or(trimmed_hash)
            .to_ascii_lowercase();
        let solid_tip = self.solidified_block_height().await?;

        // Direct tx_hash lookup via FullNode APIs (works regardless of how many newer txs hit a shared treasury address)
        let tx_raw = self
            .post_json("/wallet/gettransactionbyid", json!({ "value": &clean_hash }))
            .await?;
        let canonical_tx_id = tx_raw
            .get("txID")
            .and_then(Value::as_str)
            .ok_or_else(|| ChainError::Permanent("TRON transaction not found on node".into()))?
            .to_ascii_lowercase();
        let tx: TronNativeTx = serde_json::from_value(tx_raw)
            .map_err(|e| ChainError::Transient(format!("parse tron gettransactionbyid: {e}")))?;
        let tx_ok = tx
            .ret
            .first()
            .and_then(|r| r.contract_ret.as_deref())
            .is_some_and(|s| s == "SUCCESS");
        if !tx_ok {
            return Err(ChainError::Permanent(
                "TRON transaction did not succeed".into(),
            ));
        }

        let info_raw = self
            .post_json(
                "/wallet/gettransactioninfobyid",
                json!({ "value": &canonical_tx_id }),
            )
            .await?;
        let blk_num = info_raw.get("blockNumber").and_then(Value::as_u64);
        if blk_num.is_none() {
            return Err(ChainError::Permanent(
                "TRON transaction is not yet mined/indexed (missing blockNumber)".into(),
            ));
        }
        if invoice.address_mode == AddressMode::TreasuryAmount {
            let min_ts_ms = invoice.created_at.saturating_add(1) * 1000;
            let blk_ts = info_raw
                .get("blockTimeStamp")
                .and_then(Value::as_i64)
                .unwrap_or(0);
            if blk_ts < min_ts_ms {
                return Err(ChainError::Permanent(
                    "TRON transaction predates this treasury_amount invoice".into(),
                ));
            }
        }

        if let Some(contract) = &invoice.contract {
            let mut matched = parse_tron_tx_info_trc20_logs(
                &info_raw,
                &canonical_tx_id,
                contract,
                &invoice.deposit_address,
                solid_tip,
                invoice.required_confirmations,
            )?;
            if invoice.address_mode == AddressMode::TreasuryAmount {
                matched.retain(|m| m.amount == invoice.expected_atomic);
            }
            if !matched.is_empty() {
                return Ok(matched);
            }
        } else if let Some(raw_data) = tx.raw_data {
            let blk = blk_num.unwrap_or(0);
            let is_confirmed = solid_tip >= blk;
            let confs = if is_confirmed {
                invoice.required_confirmations
            } else {
                1
            };
            let mut matched = Vec::new();
            for (idx, c) in raw_data.contract.into_iter().enumerate() {
                if c.kind == "TransferContract"
                    && let Some(val) = c.parameter.and_then(|p| p.value)
                    && val
                        .to_address
                        .as_deref()
                        .is_some_and(|to| tron_address_matches(to, &invoice.deposit_address))
                    && let Some(amt) = val.amount
                    && amt > 0
                    && (invoice.address_mode != AddressMode::TreasuryAmount
                        || amt == invoice.expected_atomic.0)
                {
                    matched.push(ObservedTransfer {
                        tx_hash: canonical_tx_id.clone(),
                        output_index: idx as i64,
                        amount: AtomicAmount(amt),
                        block_height: Some(blk as i64),
                        block_hash: None,
                        confirmations: confs,
                        is_confirmed,
                        stealth_key: None,
                    });
                }
            }
            if !matched.is_empty() {
                return Ok(matched);
            }
        }
        Err(ChainError::Permanent(
            "TRON transaction does not credit this invoice's deposit address/asset".into(),
        ))
    }

    async fn health_check(&self) -> ChainHealth {
        let label = self.network.chain_network_label(Chain::Tron).to_string();
        match self.solidified_block_height().await {
            Ok(tip) => ChainHealth {
                chain: Chain::Tron,
                network: label,
                enabled: true,
                healthy: true,
                tip_height: Some(tip),
                error: None,
            },
            Err(e) => ChainHealth {
                chain: Chain::Tron,
                network: label,
                enabled: true,
                healthy: false,
                tip_height: None,
                error: Some(e.to_string()),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tron_native_to_address_matches_base58_and_41_hex() {
        let b58 = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf";
        let raw_bytes = bs58::decode(b58).with_check(None).into_vec().unwrap();
        let hex41 = hex::encode(&raw_bytes);

        assert!(tron_address_matches(b58, b58));
        assert!(tron_address_matches(&hex41, b58));
        assert!(tron_address_matches(&hex41.to_uppercase(), b58));
        assert!(!tron_address_matches(
            "410000000000000000000000000000000000000000",
            b58
        ));
        assert!(!tron_address_matches(
            "T9yD14Nj9j7xAB4dbGeiX9h8unkKHxuWwb",
            b58
        ));
    }

    #[test]
    fn parses_tron_tx_info_trc20_logs_and_rejects_reverted_or_mismatched() {
        let contract = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"; // Mainnet USDT
        let recipient = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf";
        let contract20 = tron_b58_to_addr20_hex(contract).unwrap();
        let recipient20 = tron_b58_to_addr20_hex(recipient).unwrap();

        let info = json!({
            "id": "abc123",
            "blockNumber": 60_000_000u64,
            "receipt": { "result": "SUCCESS" },
            "log": [
                {
                    "address": contract20,
                    "topics": ["8c5be1e5ebec7d5bd14f71427d1e84f3dd0314c0f7b2291e5b200ac8c7c3b925"],
                    "data": "00"
                },
                {
                    "address": contract20,
                    "topics": [
                        TRC20_TRANSFER_TOPIC_HEX,
                        "0000000000000000000000001111111111111111111111111111111111111111",
                        format!("000000000000000000000000{recipient20}")
                    ],
                    "data": "0000000000000000000000000000000000000000000000000000000001312d00"
                }
            ]
        });

        let transfers =
            parse_tron_tx_info_trc20_logs(&info, "abc123", contract, recipient, 60_000_020, 19)
                .unwrap();
        assert_eq!(transfers.len(), 1);
        assert_eq!(
            transfers[0].output_index,
            trc20_scoped_output_index(contract, recipient, 0)
        );
        assert_eq!(transfers[0].amount, AtomicAmount(20_000_000)); // 20 USDT
        assert!(transfers[0].is_confirmed);
        assert_eq!(transfers[0].confirmations, 19);

        // Reverted contract receipt must fail permanently
        let reverted = json!({
            "id": "abc123",
            "blockNumber": 60_000_000u64,
            "receipt": { "result": "OUT_OF_ENERGY" },
            "log": []
        });
        assert!(
            parse_tron_tx_info_trc20_logs(&reverted, "abc123", contract, recipient, 60_000_020, 19)
                .is_err()
        );
    }

    #[tokio::test]
    async fn tron_pagination_follows_fingerprint_and_direct_tx_hash_verification_works() {
        use axum::{
            Router,
            extract::Query,
            routing::{get, post},
        };

        let contract = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";
        let recipient = "TXYZopYRdj2D9XRtbG411XZZ3kM5VkAeBf";
        let contract20 = tron_b58_to_addr20_hex(contract).unwrap();
        let recipient20 = tron_b58_to_addr20_hex(recipient).unwrap();

        let app = Router::new()
            .route(
                "/v1/accounts/{addr}/transactions/trc20",
                get(move |Query(params): Query<HashMap<String, String>>| async move {
                    if params.get("fingerprint").map(String::as_str) == Some("page+2/next=") {
                        axum::Json(json!({
                            "data": [{
                                "transaction_id": "tx_page2",
                                "to": recipient,
                                "value": "5000000",
                                "block_timestamp": 1_700_000_500_000i64
                            }],
                            "meta": {}
                        }))
                    } else {
                        axum::Json(json!({
                            "data": [
                                {
                                    "transaction_id": "tx_page1_a",
                                    "to": recipient,
                                    "value": "1000000",
                                    "block_timestamp": 1_700_000_900_000i64
                                },
                                {
                                    "transaction_id": "tx_page1_b",
                                    "to": recipient,
                                    "value": "2000000",
                                    "block_timestamp": 1_700_000_800_000i64
                                }
                            ],
                            "meta": { "fingerprint": "page+2/next=" }
                        }))
                    }
                }),
            )
            .route(
                "/wallet/getblockbynum",
                post(|| async {
                    axum::Json(json!({ "blockID": TRON_MAINNET_GENESIS_BLOCK_ID }))
                }),
            )
            .route(
                "/walletsolidity/getnowblock",
                get(|| async { axum::Json(json!({ "block_header": { "raw_data": { "number": 100u64 } } })) }),
            )
            .route(
                "/wallet/gettransactionbyid",
                post(|| async {
                    axum::Json(json!({
                        "txID": "old_tx_hash_999",
                        "ret": [{ "contractRet": "SUCCESS" }],
                        "raw_data": { "contract": [] }
                    }))
                }),
            )
            .route(
                "/wallet/gettransactioninfobyid",
                post(move || async move {
                    axum::Json(json!({
                        "id": "old_tx_hash_999",
                        "blockNumber": 80u64,
                        "blockTimeStamp": 1_700_000_050_000i64,
                        "receipt": { "result": "SUCCESS" },
                        "log": [{
                            "address": contract20,
                            "topics": [
                                TRC20_TRANSFER_TOPIC_HEX,
                                "0000000000000000000000001111111111111111111111111111111111111111",
                                format!("000000000000000000000000{recipient20}")
                            ],
                            "data": "0000000000000000000000000000000000000000000000000000000000989680"
                        }]
                    }))
                }),
            );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let adapter = TronAdapter::new(
            Network::Mainnet,
            TronChainConfig {
                enabled: true,
                api_urls: vec![format!("http://{addr}")],
                api_key: String::new(),
                confirmations: 19,
                xpub: String::new(),
                address_mode: AddressMode::TreasuryAmount,
                treasury_address: Some(recipient.into()),
                treasury_max_fiat: None,
                amount_suffix_step_atomic: None,
                tokens: vec![],
            },
            Client::new(),
        );

        let rows = adapter
            .fetch_trc20_pages(recipient, contract, 1_700_000_000_000, true, 2, 5)
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[2].transaction_id, "tx_page2");

        let inv = Invoice {
            id: "inv_test".into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Mainnet,
            chain: Chain::Tron,
            asset: "USDT".into(),
            contract: Some(contract.into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("10.00".into()),
            locked_rate: Some("1".into()),
            expected_atomic: AtomicAmount(10_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            required_confirmations: 19,
            current_confirmations: 0,
            deposit_address: recipient.into(),
            watch_address: recipient.into(),
            sol_mode: None,
            address_mode: AddressMode::TreasuryAmount,
            derivation_index: None,
            payment_ref: None,
            payment_uri: String::new(),
            status: crate::domain::InvoiceStatus::Expired,
            webhook_url: None,
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            created_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            watch_until: 1_700_086_400,
            updated_at: 1_700_000_000,
        };
        let verified = adapter
            .verify_tx_for_invoice(&inv, "old_tx_hash_999")
            .await
            .unwrap();
        assert_eq!(verified.len(), 1);
        assert_eq!(verified[0].amount, AtomicAmount(10_000_000));
        assert!(verified[0].is_confirmed);

        server.abort();
    }

    #[tokio::test]
    async fn trc20_watcher_rejects_approval_event_spoofing_and_accepts_transfer() {
        let recipient = "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7";
        let contract = "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t";

        let app = axum::Router::new()
            .route(
                "/wallet/getblockbynum",
                axum::routing::post(|| async {
                    axum::Json(serde_json::json!({ "blockID": TRON_MAINNET_GENESIS_BLOCK_ID }))
                }),
            )
            .route(
                "/walletsolidity/getnowblock",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "block_header": { "raw_data": { "number": 60_000_000 } }
                    }))
                }),
            )
            .route(
                "/wallet/getnowblock",
                axum::routing::get(|| async {
                    axum::Json(serde_json::json!({
                        "block_header": { "raw_data": { "number": 60_000_020 } }
                    }))
                }),
            )
            .route(
                "/v1/accounts/{addr}/transactions/trc20",
            axum::routing::get(move || async move {
                axum::Json(serde_json::json!({
                    "data": [
                        {
                            "transaction_id": "aaaa1111",
                            "type": "Approval",
                            "to": recipient,
                            "value": "999999999",
                            "block_timestamp": 1_700_000_100_000i64,
                            "token_info": { "address": contract }
                        },
                        {
                            "transaction_id": "bbbb2222",
                            "type": "Transfer",
                            "to": recipient,
                            "value": "10000000",
                            "block_timestamp": 1_700_000_200_000i64,
                            "token_info": { "address": "TWrongContractAddress111111111111" }
                        },
                        {
                            "transaction_id": "cccc3333",
                            "type": "Transfer",
                            "to": recipient,
                            "value": "10000000",
                            "block_timestamp": 1_700_000_300_000i64,
                            "token_info": { "address": contract }
                        }
                    ],
                    "meta": {}
                }))
            }),
        );

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let adapter = TronAdapter::new(
            Network::Mainnet,
            TronChainConfig {
                enabled: true,
                api_urls: vec![format!("http://{addr}")],
                api_key: String::new(),
                confirmations: 19,
                xpub: String::new(),
                address_mode: AddressMode::Derived,
                treasury_address: None,
                treasury_max_fiat: None,
                amount_suffix_step_atomic: None,
                tokens: vec![],
            },
            Client::new(),
        );

        let inv = Invoice {
            id: "inv_trc20_spoof".into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Mainnet,
            chain: Chain::Tron,
            asset: "USDT".into(),
            contract: Some(contract.into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("10.00".into()),
            locked_rate: Some("1".into()),
            expected_atomic: AtomicAmount(10_000_000),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            required_confirmations: 19,
            current_confirmations: 0,
            deposit_address: recipient.into(),
            watch_address: recipient.into(),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(0),
            payment_ref: None,
            payment_uri: String::new(),
            status: crate::domain::InvoiceStatus::Pending,
            webhook_url: None,
            return_url: None,
            metadata: None,
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: None,
            created_at: 1_700_000_000,
            expires_at: 1_700_000_900,
            watch_until: 1_700_086_400,
            updated_at: 1_700_000_000,
        };

        let observed = adapter.check_invoices(&[inv]).await.unwrap();
        let list = observed.get("inv_trc20_spoof").expect("should have 1 valid transfer");
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].tx_hash, "cccc3333");
        assert_eq!(list[0].amount, AtomicAmount(10_000_000));

        server.abort();
    }
}
