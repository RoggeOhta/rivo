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
use serde_json::Value;
use std::collections::HashMap;
use tracing::warn;

pub struct TronAdapter {
    network: Network,
    cfg: TronChainConfig,
    http: Client,
}

impl TronAdapter {
    pub fn new(network: Network, cfg: TronChainConfig, http: Client) -> Self {
        Self { network, cfg, http }
    }

    async fn get_json(&self, path: &str) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, base) in self.cfg.api_urls.iter().enumerate() {
            let url = format!("{}{}", base.trim_end_matches('/'), path);
            let mut req = self.http.get(&url);
            if !self.cfg.api_key.is_empty() {
                req = req.header("TRON-PRO-API-KEY", &self.cfg.api_key);
            }
            match req.send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<Value>().await {
                        Ok(val) => return Ok(val),
                        Err(e) => last_err = e.to_string(),
                    },
                    Err(e) => last_err = e.to_string(),
                },
                Err(e) => last_err = e.to_string(),
            }
            if i + 1 < self.cfg.api_urls.len() {
                warn!(chain = "tron", url, error = %last_err, "tron api failed, failing over");
            }
        }
        Err(ChainError::Transient(format!(
            "tron api {path} failed: {last_err}"
        )))
    }

    async fn solidified_block_height(&self) -> Result<u64, ChainError> {
        let v = self.get_json("/walletsolidity/getnowblock").await?;
        v.pointer("/block_header/raw_data/number")
            .and_then(|n| n.as_u64())
            .ok_or_else(|| ChainError::Transient("missing tron block number".into()))
    }
}

#[derive(Clone, Deserialize)]
struct Trc20Resp {
    #[serde(default)]
    data: Vec<Trc20Tx>,
}

#[derive(Clone, Deserialize)]
struct Trc20Tx {
    transaction_id: String,
    to: String,
    value: String,
    #[serde(default)]
    block_timestamp: i64,
}

#[derive(Clone, Deserialize)]
struct NativeTxResp {
    #[serde(default)]
    data: Vec<TronNativeTx>,
}

#[derive(Clone, Deserialize)]
struct TronNativeTx {
    #[serde(rename = "txID")]
    tx_id: String,
    #[serde(rename = "blockNumber")]
    block_number: Option<i64>,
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
    timestamp: Option<i64>,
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
        let mut results: HashMap<String, Vec<ObservedTransfer>> = HashMap::new();
        if invoices.is_empty() {
            return Ok(results);
        }

        // Propagate transient error instead of falling back to 0 so confirmed native TRX txs are never silently downgraded
        let solid_tip = self.solidified_block_height().await?;

        // Per-poll cache keyed by (watch_address, contract) so N concurrent TreasuryAmount invoices on one cold treasury make 1 TronGrid query instead of N
        let mut trc20_cache: HashMap<(String, String), (Vec<Trc20Tx>, Vec<Trc20Tx>)> =
            HashMap::new();
        let mut native_cache: HashMap<String, Vec<TronNativeTx>> = HashMap::new();

        // Compute oldest min_ts_ms per (watch_address, contract) so cached pages cover every active invoice sharing that treasury
        let mut oldest_min_ts: HashMap<(String, Option<String>), i64> = HashMap::new();
        for inv in invoices {
            let skew = if inv.address_mode == AddressMode::TreasuryAmount {
                5
            } else {
                60
            };
            let ts = inv.created_at.saturating_sub(skew) * 1000;
            oldest_min_ts
                .entry((inv.watch_address.clone(), inv.contract.clone()))
                .and_modify(|cur| *cur = (*cur).min(ts))
                .or_insert(ts);
        }

        for inv in invoices {
            let lookback_skew = if inv.address_mode == AddressMode::TreasuryAmount {
                5
            } else {
                60
            };
            let min_ts_ms = inv.created_at.saturating_sub(lookback_skew) * 1000;
            let query_min_ts = *oldest_min_ts
                .get(&(inv.watch_address.clone(), inv.contract.clone()))
                .unwrap_or(&min_ts_ms);
            let limit = if inv.address_mode == AddressMode::TreasuryAmount {
                50
            } else {
                20
            };

            if let Some(contract) = &inv.contract {
                let cache_key = (inv.watch_address.clone(), contract.clone());
                if !trc20_cache.contains_key(&cache_key) {
                    let confirmed_path = format!(
                        "/v1/accounts/{}/transactions/trc20?only_to=true&only_confirmed=true&contract_address={}&min_timestamp={}&limit={}",
                        inv.watch_address, contract, query_min_ts, limit
                    );
                    let unconfirmed_path = format!(
                        "/v1/accounts/{}/transactions/trc20?only_to=true&only_unconfirmed=true&contract_address={}&min_timestamp={}&limit={}",
                        inv.watch_address, contract, query_min_ts, limit
                    );

                    // Propagate errors on confirmed queries so rate-limits/timeouts are never mistaken for vanished/reorged txs
                    let confirmed_raw = self.get_json(&confirmed_path).await?;
                    let confirmed_parsed: Trc20Resp = serde_json::from_value(confirmed_raw)
                        .map_err(|e| {
                            ChainError::Transient(format!("parse tron trc20 confirmed: {e}"))
                        })?;

                    let unconfirmed_list = match self.get_json(&unconfirmed_path).await {
                        Ok(raw) => match serde_json::from_value::<Trc20Resp>(raw) {
                            Ok(parsed) => parsed.data,
                            Err(e) => {
                                warn!(chain = "tron", invoice_id = %inv.id, error = %e, "parse tron unconfirmed trc20 failed");
                                Vec::new()
                            }
                        },
                        Err(e) => {
                            warn!(chain = "tron", invoice_id = %inv.id, error = %e, "tron unconfirmed trc20 poll failed (keeping confirmed view)");
                            Vec::new()
                        }
                    };
                    trc20_cache
                        .insert(cache_key.clone(), (confirmed_parsed.data, unconfirmed_list));
                }

                let (confirmed_data, unconfirmed_data) = &trc20_cache[&cache_key];
                let mut seen = HashMap::<String, ObservedTransfer>::new();
                for tx in confirmed_data {
                    if tx.to != inv.watch_address || tx.block_timestamp < min_ts_ms {
                        continue;
                    }
                    if let Ok(amt) = tx.value.parse::<u128>()
                        && amt > 0
                        && (inv.address_mode != AddressMode::TreasuryAmount
                            || amt == inv.expected_atomic.0)
                    {
                        seen.insert(
                            tx.transaction_id.clone(),
                            ObservedTransfer {
                                tx_hash: tx.transaction_id.clone(),
                                output_index: 0,
                                amount: AtomicAmount(amt),
                                block_height: Some(solid_tip as i64),
                                block_hash: None,
                                confirmations: inv.required_confirmations,
                                is_confirmed: true,
                            },
                        );
                    }
                }

                for tx in unconfirmed_data {
                    if tx.to != inv.watch_address
                        || tx.block_timestamp < min_ts_ms
                        || seen.contains_key(&tx.transaction_id)
                    {
                        continue;
                    }
                    if let Ok(amt) = tx.value.parse::<u128>()
                        && amt > 0
                        && (inv.address_mode != AddressMode::TreasuryAmount
                            || amt == inv.expected_atomic.0)
                    {
                        seen.insert(
                            tx.transaction_id.clone(),
                            ObservedTransfer {
                                tx_hash: tx.transaction_id.clone(),
                                output_index: 0,
                                amount: AtomicAmount(amt),
                                block_height: None,
                                block_hash: None,
                                confirmations: 1,
                                is_confirmed: false,
                            },
                        );
                    }
                }

                if !seen.is_empty() {
                    results.insert(inv.id.clone(), seen.into_values().collect());
                }
            } else {
                // Native TRX deposits (cached per watch_address within this poll)
                if !native_cache.contains_key(&inv.watch_address) {
                    let path = format!(
                        "/v1/accounts/{}/transactions?only_to=true&only_confirmed=true&min_timestamp={}&limit={}",
                        inv.watch_address, query_min_ts, limit
                    );
                    let raw = self.get_json(&path).await?;
                    let parsed: NativeTxResp = serde_json::from_value(raw).map_err(|e| {
                        ChainError::Transient(format!("parse tron native txs: {e}"))
                    })?;
                    native_cache.insert(inv.watch_address.clone(), parsed.data);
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
                    if inv.address_mode == AddressMode::TreasuryAmount
                        && raw_data.timestamp.unwrap_or(0) < min_ts_ms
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
                        let blk = tx.block_number.unwrap_or(solid_tip as i64);
                        let confs = if solid_tip >= blk as u64 {
                            inv.required_confirmations
                        } else {
                            1
                        };
                        list.push(ObservedTransfer {
                            tx_hash: tx.tx_id.clone(),
                            output_index: idx as i64,
                            amount: AtomicAmount(amt),
                            block_height: tx.block_number,
                            block_hash: None,
                            confirmations: confs,
                            is_confirmed: confs >= inv.required_confirmations,
                        });
                    }
                }
                if !list.is_empty() {
                    results.insert(inv.id.clone(), list);
                }
            }
        }

        Ok(results)
    }

    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError> {
        // Propagate transient error instead of falling back to 0 so confirmed native TRX txs are never silently downgraded
        let solid_tip = self.solidified_block_height().await?;
        if let Some(contract) = &invoice.contract {
            let path = format!(
                "/v1/accounts/{}/transactions/trc20?only_to=true&only_confirmed=true&contract_address={}&limit=50",
                invoice.deposit_address, contract
            );
            let raw = self.get_json(&path).await?;
            let parsed: Trc20Resp = serde_json::from_value(raw)
                .map_err(|e| ChainError::Transient(format!("parse tron trc20: {e}")))?;
            for tx in parsed.data {
                if tx.transaction_id == tx_hash && tx.to == invoice.deposit_address {
                    let amt = tx.value.parse::<u128>().unwrap_or(0);
                    if amt > 0 {
                        return Ok(vec![ObservedTransfer {
                            tx_hash: tx.transaction_id,
                            output_index: 0,
                            amount: AtomicAmount(amt),
                            block_height: Some(solid_tip as i64),
                            block_hash: None,
                            confirmations: invoice.required_confirmations,
                            is_confirmed: true,
                        }]);
                    }
                }
            }
        } else {
            let path = format!(
                "/v1/accounts/{}/transactions?only_to=true&only_confirmed=true&limit=50",
                invoice.deposit_address
            );
            let raw = self.get_json(&path).await?;
            let parsed: NativeTxResp = serde_json::from_value(raw)
                .map_err(|e| ChainError::Transient(format!("parse tron native: {e}")))?;
            for tx in parsed.data {
                if tx.tx_id != tx_hash {
                    continue;
                }
                let ok = tx.ret.first().and_then(|r| r.contract_ret.as_deref()) == Some("SUCCESS");
                if !ok {
                    return Err(ChainError::Permanent(
                        "TRON transaction did not succeed".into(),
                    ));
                }
                if let Some(raw_data) = tx.raw_data {
                    for (idx, c) in raw_data.contract.into_iter().enumerate() {
                        if c.kind == "TransferContract"
                            && let Some(val) = c.parameter.and_then(|p| p.value)
                            && val.to_address.as_deref().is_some_and(|to| {
                                tron_address_matches(to, &invoice.deposit_address)
                            })
                            && let Some(amt) = val.amount
                            && amt > 0
                        {
                            return Ok(vec![ObservedTransfer {
                                tx_hash: tx.tx_id,
                                output_index: idx as i64,
                                amount: AtomicAmount(amt),
                                block_height: tx.block_number,
                                block_hash: None,
                                confirmations: invoice.required_confirmations,
                                is_confirmed: true,
                            }]);
                        }
                    }
                }
            }
        }
        Err(ChainError::Permanent(
            "confirmed TRON transaction matching this invoice was not found".into(),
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
}
