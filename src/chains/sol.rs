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
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::warn;

const MAX_SOL_TX_CACHE: usize = 512;

type FinalizedTxCache = HashMap<(String, String), Option<ObservedTransfer>>;

pub struct SolAdapter {
    network: Network,
    cfg: SolChainConfig,
    http: Client,
    /// Cache parsed finalized signature results so underpaid invoices don't waste RPC quota repeating getTransaction every poll
    finalized_cache: Arc<RwLock<FinalizedTxCache>>,
}

impl SolAdapter {
    pub fn new(network: Network, cfg: SolChainConfig, http: Client) -> Self {
        Self {
            network,
            cfg,
            http,
            finalized_cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    async fn rpc_call(&self, method: &str, params: Value) -> Result<Value, ChainError> {
        let mut last_err = String::new();
        for (i, url) in self.cfg.rpc_urls.iter().enumerate() {
            let body = json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": method,
                "params": params,
            });
            match self.http.post(url).json(&body).send().await {
                Ok(resp) => match resp.error_for_status() {
                    Ok(ok) => match ok.json::<SolRpcResp>().await {
                        Ok(parsed) => {
                            if let Some(err) = parsed.error {
                                last_err = format!("sol rpc {}: {}", err.code, err.message);
                            } else if let Some(result) = parsed.result {
                                return Ok(result);
                            } else {
                                last_err = "empty sol rpc result".into();
                            }
                        }
                        Err(e) => last_err = e.to_string(),
                    },
                    Err(e) => last_err = e.to_string(),
                },
                Err(e) => last_err = e.to_string(),
            }
            if i + 1 < self.cfg.rpc_urls.len() {
                warn!(chain = "sol", method, url, error = %last_err, "sol rpc failed, failing over");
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
}

#[derive(Deserialize)]
struct SolRpcResp {
    result: Option<Value>,
    error: Option<SolRpcErr>,
}

#[derive(Deserialize)]
struct SolRpcErr {
    code: i64,
    message: String,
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
        // make 1 `getSignaturesForAddress` call and 1 `getTransaction` call per signature instead of N×.
        let mut sigs_cache: HashMap<String, Vec<SigInfo>> = HashMap::new();
        let mut tx_cache: HashMap<String, Value> = HashMap::new();

        for inv in invoices {
            let limit = if inv.address_mode == AddressMode::TreasuryAmount {
                50
            } else {
                20
            };
            if !sigs_cache.contains_key(&inv.watch_address) {
                let sigs_val = self
                    .rpc_call(
                        "getSignaturesForAddress",
                        json!([inv.watch_address, { "limit": limit, "commitment": "confirmed" }]),
                    )
                    .await?;
                let sigs: Vec<SigInfo> = serde_json::from_value(sigs_val)
                    .map_err(|e| ChainError::Transient(format!("parse sol sigs: {e}")))?;
                sigs_cache.insert(inv.watch_address.clone(), sigs);
            }

            let mut transfers = Vec::new();
            for sig in &sigs_cache[&inv.watch_address] {
                if sig.err.is_some() {
                    continue;
                }
                // Filter historical txs predating invoice creation (tighter bound for reused treasury_amount addresses)
                if inv.address_mode == AddressMode::TreasuryAmount {
                    let Some(bt) = sig.block_time else {
                        continue;
                    };
                    if bt < inv.created_at - 5 {
                        continue;
                    }
                } else if let Some(bt) = sig.block_time
                    && bt < inv.created_at - 30
                {
                    continue;
                }

                let is_finalized = sig.confirmation_status.as_deref() == Some("finalized");
                let cache_key = (inv.id.clone(), sig.signature.clone());
                if is_finalized
                    && let Some(cached) = self.finalized_cache.read().await.get(&cache_key).cloned()
                {
                    if let Some(obs) = cached {
                        transfers.push(obs);
                    }
                    continue;
                }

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

                let credited =
                    extract_sol_credit(&tx_val, &inv.deposit_address, inv.contract.as_deref());
                let matches_amount = inv.address_mode != AddressMode::TreasuryAmount
                    || credited == inv.expected_atomic.0;
                let obs = if credited > 0 && matches_amount {
                    Some(ObservedTransfer {
                        tx_hash: sig.signature.clone(),
                        output_index: 0,
                        amount: AtomicAmount(credited),
                        block_height: Some(sig.slot as i64),
                        block_hash: None,
                        confirmations: if is_finalized { 1 } else { 0 },
                        is_confirmed: is_finalized,
                    })
                } else {
                    None
                };

                if is_finalized {
                    let mut cache = self.finalized_cache.write().await;
                    if cache.len() >= MAX_SOL_TX_CACHE {
                        cache.clear();
                    }
                    cache.insert(cache_key, obs.clone());
                }

                if let Some(t) = obs {
                    transfers.push(t);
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
        let tx_val = self
            .rpc_call(
                "getTransaction",
                json!([
                    tx_hash,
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
        let credited = extract_sol_credit(
            &tx_val,
            &invoice.deposit_address,
            invoice.contract.as_deref(),
        );
        if credited == 0 {
            return Err(ChainError::Permanent(
                "Solana transaction does not credit this invoice's recipient/mint".into(),
            ));
        }
        let slot = tx_val.get("slot").and_then(Value::as_u64).unwrap_or(0) as i64;
        Ok(vec![ObservedTransfer {
            tx_hash: tx_hash.to_string(),
            output_index: 0,
            amount: AtomicAmount(credited),
            block_height: Some(slot),
            block_hash: None,
            confirmations: 1,
            is_confirmed: true,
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
fn extract_sol_credit(tx: &Value, recipient_owner: &str, mint: Option<&str>) -> u128 {
    let Some(meta) = tx.get("meta") else {
        return 0;
    };
    if !meta.get("err").is_none_or(Value::is_null) {
        return 0;
    }

    match mint {
        None => {
            let Some(keys) = tx
                .pointer("/transaction/message/accountKeys")
                .and_then(Value::as_array)
            else {
                return 0;
            };
            let idx = keys.iter().position(|k| {
                k.as_str() == Some(recipient_owner)
                    || k.get("pubkey").and_then(Value::as_str) == Some(recipient_owner)
            });
            let Some(i) = idx else {
                return 0;
            };
            let pre = meta
                .pointer(&format!("/preBalances/{i}"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let post = meta
                .pointer(&format!("/postBalances/{i}"))
                .and_then(Value::as_u64)
                .unwrap_or(0);
            u128::from(post.saturating_sub(pre))
        }
        Some(mint_addr) => {
            let pre_list = meta
                .get("preTokenBalances")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            let post_list = meta
                .get("postTokenBalances")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();

            let sum_for = |entries: &[Value]| -> u128 {
                entries
                    .iter()
                    .filter(|e| {
                        e.get("mint").and_then(Value::as_str) == Some(mint_addr)
                            && e.get("owner").and_then(Value::as_str) == Some(recipient_owner)
                    })
                    .filter_map(|e| {
                        e.pointer("/uiTokenAmount/amount")
                            .and_then(Value::as_str)
                            .and_then(|s| s.parse::<u128>().ok())
                    })
                    .sum()
            };
            sum_for(&post_list).saturating_sub(sum_for(&pre_list))
        }
    }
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

        let spl_tx = json!({
            "meta": {
                "err": null,
                "preTokenBalances": [
                    { "owner": "Treasury111", "mint": "UsdcMint", "uiTokenAmount": { "amount": "5000000" } }
                ],
                "postTokenBalances": [
                    { "owner": "Treasury111", "mint": "UsdcMint", "uiTokenAmount": { "amount": "15500000" } }
                ]
            }
        });
        assert_eq!(
            extract_sol_credit(&spl_tx, "Treasury111", Some("UsdcMint")),
            10_500_000
        );
    }
}
