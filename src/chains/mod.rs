pub mod eth;
pub mod sol;
pub mod tron;
pub mod xmr;

use crate::config::AppConfig;
use crate::domain::{
    AddressMode, AssetSpec, AtomicAmount, Chain, ChainError, DepositTarget, Invoice,
    ObservedTransfer, SolMode,
};
use crate::storage::Storage;
use async_trait::async_trait;
use reqwest::Client;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Debug, Clone, Serialize)]
pub struct ChainHealth {
    pub chain: Chain,
    pub network: String,
    pub enabled: bool,
    pub healthy: bool,
    pub tip_height: Option<u64>,
    pub error: Option<String>,
}

pub struct TargetAllocationRequest<'a> {
    pub invoice_id: &'a str,
    pub asset: &'a AssetSpec,
    pub expected: AtomicAmount,
    pub address_mode: AddressMode,
    pub sol_mode: Option<SolMode>,
    pub watch_until: i64,
}

#[derive(Debug, Default)]
pub struct CheckInvoicesReport {
    pub observations: HashMap<String, Vec<ObservedTransfer>>,
    pub incomplete_ids: HashSet<String>,
    /// Lower block-height bound scanned for each invoice (when block-range scanning is used).
    /// Confirmed payments strictly below this height are never falsely marked as `reorged`.
    pub scan_floor_heights: HashMap<String, u64>,
}

#[async_trait]
pub trait ChainAdapter: Send + Sync {
    async fn allocate_target(
        &self,
        req: TargetAllocationRequest<'_>,
        storage: &Storage,
    ) -> Result<DepositTarget, ChainError>;

    /// Batch-check invoices within their watch window on this chain, returning invoice_id -> observed transfers
    async fn check_invoices(
        &self,
        invoices: &[Invoice],
    ) -> Result<HashMap<String, Vec<ObservedTransfer>>, ChainError>;

    /// Extended batch check that also returns any invoice IDs whose per-invoice scan failed
    /// (so the watcher passes `authoritative_scan = false` for those invoices instead of falsely
    /// marking existing payments as reorged).
    async fn check_invoices_checked(
        &self,
        invoices: &[Invoice],
    ) -> Result<(HashMap<String, Vec<ObservedTransfer>>, HashSet<String>), ChainError> {
        let obs = self.check_invoices(invoices).await?;
        Ok((obs, HashSet::new()))
    }

    /// Detailed batch check that also surfaces per-invoice `scan_floor_heights` for reorg safety.
    async fn check_invoices_detailed(
        &self,
        invoices: &[Invoice],
    ) -> Result<CheckInvoicesReport, ChainError> {
        let (observations, incomplete_ids) = self.check_invoices_checked(invoices).await?;
        Ok(CheckInvoicesReport {
            observations,
            incomplete_ids,
            scan_floor_heights: HashMap::new(),
        })
    }

    /// Manual exception reconciliation: verify on-chain by tx_hash that the tx credits the target invoice address
    async fn verify_tx_for_invoice(
        &self,
        invoice: &Invoice,
        tx_hash: &str,
    ) -> Result<Vec<ObservedTransfer>, ChainError>;

    async fn health_check(&self) -> ChainHealth;
}

#[derive(Clone)]
pub struct ChainRegistry {
    adapters: HashMap<Chain, Arc<dyn ChainAdapter>>,
}

impl ChainRegistry {
    pub fn build(cfg: &AppConfig, http: Client) -> Result<Self, ChainError> {
        let net = cfg.server.network;
        let mut adapters: HashMap<Chain, Arc<dyn ChainAdapter>> = HashMap::new();

        for (chain, evm_cfg) in cfg.chains.evm_configs() {
            if evm_cfg.enabled {
                adapters.insert(
                    chain,
                    Arc::new(eth::EvmAdapter::new(
                        chain,
                        net,
                        evm_cfg.clone(),
                        http.clone(),
                    )),
                );
            }
        }
        if cfg.chains.tron.enabled {
            adapters.insert(
                Chain::Tron,
                Arc::new(tron::TronAdapter::new(
                    net,
                    cfg.chains.tron.clone(),
                    http.clone(),
                )),
            );
        }
        if cfg.chains.sol.enabled {
            adapters.insert(
                Chain::Sol,
                Arc::new(sol::SolAdapter::new(
                    net,
                    cfg.chains.sol.clone(),
                    http.clone(),
                )),
            );
        }
        if cfg.chains.xmr.enabled {
            adapters.insert(
                Chain::Xmr,
                Arc::new(xmr::XmrAdapter::new(net, cfg.chains.xmr.clone(), http)?),
            );
        }

        Ok(Self { adapters })
    }

    pub fn get(&self, chain: Chain) -> Option<Arc<dyn ChainAdapter>> {
        self.adapters.get(&chain).cloned()
    }

    pub fn all(&self) -> Vec<Arc<dyn ChainAdapter>> {
        self.adapters.values().cloned().collect()
    }
}
