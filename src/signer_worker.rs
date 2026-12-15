use crate::config::SignerAppConfig;
use crate::domain::{AtomicAmount, Chain};
use crate::payout_api::PayoutView;
use crate::security::jittered_duration;
use crate::tx_signer::evm::{
    EvmFeeBounds, check_evm_tx_confirmation, evm_address_from_key,
    is_evm_tx_absent_and_mempool_clear, seed_evm_nonce_floor, sign_and_broadcast_evm_with_bounds,
};
use crate::tx_signer::sol::{
    check_sol_tx_confirmation, sol_address_from_key,
};
use crate::tx_signer::tron::{
    check_tron_tx_confirmation, sign_and_broadcast_tron, tron_address_from_key,
};
use crate::tx_signer::{
    SecretKeyBytes, SecretString, SignedTxReceipt, SignerError, TransferIntent, TxConfirmation,
    parse_hex_privkey, parse_sol_privkey,
};
use chrono::Utc;
use reqwest::Client;
use rust_decimal::Decimal;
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
        let evm = match std::env::var("RIVO_SIGNER_EVM_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
        {
            Some(sec) => Some(parse_hex_privkey(sec.as_str())?),
            None => None,
        };
        let tron = match std::env::var("RIVO_SIGNER_TRON_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
        {
            Some(sec) => Some(parse_hex_privkey(sec.as_str())?),
            None => None,
        };
        let sol = match std::env::var("RIVO_SIGNER_SOL_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(SecretString::new)
        {
            Some(sec) => Some(parse_sol_privkey(sec.as_str())?),
            None => None,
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
    #[serde(default)]
    payout_id: Option<String>,
    #[serde(default)]
    tx_hash: Option<String>,
    #[serde(default)]
    aborted: bool,
    #[serde(default)]
    uncertain: bool,
    #[serde(default)]
    reported_uncertain: bool,
    #[serde(default)]
    resolved_uncertain: bool,
    #[serde(default)]
    from_address: Option<String>,
    #[serde(default)]
    nonce: Option<u64>,
    chain: Chain,
    asset: String,
    #[serde(default = "default_legacy_decimals")]
    decimals: u8,
    amount_atomic: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum SeenPayoutState {
    Reserved,
    Broadcasted(String),
    Uncertain(Option<String>),
}

fn default_legacy_decimals() -> u8 {
    6
}

struct LedgerEntry {
    ts: i64,
    payout_id: Option<String>,
    chain: Chain,
    asset: String,
    decimals: u8,
    amount: AtomicAmount,
}

/// Rent exemption cost (in lamports) to create a standard SPL Associated Token Account (~0.00203928 SOL).
const SOL_ATA_RENT_LAMPORTS: u128 = 2_039_280;
/// Minimum remaining lease TTL (in seconds) required before broadcasting a signed transaction so
/// slow pre-broadcast RPC failover can never submit after the gateway lease has expired (>= 20s HTTP timeout).
const LEASE_BROADCAST_SAFETY_MARGIN_SECS: i64 = 20;
/// Maximum gateway HTTP response body size accepted by the isolated signer (1 MiB).
const MAX_GATEWAY_BODY_BYTES: usize = 1024 * 1024;
/// Maximum number of broadcasted payouts processed per confirmation poll cycle.
const MAX_BROADCASTED_POLL_BATCH: usize = 200;

fn default_daily_native_fee_cap(chain: Chain) -> &'static str {
    match chain {
        Chain::Eth | Chain::Base | Chain::Arbitrum => "0.5",
        Chain::Bsc => "1.0",
        Chain::Polygon => "100",
        Chain::Tron => "1000",
        Chain::Sol => "0.2",
        Chain::Xmr => "0.1",
    }
}

fn native_fee_decimals(chain: Chain) -> u8 {
    if chain.is_evm() {
        18
    } else if chain == Chain::Tron {
        6
    } else if chain == Chain::Sol {
        9
    } else {
        12
    }
}

fn estimated_worst_case_native_fee(
    chain: Chain,
    is_token: bool,
    evm_bounds: EvmFeeBounds,
) -> Option<AtomicAmount> {
    if chain.is_evm() {
        // Reserve full `max_gas_limit * max_fee_per_gas_wei` upfront so a malicious recipient contract
        // receive() or RPC gas inflation can NEVER exceed the reserved budget (reconciled down to
        // actual signed `receipt.estimated_fee_atomic` immediately upon broadcast).
        let wei = u128::from(evm_bounds.max_gas_limit).saturating_mul(evm_bounds.max_fee_per_gas_wei);
        Some(AtomicAmount(wei))
    } else if chain == Chain::Tron {
        // TRON TRC-20 fee_limit cap (50 TRX) vs TRX bandwidth/activation (~1.1 TRX)
        let sun = if is_token { 50_000_000u128 } else { 1_100_000u128 };
        Some(AtomicAmount(sun))
    } else {
        None
    }
}

/// Strictly validates gateway-supplied `payout.id` before interpolating into URL paths or storing in the ledger.
fn is_valid_payout_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

async fn read_bounded_json<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
) -> Result<T, String> {
    if let Some(len) = resp.content_length()
        && len > MAX_GATEWAY_BODY_BYTES as u64
    {
        return Err(format!(
            "gateway response too large ({len} bytes > {MAX_GATEWAY_BODY_BYTES})"
        ));
    }
    // Stream chunk-by-chunk so chunked/HTTP2 responses without Content-Length cannot OOM-kill the signer.
    let mut buf = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(MAX_GATEWAY_BODY_BYTES))
            .unwrap_or(4096),
    );
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > MAX_GATEWAY_BODY_BYTES {
            return Err(format!(
                "gateway response body exceeded {MAX_GATEWAY_BODY_BYTES} byte hard cap"
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

#[derive(Debug, Clone)]
struct UncertainEvmRecord {
    ts: i64,
    tx_hash: Option<String>,
    reported_to_gateway: bool,
}

/// Durable local rolling 24h spend ledger & `payout_id` deduplication journal inside the isolated signer process
/// (Defense-in-Depth against compromised/replayed gateway or crash/restart cap resets).
struct LocalSpendLedger {
    entries: Vec<LedgerEntry>,
    /// All payout IDs ever reserved/signed by this signer, distinguishing confirmed Broadcasted from Uncertain/Reserved.
    seen_payouts: HashMap<String, SeenPayoutState>,
    /// Unresolved EVM `BroadcastUncertain` payouts per chain (`payout_id -> UncertainEvmRecord`).
    /// Excludes paused chains from `/v1/signer/lease` (avoiding cross-chain starvation) and lets
    /// `poll_broadcasted_confirmations` probe/unblock them safely once finalized or operator-resolved.
    uncertain_evm_payouts: HashMap<Chain, HashMap<String, UncertainEvmRecord>>,
    path: Option<PathBuf>,
    /// Advisory exclusive file lock preventing two concurrent signer processes from multiplying 24h caps or corrupting JSONL.
    _lock_file: Option<std::fs::File>,
}

impl LocalSpendLedger {
    fn load(path: Option<&str>) -> Result<Self, String> {
        let path_buf = path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mut lock_file = None;
        if let Some(ref p) = path_buf {
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("failed creating spend_log_path parent dir: {e}"))?;
            }
            let lock_path = PathBuf::from(format!("{}.lock", p.display()));
            let mut opts = std::fs::OpenOptions::new();
            opts.create(true).read(true).write(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let lf = opts.open(&lock_path).map_err(|e| {
                format!(
                    "failed opening signer spend lock {}: {e}",
                    lock_path.display()
                )
            })?;
            lf.try_lock().map_err(|e| {
                format!(
                    "another rivo signer instance already holds spend ledger lock {} ({e}); refusing to run concurrent signers on the same hot wallet",
                    lock_path.display()
                )
            })?;
            lock_file = Some(lf);
        }
        let mut entries: Vec<LedgerEntry> = Vec::new();
        let mut seen_payouts: HashMap<String, SeenPayoutState> = HashMap::new();
        let mut uncertain_evm_payouts: HashMap<Chain, HashMap<String, UncertainEvmRecord>> =
            HashMap::new();
        if let Some(ref p) = path_buf
            && p.exists()
        {
            // Fail closed if an existing spend ledger cannot be read (prevents silently resetting 24h cap to 0!)
            let content = std::fs::read_to_string(p).map_err(|e| {
                format!(
                    "failed to read signer spend_log_path {}: {e}",
                    p.display()
                )
            })?;
            let cutoff = Utc::now().timestamp() - 86_400;
            for (line_no, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let item = serde_json::from_str::<SpendLogEntry>(trimmed).map_err(|e| {
                    format!(
                        "corrupted signer spend_log_path {} line {}: {e}",
                        p.display(),
                        line_no + 1
                    )
                })?;
                // Restore persisted EVM nonce floor across signer restarts and `--once` cron invocations
                if item.chain.is_evm()
                    && !item.aborted
                    && !item.uncertain
                    && let (Some(from_addr), Some(nonce)) = (&item.from_address, item.nonce)
                {
                    seed_evm_nonce_floor(item.chain, from_addr, nonce);
                }
                if item.resolved_uncertain {
                    if let Some(ref pid) = item.payout_id
                        && let Some(map) = uncertain_evm_payouts.get_mut(&item.chain)
                    {
                        map.remove(pid);
                    }
                    continue;
                }
                if item.reported_uncertain {
                    if let Some(ref pid) = item.payout_id
                        && let Some(map) = uncertain_evm_payouts.get_mut(&item.chain)
                        && let Some(slot) = map.get_mut(pid)
                    {
                        slot.reported_to_gateway = true;
                    }
                    continue;
                }
                if item.aborted {
                    if let Some(ref pid) = item.payout_id {
                        seen_payouts.remove(pid);
                        entries.retain(|e| e.payout_id.as_deref() != Some(pid.as_str()));
                        if let Some(map) = uncertain_evm_payouts.get_mut(&item.chain) {
                            map.remove(pid);
                        }
                    }
                    continue;
                }
                if let Some(ref pid) = item.payout_id {
                    let entry = seen_payouts
                        .entry(pid.clone())
                        .or_insert(SeenPayoutState::Reserved);
                    if item.uncertain {
                        *entry = SeenPayoutState::Uncertain(item.tx_hash.clone());
                        if item.chain.is_evm() {
                            let prev_reported = uncertain_evm_payouts
                                .get(&item.chain)
                                .and_then(|m| m.get(pid))
                                .is_some_and(|s| s.reported_to_gateway);
                            uncertain_evm_payouts
                                .entry(item.chain)
                                .or_default()
                                .insert(
                                    pid.clone(),
                                    UncertainEvmRecord {
                                        ts: item.ts,
                                        tx_hash: item.tx_hash.clone(),
                                        reported_to_gateway: prev_reported,
                                    },
                                );
                        }
                    } else if let Some(ref tx) = item.tx_hash {
                        *entry = SeenPayoutState::Broadcasted(tx.clone());
                        if let Some(map) = uncertain_evm_payouts.get_mut(&item.chain) {
                            map.remove(pid);
                        }
                    }
                }
                if item.ts >= cutoff {
                    let amt = AtomicAmount::parse_atomic_str(&item.amount_atomic).map_err(|e| {
                        format!(
                            "invalid amount_atomic in spend_log_path {} line {}: {e}",
                            p.display(),
                            line_no + 1
                        )
                    })?;
                    entries.push(LedgerEntry {
                        ts: item.ts,
                        payout_id: item.payout_id,
                        chain: item.chain,
                        asset: item.asset,
                        decimals: item.decimals,
                        amount: amt,
                    });
                }
            }
        }
        Ok(Self {
            entries,
            seen_payouts,
            uncertain_evm_payouts,
            path: path_buf,
            _lock_file: lock_file,
        })
    }

    fn has_uncertain_evm_payout(&self, chain: Chain) -> bool {
        self.uncertain_evm_payouts
            .get(&chain)
            .is_some_and(|m| !m.is_empty())
    }

    fn list_uncertain_evm_payouts(&self) -> Vec<(Chain, String, UncertainEvmRecord)> {
        let mut out = Vec::new();
        for (&chain, map) in &self.uncertain_evm_payouts {
            for (pid, rec) in map {
                out.push((chain, pid.clone(), rec.clone()));
            }
        }
        out
    }

    fn mark_uncertain_reported(&mut self, now_ts: i64, chain: Chain, payout_id: &str) {
        let maybe_tx = if let Some(slot) = self
            .uncertain_evm_payouts
            .get_mut(&chain)
            .and_then(|m| m.get_mut(payout_id))
        {
            slot.reported_to_gateway = true;
            Some(slot.tx_hash.clone())
        } else {
            None
        };
        if let Some(tx_hash) = maybe_tx {
            let _ = self.persist_entry(&SpendLogEntry {
                ts: now_ts,
                payout_id: Some(payout_id.to_string()),
                tx_hash,
                aborted: false,
                uncertain: false,
                reported_uncertain: true,
                resolved_uncertain: false,
                from_address: None,
                nonce: None,
                chain,
                asset: chain.native_symbol().to_string(),
                decimals: native_fee_decimals(chain),
                amount_atomic: "0".into(),
            });
        }
    }

    fn resolve_uncertain_evm_payout(&mut self, now_ts: i64, chain: Chain, payout_id: &str) {
        let removed = self
            .uncertain_evm_payouts
            .get_mut(&chain)
            .and_then(|m| m.remove(payout_id))
            .is_some();
        if removed {
            let _ = self.persist_entry(&SpendLogEntry {
                ts: now_ts,
                payout_id: Some(payout_id.to_string()),
                tx_hash: None,
                aborted: false,
                uncertain: false,
                reported_uncertain: false,
                resolved_uncertain: true,
                from_address: None,
                nonce: None,
                chain,
                asset: chain.native_symbol().to_string(),
                decimals: native_fee_decimals(chain),
                amount_atomic: "0".into(),
            });
        }
    }

    /// Reconciles an upfront conservative worst-case native fee reservation down to the actual signed
    /// or confirmed fee so low-gas L2s & staked-Energy TRON wallets aren't throttled while worst-case
    /// drain caps remain strictly enforced before broadcast. On disk I/O errors, preserves fee accounting.
    fn reconcile_fee_reservation(
        &mut self,
        now_ts: i64,
        fee_entry_id: &str,
        chain: Chain,
        fee_asset: String,
        fee_decimals: u8,
        actual_max_fee: AtomicAmount,
    ) {
        if let Err(e) = self.persist_entry(&SpendLogEntry {
            ts: now_ts,
            payout_id: Some(fee_entry_id.to_string()),
            tx_hash: None,
            aborted: true,
            uncertain: false,
            reported_uncertain: false,
            resolved_uncertain: false,
            from_address: None,
            nonce: None,
            chain,
            asset: fee_asset.clone(),
            decimals: fee_decimals,
            amount_atomic: "0".into(),
        }) {
            warn!(fee_entry_id, error = %e, "failed persisting fee reconciliation abort; keeping conservative fee reservation");
            return;
        }
        self.seen_payouts.remove(fee_entry_id);
        self.entries
            .retain(|e| e.payout_id.as_deref() != Some(fee_entry_id));
        if let Err(e) = self.reserve_before_broadcast(
            now_ts,
            fee_entry_id,
            chain,
            fee_asset.clone(),
            fee_decimals,
            actual_max_fee,
        ) {
            warn!(fee_entry_id, error = %e, "failed persisting reconciled actual fee; retaining actual fee in memory");
            self.seen_payouts
                .insert(fee_entry_id.to_string(), SeenPayoutState::Reserved);
            self.entries.push(LedgerEntry {
                ts: now_ts,
                payout_id: Some(fee_entry_id.to_string()),
                chain,
                asset: fee_asset,
                decimals: fee_decimals,
                amount: actual_max_fee,
            });
        }
    }

    fn previously_seen(&self, payout_id: &str) -> Option<&SeenPayoutState> {
        self.seen_payouts.get(payout_id)
    }

    fn prune_and_sum_both_decimal(
        &mut self,
        chain: Chain,
        asset: &str,
        now_ts: i64,
    ) -> (Decimal, Decimal) {
        let cutoff = now_ts - 86_400;
        self.entries.retain(|e| e.ts >= cutoff);
        let canon_asset = asset.trim();
        let mut chain_total = Decimal::ZERO;
        let mut asset_total = Decimal::ZERO;
        for e in &self.entries {
            if !e.asset.trim().eq_ignore_ascii_case(canon_asset) {
                continue;
            }
            if let Ok(d) = e.amount.to_decimal(e.decimals) {
                asset_total = asset_total.checked_add(d).unwrap_or(Decimal::MAX);
                if e.chain == chain {
                    chain_total = chain_total.checked_add(d).unwrap_or(Decimal::MAX);
                }
            }
        }
        (chain_total, asset_total)
    }

    /// Durably writes and `fsync`s a pre-broadcast reservation (fail-closed on I/O error!).
    /// Calling this BEFORE signing/broadcasting ensures crashes/OOMs cannot lose 24h spend or `payout_id` dedup state.
    fn reserve_before_broadcast(
        &mut self,
        now_ts: i64,
        payout_id: &str,
        chain: Chain,
        asset: String,
        decimals: u8,
        amount: AtomicAmount,
    ) -> Result<(), String> {
        self.persist_entry(&SpendLogEntry {
            ts: now_ts,
            payout_id: Some(payout_id.to_string()),
            tx_hash: None,
            aborted: false,
            uncertain: false,
            reported_uncertain: false,
            resolved_uncertain: false,
            from_address: None,
            nonce: None,
            chain,
            asset: asset.clone(),
            decimals,
            amount_atomic: amount.to_string(),
        })?;
        self.seen_payouts
            .insert(payout_id.to_string(), SeenPayoutState::Reserved);
        self.entries.push(LedgerEntry {
            ts: now_ts,
            payout_id: Some(payout_id.to_string()),
            chain,
            asset,
            decimals,
            amount,
        });
        Ok(())
    }

    /// Releases a pre-broadcast reservation ONLY when `sign_and_broadcast_*` returned a guaranteed
    /// pre-broadcast error (`err.uncertain_tx_hash().is_none()`), so transient pre-broadcast RPC
    /// errors can safely retry without losing crash-safety.
    fn abort_pre_broadcast(
        &mut self,
        now_ts: i64,
        payout_id: &str,
        chain: Chain,
        asset: String,
        decimals: u8,
    ) {
        self.seen_payouts.remove(payout_id);
        self.entries
            .retain(|e| e.payout_id.as_deref() != Some(payout_id));
        let _ = self.persist_entry(&SpendLogEntry {
            ts: now_ts,
            payout_id: Some(payout_id.to_string()),
            tx_hash: None,
            aborted: true,
            uncertain: false,
            reported_uncertain: false,
            resolved_uncertain: false,
            from_address: None,
            nonce: None,
            chain,
            asset,
            decimals,
            amount_atomic: "0".into(),
        });
    }

    /// Records the broadcasted `tx_hash` (and optional EVM `from_address`/`nonce` floor) for an already-reserved `payout_id`.
    #[allow(clippy::too_many_arguments)]
    fn record_tx_hash_with_nonce(
        &mut self,
        now_ts: i64,
        payout_id: &str,
        tx_hash: &str,
        chain: Chain,
        asset: String,
        decimals: u8,
        from_address: Option<String>,
        nonce: Option<u64>,
    ) {
        self.seen_payouts.insert(
            payout_id.to_string(),
            SeenPayoutState::Broadcasted(tx_hash.to_string()),
        );
        let _ = self.persist_entry(&SpendLogEntry {
            ts: now_ts,
            payout_id: Some(payout_id.to_string()),
            tx_hash: Some(tx_hash.to_string()),
            aborted: false,
            uncertain: false,
            reported_uncertain: false,
            resolved_uncertain: false,
            from_address,
            nonce,
            chain,
            asset,
            decimals,
            amount_atomic: "0".into(),
        });
    }

    #[cfg(test)]
    fn record_tx_hash(
        &mut self,
        now_ts: i64,
        payout_id: &str,
        tx_hash: &str,
        chain: Chain,
        asset: String,
        decimals: u8,
    ) {
        self.record_tx_hash_with_nonce(now_ts, payout_id, tx_hash, chain, asset, decimals, None, None);
    }

    /// Records an UNCERTAIN broadcast `tx_hash` so re-leases report `broadcast_uncertain` (NEVER `broadcasted`).
    fn record_uncertain_tx_hash(
        &mut self,
        now_ts: i64,
        payout_id: &str,
        tx_hash: &str,
        chain: Chain,
        asset: String,
        decimals: u8,
    ) {
        self.seen_payouts.insert(
            payout_id.to_string(),
            SeenPayoutState::Uncertain(Some(tx_hash.to_string())),
        );
        if chain.is_evm() {
            self.uncertain_evm_payouts.entry(chain).or_default().insert(
                payout_id.to_string(),
                UncertainEvmRecord {
                    ts: now_ts,
                    tx_hash: Some(tx_hash.to_string()),
                    reported_to_gateway: false,
                },
            );
        }
        let _ = self.persist_entry(&SpendLogEntry {
            ts: now_ts,
            payout_id: Some(payout_id.to_string()),
            tx_hash: Some(tx_hash.to_string()),
            aborted: false,
            uncertain: true,
            reported_uncertain: false,
            resolved_uncertain: false,
            from_address: None,
            nonce: None,
            chain,
            asset,
            decimals,
            amount_atomic: "0".into(),
        });
    }

    fn persist_entry(&self, rec: &SpendLogEntry) -> Result<(), String> {
        let Some(ref p) = self.path else {
            return Ok(());
        };
        if let Some(parent) = p.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed creating spend_log_path parent dir: {e}"))?;
        }
        let mut opts = std::fs::OpenOptions::new();
        opts.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(p)
            .map_err(|e| format!("failed opening spend_log_path {}: {e}", p.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600));
        }
        let line = serde_json::to_string(rec)
            .map_err(|e| format!("failed serializing spend log entry: {e}"))?;
        writeln!(f, "{line}")
            .map_err(|e| format!("failed writing spend_log_path {}: {e}", p.display()))?;
        f.sync_all()
            .map_err(|e| format!("failed fsyncing spend_log_path {}: {e}", p.display()))?;
        Ok(())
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
    // Disable HTTP redirects and ambient proxy env vars so a compromised gateway or MITM'd RPC
    // cannot SSRF internal hosts or exfiltrate X-Signer-Key / TRON-PRO-API-KEY via 3xx redirects.
    let http = Client::builder()
        .timeout(Duration::from_secs(20))
        .pool_max_idle_per_host(4)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(ua)
        .build()?;

    let mut ledger = LocalSpendLedger::load(cfg.spend_log_path.as_deref())?;
    let mut last_confirm_poll = 0i64;
    // Safe finality floors before marking broadcasted payouts confirmed OR reverted (`failed_on_chain`)
    // so shallow PoS reorgs (especially Polygon Bor) can never prematurely unlock a double payout.
    let mut chain_confs: HashMap<Chain, u64> = HashMap::new();
    chain_confs.insert(Chain::Eth, 12);
    chain_confs.insert(Chain::Base, 12);
    chain_confs.insert(Chain::Arbitrum, 12);
    chain_confs.insert(Chain::Bsc, 15);
    chain_confs.insert(Chain::Polygon, 128);

    loop {
        let now = Utc::now().timestamp();

        // 1. Poll & lease next approved payout, excluding EVM chains currently paused on an
        //    unresolved `BroadcastUncertain` tx so they cannot head-of-line starve healthy chains.
        let lease_chains: Vec<Chain> = if dry_run {
            enabled_chains.clone()
        } else {
            enabled_chains
                .iter()
                .copied()
                .filter(|c| !c.is_evm() || !ledger.has_uncertain_evm_payout(*c))
                .collect()
        };
        if !lease_chains.is_empty() {
            match lease_one(&http, &cfg, &lease_chains).await {
                Ok(Some(payout)) => {
                    process_leased_payout(&http, &cfg, &keys, &mut ledger, &payout, dry_run).await;
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(error = %e, "failed to poll gateway /v1/signer/lease");
                }
            }
        }

        // 2. Periodically track confirmation status of broadcasted & uncertain payouts
        if now - last_confirm_poll >= cfg.confirm_poll_secs as i64 || run_once {
            last_confirm_poll = now;
            if let Err(e) =
                poll_broadcasted_confirmations(&http, &cfg, &keys, &chain_confs, &mut ledger).await
            {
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
    let parsed: LeaseResp = read_bounded_json(resp).await?;
    if let Some(ref p) = parsed.payout
        && !is_valid_payout_id(&p.id)
    {
        return Err(format!(
            "gateway returned invalid payout.id {:?} (refusing path traversal)",
            p.id
        ));
    }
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

    // Enforce lease expiration deadline BEFORE signing/broadcasting so slow pre-broadcast RPC calls
    // can never broadcast a payout after its lease expired and was cancelled/rejected/requeued.
    let lease_now = Utc::now().timestamp();
    let broadcast_deadline = if let Some(exp) = payout.lease_expires_at {
        let remaining = exp.saturating_sub(lease_now);
        if remaining <= LEASE_BROADCAST_SAFETY_MARGIN_SECS {
            warn!(
                payout_id = %payout.id,
                remaining_secs = remaining,
                "leased payout too close to lease_expires_at; releasing without broadcast"
            );
            let _ = report_release(
                http,
                cfg,
                &payout.id,
                lease_token,
                Some("lease TTL insufficient before broadcast; releasing cleanly"),
            )
            .await;
            return;
        }
        Some(
            std::time::Instant::now()
                + Duration::from_secs((remaining - LEASE_BROADCAST_SAFETY_MARGIN_SECS) as u64),
        )
    } else {
        Some(std::time::Instant::now() + Duration::from_secs(60))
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

    // Defense-in-Depth Check #2: local payout_id deduplication (prevents replay / double-spend if gateway DB restores or requeues)
    // Runs BEFORE the chain-wide `has_uncertain_evm_payout` pause so a re-leased uncertain payout can
    // still report its stored `prev_tx` to the gateway!
    if let Some(prev_state) = ledger.previously_seen(&payout.id).cloned() {
        match prev_state {
            SeenPayoutState::Broadcasted(prev_tx) => {
                warn!(
                    payout_id = %payout.id,
                    tx_hash = %prev_tx,
                    "CRITICAL: refusing to re-sign already-broadcasted payout_id; re-reporting stored tx_hash to gateway"
                );
                let _ =
                    report_broadcasted(http, cfg, &payout.id, lease_token, &prev_tx, None).await;
            }
            SeenPayoutState::Uncertain(prev_tx) => {
                let msg = format!(
                    "refusing to re-sign payout_id={} with uncertain prior broadcast (manual verification required)",
                    payout.id
                );
                error!(payout_id = %payout.id, tx_hash = ?prev_tx, %msg);
                if report_broadcast_uncertain(
                    http,
                    cfg,
                    &payout.id,
                    lease_token,
                    prev_tx.as_deref(),
                    &msg,
                )
                .await
                .is_ok()
                {
                    ledger.mark_uncertain_reported(Utc::now().timestamp(), payout.chain, &payout.id);
                }
            }
            SeenPayoutState::Reserved => {
                let msg = format!(
                    "refusing to re-sign previously attempted payout_id={} without confirmed on-chain status (manual verification required)",
                    payout.id
                );
                error!(payout_id = %payout.id, %msg);
                let _ = report_broadcast_uncertain(http, cfg, &payout.id, lease_token, None, &msg)
                    .await;
            }
        }
        return;
    }

    // Serialize NEW EVM payouts behind any unresolved BroadcastUncertain tx on the same chain so the
    // next payout cannot reuse the uncertain nonce and silently replace the in-flight tx in mempool.
    if payout.chain.is_evm() && !dry_run && ledger.has_uncertain_evm_payout(payout.chain) {
        warn!(
            payout_id = %payout.id,
            chain = %payout.chain,
            "pausing EVM payout while a prior BroadcastUncertain tx on this chain is unresolved"
        );
        let _ = report_release(
            http,
            cfg,
            &payout.id,
            lease_token,
            Some("paused: awaiting resolution of prior BroadcastUncertain EVM payout on this chain"),
        )
        .await;
        return;
    }

    // Reject whitespace-padded asset symbols so policy/ledger keys can never desync
    if payout.asset != payout.asset.trim() || payout.asset.is_empty() {
        let msg = format!(
            "signer rejected non-canonical payout asset symbol: {:?}",
            payout.asset
        );
        error!(payout_id = %payout.id, %msg, "CRITICAL: refusing spoofed payout from gateway");
        let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
        return;
    }
    let canon_asset = payout.asset.to_ascii_uppercase();

    // Defense-in-Depth Check #3: verify (chain, asset, contract, decimals) strictly against local signer asset registry
    // so a compromised gateway cannot spoof asset="UNKNOWN", inflate decimals, or swap token contracts!
    let (expected_contract, expected_decimals) = match cfg.resolve_local_asset(payout.chain, &canon_asset) {
        Ok(spec) => spec,
        Err(e) => {
            let msg = format!("signer local asset registry rejected payout: {e}");
            error!(payout_id = %payout.id, %msg, "refusing to sign payout");
            let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
            return;
        }
    };
    let contract_matches = match (&expected_contract, &payout.contract) {
        (None, None) => true,
        (Some(exp), Some(got)) => {
            if payout.chain.is_evm() {
                exp.trim().eq_ignore_ascii_case(got.trim())
            } else {
                exp.trim() == got.trim()
            }
        }
        _ => false,
    };
    if !contract_matches || payout.decimals != expected_decimals {
        let msg = format!(
            "signer asset/contract/decimals mismatch for {}:{}: expected contract={expected_contract:?} decimals={expected_decimals}, gateway sent contract={:?} decimals={}",
            payout.chain, payout.asset, payout.contract, payout.decimals
        );
        error!(payout_id = %payout.id, %msg, "CRITICAL: refusing spoofed payout from gateway");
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

    // Defense-in-Depth Check #4: independent local PayoutPolicy verification enforcing BOTH chain-scoped
    // and asset-wide 24h caps with fail-closed explicit caps (unless `allow_uncapped_assets = true`).
    let now = Utc::now().timestamp();
    let (local_chain_spent, local_asset_spent) =
        ledger.prune_and_sum_both_decimal(payout.chain, &canon_asset, now);
    if let Err(violation) = crate::domain::evaluate_payout_policy_dual_decimal(
        &cfg.policy,
        payout.chain,
        &canon_asset,
        expected_decimals,
        payout.kind,
        &payout.to_address,
        amount_atomic,
        local_chain_spent,
        local_asset_spent,
        !cfg.allow_uncapped_assets,
    ) {
        let msg = format!("signer local policy rejected payout: {violation}");
        error!(payout_id = %payout.id, %msg, "refusing to sign payout");
        let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
        return;
    }

    // Defense-in-Depth Check #4b: Solana SPL ATA rent sponsorship budget check.
    // Creating a missing recipient ATA transfers ~0.00203928 SOL from the hot wallet's native SOL
    // balance; verify `dst_ata` is ALREADY an initialized 165-byte SPL Token account (`owner == Tokenkeg`)
    // and ONLY include `CreateAssociatedTokenAccountIdempotent` when `!ata_initialized` (closing both
    // the pre-funded System-Account PDA bypass and the CloseAccount TOCTOU completely).
    let mut sol_ata_rent_reserved = false;
    let mut sol_create_ata = false;
    let rent_entry_id = format!("{}:ata_rent", payout.id);
    if payout.chain == Chain::Sol
        && let Some(ref mint) = expected_contract
    {
        let urls = cfg.rpc.urls_for(Chain::Sol);
        let dst_ata = match crate::crypto::derive_solana_ata(&payout.to_address, mint) {
            Ok(a) => a,
            Err(e) => {
                let msg = format!("failed deriving recipient Solana ATA: {e}");
                let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
                return;
            }
        };
        let ata_initialized = match crate::tx_signer::sol::verify_sol_rpc_urls_network(
            http,
            urls,
            cfg.network,
        )
        .await
        {
            Ok(v_urls) => {
                match crate::tx_signer::sol::sol_spl_ata_initialized(http, &v_urls, &dst_ata).await {
                    Ok(exists) => exists,
                    Err(e) => {
                        let msg = format!("failed checking recipient Solana ATA state: {e}");
                        let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, true).await;
                        return;
                    }
                }
            }
            Err(e) => {
                let msg = format!("failed verifying Solana RPC network before ATA check: {e}");
                let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, true).await;
                return;
            }
        };
        if !ata_initialized {
            sol_create_ata = true;
            let (sol_chain_spent, sol_asset_spent) =
                ledger.prune_and_sum_both_decimal(Chain::Sol, "SOL", now);
            // Evaluate SOL rent sponsorship against single/daily caps WITHOUT applying `min_single_amount.SOL`
            // (so a normal SOL payout floor like 0.01 SOL does not break legitimate SPL payouts to new wallets).
            // Also enforce a hard default 0.2 SOL/24h rent ceiling even if `allow_uncapped_assets = true`.
            let mut rent_policy = cfg.policy.clone();
            rent_policy.min_single_amount.clear();
            if cfg.allow_uncapped_assets
                && !rent_policy.max_daily_amount.iter().any(|(k, v)| {
                    !v.trim().is_empty()
                        && (k.eq_ignore_ascii_case("SOL")
                            || k.eq_ignore_ascii_case("sol:SOL")
                            || k.eq_ignore_ascii_case("solana:SOL"))
                })
            {
                rent_policy
                    .max_daily_amount
                    .insert("sol:SOL".to_string(), "0.2".to_string());
            }
            if let Err(violation) = crate::domain::evaluate_payout_policy_dual_decimal(
                &rent_policy,
                Chain::Sol,
                "SOL",
                9,
                payout.kind,
                &payout.to_address,
                AtomicAmount(SOL_ATA_RENT_LAMPORTS),
                sol_chain_spent,
                sol_asset_spent,
                !cfg.allow_uncapped_assets,
            ) {
                let msg = format!(
                    "signer rejected SPL payout requiring new ATA rent (~0.00203928 SOL) under local SOL policy: {violation}"
                );
                error!(payout_id = %payout.id, %msg, "refusing uncapped SOL ATA rent sponsorship");
                let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
                return;
            }
            if !dry_run {
                if let Err(e) = ledger.reserve_before_broadcast(
                    now,
                    &rent_entry_id,
                    Chain::Sol,
                    "SOL".to_string(),
                    9,
                    AtomicAmount(SOL_ATA_RENT_LAMPORTS),
                ) {
                    error!(payout_id = %payout.id, error = %e, "CRITICAL: failed to persist SOL ATA rent reservation");
                    let _ = report_failed(
                        http,
                        cfg,
                        &payout.id,
                        lease_token,
                        &format!("signer local spend ledger I/O failure: {e}"),
                        true,
                    )
                    .await;
                    return;
                }
                sol_ata_rent_reserved = true;
            }
        }
    }

    let evm_bounds = EvmFeeBounds {
        max_fee_per_gas_wei: u128::from(cfg.evm_max_fee_gwei.max(1)).saturating_mul(1_000_000_000),
        max_priority_fee_per_gas_wei: u128::from(cfg.evm_max_priority_fee_gwei.max(1))
            .saturating_mul(1_000_000_000),
        max_gas_limit: cfg.evm_max_gas_limit.max(21_000),
    };

    // Defense-in-Depth Check #4c: bound daily native gas/energy fee drain on EVM & TRON so a
    // compromised gateway cannot send thousands of 1-atomic-unit token payouts to drain native TRX/ETH.
    // Kept separate from `policy.max_daily_amount[native_sym]` so disabling native transfers never
    // breaks legitimate token payouts, and reconciled down to actual signed `estimated_fee_atomic`
    // upon broadcast so low-gas L2s aren't artificially throttled.
    let fee_entry_id = format!("{}:tx_fee", payout.id);
    let fee_asset_key = format!("{}_FEE", payout.chain.native_symbol());
    let fee_decimals = native_fee_decimals(payout.chain);
    let mut native_fee_reserved = false;
    if let Some(worst_fee) =
        estimated_worst_case_native_fee(payout.chain, expected_contract.is_some(), evm_bounds)
    {
        let native_sym = payout.chain.native_symbol();
        // Allow optional per-chain or global override via `max_daily_amount["{chain}:{NATIVE}_FEE"]`
        // or `max_daily_amount["{NATIVE}_FEE"]` while keeping transfer caps strictly decoupled.
        let chain_fee_key = format!("{}:{fee_asset_key}", payout.chain.as_str());
        let cap_str = cfg
            .policy
            .max_daily_amount
            .iter()
            .find(|(k, v)| !v.trim().is_empty() && k.eq_ignore_ascii_case(&chain_fee_key))
            .or_else(|| {
                cfg.policy
                    .max_daily_amount
                    .iter()
                    .find(|(k, v)| !v.trim().is_empty() && k.eq_ignore_ascii_case(&fee_asset_key))
            })
            .map(|(_, v)| v.trim().to_string())
            .unwrap_or_else(|| default_daily_native_fee_cap(payout.chain).to_string());
        // Fail closed on Decimal parse/overflow errors rather than silently skipping the cap check
        let (cap_dec, this_fee_dec) = match (
            cap_str.parse::<Decimal>(),
            worst_fee.to_decimal(fee_decimals),
        ) {
            (Ok(c), Ok(f)) => (c, f),
            _ => {
                if sol_ata_rent_reserved {
                    ledger.abort_pre_broadcast(now, &rent_entry_id, Chain::Sol, "SOL".to_string(), 9);
                }
                let msg = format!(
                    "signer rejected payout: native fee cap/estimate overflow for {}",
                    payout.chain
                );
                error!(payout_id = %payout.id, %msg);
                let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
                return;
            }
        };
        let (fee_spent_chain, _) =
            ledger.prune_and_sum_both_decimal(payout.chain, &fee_asset_key, now);
        if fee_spent_chain
            .checked_add(this_fee_dec)
            .is_none_or(|tot| tot > cap_dec)
        {
            if sol_ata_rent_reserved {
                ledger.abort_pre_broadcast(now, &rent_entry_id, Chain::Sol, "SOL".to_string(), 9);
            }
            let msg = format!(
                "signer rejected payout: rolling 24h native fee budget exceeded for {} ({} + {} > {} {})",
                payout.chain, fee_spent_chain, this_fee_dec, cap_dec, native_sym
            );
            error!(payout_id = %payout.id, %msg, "refusing potential hot-wallet gas/energy drain");
            let _ = report_failed(http, cfg, &payout.id, lease_token, &msg, false).await;
            return;
        }
        if !dry_run {
            if let Err(e) = ledger.reserve_before_broadcast(
                now,
                &fee_entry_id,
                payout.chain,
                fee_asset_key.clone(),
                fee_decimals,
                worst_fee,
            ) {
                if sol_ata_rent_reserved {
                    ledger.abort_pre_broadcast(now, &rent_entry_id, Chain::Sol, "SOL".to_string(), 9);
                }
                error!(payout_id = %payout.id, error = %e, "CRITICAL: failed to persist native fee budget reservation");
                let _ = report_failed(
                    http,
                    cfg,
                    &payout.id,
                    lease_token,
                    &format!("signer local spend ledger I/O failure: {e}"),
                    true,
                )
                .await;
                return;
            }
            native_fee_reserved = true;
        }
    }

    let intent = TransferIntent {
        chain: payout.chain,
        network: payout.network,
        asset: canon_asset.clone(),
        contract: expected_contract,
        decimals: expected_decimals,
        to_address: payout.to_address.clone(),
        amount_atomic,
        broadcast_deadline,
    };

    // Durably reserve spend & payout_id on disk BEFORE signing/broadcasting (skipped in dry_run)
    if !dry_run
        && let Err(e) = ledger.reserve_before_broadcast(
            now,
            &payout.id,
            payout.chain,
            canon_asset.clone(),
            expected_decimals,
            amount_atomic,
        )
    {
        if sol_ata_rent_reserved {
            ledger.abort_pre_broadcast(now, &rent_entry_id, Chain::Sol, "SOL".to_string(), 9);
        }
        if native_fee_reserved {
            ledger.abort_pre_broadcast(now, &fee_entry_id, payout.chain, fee_asset_key.clone(), fee_decimals);
        }
        error!(payout_id = %payout.id, error = %e, "CRITICAL: failed to persist pre-broadcast spend journal; refusing to sign");
        let _ = report_failed(
            http,
            cfg,
            &payout.id,
            lease_token,
            &format!("signer local spend ledger I/O failure: {e}"),
            true,
        )
        .await;
        return;
    }

    let verified_amount_str = amount_atomic.format_decimal(expected_decimals);
    info!(
        payout_id = %payout.id,
        kind = %payout.kind,
        chain = %payout.chain,
        asset = %canon_asset,
        amount = %verified_amount_str,
        to = %payout.to_address,
        dry_run,
        "signing leased payout"
    );

    let sign_res: Result<SignedTxReceipt, SignerError> = if payout.chain.is_evm() {
        match &keys.evm {
            Some(k) => {
                sign_and_broadcast_evm_with_bounds(
                    http,
                    cfg.rpc.urls_for(payout.chain),
                    &intent,
                    k,
                    dry_run,
                    evm_bounds,
                )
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
            Some(k) => {
                crate::tx_signer::sol::sign_and_broadcast_sol_with_ata_creation(
                    http,
                    &cfg.rpc.sol,
                    &intent,
                    k,
                    k,
                    dry_run,
                    sol_create_ata,
                )
                .await
            }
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
            if native_fee_reserved
                && let Some(actual_max_fee) = receipt.estimated_fee_atomic
            {
                ledger.reconcile_fee_reservation(
                    now,
                    &fee_entry_id,
                    payout.chain,
                    fee_asset_key.clone(),
                    fee_decimals,
                    actual_max_fee,
                );
            }
            ledger.record_tx_hash_with_nonce(
                now,
                &payout.id,
                &receipt.tx_hash,
                payout.chain,
                canon_asset.clone(),
                expected_decimals,
                Some(receipt.from_address.clone()),
                receipt.used_nonce,
            );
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
                ledger.record_uncertain_tx_hash(
                    now,
                    &payout.id,
                    uncertain_hash,
                    payout.chain,
                    canon_asset.clone(),
                    expected_decimals,
                );
                let err_str = err.to_string();
                error!(
                    payout_id = %payout.id,
                    tx_hash = %uncertain_hash,
                    error = %err_str,
                    "CRITICAL: broadcast outcome uncertain; marking broadcast_uncertain (NOT failed) to prevent double-spend"
                );
                let mut reported = false;
                for attempt in 0..5u32 {
                    match report_broadcast_uncertain(
                        http,
                        cfg,
                        &payout.id,
                        lease_token,
                        Some(uncertain_hash),
                        &err_str,
                    )
                    .await
                    {
                        Ok(()) => {
                            reported = true;
                            ledger.mark_uncertain_reported(now, payout.chain, &payout.id);
                            break;
                        }
                        Err(e) => {
                            let delay = 1u64 << attempt;
                            warn!(
                                payout_id = %payout.id,
                                tx_hash = %uncertain_hash,
                                attempt = attempt + 1,
                                delay_secs = delay,
                                error = %e,
                                "failed reporting broadcast_uncertain to gateway; retrying"
                            );
                            tokio::time::sleep(Duration::from_secs(delay)).await;
                        }
                    }
                }
                if !reported {
                    error!(
                        payout_id = %payout.id,
                        tx_hash = %uncertain_hash,
                        "CRITICAL: failed reporting broadcast_uncertain after 5 retries; local spend ledger keeps payout_id locked"
                    );
                }
            } else {
                // Every post-broadcast ambiguous failure returns `SignerError::BroadcastUncertain`
                // (handled above). Reaching this branch guarantees the failure occurred strictly
                // before broadcast (e.g. gasPrice/blockhash RPC 502 or balance validation), so
                // abort the pre-broadcast ledger reservation to allow safe retries without wedging.
                if !dry_run {
                    ledger.abort_pre_broadcast(
                        now,
                        &payout.id,
                        payout.chain,
                        canon_asset.clone(),
                        expected_decimals,
                    );
                    if sol_ata_rent_reserved {
                        ledger.abort_pre_broadcast(
                            now,
                            &rent_entry_id,
                            Chain::Sol,
                            "SOL".to_string(),
                            9,
                        );
                    }
                    if native_fee_reserved {
                        ledger.abort_pre_broadcast(
                            now,
                            &fee_entry_id,
                            payout.chain,
                            fee_asset_key.clone(),
                            fee_decimals,
                        );
                    }
                }
                warn!(
                    payout_id = %payout.id,
                    retryable = err.is_transient(),
                    error = %err,
                    "payout signing/broadcast failed"
                );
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
}

async fn poll_broadcasted_confirmations(
    http: &Client,
    cfg: &SignerAppConfig,
    keys: &SignerKeyRing,
    chain_confs: &HashMap<Chain, u64>,
    ledger: &mut LocalSpendLedger,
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
    let list: Vec<PayoutView> = read_bounded_json(resp).await?;
    let snapshot_complete = list.len() < 100;
    let gateway_active_ids: std::collections::HashSet<String> =
        list.iter().map(|p| p.id.clone()).collect();

    for p in list.into_iter().take(MAX_BROADCASTED_POLL_BATCH) {
        if !is_valid_payout_id(&p.id) {
            warn!(payout_id = %p.id, "ignoring broadcasted payout with invalid id");
            continue;
        }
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
            let Some(expected_id) = p.chain.evm_chain_id(cfg.network) else {
                continue;
            };
            match crate::tx_signer::evm::verify_evm_rpc_urls_chain_id(
                http,
                urls,
                expected_id,
                p.chain,
                cfg.network,
            )
            .await
            {
                Ok(v_urls) => {
                    let req_confs = chain_confs.get(&p.chain).copied().unwrap_or(3);
                    check_evm_tx_confirmation(http, &v_urls, tx_hash, req_confs).await
                }
                Err(e) => Err(e),
            }
        } else if p.chain == Chain::Tron {
            match crate::tx_signer::tron::verify_tron_api_urls_network(
                http,
                urls,
                &cfg.rpc.tron_api_key,
                cfg.network,
            )
            .await
            {
                Ok(v_urls) => {
                    check_tron_tx_confirmation(http, &v_urls, &cfg.rpc.tron_api_key, tx_hash).await
                }
                Err(e) => Err(e),
            }
        } else if p.chain == Chain::Sol {
            match crate::tx_signer::sol::verify_sol_rpc_urls_network(http, urls, cfg.network).await
            {
                Ok(v_urls) => check_sol_tx_confirmation(http, &v_urls, tx_hash).await,
                Err(e) => Err(e),
            }
        } else {
            continue;
        };

        match check {
            Ok(c) if c.confirmed => {
                info!(payout_id = %p.id, tx_hash, "broadcasted payout confirmed on-chain");
                let confirm_now = Utc::now().timestamp();
                if p.chain.is_evm() {
                    ledger.resolve_uncertain_evm_payout(confirm_now, p.chain, &p.id);
                } else if p.chain == Chain::Tron
                    && let Some(actual_fee) = c.fee_atomic
                {
                    // Reconcile TRON's 50 TRX worst-case fee reservation down to actual on-chain
                    // TRX burned (e.g., 0 TRX on staked-Energy wallets) so TRC-20 volume isn't capped at 20/day.
                    ledger.reconcile_fee_reservation(
                        confirm_now,
                        &format!("{}:tx_fee", p.id),
                        Chain::Tron,
                        "TRX_FEE".to_string(),
                        6,
                        actual_fee,
                    );
                }
                let _ =
                    report_confirmed(http, cfg, &p.id, lease_token, Some(tx_hash), c.fee_atomic)
                        .await;
            }
            Ok(c) if c.failed_on_chain => {
                let err_msg = c
                    .error
                    .unwrap_or_else(|| "transaction reverted/failed on-chain".into());
                warn!(payout_id = %p.id, tx_hash, %err_msg, "broadcasted payout failed on-chain");
                if p.chain.is_evm() {
                    ledger.resolve_uncertain_evm_payout(Utc::now().timestamp(), p.chain, &p.id);
                }
                let _ = report_failed(http, cfg, &p.id, lease_token, &err_msg, false).await;
            }
            Ok(_) => {}
            Err(e) => {
                warn!(payout_id = %p.id, tx_hash, error = %e, "failed checking payout tx confirmation");
            }
        }
    }

    // Also reconcile locally tracked `uncertain_evm_payouts` directly against the chain so an EVM
    // chain can NEVER permanently deadlock if `report_broadcast_uncertain` failed or if a pre-transmission
    // error prevented the tx from ever entering mempool and the operator already resolved it on the gateway.
    if let Some(ref evm_key) = keys.evm
        && let Ok(evm_from_addr) = evm_address_from_key(evm_key)
    {
        let now_ts = Utc::now().timestamp();
        for (chain, pid, rec) in ledger.list_uncertain_evm_payouts() {
            let Some(tx_hash) = rec.tx_hash else {
                continue;
            };
            let ts = rec.ts;
            let reported_to_gateway = rec.reported_to_gateway;
            let urls = cfg.rpc.urls_for(chain);
            let Some(expected_id) = chain.evm_chain_id(cfg.network) else {
                continue;
            };
            if urls.is_empty() {
                continue;
            }
            let Ok(v_urls) = crate::tx_signer::evm::verify_evm_rpc_urls_chain_id(
                http,
                urls,
                expected_id,
                chain,
                cfg.network,
            )
            .await
            else {
                continue;
            };
            let req_confs = chain_confs.get(&chain).copied().unwrap_or(12);
            if let Ok(c) = check_evm_tx_confirmation(http, &v_urls, &tx_hash, req_confs).await
                && (c.confirmed || c.failed_on_chain)
            {
                info!(
                    payout_id = %pid,
                    chain = %chain,
                    tx_hash = %tx_hash,
                    confirmed = c.confirmed,
                    "locally resolved finalized BroadcastUncertain EVM payout; unpausing chain"
                );
                ledger.resolve_uncertain_evm_payout(now_ts, chain, &pid);
                continue;
            }
            // Only unpause an unmined uncertain payout when ALL hold:
            // (1) `report_broadcast_uncertain` succeeded (so it's not merely stuck `leased` on gateway),
            // (2) gateway snapshot is non-truncated (`list.len() < 100`) and no longer lists `pid`,
            // (3) >= 5 minutes have elapsed, AND
            // (4) EVERY verified RPC endpoint agrees `tx_hash` is absent AND `pending == latest`.
            if reported_to_gateway
                && snapshot_complete
                && !gateway_active_ids.contains(&pid)
                && now_ts.saturating_sub(ts) >= 300
                && is_evm_tx_absent_and_mempool_clear(http, &v_urls, &tx_hash, &evm_from_addr)
                    .await
                    .unwrap_or(false)
            {
                info!(
                    payout_id = %pid,
                    chain = %chain,
                    tx_hash = %tx_hash,
                    "unpausing EVM chain: operator resolved unmined BroadcastUncertain payout and all RPCs confirm mempool is clear"
                );
                ledger.resolve_uncertain_evm_payout(now_ts, chain, &pid);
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

async fn report_broadcast_uncertain(
    http: &Client,
    cfg: &SignerAppConfig,
    id: &str,
    lease_token: &str,
    tx_hash: Option<&str>,
    error_message: &str,
) -> Result<(), String> {
    let url = format!(
        "{}/v1/signer/payouts/{id}/uncertain",
        cfg.gateway_url.trim_end_matches('/')
    );
    let resp = http
        .post(&url)
        .header("X-Signer-Key", &cfg.signer_key)
        .json(&json!({
            "lease_token": lease_token,
            "tx_hash": tx_hash,
            "error_message": error_message,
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SignerAssetConfig;
    use crate::domain::PayoutPolicy;
    use rust_decimal::Decimal;
    use std::str::FromStr;

    #[test]
    fn signer_local_asset_registry_rejects_unregistered_and_verifies_canonical_specs() {
        let raw = include_str!("../config.signer.example.toml");
        let mut cfg: SignerAppConfig = toml::from_str(raw).unwrap();
        cfg.assets.push(SignerAssetConfig {
            chain: Chain::Eth,
            symbol: "USDT".into(),
            contract: Some("0xdAC17F958D2ee523a2206206994597C13D831ec7".into()),
            decimals: 6,
        });

        // Native coin matches automatically with contract=None and canonical decimals
        let (c, d) = cfg.resolve_local_asset(Chain::Eth, "ETH").unwrap();
        assert!(c.is_none());
        assert_eq!(d, 18);
        // Valid registered token returns local authoritative contract & decimals
        let (c, d) = cfg.resolve_local_asset(Chain::Eth, "USDT").unwrap();
        assert_eq!(
            c.as_deref(),
            Some("0xdAC17F958D2ee523a2206206994597C13D831ec7")
        );
        assert_eq!(d, 6);
        // Unregistered symbol (e.g. compromised gateway labeling USDT as "FAKE") is rejected
        assert!(cfg.resolve_local_asset(Chain::Eth, "FAKE").is_err());
        // Unregistered chain for USDT is also rejected
        assert!(cfg.resolve_local_asset(Chain::Bsc, "USDT").is_err());
    }

    #[test]
    fn local_spend_ledger_persists_dedup_cross_chain_cap_abort_and_fails_closed_on_corruption() {
        let tmp =
            std::env::temp_dir().join(format!("rivo_ledger_test_{}.jsonl", uuid::Uuid::new_v4()));
        let path_str = tmp.to_string_lossy().to_string();
        let now = Utc::now().timestamp();

        let mut policy = PayoutPolicy::default();
        policy.max_daily_amount.insert("USDT".into(), "100".into());

        // 1. Reserve 60 USDT on ETH (6 dec) + 30 USDT on BSC (18 dec) -> total 90 USDT cross-chain
        let mut ledger = LocalSpendLedger::load(Some(&path_str)).unwrap();
        ledger
            .reserve_before_broadcast(
                now,
                "pay_1",
                Chain::Eth,
                "USDT".into(),
                6,
                AtomicAmount(60_000_000),
            )
            .unwrap();
        ledger.record_tx_hash(now, "pay_1", "0xaaa", Chain::Eth, "USDT".into(), 6);
        ledger
            .reserve_before_broadcast(
                now,
                "pay_2",
                Chain::Bsc,
                "USDT".into(),
                18,
                AtomicAmount(30_000_000_000_000_000_000),
            )
            .unwrap();
        // Transient pre-broadcast abort rolls back pay_3 cleanly
        ledger
            .reserve_before_broadcast(
                now,
                "pay_3",
                Chain::Eth,
                "USDT".into(),
                6,
                AtomicAmount(50_000_000),
            )
            .unwrap();
        ledger.abort_pre_broadcast(now, "pay_3", Chain::Eth, "USDT".into(), 6);

        // Uncertain broadcast MUST reload as Uncertain (never Broadcasted!)
        ledger
            .reserve_before_broadcast(
                now,
                "pay_4",
                Chain::Eth,
                "USDT".into(),
                6,
                AtomicAmount(10_000_000),
            )
            .unwrap();
        ledger.record_uncertain_tx_hash(now, "pay_4", "0xuncertain", Chain::Eth, "USDT".into(), 6);

        // Concurrent second signer opening the same spend_log_path MUST fail closed via advisory lock
        assert!(
            LocalSpendLedger::load(Some(&path_str)).is_err(),
            "concurrent signer on the same spend_log_path must be blocked by exclusive lock"
        );
        drop(ledger);

        // Reload from disk to simulate signer process restart
        let mut reloaded = LocalSpendLedger::load(Some(&path_str)).unwrap();
        assert_eq!(
            reloaded.previously_seen("pay_1"),
            Some(&SeenPayoutState::Broadcasted("0xaaa".into()))
        );
        assert_eq!(
            reloaded.previously_seen("pay_2"),
            Some(&SeenPayoutState::Reserved)
        );
        assert_eq!(reloaded.previously_seen("pay_3"), None);
        assert_eq!(
            reloaded.previously_seen("pay_4"),
            Some(&SeenPayoutState::Uncertain(Some("0xuncertain".into())))
        );
        let (chain_spent, asset_spent) =
            reloaded.prune_and_sum_both_decimal(Chain::Tron, "USDT", now);
        assert_eq!(chain_spent, Decimal::ZERO);
        assert_eq!(asset_spent, Decimal::from_str("100").unwrap());
        let (eth_spent, _) = reloaded.prune_and_sum_both_decimal(Chain::Eth, "USDT", now);
        assert_eq!(eth_spent, Decimal::from_str("70").unwrap());
        drop(reloaded);

        // Corrupted JSONL line must fail closed instead of resetting 24h spend to 0
        std::fs::write(&tmp, "{not-valid-json}\n").unwrap();
        assert!(LocalSpendLedger::load(Some(&path_str)).is_err());

        // Payout ID path-traversal guard
        assert!(is_valid_payout_id("pay_abc-123"));
        assert!(!is_valid_payout_id("../admin/approve"));
        assert!(!is_valid_payout_id("pay/123"));
        assert!(!is_valid_payout_id(""));

        let _ = std::fs::remove_file(&tmp);
        let _ = std::fs::remove_file(format!("{path_str}.lock"));
    }
}
