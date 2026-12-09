use crate::domain::{AtomicAmount, Chain, DomainError, Network};
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayoutKind {
    Refund,
    Withdrawal,
    Sweep,
}

impl PayoutKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Refund => "refund",
            Self::Withdrawal => "withdrawal",
            Self::Sweep => "sweep",
        }
    }
}

impl fmt::Display for PayoutKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PayoutKind {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "refund" => Ok(Self::Refund),
            "withdrawal" => Ok(Self::Withdrawal),
            "sweep" => Ok(Self::Sweep),
            _ => Err(DomainError::InvalidInput(format!(
                "unknown payout kind: {s}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayoutStatus {
    PendingApproval,
    Approved,
    Leased,
    Broadcasted,
    Confirmed,
    Failed,
    Rejected,
    Cancelled,
}

impl PayoutStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Leased => "leased",
            Self::Broadcasted => "broadcasted",
            Self::Confirmed => "confirmed",
            Self::Failed => "failed",
            Self::Rejected => "rejected",
            Self::Cancelled => "cancelled",
        }
    }

    #[allow(dead_code)]
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Confirmed | Self::Failed | Self::Rejected | Self::Cancelled
        )
    }

    /// Whether this payout counts against the rolling 24h daily spend cap
    #[allow(dead_code)]
    pub fn counts_toward_daily_limit(&self) -> bool {
        matches!(
            self,
            Self::PendingApproval
                | Self::Approved
                | Self::Leased
                | Self::Broadcasted
                | Self::Confirmed
        )
    }
}

impl fmt::Display for PayoutStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for PayoutStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pending_approval" => Ok(Self::PendingApproval),
            "approved" => Ok(Self::Approved),
            "leased" => Ok(Self::Leased),
            "broadcasted" => Ok(Self::Broadcasted),
            "confirmed" => Ok(Self::Confirmed),
            "failed" => Ok(Self::Failed),
            "rejected" => Ok(Self::Rejected),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(DomainError::InvalidInput(format!(
                "unknown payout status: {s}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub enum PayoutWebhookEventType {
    #[serde(rename = "payout.created")]
    PayoutCreated,
    #[serde(rename = "payout.approved")]
    PayoutApproved,
    #[serde(rename = "payout.broadcasted")]
    PayoutBroadcasted,
    #[serde(rename = "payout.confirmed")]
    PayoutConfirmed,
    #[serde(rename = "payout.failed")]
    PayoutFailed,
    #[serde(rename = "payout.rejected")]
    PayoutRejected,
    #[serde(rename = "payout.cancelled")]
    PayoutCancelled,
}

impl PayoutWebhookEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PayoutCreated => "payout.created",
            Self::PayoutApproved => "payout.approved",
            Self::PayoutBroadcasted => "payout.broadcasted",
            Self::PayoutConfirmed => "payout.confirmed",
            Self::PayoutFailed => "payout.failed",
            Self::PayoutRejected => "payout.rejected",
            Self::PayoutCancelled => "payout.cancelled",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Payout {
    pub id: String,
    pub idempotency_key: Option<String>,
    pub external_id: Option<String>,
    pub invoice_id: Option<String>,
    pub network: Network,
    pub chain: Chain,
    pub asset: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub kind: PayoutKind,
    pub to_address: String,
    pub amount_atomic: AtomicAmount,
    pub status: PayoutStatus,
    pub policy_decision: Option<String>,
    pub approved_by: Option<String>,
    pub approved_at: Option<i64>,
    pub rejected_reason: Option<String>,
    pub lease_owner: Option<String>,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<i64>,
    pub tx_hash: Option<String>,
    pub fee_atomic: Option<AtomicAmount>,
    pub error_message: Option<String>,
    pub attempts: i64,
    pub webhook_url: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// Shared pure-domain policy enforced on BOTH the Watch-Only gateway (at creation time)
/// AND independently inside the isolated `rivo signer` process (Defense-in-Depth).
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct PayoutPolicy {
    /// Allowed chains (empty means all supported signer chains: EVM, TRON, SOL)
    #[serde(default)]
    pub allowed_chains: Vec<Chain>,
    /// Allowed payout kinds (empty means Refund + Withdrawal + Sweep)
    #[serde(default)]
    pub allowed_kinds: Vec<PayoutKind>,
    /// If non-empty, destination address MUST match an entry in this allowlist (case-insensitive for EVM)
    #[serde(default)]
    pub destination_allowlist: Vec<String>,
    /// Require destination_allowlist to be non-empty (recommended on mainnet for sweeps/treasury ops)
    #[serde(default)]
    pub require_allowlist: bool,
    /// Per-asset hard single-payout cap in human decimal units (e.g. {"USDT": "500", "ETH": "0.25"})
    #[serde(default)]
    pub max_single_amount: HashMap<String, String>,
    /// Per-asset rolling 24h cap in human decimal units (e.g. {"USDT": "2000"})
    #[serde(default)]
    pub max_daily_amount: HashMap<String, String>,
    /// Per-asset auto-approval threshold in human decimal units.
    /// Amounts <= threshold become `approved` immediately; amounts > threshold require manual approval (`pending_approval`).
    /// If omitted for an asset, defaults to manual approval (`pending_approval`).
    #[serde(default)]
    pub auto_approve_max_amount: HashMap<String, String>,
}

impl PayoutPolicy {
    /// Fail-fast startup validation for policy config (shared by Watch-Only gateway and isolated `rivo signer`).
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.require_allowlist && self.destination_allowlist.is_empty() {
            return Err(DomainError::InvalidInput(
                "payout policy has require_allowlist = true but destination_allowlist is empty"
                    .into(),
            ));
        }
        for c in &self.allowed_chains {
            if !is_signable_chain(*c) {
                return Err(DomainError::InvalidInput(format!(
                    "payout policy allowed_chains contains unsupported signer chain: {c}"
                )));
            }
        }
        for (name, map) in [
            ("max_single_amount", &self.max_single_amount),
            ("max_daily_amount", &self.max_daily_amount),
            ("auto_approve_max_amount", &self.auto_approve_max_amount),
        ] {
            for (k, v) in map {
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let d = Decimal::from_str(trimmed).map_err(|_| {
                    DomainError::InvalidInput(format!(
                        "invalid payout policy {name}.{k} decimal value: {v}"
                    ))
                })?;
                if d < Decimal::ZERO {
                    return Err(DomainError::InvalidInput(format!(
                        "payout policy {name}.{k} must be >= 0, got {v}"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyApprovalOutcome {
    AutoApproved,
    ManualApprovalRequired,
}

impl PolicyApprovalOutcome {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AutoApproved => "auto_approved",
            Self::ManualApprovalRequired => "manual_approval_required",
        }
    }

    pub fn initial_status(&self) -> PayoutStatus {
        match self {
            Self::AutoApproved => PayoutStatus::Approved,
            Self::ManualApprovalRequired => PayoutStatus::PendingApproval,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyViolation {
    #[error("payout amount must be > 0")]
    ZeroAmount,
    #[error("chain {0} is not supported for automated signing")]
    UnsupportedChain(Chain),
    #[error("chain {0} is not allowed by payout policy")]
    ChainNotAllowed(Chain),
    #[error("payout kind {0} is not allowed by payout policy")]
    KindNotAllowed(PayoutKind),
    #[error("invalid destination address for chain {0}: {1}")]
    InvalidDestination(Chain, String),
    #[error("destination address {0} is not in policy destination_allowlist")]
    DestinationNotAllowlisted(String),
    #[error("payout policy requires a non-empty destination_allowlist")]
    EmptyRequiredAllowlist,
    #[error("amount {amount} {asset} exceeds single payout cap {limit} {asset}")]
    ExceedsSingleLimit {
        asset: String,
        amount: String,
        limit: String,
    },
    #[error("24h cumulative spend {projected} {asset} exceeds daily cap {limit} {asset}")]
    ExceedsDailyLimit {
        asset: String,
        projected: String,
        limit: String,
    },
    #[error("invalid policy limit value for {asset}: {raw}")]
    InvalidPolicyLimit { asset: String, raw: String },
}

pub fn is_signable_chain(chain: Chain) -> bool {
    chain.is_evm() || matches!(chain, Chain::Tron | Chain::Sol)
}

pub fn validate_chain_address(chain: Chain, addr: &str) -> bool {
    if chain.is_evm() {
        crate::crypto::validate_eth_address(addr)
    } else if chain == Chain::Tron {
        crate::crypto::validate_tron_address(addr)
    } else if chain == Chain::Sol {
        crate::crypto::validate_sol_address(addr)
    } else {
        false
    }
}

fn address_matches(chain: Chain, a: &str, b: &str) -> bool {
    if chain.is_evm() {
        a.trim().eq_ignore_ascii_case(b.trim())
    } else {
        a.trim() == b.trim()
    }
}

fn lookup_asset_limit(
    map: &HashMap<String, String>,
    chain: Chain,
    asset: &str,
    decimals: u8,
) -> Result<Option<(AtomicAmount, String)>, PolicyViolation> {
    // Support both chain-qualified keys ("eth:USDT") and asset-wide keys ("USDT")
    let qualified = format!("{}:{}", chain.as_str(), asset.to_ascii_uppercase());
    let plain = asset.to_ascii_uppercase();
    let raw_opt = map
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(&qualified))
        .or_else(|| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(&plain)))
        .map(|(_, v)| v.trim().to_string());

    let Some(raw) = raw_opt else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Ok(None);
    }
    let dec = Decimal::from_str(&raw).map_err(|_| PolicyViolation::InvalidPolicyLimit {
        asset: plain.clone(),
        raw: raw.clone(),
    })?;
    if dec < Decimal::ZERO {
        return Err(PolicyViolation::InvalidPolicyLimit { asset: plain, raw });
    }
    let atomic = if dec.is_zero() {
        AtomicAmount::ZERO
    } else {
        AtomicAmount::parse_decimal_ceil(&raw, decimals).map_err(|_| {
            PolicyViolation::InvalidPolicyLimit {
                asset: plain,
                raw: raw.clone(),
            }
        })?
    };
    Ok(Some((atomic, raw)))
}

/// Pure policy evaluator (0 I/O). Validates destination, chain, kind, single cap, daily cap,
/// and determines whether the payout can be auto-approved or requires manual operator approval.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_payout_policy(
    policy: &PayoutPolicy,
    chain: Chain,
    asset: &str,
    decimals: u8,
    kind: PayoutKind,
    to_address: &str,
    amount_atomic: AtomicAmount,
    daily_spent_atomic: AtomicAmount,
) -> Result<PolicyApprovalOutcome, PolicyViolation> {
    if amount_atomic.0 == 0 {
        return Err(PolicyViolation::ZeroAmount);
    }
    if !is_signable_chain(chain) {
        return Err(PolicyViolation::UnsupportedChain(chain));
    }
    if !policy.allowed_chains.is_empty() && !policy.allowed_chains.contains(&chain) {
        return Err(PolicyViolation::ChainNotAllowed(chain));
    }
    if !policy.allowed_kinds.is_empty() && !policy.allowed_kinds.contains(&kind) {
        return Err(PolicyViolation::KindNotAllowed(kind));
    }
    if !validate_chain_address(chain, to_address) {
        return Err(PolicyViolation::InvalidDestination(
            chain,
            to_address.to_string(),
        ));
    }
    if policy.require_allowlist && policy.destination_allowlist.is_empty() {
        return Err(PolicyViolation::EmptyRequiredAllowlist);
    }
    if !policy.destination_allowlist.is_empty()
        && !policy
            .destination_allowlist
            .iter()
            .any(|allowed| address_matches(chain, allowed, to_address))
    {
        return Err(PolicyViolation::DestinationNotAllowlisted(
            to_address.to_string(),
        ));
    }

    if let Some((single_cap, limit_str)) =
        lookup_asset_limit(&policy.max_single_amount, chain, asset, decimals)?
        && amount_atomic > single_cap
    {
        return Err(PolicyViolation::ExceedsSingleLimit {
            asset: asset.to_ascii_uppercase(),
            amount: amount_atomic.format_decimal(decimals),
            limit: limit_str,
        });
    }

    if let Some((daily_cap, limit_str)) =
        lookup_asset_limit(&policy.max_daily_amount, chain, asset, decimals)?
    {
        let projected = daily_spent_atomic.saturating_add(amount_atomic);
        if projected > daily_cap {
            return Err(PolicyViolation::ExceedsDailyLimit {
                asset: asset.to_ascii_uppercase(),
                projected: projected.format_decimal(decimals),
                limit: limit_str,
            });
        }
    }

    if let Some((auto_cap, _)) =
        lookup_asset_limit(&policy.auto_approve_max_amount, chain, asset, decimals)?
        && amount_atomic <= auto_cap
    {
        return Ok(PolicyApprovalOutcome::AutoApproved);
    }

    Ok(PolicyApprovalOutcome::ManualApprovalRequired)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_enforces_allowlist_and_caps() {
        let mut policy = PayoutPolicy {
            allowed_chains: vec![Chain::Eth, Chain::Tron],
            allowed_kinds: vec![PayoutKind::Refund, PayoutKind::Withdrawal],
            destination_allowlist: vec!["0x7169D38820dfd117C3FA1f22a697dBA58d90BA06".into()],
            require_allowlist: true,
            ..Default::default()
        };
        policy.max_single_amount.insert("USDT".into(), "100".into());
        policy.max_daily_amount.insert("USDT".into(), "250".into());
        policy
            .auto_approve_max_amount
            .insert("USDT".into(), "25".into());

        // Auto-approved within 25 USDT (case-insensitive EVM allowlist match)
        let res = evaluate_payout_policy(
            &policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Refund,
            "0x7169d38820dfd117c3fa1f22a697dba58d90ba06",
            AtomicAmount(20_000_000),
            AtomicAmount(100_000_000),
        )
        .unwrap();
        assert_eq!(res, PolicyApprovalOutcome::AutoApproved);

        // Above auto-approve (50 > 25) -> manual approval required
        let res = evaluate_payout_policy(
            &policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Refund,
            "0x7169d38820dfd117c3fa1f22a697dba58d90ba06",
            AtomicAmount(50_000_000),
            AtomicAmount(100_000_000),
        )
        .unwrap();
        assert_eq!(res, PolicyApprovalOutcome::ManualApprovalRequired);

        // Exceeds daily cap (200 + 60 > 250)
        let err = evaluate_payout_policy(
            &policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Refund,
            "0x7169d38820dfd117c3fa1f22a697dba58d90ba06",
            AtomicAmount(60_000_000),
            AtomicAmount(200_000_000),
        )
        .unwrap_err();
        assert!(matches!(err, PolicyViolation::ExceedsDailyLimit { .. }));

        // Non-allowlisted address rejected
        let err = evaluate_payout_policy(
            &policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Refund,
            "0x000000000000000000000000000000000000dEaD",
            AtomicAmount(10_000_000),
            AtomicAmount::ZERO,
        )
        .unwrap_err();
        assert!(matches!(err, PolicyViolation::DestinationNotAllowlisted(_)));
    }
}
