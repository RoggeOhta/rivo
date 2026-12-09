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
    BroadcastUncertain,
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
            Self::BroadcastUncertain => "broadcast_uncertain",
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
                | Self::BroadcastUncertain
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
            "broadcast_uncertain" => Ok(Self::BroadcastUncertain),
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
    #[serde(rename = "payout.broadcast_uncertain")]
    PayoutBroadcastUncertain,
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
            Self::PayoutBroadcastUncertain => "payout.broadcast_uncertain",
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
    /// Optional per-asset minimum single-payout floor in human decimal units (e.g. {"USDC": "1"}).
    /// Prevents micro-unit token payouts from draining hot-wallet gas or Solana ATA rent.
    #[serde(default)]
    pub min_single_amount: HashMap<String, String>,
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
            ("min_single_amount", &self.min_single_amount),
            ("max_single_amount", &self.max_single_amount),
            ("max_daily_amount", &self.max_daily_amount),
            ("auto_approve_max_amount", &self.auto_approve_max_amount),
        ] {
            let mut seen_canonical = std::collections::HashSet::new();
            for (k, v) in map {
                let canon_k = canonicalize_policy_limit_key(k).map_err(|msg| {
                    DomainError::InvalidInput(format!("invalid payout policy {name} key '{k}': {msg}"))
                })?;
                if !seen_canonical.insert(canon_k.clone()) {
                    return Err(DomainError::InvalidInput(format!(
                        "duplicate canonical payout policy key '{canon_k}' in {name}"
                    )));
                }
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
    #[error("amount {amount} {asset} is below minimum single payout floor {limit} {asset}")]
    BelowMinSingleLimit {
        asset: String,
        amount: String,
        limit: String,
    },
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
    #[error("asset {asset} on chain {chain} is missing a required {cap_kind} policy cap")]
    MissingRequiredCap {
        chain: Chain,
        asset: String,
        cap_kind: &'static str,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LimitScope {
    ChainQualified,
    AssetWide,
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
        crate::crypto::validate_sol_payout_address(addr)
    } else {
        false
    }
}

fn address_matches(chain: Chain, allowed: &str, candidate: &str) -> bool {
    let trimmed = allowed.trim();
    // Optional chain-scoped allowlist syntax: `"eth:0x..."`, `"polygon:0x..."`, `"tron:T..."`, `"sol:..."`
    let target = if let Some((prefix, rest)) = trimmed.split_once(':') {
        if let Ok(scoped_chain) = Chain::from_str(prefix.trim()) {
            if scoped_chain != chain {
                return false;
            }
            rest.trim()
        } else {
            trimmed
        }
    } else {
        trimmed
    };
    if chain.is_evm() {
        target.eq_ignore_ascii_case(candidate.trim())
    } else {
        target == candidate.trim()
    }
}

fn canonicalize_policy_limit_key(raw: &str) -> Result<String, String> {
    if raw != raw.trim() || raw.is_empty() {
        return Err("must be non-empty without leading or trailing whitespace".into());
    }
    if let Some((prefix, sym)) = raw.split_once(':') {
        let chain = Chain::from_str(prefix)
            .map_err(|_| format!("unknown chain prefix '{prefix}'"))?;
        if sym != sym.trim() || sym.is_empty() || sym.contains(':') {
            return Err(format!("invalid asset symbol '{sym}'"));
        }
        Ok(format!("{}:{}", chain.as_str(), sym.to_ascii_uppercase()))
    } else {
        Ok(raw.to_ascii_uppercase())
    }
}

fn parse_policy_limit_entry(
    raw: &str,
    asset: &str,
    decimals: u8,
) -> Result<Option<(AtomicAmount, Decimal, String)>, PolicyViolation> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let dec = Decimal::from_str(trimmed).map_err(|_| PolicyViolation::InvalidPolicyLimit {
        asset: asset.to_string(),
        raw: trimmed.to_string(),
    })?;
    if dec < Decimal::ZERO {
        return Err(PolicyViolation::InvalidPolicyLimit {
            asset: asset.to_string(),
            raw: trimmed.to_string(),
        });
    }
    let atomic = AtomicAmount::parse_decimal_floor(trimmed, decimals).map_err(|_| {
        PolicyViolation::InvalidPolicyLimit {
            asset: asset.to_string(),
            raw: trimmed.to_string(),
        }
    })?;
    Ok(Some((atomic, dec, trimmed.to_string())))
}

type ParsedPolicyLimit = (AtomicAmount, Decimal, String);

/// Looks up BOTH any chain-qualified limit (`"eth:USDT"`) AND any asset-wide limit (`"USDT"`),
/// matching chain aliases canonically and trimming asset whitespace.
fn lookup_both_asset_limits(
    map: &HashMap<String, String>,
    chain: Chain,
    asset: &str,
    decimals: u8,
) -> Result<(Option<ParsedPolicyLimit>, Option<ParsedPolicyLimit>), PolicyViolation> {
    let plain = asset.trim().to_ascii_uppercase();
    let qualified = format!("{}:{}", chain.as_str(), plain);
    let mut chain_match: Option<(AtomicAmount, Decimal, String)> = None;
    let mut wide_match: Option<(AtomicAmount, Decimal, String)> = None;

    for (k, v) in map {
        let Ok(canon) = canonicalize_policy_limit_key(k.trim()) else {
            continue;
        };
        if canon == qualified {
            if let Some(parsed) = parse_policy_limit_entry(v, &plain, decimals)? {
                chain_match = Some(match chain_match {
                    Some(prev) if prev.1 <= parsed.1 => prev,
                    _ => parsed,
                });
            }
        } else if canon == plain
            && let Some(parsed) = parse_policy_limit_entry(v, &plain, decimals)?
        {
            wide_match = Some(match wide_match {
                Some(prev) if prev.1 <= parsed.1 => prev,
                _ => parsed,
            });
        }
    }
    Ok((chain_match, wide_match))
}

/// Returns whether the configured `max_daily_amount` rule for `(chain, asset)` has a chain-scoped or asset-wide cap.
pub fn daily_limit_scope(policy: &PayoutPolicy, chain: Chain, asset: &str) -> Option<LimitScope> {
    let plain = asset.trim().to_ascii_uppercase();
    let qualified = format!("{}:{}", chain.as_str(), plain);
    let mut has_chain = false;
    let mut has_wide = false;
    for (k, v) in &policy.max_daily_amount {
        if v.trim().is_empty() {
            continue;
        }
        let Ok(canon) = canonicalize_policy_limit_key(k.trim()) else {
            continue;
        };
        if canon == qualified {
            has_chain = true;
        } else if canon == plain {
            has_wide = true;
        }
    }
    if has_wide {
        Some(LimitScope::AssetWide)
    } else if has_chain {
        Some(LimitScope::ChainQualified)
    } else {
        None
    }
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
    let daily_spent_decimal = daily_spent_atomic.to_decimal(decimals).map_err(|_| {
        PolicyViolation::InvalidPolicyLimit {
            asset: asset.trim().to_ascii_uppercase(),
            raw: daily_spent_atomic.0.to_string(),
        }
    })?;
    evaluate_payout_policy_dual_decimal(
        policy,
        chain,
        asset,
        decimals,
        kind,
        to_address,
        amount_atomic,
        daily_spent_decimal,
        daily_spent_decimal,
        false,
    )
}

/// Extended pure policy evaluator (single 24h spend value; delegates to dual-scope evaluator).
#[allow(clippy::too_many_arguments)]
pub fn evaluate_payout_policy_decimal(
    policy: &PayoutPolicy,
    chain: Chain,
    asset: &str,
    decimals: u8,
    kind: PayoutKind,
    to_address: &str,
    amount_atomic: AtomicAmount,
    daily_spent_decimal: Decimal,
    require_explicit_caps: bool,
) -> Result<PolicyApprovalOutcome, PolicyViolation> {
    evaluate_payout_policy_dual_decimal(
        policy,
        chain,
        asset,
        decimals,
        kind,
        to_address,
        amount_atomic,
        daily_spent_decimal,
        daily_spent_decimal,
        require_explicit_caps,
    )
}

/// Authoritative dual-scope pure policy evaluator: enforces BOTH any chain-qualified cap
/// (`"eth:USDT"` against `daily_chain_spent_decimal`) AND any asset-wide cap (`"USDT"` against
/// `daily_asset_spent_decimal`) whenever both are configured, so a chain-scoped cap can never
/// disable or bypass a global asset-wide cap.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_payout_policy_dual_decimal(
    policy: &PayoutPolicy,
    chain: Chain,
    asset: &str,
    decimals: u8,
    kind: PayoutKind,
    to_address: &str,
    amount_atomic: AtomicAmount,
    daily_chain_spent_decimal: Decimal,
    daily_asset_spent_decimal: Decimal,
    require_explicit_caps: bool,
) -> Result<PolicyApprovalOutcome, PolicyViolation> {
    let asset_upper = asset.trim().to_ascii_uppercase();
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

    let amount_dec = amount_atomic.to_decimal(decimals).map_err(|_| {
        PolicyViolation::InvalidPolicyLimit {
            asset: asset_upper.clone(),
            raw: amount_atomic.0.to_string(),
        }
    })?;

    // Enforce BOTH chain-qualified and asset-wide minimum payout floors using exact Decimal
    // (never floor-rounded atomic units, which would weaken sub-atomic or fractional lower bounds).
    let (min_chain, min_wide) =
        lookup_both_asset_limits(&policy.min_single_amount, chain, &asset_upper, decimals)?;
    for floor in [min_chain, min_wide].into_iter().flatten() {
        if amount_dec < floor.1 {
            return Err(PolicyViolation::BelowMinSingleLimit {
                asset: asset_upper,
                amount: amount_atomic.format_decimal(decimals),
                limit: floor.2,
            });
        }
    }

    // Enforce BOTH chain-qualified and asset-wide single-payout caps if present
    let (single_chain, single_wide) =
        lookup_both_asset_limits(&policy.max_single_amount, chain, &asset_upper, decimals)?;
    if single_chain.is_none() && single_wide.is_none() && require_explicit_caps {
        return Err(PolicyViolation::MissingRequiredCap {
            chain,
            asset: asset_upper,
            cap_kind: "max_single_amount",
        });
    }
    for cap in [single_chain, single_wide].into_iter().flatten() {
        if amount_atomic > cap.0 {
            return Err(PolicyViolation::ExceedsSingleLimit {
                asset: asset_upper,
                amount: amount_atomic.format_decimal(decimals),
                limit: cap.2,
            });
        }
    }

    // Enforce BOTH chain-qualified and asset-wide 24h daily caps if present
    let (daily_chain, daily_wide) =
        lookup_both_asset_limits(&policy.max_daily_amount, chain, &asset_upper, decimals)?;
    if daily_chain.is_none() && daily_wide.is_none() && require_explicit_caps {
        return Err(PolicyViolation::MissingRequiredCap {
            chain,
            asset: asset_upper,
            cap_kind: "max_daily_amount",
        });
    }
    if let Some((_, cap_dec, limit_str)) = daily_chain {
        let projected = daily_chain_spent_decimal
            .checked_add(amount_dec)
            .unwrap_or(Decimal::MAX);
        if projected > cap_dec {
            return Err(PolicyViolation::ExceedsDailyLimit {
                asset: format!("{}:{asset_upper}", chain.as_str()),
                projected: projected.normalize().to_string(),
                limit: limit_str,
            });
        }
    }
    if let Some((_, cap_dec, limit_str)) = daily_wide {
        let projected = daily_asset_spent_decimal
            .checked_add(amount_dec)
            .unwrap_or(Decimal::MAX);
        if projected > cap_dec {
            return Err(PolicyViolation::ExceedsDailyLimit {
                asset: asset_upper,
                projected: projected.normalize().to_string(),
                limit: limit_str,
            });
        }
    }

    // Auto-approve requires amount <= configured cap (if both chain & wide exist, use the stricter minimum)
    let (auto_chain, auto_wide) =
        lookup_both_asset_limits(&policy.auto_approve_max_amount, chain, &asset_upper, decimals)?;
    let effective_auto = match (auto_chain, auto_wide) {
        (Some(a), Some(b)) => Some(if a.0 <= b.0 { a.0 } else { b.0 }),
        (Some(a), None) => Some(a.0),
        (None, Some(b)) => Some(b.0),
        (None, None) => None,
    };
    if let Some(auto_cap) = effective_auto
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

    #[test]
    fn dual_scope_daily_cap_enforces_both_chain_and_global_limits_and_validates_keys() {
        let mut policy = PayoutPolicy::default();
        policy.max_daily_amount.insert("eth:USDT".into(), "500".into());
        policy.max_daily_amount.insert("USDT".into(), "1000".into());
        assert!(policy.validate().is_ok());

        // 0 spent on ETH, 1000 already spent on BSC -> global 1000 USDT cap MUST block even 1 USDT on ETH!
        let err = evaluate_payout_policy_dual_decimal(
            &policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Withdrawal,
            "0x7169d38820dfd117c3fa1f22a697dba58d90ba06",
            AtomicAmount(1_000_000),
            Decimal::ZERO,
            Decimal::from(1000),
            false,
        )
        .unwrap_err();
        assert!(matches!(err, PolicyViolation::ExceedsDailyLimit { .. }));

        // Duplicate canonical keys (e.g. "ethereum:USDT" and "eth:USDT") rejected at startup
        let mut dup = policy.clone();
        dup.max_daily_amount.insert("ethereum:USDT".into(), "200".into());
        assert!(dup.validate().is_err());

        // Invalid chain prefix rejected at startup
        let mut bad = PayoutPolicy::default();
        bad.max_daily_amount.insert("nosuchchain:USDT".into(), "100".into());
        assert!(bad.validate().is_err());

        // min_single_amount must use exact Decimal comparison (sub-atomic floor like 1.0000005 must reject 1.000000)
        let mut floor_policy = PayoutPolicy::default();
        floor_policy
            .min_single_amount
            .insert("USDT".into(), "1.0000005".into());
        let floor_err = evaluate_payout_policy_dual_decimal(
            &floor_policy,
            Chain::Eth,
            "USDT",
            6,
            PayoutKind::Withdrawal,
            "0x7169d38820dfd117c3fa1f22a697dba58d90ba06",
            AtomicAmount(1_000_000),
            Decimal::ZERO,
            Decimal::ZERO,
            false,
        )
        .unwrap_err();
        assert!(matches!(floor_err, PolicyViolation::BelowMinSingleLimit { .. }));
    }
}
