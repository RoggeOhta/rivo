use crate::domain::{AddressMode, AtomicAmount, Chain, DomainError, Network, SolMode};
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvoiceStatus {
    Pending,
    Detected,
    Confirming,
    Paid,
    Underpaid,
    Expired,
    LatePaid,
    Cancelled,
}

impl InvoiceStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Detected => "detected",
            Self::Confirming => "confirming",
            Self::Paid => "paid",
            Self::Underpaid => "underpaid",
            Self::Expired => "expired",
            Self::LatePaid => "late_paid",
            Self::Cancelled => "cancelled",
        }
    }

    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Paid | Self::LatePaid)
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Pending | Self::Detected | Self::Confirming)
    }
}

impl fmt::Display for InvoiceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for InvoiceStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "detected" => Ok(Self::Detected),
            "confirming" => Ok(Self::Confirming),
            "paid" => Ok(Self::Paid),
            "underpaid" => Ok(Self::Underpaid),
            "expired" => Ok(Self::Expired),
            "late_paid" => Ok(Self::LatePaid),
            "cancelled" => Ok(Self::Cancelled),
            _ => Err(DomainError::InvalidInput(format!(
                "unknown invoice status: {s}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Detected,
    Confirming,
    Confirmed,
    Reorged,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Detected => "detected",
            Self::Confirming => "confirming",
            Self::Confirmed => "confirmed",
            Self::Reorged => "reorged",
        }
    }
}

impl FromStr for PaymentStatus {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "detected" => Ok(Self::Detected),
            "confirming" => Ok(Self::Confirming),
            "confirmed" => Ok(Self::Confirmed),
            "reorged" => Ok(Self::Reorged),
            _ => Err(DomainError::InvalidInput(format!(
                "unknown payment status: {s}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::enum_variant_names)]
pub enum WebhookEventType {
    #[serde(rename = "invoice.detected")]
    InvoiceDetected,
    #[serde(rename = "invoice.confirming")]
    InvoiceConfirming,
    #[serde(rename = "invoice.paid")]
    InvoicePaid,
    #[serde(rename = "invoice.underpaid")]
    InvoiceUnderpaid,
    #[serde(rename = "invoice.expired")]
    InvoiceExpired,
    #[serde(rename = "invoice.late_paid")]
    InvoiceLatePaid,
    #[serde(rename = "invoice.reorged")]
    InvoiceReorged,
    #[serde(rename = "invoice.cancelled")]
    InvoiceCancelled,
}

impl WebhookEventType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvoiceDetected => "invoice.detected",
            Self::InvoiceConfirming => "invoice.confirming",
            Self::InvoicePaid => "invoice.paid",
            Self::InvoiceUnderpaid => "invoice.underpaid",
            Self::InvoiceExpired => "invoice.expired",
            Self::InvoiceLatePaid => "invoice.late_paid",
            Self::InvoiceReorged => "invoice.reorged",
            Self::InvoiceCancelled => "invoice.cancelled",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Invoice {
    pub id: String,
    pub idempotency_key: Option<String>,
    pub external_id: Option<String>,
    pub network: Network,
    pub chain: Chain,
    pub asset: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub fiat_currency: Option<String>,
    pub fiat_amount: Option<String>,
    pub locked_rate: Option<String>,
    pub expected_atomic: AtomicAmount,
    pub received_atomic: AtomicAmount,
    pub confirmed_atomic: AtomicAmount,
    pub deposit_address: String,
    pub watch_address: String,
    pub payment_ref: Option<String>,
    pub payment_uri: String,
    pub sol_mode: Option<SolMode>,
    pub address_mode: AddressMode,
    pub derivation_index: Option<i64>,
    pub required_confirmations: u64,
    pub current_confirmations: u64,
    pub status: InvoiceStatus,
    pub webhook_url: Option<String>,
    pub return_url: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub resolved_at: Option<i64>,
    pub resolved_note: Option<String>,
    pub refund_tx_hash: Option<String>,
    #[serde(default)]
    pub cancelled_at: Option<i64>,
    pub expires_at: i64,
    pub watch_until: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckoutSession {
    pub id: String,
    pub idempotency_key: Option<String>,
    pub external_id: Option<String>,
    pub network: Network,
    pub fiat_currency: String,
    pub fiat_amount: String,
    pub allowed_chains: Option<Vec<Chain>>,
    pub allowed_assets: Option<Vec<String>>,
    pub webhook_url: Option<String>,
    pub return_url: Option<String>,
    pub metadata: Option<serde_json::Value>,
    pub invoice_id: Option<String>,
    pub expires_at: i64,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PaymentRecord {
    pub id: String,
    pub invoice_id: String,
    pub chain: Chain,
    pub network: Network,
    pub tx_hash: String,
    pub output_index: i64,
    pub amount_atomic: AtomicAmount,
    pub block_height: Option<i64>,
    pub block_hash: Option<String>,
    pub confirmations: u64,
    pub status: PaymentStatus,
    pub observed_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvoiceEvaluation {
    pub new_status: InvoiceStatus,
    pub received_atomic: AtomicAmount,
    pub confirmed_atomic: AtomicAmount,
    pub current_confirmations: u64,
    pub event: Option<WebhookEventType>,
}

/// Pure invoice state evaluator: deterministically derives the next status and webhook event from the invoice and all observed payments.
pub fn evaluate_invoice_state(
    invoice: &Invoice,
    payments: &[PaymentRecord],
    now_ts: i64,
    tolerance_bps: u32,
) -> InvoiceEvaluation {
    let mut received = AtomicAmount::ZERO;
    let mut confirmed = AtomicAmount::ZERO;
    let mut max_conf: u64 = 0;
    let mut min_confirmed_conf: Option<u64> = None;
    let mut has_in_block_payment = false;
    let mut active_payments: Vec<(i64, u128)> = Vec::new();
    let mut confirmed_payments: Vec<(i64, u128)> = Vec::new();

    for p in payments {
        if p.status == PaymentStatus::Reorged {
            continue;
        }
        received = received.saturating_add(p.amount_atomic);
        if p.status == PaymentStatus::Confirmed {
            confirmed = confirmed.saturating_add(p.amount_atomic);
            min_confirmed_conf = Some(match min_confirmed_conf {
                Some(cur) => cur.min(p.confirmations),
                None => p.confirmations,
            });
            confirmed_payments.push((p.observed_at, p.amount_atomic.0));
        }
        if p.confirmations > 0 || p.block_height.is_some() {
            has_in_block_payment = true;
        }
        max_conf = max_conf.max(p.confirmations);
        active_payments.push((p.observed_at, p.amount_atomic.0));
    }

    let current_confirmations = if confirmed.0 > 0 {
        min_confirmed_conf.unwrap_or(max_conf)
    } else {
        max_conf
    };

    if invoice.status.is_terminal() {
        return InvoiceEvaluation {
            new_status: invoice.status,
            received_atomic: received.max(invoice.received_atomic),
            confirmed_atomic: confirmed.max(invoice.confirmed_atomic),
            current_confirmations: current_confirmations.max(invoice.current_confirmations),
            event: None,
        };
    }

    let effective_tolerance_bps = match invoice.address_mode {
        AddressMode::TreasuryAmount => 0,
        AddressMode::Derived => tolerance_bps,
    };
    let min_required = invoice
        .expected_atomic
        .min_accepted_with_tolerance(effective_tolerance_bps);

    // Compute `funding_completed_at` over active payments (for unconfirmed transitions) AND
    // `confirmed_funding_completed_at` strictly over CONFIRMED payments so an unconfirmed/replaceable
    // pre-expiry tx (e.g. low-fee mempool tx later double-spent) can never pin an expired fiat lock
    // and let a post-expiry tx settle as timely `Paid`.
    active_payments.sort_by_key(|(ts, _)| *ts);
    let mut funding_completed_at: Option<i64> = None;
    let mut running_sum: u128 = 0;
    for (ts, amt) in &active_payments {
        running_sum = running_sum.saturating_add(*amt);
        if running_sum >= min_required.0 {
            funding_completed_at = Some(*ts);
            break;
        }
    }
    if funding_completed_at.is_none() {
        funding_completed_at = active_payments.last().map(|(ts, _)| *ts);
    }

    confirmed_payments.sort_by_key(|(ts, _)| *ts);
    let mut confirmed_funding_completed_at: Option<i64> = None;
    let mut confirmed_running_sum: u128 = 0;
    for (ts, amt) in &confirmed_payments {
        confirmed_running_sum = confirmed_running_sum.saturating_add(*amt);
        if confirmed_running_sum >= min_required.0 {
            confirmed_funding_completed_at = Some(*ts);
            break;
        }
    }

    let is_expired = now_ts > invoice.expires_at;
    let was_cancelled =
        invoice.status == InvoiceStatus::Cancelled || invoice.cancelled_at.is_some();
    // Full confirmed funding completed strictly after expiry (or while already Expired/Underpaid/Pending)
    // can never settle as normal `Paid`.
    let arrived_after_expiry = is_expired
        && (invoice.status == InvoiceStatus::Expired
            || invoice.status == InvoiceStatus::Underpaid
            || invoice.status == InvoiceStatus::Pending
            || confirmed_funding_completed_at.is_some_and(|t| t > invoice.expires_at)
            || funding_completed_at.is_some_and(|t| t > invoice.expires_at));

    let new_status = if confirmed.0 > 0 && confirmed >= min_required {
        if was_cancelled || arrived_after_expiry {
            InvoiceStatus::LatePaid
        } else {
            InvoiceStatus::Paid
        }
    } else if received.0 > 0 {
        // If all received funds are confirmed yet still below minimum (e.g. CEX withdrawal fee deduction), flag Underpaid immediately so the customer can top up without waiting for expiry
        let all_received_confirmed = confirmed == received && confirmed < min_required;
        if was_cancelled {
            if received < min_required || invoice.status == InvoiceStatus::Underpaid {
                // Keep Underpaid while partial or top-up funds confirm on a cancelled invoice
                // (avoid bouncing Underpaid -> Cancelled and emitting a spurious invoice.reorged).
                // `cancelled_at` still guarantees settlement can ONLY reach LatePaid.
                InvoiceStatus::Underpaid
            } else {
                // Keep Cancelled until full deposit confirms -> LatePaid
                InvoiceStatus::Cancelled
            }
        } else if invoice.status == InvoiceStatus::Expired {
            if all_received_confirmed {
                InvoiceStatus::Underpaid
            } else {
                // Never resurrect an Expired invoice into Detected/Confirming; wait for confirmation -> LatePaid
                InvoiceStatus::Expired
            }
        } else if (is_expired && received < min_required)
            || all_received_confirmed
            || (is_expired && invoice.status == InvoiceStatus::Underpaid)
        {
            // Keep expired Underpaid invoices in Underpaid while a late top-up confirms
            // (avoid bouncing Underpaid -> Expired and emitting a duplicate invoice.expired).
            InvoiceStatus::Underpaid
        } else if is_expired {
            // Unconfirmed full payment whose funding completed after expiry stays Expired until confirmed -> LatePaid
            if invoice.status == InvoiceStatus::Pending
                || funding_completed_at.is_some_and(|t| t > invoice.expires_at)
            {
                InvoiceStatus::Expired
            } else if has_in_block_payment {
                InvoiceStatus::Confirming
            } else {
                InvoiceStatus::Detected
            }
        } else if has_in_block_payment {
            InvoiceStatus::Confirming
        } else {
            InvoiceStatus::Detected
        }
    } else if was_cancelled {
        InvoiceStatus::Cancelled
    } else if is_expired {
        InvoiceStatus::Expired
    } else {
        InvoiceStatus::Pending
    };

    let funds_decreased =
        received < invoice.received_atomic || confirmed < invoice.confirmed_atomic;
    let event = if new_status != invoice.status {
        match (invoice.status, new_status) {
            (
                InvoiceStatus::Detected | InvoiceStatus::Confirming | InvoiceStatus::Underpaid,
                InvoiceStatus::Pending,
            ) => Some(WebhookEventType::InvoiceReorged),
            (InvoiceStatus::Underpaid, InvoiceStatus::Cancelled) if funds_decreased => {
                Some(WebhookEventType::InvoiceReorged)
            }
            (_, InvoiceStatus::Detected) => Some(WebhookEventType::InvoiceDetected),
            (_, InvoiceStatus::Confirming) => Some(WebhookEventType::InvoiceConfirming),
            (_, InvoiceStatus::Paid) => Some(WebhookEventType::InvoicePaid),
            (_, InvoiceStatus::Underpaid) => Some(WebhookEventType::InvoiceUnderpaid),
            (_, InvoiceStatus::Expired) => Some(WebhookEventType::InvoiceExpired),
            (_, InvoiceStatus::LatePaid) => Some(WebhookEventType::InvoiceLatePaid),
            (_, InvoiceStatus::Cancelled) => Some(WebhookEventType::InvoiceCancelled),
            (_, InvoiceStatus::Pending) => None,
        }
    } else {
        None
    };

    InvoiceEvaluation {
        new_status,
        received_atomic: received,
        confirmed_atomic: confirmed,
        current_confirmations,
        event,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_invoice(expected: u128, status: InvoiceStatus) -> Invoice {
        Invoice {
            id: "inv_1".into(),
            idempotency_key: None,
            external_id: None,
            network: Network::Testnet,
            chain: Chain::Eth,
            asset: "USDT".into(),
            contract: Some("0x01".into()),
            decimals: 6,
            fiat_currency: Some("USD".into()),
            fiat_amount: Some("100.00".into()),
            locked_rate: Some("1.00".into()),
            expected_atomic: AtomicAmount(expected),
            received_atomic: AtomicAmount::ZERO,
            confirmed_atomic: AtomicAmount::ZERO,
            deposit_address: "0xabc".into(),
            watch_address: "0xabc".into(),
            payment_ref: None,
            payment_uri: "ethereum:0xabc".into(),
            sol_mode: None,
            address_mode: AddressMode::Derived,
            derivation_index: Some(0),
            required_confirmations: 6,
            current_confirmations: 0,
            status,
            webhook_url: Some("https://merchant.test/hook".into()),
            return_url: Some("https://shop.test/order/123".into()),
            metadata: Some(serde_json::json!({"sku": "demo"})),
            resolved_at: None,
            resolved_note: None,
            refund_tx_hash: None,
            cancelled_at: if status == InvoiceStatus::Cancelled {
                Some(300)
            } else {
                None
            },
            expires_at: 1_000,
            watch_until: 87_400,
            created_at: 100,
            updated_at: 100,
        }
    }

    fn sample_payment(amount: u128, confs: u64, status: PaymentStatus) -> PaymentRecord {
        PaymentRecord {
            id: "pay_1".into(),
            invoice_id: "inv_1".into(),
            chain: Chain::Eth,
            network: Network::Testnet,
            tx_hash: "0xtx".into(),
            output_index: 0,
            amount_atomic: AtomicAmount(amount),
            block_height: if confs > 0 { Some(10) } else { None },
            block_hash: if confs > 0 {
                Some("0xblk".into())
            } else {
                None
            },
            confirmations: confs,
            status,
            observed_at: 200,
            updated_at: 200,
        }
    }

    #[test]
    fn transitions_pending_to_detected_confirming_and_paid_with_tolerance() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Pending);

        // 0-conf detected
        let eval1 = evaluate_invoice_state(
            &inv,
            &[sample_payment(99_600_000, 0, PaymentStatus::Detected)],
            500,
            50,
        );
        assert_eq!(eval1.new_status, InvoiceStatus::Detected);
        assert_eq!(eval1.event, Some(WebhookEventType::InvoiceDetected));
        inv.status = eval1.new_status;

        // 3 confirmations -> confirming
        let eval2 = evaluate_invoice_state(
            &inv,
            &[sample_payment(99_600_000, 3, PaymentStatus::Confirming)],
            600,
            50,
        );
        assert_eq!(eval2.new_status, InvoiceStatus::Confirming);
        assert_eq!(eval2.event, Some(WebhookEventType::InvoiceConfirming));
        inv.status = eval2.new_status;

        // 6 confirmations with 0.4% underpay (within 0.5% tolerance) -> Paid
        let eval3 = evaluate_invoice_state(
            &inv,
            &[sample_payment(99_600_000, 6, PaymentStatus::Confirmed)],
            700,
            50,
        );
        assert_eq!(eval3.new_status, InvoiceStatus::Paid);
        assert_eq!(eval3.event, Some(WebhookEventType::InvoicePaid));
    }

    #[test]
    fn handles_multi_tx_partial_underpaid_and_late_payment() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Pending);

        // Expire without payment
        let expired = evaluate_invoice_state(&inv, &[], 1_500, 50);
        assert_eq!(expired.new_status, InvoiceStatus::Expired);
        assert_eq!(expired.event, Some(WebhookEventType::InvoiceExpired));
        inv.status = expired.new_status;

        // Payment arrives in grace window -> LatePaid
        let late = evaluate_invoice_state(
            &inv,
            &[
                sample_payment(60_000_000, 6, PaymentStatus::Confirmed),
                sample_payment(40_000_000, 6, PaymentStatus::Confirmed),
            ],
            2_000,
            50,
        );
        assert_eq!(late.new_status, InvoiceStatus::LatePaid);
        assert_eq!(late.event, Some(WebhookEventType::InvoiceLatePaid));
    }

    #[test]
    fn immediately_flags_confirmed_partial_payment_as_underpaid_and_settles_on_topup() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Pending);

        // Customer withdraws 100 USDT from an exchange with a 10 USDT fee; 90 USDT arrives confirmed -> immediately Underpaid
        let under = evaluate_invoice_state(
            &inv,
            &[sample_payment(90_000_000, 6, PaymentStatus::Confirmed)],
            500,
            50,
        );
        assert_eq!(under.new_status, InvoiceStatus::Underpaid);
        assert_eq!(under.event, Some(WebhookEventType::InvoiceUnderpaid));
        inv.status = under.new_status;

        // Topped up by 10 USDT before expiry -> Paid
        let mut p2 = sample_payment(10_000_000, 6, PaymentStatus::Confirmed);
        p2.tx_hash = "0xtx2".into();
        let paid = evaluate_invoice_state(
            &inv,
            &[
                sample_payment(90_000_000, 6, PaymentStatus::Confirmed),
                p2.clone(),
            ],
            600,
            50,
        );
        assert_eq!(paid.new_status, InvoiceStatus::Paid);

        // Topped up after expiry -> LatePaid (alerts external storefront that inventory may have been released)
        let late = evaluate_invoice_state(
            &inv,
            &[sample_payment(90_000_000, 6, PaymentStatus::Confirmed), p2],
            1_500,
            50,
        );
        assert_eq!(late.new_status, InvoiceStatus::LatePaid);
    }

    #[test]
    fn reorg_reverts_confirming_back_to_pending_and_emits_event() {
        let inv = sample_invoice(100_000_000, InvoiceStatus::Confirming);
        let eval = evaluate_invoice_state(
            &inv,
            &[sample_payment(100_000_000, 0, PaymentStatus::Reorged)],
            500,
            50,
        );
        assert_eq!(eval.new_status, InvoiceStatus::Pending);
        assert_eq!(eval.event, Some(WebhookEventType::InvoiceReorged));
    }

    #[test]
    fn cancelled_invoice_still_catches_late_onchain_deposits() {
        let inv = sample_invoice(100_000_000, InvoiceStatus::Cancelled);

        // No payment -> stays Cancelled even after expiry
        let still_cancelled = evaluate_invoice_state(&inv, &[], 2_000, 50);
        assert_eq!(still_cancelled.new_status, InvoiceStatus::Cancelled);
        assert_eq!(still_cancelled.event, None);

        // Partial payment lands after cancel -> Underpaid alert so funds are never lost silently
        let partial = evaluate_invoice_state(
            &inv,
            &[sample_payment(40_000_000, 1, PaymentStatus::Confirming)],
            500,
            50,
        );
        assert_eq!(partial.new_status, InvoiceStatus::Underpaid);
        assert_eq!(partial.event, Some(WebhookEventType::InvoiceUnderpaid));

        // Full confirmed payment lands after cancel -> LatePaid so merchant reviews/refunds
        let late = evaluate_invoice_state(
            &inv,
            &[sample_payment(100_000_000, 6, PaymentStatus::Confirmed)],
            500,
            50,
        );
        assert_eq!(late.new_status, InvoiceStatus::LatePaid);
        assert_eq!(late.event, Some(WebhookEventType::InvoiceLatePaid));
    }

    #[test]
    fn expired_invoice_cannot_resurrect_to_paid_via_unconfirmed_poll() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Expired);
        // Poll 1: full deposit arrives unconfirmed after expiry -> must NOT become Confirming/Detected
        let mut p_unconf = sample_payment(100_000_000, 1, PaymentStatus::Confirming);
        p_unconf.observed_at = 2_000;
        let eval1 = evaluate_invoice_state(&inv, &[p_unconf], 2_000, 50);
        assert_eq!(eval1.new_status, InvoiceStatus::Expired);
        inv.status = eval1.new_status;

        // Poll 2: deposit confirms -> must become LatePaid, NEVER Paid
        let mut p_conf = sample_payment(100_000_000, 6, PaymentStatus::Confirmed);
        p_conf.observed_at = 2_000;
        let eval2 = evaluate_invoice_state(&inv, &[p_conf], 2_100, 50);
        assert_eq!(eval2.new_status, InvoiceStatus::LatePaid);
        assert_eq!(eval2.event, Some(WebhookEventType::InvoiceLatePaid));
    }

    #[test]
    fn cancelled_invoice_cannot_resurrect_to_paid_via_underpaid_step() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Cancelled);
        // Step 1: partial payment before expiry transitions Cancelled -> Underpaid
        let eval1 = evaluate_invoice_state(
            &inv,
            &[sample_payment(40_000_000, 1, PaymentStatus::Confirming)],
            500,
            50,
        );
        assert_eq!(eval1.new_status, InvoiceStatus::Underpaid);
        inv.status = eval1.new_status;

        // Step 2: remainder confirmed BEFORE expiry -> still LatePaid because cancelled_at is set
        let mut p2 = sample_payment(60_000_000, 6, PaymentStatus::Confirmed);
        p2.tx_hash = "0xtx2".into();
        let eval2 = evaluate_invoice_state(
            &inv,
            &[sample_payment(40_000_000, 6, PaymentStatus::Confirmed), p2],
            600,
            50,
        );
        assert_eq!(eval2.new_status, InvoiceStatus::LatePaid);
    }

    #[test]
    fn zero_confirmed_never_settles_paid_even_with_extreme_tolerance() {
        let inv = sample_invoice(100_000_000, InvoiceStatus::Pending);
        let eval = evaluate_invoice_state(&inv, &[], 500, 10_000);
        assert_eq!(eval.new_status, InvoiceStatus::Pending);
        assert_eq!(eval.event, None);
    }

    #[test]
    fn dust_prepayment_before_expiry_cannot_bypass_expiry_for_late_completion() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Pending);
        // Step 1: attacker sends 1 atomic unit of dust 1 second before expires_at (1000)
        let mut dust = sample_payment(1, 0, PaymentStatus::Detected);
        dust.observed_at = 999;
        let eval1 = evaluate_invoice_state(&inv, &[dust.clone()], 999, 50);
        assert_eq!(eval1.new_status, InvoiceStatus::Detected);
        inv.status = eval1.new_status;

        // Step 2: after expiry (t=1010), attacker sends the remaining 99_999_999 and both confirm
        dust.status = PaymentStatus::Confirmed;
        dust.confirmations = 6;
        let mut rest = sample_payment(99_999_999, 6, PaymentStatus::Confirmed);
        rest.tx_hash = "0xtx_late".into();
        rest.observed_at = 1008;
        let eval2 = evaluate_invoice_state(&inv, &[dust, rest], 1010, 50);
        assert_eq!(
            eval2.new_status,
            InvoiceStatus::LatePaid,
            "funding completed after expires_at must settle as LatePaid, never Paid"
        );
        assert_eq!(eval2.event, Some(WebhookEventType::InvoiceLatePaid));
    }

    #[test]
    fn underpaid_reorg_back_to_pending_emits_invoice_reorged_webhook() {
        let inv = sample_invoice(100_000_000, InvoiceStatus::Underpaid);
        let mut p = sample_payment(40_000_000, 0, PaymentStatus::Reorged);
        p.observed_at = 500;
        let eval = evaluate_invoice_state(&inv, &[p], 600, 50);
        assert_eq!(eval.new_status, InvoiceStatus::Pending);
        assert_eq!(eval.event, Some(WebhookEventType::InvoiceReorged));
    }

    #[test]
    fn unconfirmed_pre_expiry_tx_cannot_pin_post_expiry_confirmed_tx_as_paid() {
        let mut inv = sample_invoice(100_000_000, InvoiceStatus::Confirming);
        inv.expires_at = 1_000;
        let mut tx1_unconf = sample_payment(100_000_000, 0, PaymentStatus::Detected);
        tx1_unconf.tx_hash = "0xunconf_pre".into();
        tx1_unconf.observed_at = 990;
        let mut tx2_conf = sample_payment(100_000_000, 6, PaymentStatus::Confirmed);
        tx2_conf.tx_hash = "0xconf_late".into();
        tx2_conf.observed_at = 1_050;

        let eval = evaluate_invoice_state(&inv, &[tx1_unconf, tx2_conf], 1_060, 50);
        assert_eq!(
            eval.new_status,
            InvoiceStatus::LatePaid,
            "post-expiry confirmed tx must settle as LatePaid even when an unconfirmed tx existed before expiry"
        );
        assert_eq!(eval.current_confirmations, 6);
        assert_eq!(eval.event, Some(WebhookEventType::InvoiceLatePaid));
    }

    #[test]
    fn cancelled_and_expired_underpaid_topups_avoid_spurious_reorg_and_duplicate_expired() {
        let mut cancelled_under = sample_invoice(100_000_000, InvoiceStatus::Underpaid);
        cancelled_under.cancelled_at = Some(500);
        cancelled_under.received_atomic = AtomicAmount(40_000_000);
        cancelled_under.confirmed_atomic = AtomicAmount(40_000_000);
        let mut p1 = sample_payment(40_000_000, 6, PaymentStatus::Confirmed);
        p1.tx_hash = "0xp1".into();
        p1.observed_at = 600;
        let mut p2 = sample_payment(60_000_000, 0, PaymentStatus::Detected);
        p2.tx_hash = "0xp2".into();
        p2.observed_at = 700;
        let eval_c = evaluate_invoice_state(&cancelled_under, &[p1.clone(), p2.clone()], 710, 50);
        assert_eq!(eval_c.new_status, InvoiceStatus::Underpaid);
        assert_eq!(eval_c.event, None);

        let mut expired_under = sample_invoice(100_000_000, InvoiceStatus::Underpaid);
        expired_under.expires_at = 500;
        expired_under.received_atomic = AtomicAmount(40_000_000);
        expired_under.confirmed_atomic = AtomicAmount(40_000_000);
        let eval_e = evaluate_invoice_state(&expired_under, &[p1, p2], 710, 50);
        assert_eq!(eval_e.new_status, InvoiceStatus::Underpaid);
        assert_eq!(eval_e.event, None);
    }
}
