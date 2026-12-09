use crate::domain::DomainError;
use rust_decimal::Decimal;
use rust_decimal::prelude::ToPrimitive;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct AtomicAmount(pub u128);

impl AtomicAmount {
    pub const ZERO: Self = Self(0);

    pub fn saturating_add(self, rhs: Self) -> Self {
        Self(self.0.saturating_add(rhs.0))
    }

    /// Minimum accepted amount after deducting underpayment tolerance (basis points, 10000 = 100%)
    pub fn min_accepted_with_tolerance(self, tolerance_bps: u32) -> Self {
        let clamped_bps = u128::from(tolerance_bps.min(10_000));
        let allowance = self.0 / 10_000 * clamped_bps + (self.0 % 10_000) * clamped_bps / 10_000;
        Self(self.0.saturating_sub(allowance))
    }

    /// Format as a human-readable decimal string (trimming trailing zeros)
    pub fn format_decimal(self, decimals: u8) -> String {
        if decimals == 0 {
            return self.0.to_string();
        }
        let scale = pow10_u128(decimals).unwrap_or(1);
        let whole = self.0 / scale;
        let frac = self.0 % scale;
        if frac == 0 {
            return whole.to_string();
        }
        let frac_padded = format!("{:0width$}", frac, width = decimals as usize);
        let frac_trimmed = frac_padded.trim_end_matches('0');
        format!("{whole}.{frac_trimmed}")
    }

    /// Parse a decimal crypto amount string into atomic units (flooring at precision — safe for upper-bound caps)
    pub fn parse_decimal_floor(input: &str, decimals: u8) -> Result<Self, DomainError> {
        let dec = Decimal::from_str(input.trim())
            .map_err(|_| DomainError::InvalidInput(format!("invalid decimal amount: {input}")))?;
        Self::from_decimal_floor(dec, decimals)
    }

    /// Convert a non-negative Decimal crypto amount to atomic units (floor-rounded for caps)
    pub fn from_decimal_floor(amount: Decimal, decimals: u8) -> Result<Self, DomainError> {
        if amount < Decimal::ZERO {
            return Err(DomainError::InvalidInput(
                "amount must be non-negative".into(),
            ));
        }
        if amount.is_zero() {
            return Ok(Self::ZERO);
        }
        let scale = pow10_decimal(decimals)?;
        let scaled = amount
            .checked_mul(scale)
            .ok_or_else(|| DomainError::Overflow("decimal scaling overflow".into()))?;
        let floored = scaled.floor();
        let atomic = floored
            .to_u128()
            .ok_or_else(|| DomainError::Overflow("atomic amount exceeds u128".into()))?;
        Ok(Self(atomic))
    }

    /// Convert atomic units to an exact Decimal in human units (for cross-chain normalized accounting).
    /// Uses `try_from_i128_with_scale` so values >= 2^96 return `Err(DomainError::Overflow)` instead of panicking.
    pub fn to_decimal(self, decimals: u8) -> Result<Decimal, DomainError> {
        if decimals > 28 {
            return Err(DomainError::InvalidInput(format!(
                "unsupported decimals {decimals} (max 28)"
            )));
        }
        let raw_i128 = i128::try_from(self.0)
            .map_err(|_| DomainError::Overflow("atomic amount exceeds i128".into()))?;
        Decimal::try_from_i128_with_scale(raw_i128, u32::from(decimals))
            .map_err(|_| DomainError::Overflow("atomic amount exceeds Decimal 96-bit mantissa".into()))
    }

    /// Parse a decimal crypto amount string into atomic units without silent rounding (required for outgoing payouts).
    /// Rejects inputs with fractional precision exceeding `decimals` so outgoing transfers never silently overpay.
    pub fn parse_decimal_exact(input: &str, decimals: u8) -> Result<Self, DomainError> {
        let dec = Decimal::from_str(input.trim())
            .map_err(|_| DomainError::InvalidInput(format!("invalid decimal amount: {input}")))?;
        Self::from_decimal_exact(dec, decimals)
    }

    /// Convert a positive Decimal crypto amount to atomic units strictly without rounding.
    pub fn from_decimal_exact(amount: Decimal, decimals: u8) -> Result<Self, DomainError> {
        if amount <= Decimal::ZERO {
            return Err(DomainError::InvalidInput("amount must be positive".into()));
        }
        let scale = pow10_decimal(decimals)?;
        let scaled = amount
            .checked_mul(scale)
            .ok_or_else(|| DomainError::Overflow("decimal scaling overflow".into()))?;
        if !scaled.fract().is_zero() {
            return Err(DomainError::InvalidInput(format!(
                "amount exceeds asset precision ({decimals} decimals)"
            )));
        }
        let atomic = scaled
            .to_u128()
            .ok_or_else(|| DomainError::Overflow("atomic amount exceeds u128".into()))?;
        if atomic == 0 {
            return Err(DomainError::InvalidInput(
                "amount must be at least 1 atomic unit".into(),
            ));
        }
        Ok(Self(atomic))
    }

    /// Parse a decimal crypto amount string into atomic units (rounding up at precision)
    pub fn parse_decimal_ceil(input: &str, decimals: u8) -> Result<Self, DomainError> {
        let dec = Decimal::from_str(input.trim())
            .map_err(|_| DomainError::InvalidInput(format!("invalid decimal amount: {input}")))?;
        Self::from_decimal_ceil(dec, decimals)
    }

    /// Convert a Decimal crypto amount to atomic units (ceiling-rounded to avoid shortfall)
    pub fn from_decimal_ceil(amount: Decimal, decimals: u8) -> Result<Self, DomainError> {
        if amount <= Decimal::ZERO {
            return Err(DomainError::InvalidInput("amount must be positive".into()));
        }
        let scale = pow10_decimal(decimals)?;
        let scaled = amount
            .checked_mul(scale)
            .ok_or_else(|| DomainError::Overflow("decimal scaling overflow".into()))?;
        let ceiled = scaled.ceil();
        let atomic = ceiled
            .to_u128()
            .ok_or_else(|| DomainError::Overflow("atomic amount exceeds u128".into()))?;
        if atomic == 0 {
            return Err(DomainError::InvalidInput(
                "amount rounds to zero atomic units".into(),
            ));
        }
        Ok(Self(atomic))
    }

    /// Fiat amount / exchange rate (1 asset = rate fiat) -> atomic units (ceiling-rounded)
    pub fn from_fiat_ceil(
        fiat_amount: Decimal,
        rate_fiat_per_asset: Decimal,
        decimals: u8,
    ) -> Result<Self, DomainError> {
        if fiat_amount <= Decimal::ZERO {
            return Err(DomainError::InvalidInput(
                "fiat_amount must be positive".into(),
            ));
        }
        if rate_fiat_per_asset <= Decimal::ZERO {
            return Err(DomainError::InvalidInput(
                "exchange rate must be positive".into(),
            ));
        }
        let crypto_dec = fiat_amount
            .checked_div(rate_fiat_per_asset)
            .ok_or_else(|| DomainError::Overflow("fiat conversion division overflow".into()))?;
        Self::from_decimal_ceil(crypto_dec, decimals)
    }

    pub fn parse_atomic_str(s: &str) -> Result<Self, DomainError> {
        s.parse::<u128>()
            .map(Self)
            .map_err(|_| DomainError::InvalidInput(format!("invalid atomic integer: {s}")))
    }
}

impl fmt::Display for AtomicAmount {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

pub fn pow10_u128(exp: u8) -> Result<u128, DomainError> {
    10u128
        .checked_pow(u32::from(exp))
        .ok_or_else(|| DomainError::Overflow(format!("10^{exp} overflows u128")))
}

fn pow10_decimal(exp: u8) -> Result<Decimal, DomainError> {
    if exp > 28 {
        return Err(DomainError::Overflow(format!(
            "decimals {exp} exceeds rust_decimal precision"
        )));
    }
    let mut val = Decimal::ONE;
    for _ in 0..exp {
        val = val
            .checked_mul(Decimal::TEN)
            .ok_or_else(|| DomainError::Overflow("decimal power overflow".into()))?;
    }
    Ok(val)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_and_parses_decimals_accurately() {
        let one_eth = AtomicAmount::parse_decimal_ceil("1.25", 18).unwrap();
        assert_eq!(one_eth.0, 1_250_000_000_000_000_000);
        assert_eq!(one_eth.format_decimal(18), "1.25");

        let usdt = AtomicAmount::parse_decimal_ceil("10.0000001", 6).unwrap();
        assert_eq!(usdt.0, 10_000_001); // Rounded up (ceil)
        assert_eq!(usdt.format_decimal(6), "10.000001");
    }

    #[test]
    fn converts_fiat_to_atomic_rounding_up() {
        // $100 / $3000 per ETH = 0.033333333333333333... ETH -> ceil at 18 decimals
        let fiat = Decimal::from_str("100").unwrap();
        let rate = Decimal::from_str("3000").unwrap();
        let eth = AtomicAmount::from_fiat_ceil(fiat, rate, 18).unwrap();
        assert_eq!(eth.0, 33_333_333_333_333_334);
    }

    #[test]
    fn computes_tolerance_without_overflow() {
        let amt = AtomicAmount(100_000_000_000_000_000_000); // 100 ETH
        // 50 bps = 0.5%
        let min_ok = amt.min_accepted_with_tolerance(50);
        assert_eq!(min_ok.0, 99_500_000_000_000_000_000);
    }

    #[test]
    fn to_decimal_returns_overflow_error_above_96_bits_without_panicking() {
        // 2^96 exceeds rust_decimal's 96-bit mantissa; must return Err, never panic
        assert!(AtomicAmount(1u128 << 96).to_decimal(6).is_err());
        assert!(AtomicAmount(u128::MAX).to_decimal(18).is_err());
        assert!(AtomicAmount(100).to_decimal(29).is_err());
        assert_eq!(
            AtomicAmount(123_456_789).to_decimal(6).unwrap(),
            Decimal::from_str("123.456789").unwrap()
        );
    }

    #[test]
    fn parse_decimal_exact_rejects_sub_atomic_overpayment() {
        assert_eq!(
            AtomicAmount::parse_decimal_exact("10.123456", 6).unwrap().0,
            10_123_456
        );
        assert!(AtomicAmount::parse_decimal_exact("10.0000001", 6).is_err());
        assert!(AtomicAmount::parse_decimal_exact("0.00000001", 6).is_err());
        assert!(AtomicAmount::parse_decimal_exact("0", 6).is_err());
    }
}
