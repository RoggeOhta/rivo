pub mod amount;
pub mod invoice;
pub mod payout;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

pub use amount::AtomicAmount;
pub use invoice::{
    CheckoutSession, Invoice, InvoiceEvaluation, InvoiceStatus, PaymentRecord, PaymentStatus,
    WebhookEventType, evaluate_invoice_state,
};
pub use payout::{
    LimitScope, Payout, PayoutKind, PayoutPolicy, PayoutStatus, PayoutWebhookEventType,
    PolicyApprovalOutcome, daily_limit_scope, evaluate_payout_policy,
    evaluate_payout_policy_decimal, evaluate_payout_policy_dual_decimal, validate_chain_address,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Eth,
    Bsc,
    Base,
    Arbitrum,
    Polygon,
    Tron,
    Sol,
    Xmr,
}

impl Chain {
    pub fn as_str(&self) -> &'static str {
        match self {
            Chain::Eth => "eth",
            Chain::Bsc => "bsc",
            Chain::Base => "base",
            Chain::Arbitrum => "arbitrum",
            Chain::Polygon => "polygon",
            Chain::Tron => "tron",
            Chain::Sol => "sol",
            Chain::Xmr => "xmr",
        }
    }

    pub fn is_evm(&self) -> bool {
        matches!(
            self,
            Chain::Eth | Chain::Bsc | Chain::Base | Chain::Arbitrum | Chain::Polygon
        )
    }

    /// Global derivation counter namespace: all EVM chains share a single monotonic `"evm"` index sequence
    /// so cross-chain wrong-network deposits can never collide with another order's address.
    pub fn derivation_counter_key(&self) -> &'static str {
        if self.is_evm() { "evm" } else { self.as_str() }
    }

    pub fn native_symbol(&self) -> &'static str {
        match self {
            Chain::Eth | Chain::Base | Chain::Arbitrum => "ETH",
            Chain::Bsc => "BNB",
            Chain::Polygon => "POL",
            Chain::Tron => "TRX",
            Chain::Sol => "SOL",
            Chain::Xmr => "XMR",
        }
    }

    pub fn evm_chain_id(&self, network: Network) -> Option<u64> {
        match (network, self) {
            (Network::Mainnet, Chain::Eth) => Some(1),
            (Network::Testnet, Chain::Eth) => Some(11_155_111), // Sepolia
            (Network::Mainnet, Chain::Bsc) => Some(56),
            (Network::Testnet, Chain::Bsc) => Some(97), // BSC Testnet
            (Network::Mainnet, Chain::Base) => Some(8_453),
            (Network::Testnet, Chain::Base) => Some(84_532), // Base Sepolia
            (Network::Mainnet, Chain::Arbitrum) => Some(42_161),
            (Network::Testnet, Chain::Arbitrum) => Some(421_614), // Arbitrum Sepolia
            (Network::Mainnet, Chain::Polygon) => Some(137),
            (Network::Testnet, Chain::Polygon) => Some(80_002), // Polygon Amoy
            _ => None,
        }
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Chain {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "eth" | "ethereum" => Ok(Chain::Eth),
            "bsc" | "bnb" => Ok(Chain::Bsc),
            "base" => Ok(Chain::Base),
            "arbitrum" | "arb" => Ok(Chain::Arbitrum),
            "polygon" | "matic" | "pol" => Ok(Chain::Polygon),
            "tron" | "trx" => Ok(Chain::Tron),
            "sol" | "solana" => Ok(Chain::Sol),
            "xmr" | "monero" => Ok(Chain::Xmr),
            _ => Err(DomainError::InvalidInput(format!("unsupported chain: {s}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Testnet,
    Mainnet,
}

impl Network {
    pub fn as_str(&self) -> &'static str {
        match self {
            Network::Testnet => "testnet",
            Network::Mainnet => "mainnet",
        }
    }

    pub fn chain_network_label(&self, chain: Chain) -> &'static str {
        match (self, chain) {
            (Network::Testnet, Chain::Eth) => "sepolia",
            (Network::Mainnet, Chain::Eth) => "mainnet",
            (Network::Testnet, Chain::Bsc) => "bsc-testnet",
            (Network::Mainnet, Chain::Bsc) => "bsc-mainnet",
            (Network::Testnet, Chain::Base) => "base-sepolia",
            (Network::Mainnet, Chain::Base) => "base-mainnet",
            (Network::Testnet, Chain::Arbitrum) => "arbitrum-sepolia",
            (Network::Mainnet, Chain::Arbitrum) => "arbitrum-one",
            (Network::Testnet, Chain::Polygon) => "polygon-amoy",
            (Network::Mainnet, Chain::Polygon) => "polygon-pos",
            (Network::Testnet, Chain::Tron) => "nile",
            (Network::Mainnet, Chain::Tron) => "mainnet",
            (Network::Testnet, Chain::Sol) => "devnet",
            (Network::Mainnet, Chain::Sol) => "mainnet-beta",
            (Network::Testnet, Chain::Xmr) => "stagenet",
            (Network::Mainnet, Chain::Xmr) => "mainnet",
        }
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Network {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "testnet" => Ok(Network::Testnet),
            "mainnet" => Ok(Network::Mainnet),
            _ => Err(DomainError::InvalidInput(format!("invalid network: {s}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SolMode {
    Reference,
    Derived,
}

impl SolMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            SolMode::Reference => "reference",
            SolMode::Derived => "derived",
        }
    }
}

impl fmt::Display for SolMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for SolMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_ascii_lowercase().as_str() {
            "reference" => Ok(SolMode::Reference),
            "derived" => Ok(SolMode::Derived),
            _ => Err(DomainError::InvalidInput(format!("invalid sol_mode: {s}"))),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AssetSpec {
    pub chain: Chain,
    pub network: Network,
    pub symbol: String,
    pub contract: Option<String>,
    pub decimals: u8,
    pub required_confirmations: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AddressMode {
    #[default]
    Derived,
    TreasuryAmount,
}

impl AddressMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            AddressMode::Derived => "derived",
            AddressMode::TreasuryAmount => "treasury_amount",
        }
    }
}

impl fmt::Display for AddressMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for AddressMode {
    type Err = DomainError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "derived" => Ok(AddressMode::Derived),
            "treasury_amount" | "treasury" | "amount_suffix" => Ok(AddressMode::TreasuryAmount),
            _ => Err(DomainError::InvalidInput(format!(
                "invalid address_mode: {s}"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DepositTarget {
    pub deposit_address: String,
    pub watch_address: String,
    pub payment_ref: Option<String>,
    pub payment_uri: String,
    pub sol_mode: Option<SolMode>,
    pub address_mode: AddressMode,
    /// Present when `address_mode == TreasuryAmount` adjusted the invoice's exact atomic amount with a unique suffix
    pub adjusted_expected_atomic: Option<AtomicAmount>,
    pub derivation_index: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct ObservedTransfer {
    pub tx_hash: String,
    pub output_index: i64,
    pub amount: AtomicAmount,
    pub block_height: Option<i64>,
    pub block_hash: Option<String>,
    pub confirmations: u64,
    pub is_confirmed: bool,
    /// Optional Monero one-time stealth output public key `P` (hex) for Burning Bug deduplication
    pub stealth_key: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("arithmetic overflow: {0}")]
    Overflow(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ChainError {
    #[error("transient error: {0}")]
    Transient(String),
    #[error("permanent error: {0}")]
    Permanent(String),
}

impl ChainError {
    pub fn is_transient(&self) -> bool {
        matches!(self, ChainError::Transient(_))
    }
}
