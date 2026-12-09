use crate::config::PricingConfig;
use crate::domain::ChainError;
use chrono::Utc;
use reqwest::Client;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::warn;

#[derive(Debug, Clone, Serialize)]
pub struct PriceQuote {
    pub asset: String,
    pub fiat: String,
    pub rate: Decimal,
    pub source: String,
    pub fetched_at: i64,
}

#[derive(Clone)]
pub struct PricingService {
    http: Client,
    cfg: PricingConfig,
    cache: Arc<RwLock<HashMap<(String, String), PriceQuote>>>,
}

impl PricingService {
    pub fn new(http: Client, cfg: PricingConfig) -> Self {
        Self {
            http,
            cfg,
            cache: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub async fn get_rate(&self, asset: &str, fiat: &str) -> Result<PriceQuote, ChainError> {
        let quote = self.get_spot_rate(asset, fiat).await?;
        Ok(self.apply_spread(quote))
    }

    fn apply_spread(&self, mut quote: PriceQuote) -> PriceQuote {
        let is_stable = matches!(quote.asset.as_str(), "USDT" | "USDC");
        let bps = if is_stable {
            self.cfg.stablecoin_spread_bps
        } else {
            self.cfg.spread_bps
        };
        if bps > 0 && quote.rate > Decimal::ZERO {
            // Effective rate = spot * 10_000 / (10_000 + bps) => crypto_amount = fiat / effective_rate = (fiat / spot) * (1 + bps/10_000)
            let num = quote.rate * Decimal::from(10_000u32);
            let den = Decimal::from(10_000u32 + bps);
            quote.rate = (num / den).round_dp(8).normalize();
            quote.source = format!("{}+{}bps", quote.source, bps);
        }
        quote
    }

    async fn get_spot_rate(&self, asset: &str, fiat: &str) -> Result<PriceQuote, ChainError> {
        let asset_up = asset.trim().to_ascii_uppercase();
        let fiat_up = fiat.trim().to_ascii_uppercase();
        let now = Utc::now().timestamp();

        if self.cfg.stablecoin_peg_usd
            && fiat_up == "USD"
            && matches!(asset_up.as_str(), "USDT" | "USDC")
        {
            return Ok(PriceQuote {
                asset: asset_up,
                fiat: fiat_up,
                rate: Decimal::ONE,
                source: "peg".into(),
                fetched_at: now,
            });
        }

        let key = (asset_up.clone(), fiat_up.clone());
        if let Some(cached) = self.cache.read().await.get(&key).cloned()
            && now - cached.fetched_at <= self.cfg.cache_ttl_secs as i64
        {
            return Ok(cached);
        }

        // Try providers in order: Kraken (includes XMR) -> Binance (no XMR) -> CoinGecko (full coverage)
        let mut errors = Vec::new();

        match self.fetch_kraken(&asset_up, &fiat_up).await {
            Ok(Some(rate)) => {
                return Ok(self.store_cache(key, rate, "kraken", now).await);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "kraken price fetch failed, trying fallback");
                errors.push(format!("kraken: {e}"));
            }
        }

        match self.fetch_binance(&asset_up, &fiat_up).await {
            Ok(Some(rate)) => {
                return Ok(self.store_cache(key, rate, "binance", now).await);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "binance price fetch failed, trying fallback");
                errors.push(format!("binance: {e}"));
            }
        }

        match self.fetch_coingecko(&asset_up, &fiat_up).await {
            Ok(Some(rate)) => {
                return Ok(self.store_cache(key, rate, "coingecko", now).await);
            }
            Ok(None) => {}
            Err(e) => {
                warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "coingecko price fetch failed");
                errors.push(format!("coingecko: {e}"));
            }
        }

        // When all live providers fail, fall back to cached rate if within max_stale_secs
        if let Some(cached) = self.cache.read().await.get(&key).cloned()
            && now - cached.fetched_at <= self.cfg.max_stale_secs as i64
        {
            warn!(
                asset = %asset_up,
                fiat = %fiat_up,
                stale_secs = now - cached.fetched_at,
                "all live price providers failed; serving stale cached rate"
            );
            return Ok(cached);
        }

        Err(ChainError::Transient(format!(
            "failed to fetch {asset_up}/{fiat_up} rate: {}",
            errors.join("; ")
        )))
    }

    pub async fn snapshot(&self) -> Vec<PriceQuote> {
        let mut list: Vec<_> = self.cache.read().await.values().cloned().collect();
        list.sort_by(|a, b| a.asset.cmp(&b.asset).then(a.fiat.cmp(&b.fiat)));
        list
    }

    async fn store_cache(
        &self,
        key: (String, String),
        rate: Decimal,
        source: &str,
        now: i64,
    ) -> PriceQuote {
        let quote = PriceQuote {
            asset: key.0.clone(),
            fiat: key.1.clone(),
            rate,
            source: source.into(),
            fetched_at: now,
        };
        self.cache.write().await.insert(key, quote.clone());
        quote
    }

    async fn fetch_kraken(&self, asset: &str, fiat: &str) -> Result<Option<Decimal>, String> {
        if !matches!(fiat, "USD" | "EUR") {
            return Ok(None);
        }
        let pair = match (asset, fiat) {
            ("ETH", "USD") => "ETHUSD",
            ("ETH", "EUR") => "ETHEUR",
            ("POL" | "MATIC", "USD") => "POLUSD",
            ("POL" | "MATIC", "EUR") => "POLEUR",
            ("TRX", "USD") => "TRXUSD",
            ("TRX", "EUR") => "TRXEUR",
            ("SOL", "USD") => "SOLUSD",
            ("SOL", "EUR") => "SOLEUR",
            ("XMR", "USD") => "XMRUSD",
            ("XMR", "EUR") => "XMREUR",
            ("USDT", "USD") => "USDTUSD",
            ("USDT", "EUR") => "USDTEUR",
            ("USDC", "USD") => "USDCUSD",
            ("USDC", "EUR") => "USDCEUR",
            _ => return Ok(None),
        };

        #[derive(Deserialize)]
        struct KrakenResp {
            error: Vec<String>,
            result: Option<HashMap<String, KrakenTicker>>,
        }
        #[derive(Deserialize)]
        struct KrakenTicker {
            c: Vec<String>, // last trade closed [price, lot volume]
        }

        let url = format!("https://api.kraken.com/0/public/Ticker?pair={pair}");
        let resp: KrakenResp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;

        if !resp.error.is_empty() {
            return Err(resp.error.join(", "));
        }
        let price_str = resp
            .result
            .and_then(|m| m.into_values().next())
            .and_then(|t| t.c.into_iter().next())
            .ok_or_else(|| "empty kraken ticker".to_string())?;
        let dec = Decimal::from_str(&price_str).map_err(|e| e.to_string())?;
        Ok(Some(dec))
    }

    async fn fetch_binance(&self, asset: &str, fiat: &str) -> Result<Option<Decimal>, String> {
        // Binance delisted XMR and spot pairs are primarily quoted in USDT/EUR
        if asset == "XMR" {
            return Ok(None);
        }
        let symbol = match (asset, fiat) {
            ("ETH", "USD") => "ETHUSDT",
            ("ETH", "EUR") => "ETHEUR",
            ("BNB", "USD") => "BNBUSDT",
            ("BNB", "EUR") => "BNBEUR",
            ("POL" | "MATIC", "USD") => "POLUSDT",
            ("POL" | "MATIC", "EUR") => "POLEUR",
            ("TRX", "USD") => "TRXUSDT",
            ("SOL", "USD") => "SOLUSDT",
            ("SOL", "EUR") => "SOLEUR",
            ("USDC", "USD") => "USDCUSDT",
            _ => return Ok(None),
        };

        #[derive(Deserialize)]
        struct BinancePrice {
            price: String,
        }

        let url = format!("https://api.binance.com/api/v3/ticker/price?symbol={symbol}");
        let resp: BinancePrice = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;
        let dec = Decimal::from_str(&resp.price).map_err(|e| e.to_string())?;
        Ok(Some(dec))
    }

    async fn fetch_coingecko(&self, asset: &str, fiat: &str) -> Result<Option<Decimal>, String> {
        let coin_id = match asset {
            "ETH" => "ethereum",
            "BNB" => "binancecoin",
            "POL" | "MATIC" => "polygon-ecosystem-token",
            "TRX" => "tron",
            "SOL" => "solana",
            "XMR" => "monero",
            "USDT" => "tether",
            "USDC" => "usd-coin",
            _ => return Ok(None),
        };
        let vs = fiat.to_ascii_lowercase();
        let url = format!(
            "https://api.coingecko.com/api/v3/simple/price?ids={coin_id}&vs_currencies={vs}"
        );

        let body: HashMap<String, HashMap<String, serde_json::Value>> = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .json()
            .await
            .map_err(|e| e.to_string())?;

        let raw = body
            .get(coin_id)
            .and_then(|m| m.get(&vs))
            .ok_or_else(|| "missing coingecko price field".to_string())?;
        let s = raw.to_string();
        let dec = Decimal::from_str(s.trim_matches('"')).map_err(|e| e.to_string())?;
        Ok(Some(dec))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spread_applies_separately_to_volatile_and_stablecoins() {
        let cfg = PricingConfig {
            cache_ttl_secs: 30,
            max_stale_secs: 300,
            stablecoin_peg_usd: true,
            quote_fiat_currencies: vec!["USD".into()],
            spread_bps: 100,          // +1% on volatile
            stablecoin_spread_bps: 0, // 0% on stablecoins
        };
        let svc = PricingService::new(Client::new(), cfg);

        let eth = svc.apply_spread(PriceQuote {
            asset: "ETH".into(),
            fiat: "USD".into(),
            rate: Decimal::from(2020),
            source: "kraken".into(),
            fetched_at: 0,
        });
        assert_eq!(eth.rate, Decimal::from(2000));
        assert_eq!(eth.source, "kraken+100bps");

        let usdt = svc.apply_spread(PriceQuote {
            asset: "USDT".into(),
            fiat: "USD".into(),
            rate: Decimal::ONE,
            source: "peg".into(),
            fetched_at: 0,
        });
        assert_eq!(usdt.rate, Decimal::ONE);
        assert_eq!(usdt.source, "peg");
    }
}
