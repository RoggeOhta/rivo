use crate::config::PricingConfig;
use crate::domain::ChainError;
use chrono::Utc;
use reqwest::Client;
use rust_decimal::Decimal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Mutex, RwLock};
use tracing::warn;

#[derive(Debug, Clone, Serialize)]
pub struct PriceQuote {
    pub asset: String,
    pub fiat: String,
    pub rate: Decimal,
    pub source: String,
    pub fetched_at: i64,
}

const FX_CACHE_TTL_SECS: i64 = 3_600;
const FX_MAX_STALE_SECS: i64 = 86_400;
const FX_ERR_BACKOFF_SECS: i64 = 60;
const FAST_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
struct FxRatesCache {
    fetched_at: i64,
    rates: HashMap<String, Decimal>,
}

#[derive(Clone)]
pub struct PricingService {
    http: Client,
    cfg: PricingConfig,
    cache: Arc<RwLock<HashMap<(String, String), PriceQuote>>>,
    fx_cache: Arc<RwLock<Option<FxRatesCache>>>,
    fx_refresh_lock: Arc<Mutex<Option<i64>>>,
}

impl PricingService {
    pub fn new(http: Client, cfg: PricingConfig) -> Self {
        Self {
            http,
            cfg,
            cache: Arc::new(RwLock::new(HashMap::new())),
            fx_cache: Arc::new(RwLock::new(None)),
            fx_refresh_lock: Arc::new(Mutex::new(None)),
        }
    }

    /// Warm FX or batched CoinGecko rates before fanning out multi-asset quote requests (e.g. `/v1/rates` & `/v1/checkout/sessions`).
    pub async fn prefetch_rates(&self, assets: &[String], fiat: &str) {
        let fiat_up = fiat.trim().to_ascii_uppercase();
        if fiat_up == "USD" || assets.is_empty() {
            return;
        }
        // Pre-warm the 1-hour USD->fiat FX table once so parallel asset quotes don't stampede upstream APIs.
        // Never bypass direct multi-CEX cross-checking for EUR with an unverified single-source CoinGecko batch!
        if self.get_usd_fx_rate_with_ts(&fiat_up).await.is_ok() || fiat_up == "EUR" {
            return;
        }
        // Fallback: single batched CoinGecko request for all missing assets instead of N individual calls
        let now = Utc::now().timestamp();
        let uncached: Vec<String> = {
            let guard = self.cache.read().await;
            assets
                .iter()
                .map(|a| a.trim().to_ascii_uppercase())
                .filter(|sym| {
                    guard
                        .get(&(sym.clone(), fiat_up.clone()))
                        .is_none_or(|c| now - c.fetched_at > self.cfg.cache_ttl_secs as i64)
                })
                .collect()
        };
        if !uncached.is_empty()
            && let Ok(batch) = self.fetch_coingecko_batch(&uncached, &fiat_up).await
        {
            let mut guard = self.cache.write().await;
            for (sym, rate) in batch {
                guard.insert(
                    (sym.clone(), fiat_up.clone()),
                    PriceQuote {
                        asset: sym,
                        fiat: fiat_up.clone(),
                        rate,
                        source: "coingecko".into(),
                        fetched_at: now,
                    },
                );
            }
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
            let den = Decimal::from(10_000u32 + bps);
            if let Some(num) = quote.rate.checked_mul(Decimal::from(10_000u32))
                && let Some(adj) = num.checked_div(den)
            {
                let rounded = adj.round_dp(8).normalize();
                if rounded > Decimal::ZERO {
                    quote.rate = rounded;
                    quote.source = format!("{}+{}bps", quote.source, bps);
                }
            }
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

        // Try providers in order:
        // 1. Direct CEX spot feeds: Kraken (USD/EUR, incl. XMR) -> Binance (USD/EUR) -> OKX (USD)
        // 2. For non-USD fiats (e.g. CNY), derive from USD spot × cached USD FX table (avoids CoinGecko 429 single-point failure)
        // 3. CoinGecko fallback -> bounded stale cache
        let mut errors = Vec::new();

        // Query Kraken & Binance concurrently with tight per-provider timeouts so a single
        // stalled exchange never stalls fallback, and cross-check deviation when both respond.
        let (kraken_res, binance_res) = tokio::join!(
            self.fetch_kraken(&asset_up, &fiat_up),
            self.fetch_binance(&asset_up, &fiat_up),
        );
        let mut live_quotes: Vec<(Decimal, &'static str)> = Vec::new();
        match kraken_res {
            Ok(Some(rate)) => live_quotes.push((rate, "kraken")),
            Ok(None) => {}
            Err(e) => {
                warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "kraken price fetch failed");
                errors.push(format!("kraken: {e}"));
            }
        }
        match binance_res {
            Ok(Some(rate)) => live_quotes.push((rate, "binance")),
            Ok(None) => {}
            Err(e) => {
                warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "binance price fetch failed");
                errors.push(format!("binance: {e}"));
            }
        }
        let max_spread = Decimal::new(110, 2); // 1.10x
        let within_10pct = |a: Decimal, b: Decimal| -> bool {
            let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
            lo.checked_mul(max_spread).is_some_and(|lim| hi <= lim)
        };

        let mut okx_attempted = false;
        if live_quotes.len() == 2 {
            let (r1, _) = live_quotes[0];
            let (r2, _) = live_quotes[1];
            // Reject > 10% single-exchange glitch/wick unless a 3rd tie-breaker (OKX) agrees with one of them
            if within_10pct(r1, r2)
                && let Some(sum) = r1.checked_add(r2)
                && let Some(avg) = sum.checked_div(Decimal::from(2))
            {
                return Ok(self
                    .store_cache(key, avg.round_dp(8).normalize(), "kraken+binance", now)
                    .await);
            }
            warn!(
                asset = %asset_up,
                fiat = %fiat_up,
                kraken = %r1,
                binance = %r2,
                "exchange spot price divergence >10%; consulting OKX tie-breaker"
            );
            okx_attempted = true;
            if let Ok(Some(r3)) = self.fetch_okx(&asset_up, &fiat_up).await {
                let mut three = [r1, r2, r3];
                three.sort();
                // Require the median to agree within 10% with at least one neighbor (reject 3-way chaos like 100/400/1000)
                if within_10pct(three[0], three[1]) || within_10pct(three[1], three[2]) {
                    return Ok(self
                        .store_cache(key, three[1], "median(kraken,binance,okx)", now)
                        .await);
                }
                warn!(
                    asset = %asset_up,
                    fiat = %fiat_up,
                    quotes = ?three,
                    "3-way exchange spot divergence >10%; rejecting median"
                );
            }
            errors.push(format!(
                "spot divergence >10% between kraken ({r1}) and binance ({r2})"
            ));
        } else if let Some((rate, src)) = live_quotes.into_iter().next() {
            // Cross-check single-exchange quote (e.g. BNB/USD where Kraken has no pair, or when one CEX errored)
            // against OKX whenever OKX supports the pair.
            okx_attempted = true;
            if let Ok(Some(r_okx)) = self.fetch_okx(&asset_up, &fiat_up).await {
                if within_10pct(rate, r_okx)
                    && let Some(sum) = rate.checked_add(r_okx)
                    && let Some(avg) = sum.checked_div(Decimal::from(2))
                {
                    return Ok(self
                        .store_cache(
                            key,
                            avg.round_dp(8).normalize(),
                            &format!("{src}+okx"),
                            now,
                        )
                        .await);
                }
                warn!(
                    asset = %asset_up,
                    fiat = %fiat_up,
                    primary = %rate,
                    okx = %r_okx,
                    "single-exchange vs OKX divergence >10%; rejecting quote"
                );
                errors.push(format!(
                    "spot divergence >10% between {src} ({rate}) and okx ({r_okx})"
                ));
            } else {
                return Ok(self.store_cache(key, rate, src, now).await);
            }
        }

        if !okx_attempted {
            match self.fetch_okx(&asset_up, &fiat_up).await {
                Ok(Some(rate)) => {
                    return Ok(self.store_cache(key, rate, "okx", now).await);
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "okx price fetch failed, trying fallback");
                    errors.push(format!("okx: {e}"));
                }
            }
        }

        if fiat_up != "USD" {
            match self.derive_via_usd_fx(&asset_up, &fiat_up).await {
                Ok(Some((rate, src, effective_fetched_at))) => {
                    // Reject stale derived FX rates beyond `max_stale_secs` (falling back to CoinGecko)
                    if now.saturating_sub(effective_fetched_at) <= self.cfg.max_stale_secs as i64 {
                        return Ok(self
                            .store_cache(key, rate, &src, effective_fetched_at)
                            .await);
                    }
                    warn!(
                        asset = %asset_up,
                        fiat = %fiat_up,
                        age_secs = now.saturating_sub(effective_fetched_at),
                        "derived USD*FX rate exceeds max_stale_secs; trying coingecko"
                    );
                    errors.push("usd-fx: stale FX rate exceeded max_stale_secs".into());
                }
                Ok(None) => {}
                Err(e) => {
                    warn!(asset = %asset_up, fiat = %fiat_up, error = %e, "usd-fx price derivation failed, trying coingecko");
                    errors.push(format!("usd-fx: {e}"));
                }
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

    /// Returns cached quotes filtered to `fiat`, bounded by `max_stale_secs`, with configured spread applied.
    pub async fn snapshot_for_fiat(&self, fiat: &str) -> Vec<PriceQuote> {
        let fiat_up = fiat.trim().to_ascii_uppercase();
        let now = Utc::now().timestamp();
        let max_stale = self.cfg.max_stale_secs as i64;
        let mut list: Vec<_> = self
            .cache
            .read()
            .await
            .values()
            .filter(|q| q.fiat == fiat_up && now - q.fetched_at <= max_stale && q.rate > Decimal::ZERO)
            .cloned()
            .map(|q| self.apply_spread(q))
            .collect();
        list.sort_by(|a, b| a.asset.cmp(&b.asset));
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
        let raw_resp = self
            .http
            .get(url)
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let resp: KrakenResp = read_json_bounded(raw_resp).await?;

        if !resp.error.is_empty() {
            return Err(resp.error.join(", "));
        }
        let price_str = resp
            .result
            .and_then(|m| m.into_values().next())
            .and_then(|t| t.c.into_iter().next())
            .ok_or_else(|| "empty kraken ticker".to_string())?;
        let dec = Decimal::from_str(&price_str).map_err(|e| e.to_string())?;
        if dec <= Decimal::ZERO {
            return Err(format!("non-positive kraken rate: {dec}"));
        }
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
        let raw_resp = self
            .http
            .get(url)
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let resp: BinancePrice = read_json_bounded(raw_resp).await?;
        let dec = Decimal::from_str(&resp.price).map_err(|e| e.to_string())?;
        if dec <= Decimal::ZERO {
            return Err(format!("non-positive binance rate: {dec}"));
        }
        Ok(Some(dec))
    }

    async fn fetch_okx(&self, asset: &str, fiat: &str) -> Result<Option<Decimal>, String> {
        if fiat != "USD" {
            return Ok(None);
        }
        let inst_id = match asset {
            "ETH" => "ETH-USDT",
            "BNB" => "BNB-USDT",
            "POL" | "MATIC" => "POL-USDT",
            "TRX" => "TRX-USDT",
            "SOL" => "SOL-USDT",
            "USDC" => "USDC-USDT",
            _ => return Ok(None),
        };

        #[derive(Deserialize)]
        struct OkxResp {
            #[serde(default)]
            data: Vec<OkxTicker>,
        }
        #[derive(Deserialize)]
        struct OkxTicker {
            last: String,
        }

        let url = format!("https://www.okx.com/api/v5/market/ticker?instId={inst_id}");
        let raw_resp = self
            .http
            .get(url)
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let resp: OkxResp = read_json_bounded(raw_resp).await?;
        let last = resp
            .data
            .into_iter()
            .next()
            .ok_or_else(|| "empty okx ticker".to_string())?
            .last;
        let dec = Decimal::from_str(&last).map_err(|e| e.to_string())?;
        if dec <= Decimal::ZERO {
            return Err(format!("non-positive okx rate: {dec}"));
        }
        Ok(Some(dec))
    }

    async fn derive_via_usd_fx(
        &self,
        asset: &str,
        fiat: &str,
    ) -> Result<Option<(Decimal, String, i64)>, String> {
        let (fx, fx_fetched_at) = self.get_usd_fx_rate_with_ts(fiat).await?;
        let usd_quote = Box::pin(self.get_spot_rate(asset, "USD"))
            .await
            .map_err(|e| e.to_string())?;
        let converted = usd_quote
            .rate
            .checked_mul(fx)
            .ok_or_else(|| "derived FX multiplication overflow".to_string())?
            .round_dp(8)
            .normalize();
        if converted <= Decimal::ZERO {
            return Err("derived FX rate was non-positive".into());
        }
        // Preserve the older of `usd_quote.fetched_at` and `fx_fetched_at` (clamped by FX TTL)
        // so 24h-stale FX rates are never laundered into `now`.
        let effective_ts = usd_quote.fetched_at.min(fx_fetched_at.saturating_add(FX_CACHE_TTL_SECS));
        Ok(Some((
            converted,
            format!("{}*fx", usd_quote.source),
            effective_ts,
        )))
    }

    /// Public helper for normalizing a non-USD fiat amount into USD (used for consistent USD min/max bounds).
    pub async fn fiat_to_usd(&self, fiat: &str, amount: Decimal) -> Result<Decimal, String> {
        let fiat_up = fiat.trim().to_ascii_uppercase();
        if fiat_up == "USD" {
            return Ok(amount);
        }
        let fx = match self.get_usd_fx_rate_with_ts(&fiat_up).await {
            Ok((rate, _)) => rate,
            Err(fx_err) => {
                // For EUR, fall back to direct Kraken stablecoin/EUR spot rate when FX upstreams are down
                if fiat_up == "EUR"
                    && let Ok(Some(eur_per_usd)) = self.fetch_kraken("USDT", "EUR").await
                    && eur_per_usd > Decimal::ZERO
                {
                    eur_per_usd
                } else {
                    return Err(fx_err);
                }
            }
        };
        if fx <= Decimal::ZERO {
            return Err(format!("non-positive USD/{fiat_up} FX rate"));
        }
        amount
            .checked_div(fx)
            .map(|v| v.round_dp(6))
            .ok_or_else(|| "fiat-to-USD division overflow".into())
    }

    async fn get_usd_fx_rate_with_ts(&self, fiat: &str) -> Result<(Decimal, i64), String> {
        let now = Utc::now().timestamp();
        if let Some(cached) = self.fx_cache.read().await.as_ref()
            && now - cached.fetched_at <= FX_CACHE_TTL_SECS
            && let Some(&rate) = cached.rates.get(fiat)
        {
            return Ok((rate, cached.fetched_at));
        }

        // Single-flight refresh lock + 60s error backoff prevents parallel checkout quotes from
        // repeatedly blocking 6s per request when upstream FX APIs are down.
        let mut last_err_ts = self.fx_refresh_lock.lock().await;
        let now = Utc::now().timestamp();
        if let Some(cached) = self.fx_cache.read().await.as_ref()
            && now - cached.fetched_at <= FX_CACHE_TTL_SECS
            && let Some(&rate) = cached.rates.get(fiat)
        {
            return Ok((rate, cached.fetched_at));
        }
        if let Some(err_ts) = *last_err_ts
            && now.saturating_sub(err_ts) < FX_ERR_BACKOFF_SECS
        {
            if let Some(cached) = self.fx_cache.read().await.as_ref()
                && now - cached.fetched_at <= FX_MAX_STALE_SECS
                && let Some(&rate) = cached.rates.get(fiat)
            {
                return Ok((rate, cached.fetched_at));
            }
            return Err("FX upstream temporarily in error backoff".into());
        }

        let fetched = match self.fetch_fx_open_er().await {
            Ok(rates) => Ok(rates),
            Err(e1) => match self.fetch_fx_frankfurter().await {
                Ok(rates) => Ok(rates),
                Err(e2) => Err(format!("open-er: {e1}; frankfurter: {e2}")),
            },
        };

        match fetched {
            Ok(rates) => {
                *last_err_ts = None;
                let maybe_rate = rates.get(fiat).copied();
                *self.fx_cache.write().await = Some(FxRatesCache {
                    fetched_at: now,
                    rates,
                });
                maybe_rate
                    .map(|r| (r, now))
                    .ok_or_else(|| format!("FX provider does not quote USD/{fiat}"))
            }
            Err(err) => {
                *last_err_ts = Some(now);
                if let Some(cached) = self.fx_cache.read().await.as_ref()
                    && now - cached.fetched_at <= FX_MAX_STALE_SECS
                    && let Some(&rate) = cached.rates.get(fiat)
                {
                    warn!(fiat, error = %err, "live FX fetch failed; serving stale cached USD FX rate");
                    return Ok((rate, cached.fetched_at));
                }
                Err(err)
            }
        }
    }

    async fn fetch_fx_open_er(&self) -> Result<HashMap<String, Decimal>, String> {
        #[derive(Deserialize)]
        struct OpenErResp {
            rates: HashMap<String, serde_json::Value>,
        }
        let raw_resp = self
            .http
            .get("https://open.er-api.com/v6/latest/USD")
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let resp: OpenErResp = read_json_bounded(raw_resp).await?;
        Ok(parse_fx_rates_map(resp.rates))
    }

    async fn fetch_fx_frankfurter(&self) -> Result<HashMap<String, Decimal>, String> {
        #[derive(Deserialize)]
        struct FrankfurterResp {
            rates: HashMap<String, serde_json::Value>,
        }
        let raw_resp = self
            .http
            .get("https://api.frankfurter.app/latest?from=USD")
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let resp: FrankfurterResp = read_json_bounded(raw_resp).await?;
        Ok(parse_fx_rates_map(resp.rates))
    }

    async fn fetch_coingecko_batch(
        &self,
        assets: &[String],
        fiat: &str,
    ) -> Result<HashMap<String, Decimal>, String> {
        let mut id_to_syms: HashMap<&'static str, Vec<String>> = HashMap::new();
        for asset in assets {
            let sym = asset.trim().to_ascii_uppercase();
            if let Some(cid) = coingecko_coin_id(&sym) {
                id_to_syms.entry(cid).or_default().push(sym);
            }
        }
        if id_to_syms.is_empty() {
            return Ok(HashMap::new());
        }
        let mut ids: Vec<&str> = id_to_syms.keys().copied().collect();
        ids.sort_unstable();
        let vs = fiat.to_ascii_lowercase();
        let url = format!(
            "https://api.coingecko.com/api/v3/simple/price?ids={}&vs_currencies={vs}",
            ids.join(",")
        );

        let raw_resp = self
            .http
            .get(url)
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let body: HashMap<String, HashMap<String, serde_json::Value>> =
            read_json_bounded(raw_resp).await?;

        let mut out = HashMap::new();
        for (cid, syms) in id_to_syms {
            if let Some(raw) = body.get(cid).and_then(|m| m.get(&vs)) {
                let s = raw.to_string();
                if let Ok(dec) = Decimal::from_str(s.trim_matches('"'))
                    && dec > Decimal::ZERO
                {
                    for sym in syms {
                        out.insert(sym, dec);
                    }
                }
            }
        }
        Ok(out)
    }

    async fn fetch_coingecko(&self, asset: &str, fiat: &str) -> Result<Option<Decimal>, String> {
        let Some(coin_id) = coingecko_coin_id(asset) else {
            return Ok(None);
        };
        let vs = fiat.to_ascii_lowercase();
        let url = format!(
            "https://api.coingecko.com/api/v3/simple/price?ids={coin_id}&vs_currencies={vs}"
        );

        let raw_resp = self
            .http
            .get(url)
            .timeout(FAST_UPSTREAM_TIMEOUT)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?;
        let body: HashMap<String, HashMap<String, serde_json::Value>> =
            read_json_bounded(raw_resp).await?;

        let raw = body
            .get(coin_id)
            .and_then(|m| m.get(&vs))
            .ok_or_else(|| "missing coingecko price field".to_string())?;
        let s = raw.to_string();
        let dec = Decimal::from_str(s.trim_matches('"')).map_err(|e| e.to_string())?;
        if dec <= Decimal::ZERO {
            return Err(format!("non-positive coingecko rate: {dec}"));
        }
        Ok(Some(dec))
    }
}

const MAX_PRICE_RESPONSE_BYTES: usize = 256 * 1024;

async fn read_json_bounded<T: serde::de::DeserializeOwned>(
    mut resp: reqwest::Response,
) -> Result<T, String> {
    if let Some(len) = resp.content_length()
        && len as usize > MAX_PRICE_RESPONSE_BYTES
    {
        return Err(format!(
            "price feed response exceeds {} byte limit",
            MAX_PRICE_RESPONSE_BYTES
        ));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if buf.len().saturating_add(chunk.len()) > MAX_PRICE_RESPONSE_BYTES {
            return Err(format!(
                "price feed response exceeds {} byte limit",
                MAX_PRICE_RESPONSE_BYTES
            ));
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&buf).map_err(|e| e.to_string())
}

fn coingecko_coin_id(asset: &str) -> Option<&'static str> {
    match asset {
        "ETH" => Some("ethereum"),
        "BNB" => Some("binancecoin"),
        "POL" | "MATIC" => Some("polygon-ecosystem-token"),
        "TRX" => Some("tron"),
        "SOL" => Some("solana"),
        "XMR" => Some("monero"),
        "USDT" => Some("tether"),
        "USDC" => Some("usd-coin"),
        _ => None,
    }
}

fn parse_fx_rates_map(raw: HashMap<String, serde_json::Value>) -> HashMap<String, Decimal> {
    let mut out = HashMap::with_capacity(raw.len() + 1);
    out.insert("USD".into(), Decimal::ONE);
    for (k, v) in raw {
        let s = v.to_string();
        if let Ok(dec) = Decimal::from_str(s.trim_matches('"'))
            && dec > Decimal::ZERO
        {
            out.insert(k.to_ascii_uppercase(), dec);
        }
    }
    out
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

    #[tokio::test]
    async fn usd_primary_fx_derives_non_usd_stablecoin_rate_without_coingecko() {
        let cfg = PricingConfig {
            cache_ttl_secs: 30,
            max_stale_secs: 300,
            stablecoin_peg_usd: true,
            quote_fiat_currencies: vec!["USD".into(), "CNY".into(), "EUR".into()],
            spread_bps: 0,
            stablecoin_spread_bps: 0,
        };
        let svc = PricingService::new(Client::new(), cfg);
        let mut fx_rates = HashMap::new();
        fx_rates.insert("CNY".into(), Decimal::from_str("7.25").unwrap());
        fx_rates.insert("EUR".into(), Decimal::from_str("0.92").unwrap());
        *svc.fx_cache.write().await = Some(FxRatesCache {
            fetched_at: Utc::now().timestamp(),
            rates: fx_rates,
        });

        let (rate, src, _ts) = svc.derive_via_usd_fx("USDT", "CNY").await.unwrap().unwrap();
        assert_eq!(rate, Decimal::from_str("7.25").unwrap());
        assert_eq!(src, "peg*fx");

        let parsed = parse_fx_rates_map(HashMap::from([
            ("cny".into(), serde_json::json!(7.24)),
            ("eur".into(), serde_json::json!("0.915")),
            ("bad".into(), serde_json::json!(-1)),
        ]));
        assert_eq!(parsed.get("USD"), Some(&Decimal::ONE));
        assert_eq!(parsed.get("CNY"), Some(&Decimal::from_str("7.24").unwrap()));
        assert_eq!(
            parsed.get("EUR"),
            Some(&Decimal::from_str("0.915").unwrap())
        );
        assert!(!parsed.contains_key("BAD"));
    }
}
