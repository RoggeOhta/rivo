use reqwest::Url;
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Constant-time byte comparison to prevent timing side channels on API / Admin keys.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn constant_time_matches_any(provided: &str, candidates: &[String]) -> bool {
    let mut matched = false;
    for candidate in candidates {
        if !candidate.is_empty() && constant_time_eq(provided.as_bytes(), candidate.as_bytes()) {
            matched = true;
        }
    }
    matched
}

/// Validates basic HTTP(S) URL syntax (used for both return_url and webhook_url).
pub fn parse_http_url(raw: &str) -> Result<Url, String> {
    if raw.len() > 2048 {
        return Err("URL must be <= 2048 chars".into());
    }
    let parsed = Url::parse(raw).map_err(|e| format!("invalid URL: {e}"))?;
    match parsed.scheme() {
        "http" | "https" => {}
        other => {
            return Err(format!(
                "unsupported URL scheme '{other}'; use http or https"
            ));
        }
    }
    if parsed.host_str().is_none() {
        return Err("URL must include a host".into());
    }
    Ok(parsed)
}

#[derive(Debug, Clone)]
pub struct WebhookSsrfPolicy {
    pub allow_private_webhooks: bool,
    pub allowed_hosts: Vec<String>,
}

/// Validates a webhook URL against host allowlists and SSRF IP restrictions (including DNS resolution).
pub async fn validate_webhook_url(raw: &str, policy: &WebhookSsrfPolicy) -> Result<(), String> {
    let parsed = parse_http_url(raw)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "webhook URL must contain a host".to_string())?
        .trim_end_matches('.')
        .to_ascii_lowercase();

    if !policy.allowed_hosts.is_empty() && !host_matches_allowlist(&host, &policy.allowed_hosts) {
        return Err(format!(
            "webhook host '{host}' is not in server.webhook_allowed_hosts"
        ));
    }

    if policy.allow_private_webhooks {
        return Ok(());
    }

    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err(format!(
            "webhook host '{host}' is blocked by SSRF policy (local host)"
        ));
    }

    // Direct IP literal check first (handles IPv4 & bracketed IPv6)
    let stripped_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped_host.parse::<IpAddr>() {
        if is_restricted_ip(ip) {
            return Err(format!(
                "webhook target IP {ip} is blocked by SSRF policy (private/loopback/link-local)"
            ));
        }
        return Ok(());
    }

    // Resolve DNS and ensure EVERY returned IP is globally routable (guards against DNS rebinding to private IPs)
    let port = parsed.port_or_known_default().unwrap_or(443);
    let addrs = tokio::net::lookup_host((host.as_str(), port))
        .await
        .map_err(|e| format!("failed to resolve webhook host '{host}': {e}"))?;

    let mut count = 0usize;
    for sock in addrs {
        count += 1;
        if is_restricted_ip(sock.ip()) {
            return Err(format!(
                "webhook host '{host}' resolved to restricted IP {} (blocked by SSRF policy)",
                sock.ip()
            ));
        }
    }
    if count == 0 {
        return Err(format!("webhook host '{host}' did not resolve to any IP"));
    }

    Ok(())
}

pub fn host_matches_allowlist(host: &str, allowlist: &[String]) -> bool {
    let host_lc = host.trim_end_matches('.').to_ascii_lowercase();
    for entry in allowlist {
        let pat = entry.trim().trim_end_matches('.').to_ascii_lowercase();
        if pat.is_empty() {
            continue;
        }
        if let Some(suffix) = pat.strip_prefix("*.") {
            if host_lc == suffix || host_lc.ends_with(&format!(".{suffix}")) {
                return true;
            }
        } else if host_lc == pat {
            return true;
        }
    }
    false
}

pub fn is_restricted_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_restricted_ipv4(v4),
        IpAddr::V6(v6) => is_restricted_ipv6(v6),
    }
}

fn is_restricted_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Carrier-Grade NAT 100.64.0.0/10
        || (oct[0] == 100 && (oct[1] & 0b1100_0000) == 64)
        // Reserved / benchmarking 198.18.0.0/15
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        // Current network 0.0.0.0/8
        || oct[0] == 0
        // Reserved 240.0.0.0/4
        || oct[0] >= 240
}

fn is_restricted_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_restricted_ipv4(v4);
    }
    let segs = ip.segments();
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        // Unique Local Address fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

/// Lightweight in-memory sliding-window rate limiter keyed by bucket (e.g. client IP or API key).
#[derive(Clone)]
pub struct RateLimiter {
    max_per_window: u32,
    window: Duration,
    buckets: Arc<Mutex<HashMap<String, VecDeque<Instant>>>>,
}

impl RateLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        Self {
            max_per_window: max_per_minute,
            window: Duration::from_secs(60),
            buckets: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Returns Ok(()) if permitted, or Err(retry_after_secs) if rate-limited.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        if self.max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());

        // Opportunistic cleanup when map grows large
        if map.len() > 2048 {
            map.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= self.window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        let queue = map.entry(key.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= self.max_per_window as usize {
            let retry_after = queue
                .front()
                .map(|&front| {
                    self.window
                        .saturating_sub(now.duration_since(front))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            return Err(retry_after);
        }

        queue.push_back(now);
        Ok(())
    }

    /// Read-only check whether `key` has already reached the window limit (used for auth brute-force lockout).
    pub fn is_limited(&self, key: &str) -> Option<u64> {
        if self.max_per_window == 0 {
            return None;
        }
        let now = Instant::now();
        let mut map = self.buckets.lock().unwrap_or_else(|e| e.into_inner());
        let queue = map.get_mut(key)?;
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= self.max_per_window as usize {
            let retry_after = queue
                .front()
                .map(|&front| {
                    self.window
                        .saturating_sub(now.duration_since(front))
                        .as_secs()
                        .max(1)
                })
                .unwrap_or(1);
            Some(retry_after)
        } else {
            None
        }
    }
}

/// Bounded RAII connection tracker for public SSE streams (prevents FD/memory exhaustion DoS).
#[derive(Clone)]
pub struct SseTracker {
    max_global: usize,
    max_per_invoice: usize,
    state: Arc<Mutex<SseCounts>>,
}

#[derive(Default)]
struct SseCounts {
    global: usize,
    per_invoice: HashMap<String, usize>,
}

pub struct SseGuard {
    invoice_id: String,
    state: Arc<Mutex<SseCounts>>,
}

impl Drop for SseGuard {
    fn drop(&mut self) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.global = s.global.saturating_sub(1);
        if let Some(count) = s.per_invoice.get_mut(&self.invoice_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                s.per_invoice.remove(&self.invoice_id);
            }
        }
    }
}

impl SseTracker {
    pub fn new(max_global: usize, max_per_invoice: usize) -> Self {
        Self {
            max_global,
            max_per_invoice,
            state: Arc::new(Mutex::new(SseCounts::default())),
        }
    }

    pub fn try_acquire(&self, invoice_id: &str) -> Result<SseGuard, &'static str> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.max_global > 0 && s.global >= self.max_global {
            return Err("too many active SSE connections globally");
        }
        let per = s.per_invoice.get(invoice_id).copied().unwrap_or(0);
        if self.max_per_invoice > 0 && per >= self.max_per_invoice {
            return Err("too many active SSE connections for this invoice");
        }
        s.global += 1;
        *s.per_invoice.entry(invoice_id.to_string()).or_insert(0) += 1;
        Ok(SseGuard {
            invoice_id: invoice_id.to_string(),
            state: self.state.clone(),
        })
    }
}

/// Apply symmetric random jitter (`±pct%`) to a base duration to avoid metronomic polling fingerprints.
pub fn jittered_duration(base: Duration, pct: u32) -> Duration {
    let base_ms = base.as_millis().min(u128::from(u64::MAX)) as u64;
    if base_ms == 0 || pct == 0 {
        return base;
    }
    let clamped_pct = pct.min(50) as u64;
    let delta = base_ms.saturating_mul(clamped_pct) / 100;
    if delta == 0 {
        return base;
    }
    let low = base_ms.saturating_sub(delta).max(500);
    let high = base_ms.saturating_add(delta).max(low);
    let sampled = rand::Rng::gen_range(&mut rand::thread_rng(), low..=high);
    Duration::from_millis(sampled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_time_eq_works() {
        assert!(constant_time_eq(b"secret-123", b"secret-123"));
        assert!(!constant_time_eq(b"secret-123", b"secret-124"));
        assert!(!constant_time_eq(b"secret", b"secret-123"));
        assert!(constant_time_matches_any("k2", &["k1".into(), "k2".into()]));
        assert!(!constant_time_matches_any(
            "k3",
            &["k1".into(), "k2".into()]
        ));
    }

    #[test]
    fn ssrf_blocks_private_loopback_metadata_and_mapped_ipv6() {
        assert!(is_restricted_ip("127.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("10.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("172.16.5.1".parse().unwrap()));
        assert!(is_restricted_ip("192.168.1.1".parse().unwrap()));
        assert!(is_restricted_ip("169.254.169.254".parse().unwrap()));
        assert!(is_restricted_ip("100.64.0.1".parse().unwrap()));
        assert!(is_restricted_ip("::1".parse().unwrap()));
        assert!(is_restricted_ip("fe80::1".parse().unwrap()));
        assert!(is_restricted_ip("fc00::1".parse().unwrap()));
        assert!(is_restricted_ip("::ffff:169.254.169.254".parse().unwrap()));

        assert!(!is_restricted_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_restricted_ip("8.8.8.8".parse().unwrap()));
        assert!(!is_restricted_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn host_allowlist_supports_exact_and_wildcard_suffix() {
        let list = vec!["shop.example.com".into(), "*.partner.io".into()];
        assert!(host_matches_allowlist("shop.example.com", &list));
        assert!(host_matches_allowlist("api.partner.io", &list));
        assert!(host_matches_allowlist("partner.io", &list));
        assert!(!host_matches_allowlist("evilpartner.io", &list));
        assert!(!host_matches_allowlist("other.com", &list));
    }

    #[test]
    fn jittered_duration_stays_within_bounds() {
        let base = Duration::from_secs(10);
        for _ in 0..64 {
            let d = jittered_duration(base, 25);
            assert!(d >= Duration::from_millis(7_500));
            assert!(d <= Duration::from_millis(12_500));
        }
        assert_eq!(jittered_duration(base, 0), base);
    }

    #[tokio::test]
    async fn validate_webhook_url_blocks_localhost_and_metadata_ip() {
        let strict = WebhookSsrfPolicy {
            allow_private_webhooks: false,
            allowed_hosts: vec![],
        };
        assert!(
            validate_webhook_url("http://127.0.0.1:9000/hook", &strict)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://169.254.169.254/latest/meta-data/", &strict)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("http://localhost:8080/cb", &strict)
                .await
                .is_err()
        );
        assert!(
            validate_webhook_url("https://1.1.1.1/hook", &strict)
                .await
                .is_ok()
        );

        let permissive = WebhookSsrfPolicy {
            allow_private_webhooks: true,
            allowed_hosts: vec![],
        };
        assert!(
            validate_webhook_url("http://127.0.0.1:9000/hook", &permissive)
                .await
                .is_ok()
        );
    }

    #[test]
    fn rate_limiter_enforces_window_limit() {
        let rl = RateLimiter::new(2);
        assert!(rl.check("merchant-a").is_ok());
        assert!(rl.check("merchant-a").is_ok());
        assert!(rl.check("merchant-a").is_err());
        assert!(rl.check("merchant-b").is_ok());
    }

    #[test]
    fn sse_tracker_enforces_per_invoice_and_global_limits_and_releases_on_drop() {
        let tracker = SseTracker::new(3, 2);
        let g1 = tracker.try_acquire("inv_1").unwrap();
        let g2 = tracker.try_acquire("inv_1").unwrap();
        assert!(tracker.try_acquire("inv_1").is_err()); // per-invoice limit = 2
        let g3 = tracker.try_acquire("inv_2").unwrap();
        assert!(tracker.try_acquire("inv_3").is_err()); // global limit = 3
        drop(g1);
        let g4 = tracker.try_acquire("inv_1").unwrap();
        drop((g2, g3, g4));
        assert!(tracker.try_acquire("inv_3").is_ok());
    }
}
