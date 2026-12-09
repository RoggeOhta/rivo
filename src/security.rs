use reqwest::{Client, Url};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_RATE_LIMIT_BUCKETS: usize = 8_192;
const RATE_LIMIT_PRUNE_INTERVAL: Duration = Duration::from_secs(10);

/// Constant-time byte comparison to prevent timing side channels on API / Admin / Signer keys.
/// Compares fixed-length SHA-256 digests with a black-box accumulator so neither length nor prefix leaks.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let da = Sha256::digest(a);
    let db = Sha256::digest(b);
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(da[i] ^ db[i]);
    }
    let len_eq = a.len() == b.len();
    std::hint::black_box(diff == 0) && len_eq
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
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("URL must not contain embedded credentials".into());
    }
    Ok(parsed)
}

/// Strips query parameters and fragments from a URL before writing to logs or alert channels.
pub fn sanitize_url_for_log(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(mut u) => {
            u.set_query(None);
            u.set_fragment(None);
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.to_string()
        }
        Err(_) => "<invalid-url>".into(),
    }
}

#[derive(Debug, Clone)]
pub struct WebhookSsrfPolicy {
    pub allow_private_webhooks: bool,
    pub allowed_hosts: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct ResolvedWebhookTarget {
    pub host: String,
    pub addrs: Vec<SocketAddr>,
    pub pin_dns: bool,
}

/// Fail-closed DNS resolver that ONLY returns the pre-validated `SocketAddr`s for the exact
/// pinned hostname and rejects any unexpected lookup (preventing trailing-dot FQDN or redirect
/// fallback to system DNS).
struct PinnedDnsResolver {
    host: String,
    addrs: Vec<SocketAddr>,
}

impl reqwest::dns::Resolve for PinnedDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let req_host = name.as_str().to_string();
        let matched = !self.addrs.is_empty() && req_host.eq_ignore_ascii_case(&self.host);
        let addrs = if matched {
            Some(self.addrs.clone())
        } else {
            None
        };
        Box::pin(async move {
            match addrs {
                Some(list) => {
                    let iter: reqwest::dns::Addrs = Box::new(list.into_iter());
                    Ok(iter)
                }
                None => Err(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("fail-closed SSRF DNS resolver blocked lookup for '{req_host}'"),
                )) as Box<dyn std::error::Error + Send + Sync>),
            }
        })
    }
}

/// Validates a webhook URL against host allowlists and SSRF IP restrictions, returning the
/// DNS-resolved `SocketAddr`s so callers can pin them on a fail-closed outbound HTTP client
/// (eliminating DNS-rebinding TOCTOU and trailing-dot FQDN pinning bypasses).
pub async fn resolve_and_validate_webhook_url(
    raw: &str,
    policy: &WebhookSsrfPolicy,
) -> Result<ResolvedWebhookTarget, String> {
    let parsed = parse_http_url(raw)?;
    let raw_host = parsed
        .host_str()
        .ok_or_else(|| "webhook URL must contain a host".to_string())?;
    if raw_host.ends_with('.') {
        return Err(format!(
            "webhook host '{raw_host}' must not contain trailing dots"
        ));
    }
    let host = raw_host.to_ascii_lowercase();

    if !policy.allowed_hosts.is_empty() && !host_matches_allowlist(&host, &policy.allowed_hosts) {
        return Err(format!(
            "webhook host '{host}' is not in server.webhook_allowed_hosts"
        ));
    }

    if policy.allow_private_webhooks {
        return Ok(ResolvedWebhookTarget {
            host,
            addrs: Vec::new(),
            pin_dns: false,
        });
    }

    if host == "localhost" || host.ends_with(".localhost") || host.ends_with(".local") {
        return Err(format!(
            "webhook host '{host}' is blocked by SSRF policy (local host)"
        ));
    }

    // Direct IP literal check first (handles IPv4 & bracketed IPv6)
    let port = parsed.port_or_known_default().unwrap_or(443);
    let stripped_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = stripped_host.parse::<IpAddr>() {
        if is_restricted_ip(ip) {
            return Err(format!(
                "webhook target IP {ip} is blocked by SSRF policy (private/loopback/link-local)"
            ));
        }
        return Ok(ResolvedWebhookTarget {
            host,
            addrs: vec![SocketAddr::new(ip, port)],
            pin_dns: true,
        });
    }

    // Resolve DNS once with a hard 5s timeout (prevents lame DNS domains from stalling the webhook
    // batch past its 60s lease TTL) and ensure EVERY returned IP is globally routable.
    let addrs = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host.as_str(), port)),
    )
    .await
    .map_err(|_| format!("DNS resolution timed out for webhook host '{host}'"))?
    .map_err(|e| format!("failed to resolve webhook host '{host}': {e}"))?;

    let mut validated = Vec::new();
    for sock in addrs {
        if is_restricted_ip(sock.ip()) {
            return Err(format!(
                "webhook host '{host}' resolved to restricted IP {} (blocked by SSRF policy)",
                sock.ip()
            ));
        }
        validated.push(sock);
    }
    if validated.is_empty() {
        return Err(format!("webhook host '{host}' did not resolve to any IP"));
    }

    Ok(ResolvedWebhookTarget {
        host,
        addrs: validated,
        pin_dns: true,
    })
}

/// Builds a no-redirect, no-proxy HTTP client pinned via a fail-closed DNS resolver to the
/// already-validated `SocketAddr`s so `reqwest` can never re-resolve DNS or route through an
/// ambient proxy to a restricted IP.
pub fn build_pinned_webhook_client(
    target: &ResolvedWebhookTarget,
    fallback: &Client,
    user_agent: &str,
) -> Result<Client, String> {
    if !target.pin_dns {
        return Ok(fallback.clone());
    }
    let resolver = Arc::new(PinnedDnsResolver {
        host: target.host.clone(),
        addrs: target.addrs.clone(),
    });
    Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .user_agent(user_agent)
        .dns_resolver(resolver)
        .build()
        .map_err(|e| format!("failed to build pinned webhook client: {e}"))
}

/// Validates a webhook URL against host allowlists and SSRF IP restrictions (including DNS resolution).
pub async fn validate_webhook_url(raw: &str, policy: &WebhookSsrfPolicy) -> Result<(), String> {
    resolve_and_validate_webhook_url(raw, policy).await.map(|_| ())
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

/// Normalizes an IP address (unwrapping IPv4-mapped IPv6 like `::ffff:127.0.0.1` -> `127.0.0.1`).
pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

/// Normalizes an IP address into a rate-limit/SSE bucket key:
/// IPv4 addresses use their canonical `/32` form, while IPv6 addresses are normalized to `/64`
/// so attackers with a standard residential/VPS `/64` allocation cannot rotate `2^64` addresses
/// to bypass auth brute-force lockout, rate limits, or per-IP SSE connection caps.
pub fn rate_limit_ip_key(ip: IpAddr) -> String {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let mut segs = v6.segments();
            segs[4] = 0;
            segs[5] = 0;
            segs[6] = 0;
            segs[7] = 0;
            format!("{}/64", Ipv6Addr::from(segs))
        }
    }
}

/// Validates an IP literal or CIDR subnet string (e.g. `127.0.0.1`, `::1`, `10.0.0.0/8`, `fd00::/8`).
/// Rejects catch-all `/0` prefixes (`0.0.0.0/0`, `::/0`) so wildcard proxy trust cannot slip past mainnet guards.
pub fn is_valid_ip_or_cidr(entry: &str) -> bool {
    let trimmed = entry.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let Ok(ip) = ip_part.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(prefix) = prefix_part.trim().parse::<u8>() else {
            return false;
        };
        if prefix == 0 {
            return false;
        }
        match ip {
            IpAddr::V4(_) => prefix <= 32,
            IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    (97..=128).contains(&prefix)
                } else {
                    prefix <= 128
                }
            }
        }
    } else {
        trimmed.parse::<IpAddr>().is_ok()
    }
}

/// Returns true if `ip` matches a trusted proxy entry (exact canonical IP or CIDR prefix).
/// Never treats `"*"` or `/0` catch-all CIDRs as matching so misconfigured wildcards cannot enable header spoofing.
pub fn ip_matches_trusted_proxy(ip: IpAddr, entry: &str) -> bool {
    let target = canonical_ip(ip);
    let trimmed = entry.trim();
    if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
        let Ok(net_ip) = ip_part.trim().parse::<IpAddr>() else {
            return false;
        };
        let Ok(raw_prefix) = prefix_part.trim().parse::<u8>() else {
            return false;
        };
        if raw_prefix == 0 {
            return false;
        }
        let (canon_net, prefix) = match net_ip {
            IpAddr::V6(v6) => {
                if let Some(v4) = v6.to_ipv4_mapped() {
                    if raw_prefix <= 96 || raw_prefix > 128 {
                        return false;
                    }
                    (IpAddr::V4(v4), raw_prefix - 96)
                } else {
                    (IpAddr::V6(v6), raw_prefix)
                }
            }
            IpAddr::V4(v4) => (IpAddr::V4(v4), raw_prefix),
        };
        match (target, canon_net) {
            (IpAddr::V4(t), IpAddr::V4(n)) if (1..=32).contains(&prefix) => {
                let mask = !0u32 << (32 - prefix);
                (u32::from(t) & mask) == (u32::from(n) & mask)
            }
            (IpAddr::V6(t), IpAddr::V6(n)) if (1..=128).contains(&prefix) => {
                let mask = !0u128 << (128 - prefix);
                (u128::from(t) & mask) == (u128::from(n) & mask)
            }
            _ => false,
        }
    } else if let Ok(net_ip) = trimmed.parse::<IpAddr>() {
        target == canonical_ip(net_ip)
    } else {
        false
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
        // IETF Protocol Assignments 192.0.0.0/24
        || (oct[0] == 192 && oct[1] == 0 && oct[2] == 0)
        // Reserved / benchmarking 198.18.0.0/15
        || (oct[0] == 198 && (oct[1] == 18 || oct[1] == 19))
        // Current network 0.0.0.0/8
        || oct[0] == 0
        // Reserved 240.0.0.0/4
        || oct[0] >= 240
}

fn is_restricted_ipv6(ip: Ipv6Addr) -> bool {
    // Covers both IPv4-mapped (::ffff:0:0/96) and deprecated IPv4-compatible (::/96, e.g. ::127.0.0.1)
    if let Some(v4) = ip.to_ipv4() {
        return is_restricted_ipv4(v4);
    }
    let segs = ip.segments();
    // NAT64 well-known (64:ff9b::/96) & local-use (64:ff9b:1::/48) can embed arbitrary IPv4 targets
    let is_nat64 = segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0 || segs[2] == 1);
    // IPv4-translated addresses ::ffff:0:0:0/96
    let is_v4_translated =
        segs[0] == 0 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 && segs[4] == 0xffff && segs[5] == 0;
    ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || is_nat64
        || is_v4_translated
        // Unique Local Address fc00::/7
        || (segs[0] & 0xfe00) == 0xfc00
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // Deprecated Site-Local fec0::/10
        || (segs[0] & 0xffc0) == 0xfec0
        // 6to4 2002::/16 (embeds arbitrary IPv4 addresses)
        || segs[0] == 0x2002
        // Teredo / IETF protocol assignments 2001::/23 (includes 2001::/32 & 2001:2::/48 benchmarking)
        || (segs[0] == 0x2001 && segs[1] < 0x0200)
        // Discard-only 100::/64
        || (segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0)
        // Documentation 2001:db8::/32
        || (segs[0] == 0x2001 && segs[1] == 0x0db8)
}

struct RateLimiterState {
    buckets: HashMap<String, VecDeque<Instant>>,
    last_prune: Instant,
}

/// Lightweight in-memory sliding-window rate limiter keyed by bucket (e.g. client IP or API key).
/// Strictly bounded in memory (`MAX_RATE_LIMIT_BUCKETS`) with an isolated public IP bucket pool
/// so unauthenticated flooding can never evict authenticated merchant buckets or contend on their lock.
#[derive(Clone)]
pub struct RateLimiter {
    max_per_window: u32,
    window: Duration,
    state: Arc<Mutex<RateLimiterState>>,
    public_state: Arc<Mutex<RateLimiterState>>,
}

impl RateLimiter {
    pub fn new(max_per_minute: u32) -> Self {
        let now = Instant::now();
        Self {
            max_per_window: max_per_minute,
            window: Duration::from_secs(60),
            state: Arc::new(Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                last_prune: now,
            })),
            public_state: Arc::new(Mutex::new(RateLimiterState {
                buckets: HashMap::new(),
                last_prune: now,
            })),
        }
    }

    /// Returns Ok(()) if permitted, or Err(retry_after_secs) if rate-limited.
    pub fn check(&self, key: &str) -> Result<(), u64> {
        self.check_in(&self.state, key)
    }

    /// Isolated check for unauthenticated public IP endpoints (e.g. `checkout_select`, `epay_query`).
    pub fn check_public(&self, key: &str) -> Result<(), u64> {
        self.check_in(&self.public_state, key)
    }

    fn check_in(&self, pool: &Mutex<RateLimiterState>, key: &str) -> Result<(), u64> {
        if self.max_per_window == 0 {
            return Ok(());
        }
        let now = Instant::now();
        let mut st = pool.lock().unwrap_or_else(|e| e.into_inner());
        let max_cap = self.max_per_window as usize;

        // Throttled sweep prevents O(N^2) CPU starvation when >2048 distinct keys are active
        if st.buckets.len() > 2048
            && now.duration_since(st.last_prune) >= RATE_LIMIT_PRUNE_INTERVAL
        {
            st.last_prune = now;
            let window = self.window;
            st.buckets.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }

        // Hard memory ceiling: NEVER evict an actively locked-out bucket ahead of non-locked buckets
        // (eliminates lockout eviction priority inversion), and throttle capacity pruning to >=1s so
        // flooding >8192 keys cannot cause unthrottled O(N) per-request Mutex starvation.
        if !st.buckets.contains_key(key)
            && st.buckets.len() >= MAX_RATE_LIMIT_BUCKETS
            && now.duration_since(st.last_prune) >= Duration::from_secs(1)
        {
            let window = self.window;
            st.last_prune = now;
            st.buckets.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= window {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
        }
        if !st.buckets.contains_key(key) && st.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
            // Evict the lowest-hit (e.g. 1-failure) oldest non-locked bucket first so 19-failure
            // brute-force buckets cannot be reset to 0 ahead of fresh 1-hit probes.
            if let Some(evict_key) = st
                .buckets
                .iter()
                .filter(|(_, q)| q.len() < max_cap)
                .min_by_key(|(_, q)| (q.len(), q.back().copied().unwrap_or(now)))
                .map(|(k, _)| k.clone())
            {
                st.buckets.remove(&evict_key);
            } else {
                // All MAX_RATE_LIMIT_BUCKETS buckets are actively locked out: fail closed!
                return Err(1);
            }
        }

        let queue = st.buckets.entry(key.to_string()).or_default();
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() >= max_cap {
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
    /// Fails closed (`Some(1)`) when the table is completely saturated with locked-out buckets so an
    /// attacker filling all `MAX_RATE_LIMIT_BUCKETS` slots cannot obtain unlimited unthrottled guesses.
    pub fn is_limited(&self, key: &str) -> Option<u64> {
        if self.max_per_window == 0 {
            return None;
        }
        let now = Instant::now();
        let max_cap = self.max_per_window as usize;
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let Some(queue) = st.buckets.get_mut(key) else {
            if st.buckets.len() >= MAX_RATE_LIMIT_BUCKETS {
                if now.duration_since(st.last_prune) >= Duration::from_secs(1) {
                    let window = self.window;
                    st.last_prune = now;
                    st.buckets.retain(|_, q| {
                        while let Some(&front) = q.front() {
                            if now.duration_since(front) >= window {
                                q.pop_front();
                            } else {
                                break;
                            }
                        }
                        !q.is_empty()
                    });
                }
                if st.buckets.len() >= MAX_RATE_LIMIT_BUCKETS
                    && st.buckets.values().all(|q| q.len() >= max_cap)
                {
                    return Some(1);
                }
            }
            return None;
        };
        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= self.window {
                queue.pop_front();
            } else {
                break;
            }
        }
        if queue.len() >= max_cap {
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
    max_per_ip: usize,
    state: Arc<Mutex<SseCounts>>,
}

#[derive(Default)]
struct SseCounts {
    global: usize,
    per_invoice: HashMap<String, usize>,
    per_ip: HashMap<String, usize>,
}

pub struct SseGuard {
    invoice_id: String,
    client_ip: Option<String>,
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
        if let Some(ref ip) = self.client_ip
            && let Some(count) = s.per_ip.get_mut(ip)
        {
            *count = count.saturating_sub(1);
            if *count == 0 {
                s.per_ip.remove(ip);
            }
        }
    }
}

impl SseTracker {
    pub fn new(max_global: usize, max_per_invoice: usize) -> Self {
        let max_per_ip = if max_per_invoice == 0 {
            0
        } else {
            max_per_invoice.max(16)
        };
        Self {
            max_global,
            max_per_invoice,
            max_per_ip,
            state: Arc::new(Mutex::new(SseCounts::default())),
        }
    }

    pub fn try_acquire(&self, invoice_id: &str) -> Result<SseGuard, &'static str> {
        self.try_acquire_for_ip(invoice_id, None)
    }

    pub fn try_acquire_for_ip(
        &self,
        invoice_id: &str,
        client_ip: Option<&str>,
    ) -> Result<SseGuard, &'static str> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if self.max_global > 0 && s.global >= self.max_global {
            return Err("too many active SSE connections globally");
        }
        let per = s.per_invoice.get(invoice_id).copied().unwrap_or(0);
        if self.max_per_invoice > 0 && per >= self.max_per_invoice {
            return Err("too many active SSE connections for this invoice");
        }
        if let Some(ip) = client_ip
            && self.max_per_ip > 0
        {
            let per_ip = s.per_ip.get(ip).copied().unwrap_or(0);
            if per_ip >= self.max_per_ip {
                return Err("too many active SSE connections from this IP");
            }
        }
        s.global += 1;
        *s.per_invoice.entry(invoice_id.to_string()).or_insert(0) += 1;
        if let Some(ip) = client_ip {
            *s.per_ip.entry(ip.to_string()).or_insert(0) += 1;
        }
        Ok(SseGuard {
            invoice_id: invoice_id.to_string(),
            client_ip: client_ip.map(ToOwned::to_owned),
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
        assert!(is_restricted_ip("::127.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("::169.254.169.254".parse().unwrap()));
        assert!(is_restricted_ip("64:ff9b::169.254.169.254".parse().unwrap()));
        assert!(is_restricted_ip("64:ff9b:1::10.0.0.1".parse().unwrap()));
        assert!(is_restricted_ip("fec0::1".parse().unwrap()));
        assert!(is_restricted_ip("2002:7f00:0001::1".parse().unwrap()));
        assert!(is_restricted_ip("192.0.0.1".parse().unwrap()));
        assert!(parse_http_url("https://user:pass@example.com/hook").is_err());
        assert!(parse_http_url("https://trusted.com@evil.com/hook").is_err());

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
        // Trailing-dot FQDN must be rejected to prevent DNS-pinning lookup mismatch
        assert!(
            resolve_and_validate_webhook_url("https://example.com./hook", &strict)
                .await
                .is_err()
        );
    }

    #[test]
    fn trusted_proxy_matching_normalizes_ipv4_mapped_ipv6_supports_cidr_and_rejects_wildcard() {
        let mapped: IpAddr = "::ffff:127.0.0.1".parse().unwrap();
        assert!(ip_matches_trusted_proxy(mapped, "127.0.0.1"));
        assert!(ip_matches_trusted_proxy(mapped, "127.0.0.0/8"));
        assert!(!ip_matches_trusted_proxy(mapped, "*"));

        let docker_ip: IpAddr = "172.18.0.5".parse().unwrap();
        assert!(ip_matches_trusted_proxy(docker_ip, "172.16.0.0/12"));
        assert!(!ip_matches_trusted_proxy(docker_ip, "10.0.0.0/8"));

        assert!(is_valid_ip_or_cidr("172.16.0.0/12"));
        assert!(is_valid_ip_or_cidr("::1/128"));
        assert!(is_valid_ip_or_cidr("::ffff:10.0.0.0/104"));
        assert!(!is_valid_ip_or_cidr("127.0.0.1/33"));
        assert!(!is_valid_ip_or_cidr("0.0.0.0/0"));
        assert!(!is_valid_ip_or_cidr("::/0"));
        assert!(!is_valid_ip_or_cidr("*"));

        // IPv4-mapped IPv6 CIDR matches native IPv4 peer, while /0 never matches
        assert!(ip_matches_trusted_proxy(
            IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)),
            "::ffff:10.0.0.0/104"
        ));
        assert!(!ip_matches_trusted_proxy(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            "0.0.0.0/0"
        ));

        // IPv6 addresses collapse to /64 prefix for rate limiting
        assert_eq!(
            rate_limit_ip_key("2001:db8:abcd:12::1".parse().unwrap()),
            rate_limit_ip_key("2001:db8:abcd:12:ffff::9999".parse().unwrap())
        );
    }

    #[test]
    fn rate_limiter_enforces_window_limit() {
        let rl = RateLimiter::new(2);
        assert!(rl.check("merchant-a").is_ok());
        assert!(rl.check("merchant-a").is_ok());
        assert!(rl.check("merchant-a").is_err());
        assert!(rl.check("merchant-b").is_ok());
        // Public pool is physically isolated from authenticated pool
        assert!(rl.check_public("merchant-a").is_ok());
        assert!(rl.check_public("merchant-a").is_ok());
        assert!(rl.check_public("merchant-a").is_err());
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
