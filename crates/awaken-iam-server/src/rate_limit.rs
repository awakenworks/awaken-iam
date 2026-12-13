//! Bounded in-memory per-IP token-bucket rate limiter for public authentication
//! endpoints (zero external dependencies).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::Instant;

use axum::http::HeaderMap;

/// Hard default cap on distinct client keys tracked simultaneously so an
/// adversary cannot exhaust memory by cycling spoofed or botnet source IPs.
pub const DEFAULT_MAX_RATE_LIMIT_ENTRIES: usize = 16_384;

/// Outcome of a single token-bucket check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RateLimitDecision {
    Allowed,
    Limited { retry_after_secs: u64 },
}

#[derive(Debug, Clone)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
    last_seen: Instant,
}

/// Thread-safe per-IP token-bucket rate limiter with a hard upper bound on
/// tracked keys.
#[derive(Debug)]
pub struct IpRateLimiter {
    rate_per_minute: u32,
    burst: u32,
    max_entries: usize,
    buckets: Mutex<HashMap<String, Bucket>>,
}

impl IpRateLimiter {
    /// Create a limiter refilling at `rate_per_minute` tokens/min with peak
    /// `burst` capacity and [`DEFAULT_MAX_RATE_LIMIT_ENTRIES`] cap.
    ///
    /// A `rate_per_minute` of `0` disables limiting (every request is allowed).
    pub fn new(rate_per_minute: u32, burst: u32) -> Self {
        Self::with_max_entries(rate_per_minute, burst, DEFAULT_MAX_RATE_LIMIT_ENTRIES)
    }

    /// Create a limiter with an explicit map-size cap (useful for tests or
    /// memory-constrained deployments).
    pub fn with_max_entries(rate_per_minute: u32, burst: u32, max_entries: usize) -> Self {
        Self {
            rate_per_minute,
            burst: if rate_per_minute == 0 {
                0
            } else {
                burst.max(1)
            },
            max_entries: max_entries.max(1),
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Check and consume one token for `key` at the current monotonic instant.
    pub fn check(&self, key: &str) -> RateLimitDecision {
        self.check_at(key, Instant::now())
    }

    /// Check and consume one token for `key` at an explicit monotonic instant.
    pub fn check_at(&self, key: &str, now: Instant) -> RateLimitDecision {
        if self.rate_per_minute == 0 {
            return RateLimitDecision::Allowed;
        }
        let refill_per_sec = f64::from(self.rate_per_minute) / 60.0;
        let capacity = f64::from(self.burst.max(1));

        let mut buckets = self
            .buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        if !buckets.contains_key(key) && buckets.len() >= self.max_entries {
            evict_for_capacity(
                &mut buckets,
                self.max_entries,
                now,
                refill_per_sec,
                capacity,
            );
        }

        let bucket = buckets.entry(key.to_owned()).or_insert(Bucket {
            tokens: capacity,
            last_refill: now,
            last_seen: now,
        });

        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        if elapsed > 0.0 {
            bucket.tokens = (bucket.tokens + elapsed * refill_per_sec).min(capacity);
            bucket.last_refill = now;
        }
        bucket.last_seen = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateLimitDecision::Allowed
        } else {
            let deficit = 1.0 - bucket.tokens;
            let retry_after_secs = (deficit / refill_per_sec).ceil().max(1.0) as u64;
            RateLimitDecision::Limited { retry_after_secs }
        }
    }

    /// Number of currently tracked client keys.
    pub fn len(&self) -> usize {
        self.buckets
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }

    /// Whether no client keys are currently tracked.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

fn evict_for_capacity(
    buckets: &mut HashMap<String, Bucket>,
    max_entries: usize,
    now: Instant,
    refill_per_sec: f64,
    capacity: f64,
) {
    // First sweep: drop fully refilled (idle/stale) buckets.
    buckets.retain(|_, bucket| {
        let elapsed = now
            .saturating_duration_since(bucket.last_refill)
            .as_secs_f64();
        bucket.tokens + elapsed * refill_per_sec < capacity
    });

    // Second sweep: if still at or above cap, evict oldest buckets by `last_seen`.
    while buckets.len() >= max_entries {
        let Some(oldest_key) = buckets
            .iter()
            .min_by_key(|(_, bucket)| bucket.last_seen)
            .map(|(k, _)| k.clone())
        else {
            break;
        };
        buckets.remove(&oldest_key);
    }
}

/// Extract the rate-limit client key without blindly trusting spoofable headers.
///
/// - When `trust_forwarded_for` is `true` (explicitly enabled behind a trusted
///   reverse proxy), honors the first non-empty entry in `X-Forwarded-For`,
///   falling back to `connect_info` and then `"unknown"`.
/// - When `trust_forwarded_for` is `false` (default), ignores `X-Forwarded-For`
///   completely and uses `connect_info` peer IP when present, falling back to
///   `"unknown"` (e.g. in-process unit tests without a TCP socket).
pub fn extract_client_ip(
    connect_info: Option<SocketAddr>,
    headers: &HeaderMap,
    trust_forwarded_for: bool,
) -> String {
    if trust_forwarded_for
        && let Some(forwarded) = headers
            .get("x-forwarded-for")
            .and_then(|v| v.to_str().ok())
            .and_then(|raw| raw.split(',').next())
            .map(str::trim)
            .filter(|ip| !ip.is_empty() && ip.len() <= 128)
    {
        return forwarded.to_owned();
    }
    if let Some(addr) = connect_info {
        return addr.ip().to_string();
    }
    "unknown".to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    use std::time::Duration;

    #[test]
    fn token_bucket_enforces_burst_returns_retry_after_and_refills_over_time() {
        let limiter = IpRateLimiter::new(12, 3); // 12/min = 0.2/sec (1 token every 5s), burst 3
        let t0 = Instant::now();

        assert_eq!(
            limiter.check_at("198.51.100.1", t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("198.51.100.1", t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("198.51.100.1", t0),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check_at("198.51.100.1", t0),
            RateLimitDecision::Limited {
                retry_after_secs: 5
            }
        );

        // Distinct IP has its own bucket.
        assert_eq!(
            limiter.check_at("198.51.100.2", t0),
            RateLimitDecision::Allowed
        );

        // After 2 seconds still < 1 token (0.4 tokens), retry_after_secs shrinks to 3.
        assert_eq!(
            limiter.check_at("198.51.100.1", t0 + Duration::from_secs(2)),
            RateLimitDecision::Limited {
                retry_after_secs: 3
            }
        );

        // After 5 seconds total, 1 token has refilled -> allowed, then immediately limited again.
        let t5 = t0 + Duration::from_secs(5);
        assert_eq!(
            limiter.check_at("198.51.100.1", t5),
            RateLimitDecision::Allowed
        );
        assert!(matches!(
            limiter.check_at("198.51.100.1", t5),
            RateLimitDecision::Limited { .. }
        ));
    }

    #[test]
    fn bounded_map_evicts_stale_and_oldest_entries_at_cap() {
        let limiter = IpRateLimiter::with_max_entries(60, 2, 4);
        let t0 = Instant::now();
        for i in 0..4 {
            assert_eq!(
                limiter.check_at(&format!("10.0.0.{i}"), t0 + Duration::from_millis(i * 10)),
                RateLimitDecision::Allowed
            );
        }
        assert_eq!(limiter.len(), 4);

        // 5th distinct IP within same millisecond must evict oldest (10.0.0.0), keeping len <= 4.
        assert_eq!(
            limiter.check_at("10.0.0.99", t0 + Duration::from_millis(50)),
            RateLimitDecision::Allowed
        );
        assert!(limiter.len() <= 4);

        // After enough time for all buckets to refill to full capacity, stale buckets are evicted cleanly.
        assert_eq!(
            limiter.check_at("10.0.1.1", t0 + Duration::from_secs(120)),
            RateLimitDecision::Allowed
        );
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn extract_client_ip_ignores_forwarded_header_unless_explicitly_trusted() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("203.0.113.9, 10.0.0.1"),
        );
        let peer: SocketAddr = "192.0.2.5:43210".parse().unwrap();

        assert_eq!(extract_client_ip(Some(peer), &headers, false), "192.0.2.5");
        assert_eq!(extract_client_ip(None, &headers, false), "unknown");
        assert_eq!(extract_client_ip(Some(peer), &headers, true), "203.0.113.9");
        assert_eq!(extract_client_ip(None, &headers, true), "203.0.113.9");
        assert_eq!(
            extract_client_ip(Some(peer), &HeaderMap::new(), true),
            "192.0.2.5"
        );
    }
}
