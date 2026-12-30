use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use crate::types::{Error, RateLimitDecision};

const MAX_TRACKED_BUCKETS: usize = 4_096;
const IPV6_PREFIX_MASK: u128 = 0xffff_ffff_ffff_ffff_0000_0000_0000_0000;

/// Normalizes an IP into a stable rate-limit key, grouping IPv6 clients by /64.
pub(crate) fn rate_limit_client_key(client_ip: IpAddr) -> String {
    match client_ip.to_canonical() {
        IpAddr::V4(ipv4) => ipv4.to_string(),
        IpAddr::V6(ipv6) => {
            let prefix = u128::from(ipv6) & IPV6_PREFIX_MASK;
            format!("{}/64", Ipv6Addr::from(prefix))
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FixedWindow {
    started_at: i64,
    window_secs: i64,
    count: u32,
}

impl FixedWindow {
    fn is_expired(self, now_unix: i64) -> bool {
        now_unix < self.started_at || now_unix >= self.started_at.saturating_add(self.window_secs)
    }

    fn retry_after_secs(self, now_unix: i64) -> i64 {
        self.started_at
            .saturating_add(self.window_secs)
            .saturating_sub(now_unix)
            .max(1)
    }
}

#[derive(Debug)]
pub(crate) struct FixedWindowRateLimiter {
    max_buckets: usize,
    windows: BTreeMap<(String, String), FixedWindow>,
}

impl Default for FixedWindowRateLimiter {
    fn default() -> Self {
        Self::new(MAX_TRACKED_BUCKETS)
    }
}

impl FixedWindowRateLimiter {
    pub(crate) fn new(max_buckets: usize) -> Self {
        Self {
            max_buckets: max_buckets.max(1),
            windows: BTreeMap::new(),
        }
    }

    pub(crate) fn check(
        &mut self,
        bucket: &str,
        key: &str,
        limit: u32,
        window_secs: i64,
        now_unix: i64,
    ) -> Result<RateLimitDecision, Error> {
        let bucket = bucket.trim();
        let key = key.trim();
        if bucket.is_empty() || key.is_empty() || limit == 0 || window_secs <= 0 {
            return Err(Error::InvalidInput(
                "invalid rate limit parameters".to_string(),
            ));
        }

        let lookup = (bucket.to_string(), key.to_string());
        if let Some(window) = self.windows.get_mut(&lookup) {
            if window.is_expired(now_unix) {
                *window = FixedWindow {
                    started_at: now_unix,
                    window_secs,
                    count: 1,
                };
                return Ok(RateLimitDecision::Allowed);
            }
            if window.count >= limit {
                return Ok(RateLimitDecision::Limited {
                    retry_after_secs: window.retry_after_secs(now_unix),
                });
            }
            window.count = window.count.saturating_add(1);
            return Ok(RateLimitDecision::Allowed);
        }

        self.make_room(now_unix);
        self.windows.insert(
            lookup,
            FixedWindow {
                started_at: now_unix,
                window_secs,
                count: 1,
            },
        );
        Ok(RateLimitDecision::Allowed)
    }

    fn make_room(&mut self, now_unix: i64) {
        if self.windows.len() < self.max_buckets {
            return;
        }
        self.windows
            .retain(|_, window| !window.is_expired(now_unix));
        while self.windows.len() >= self.max_buckets {
            let oldest_key = self
                .windows
                .iter()
                .min_by(|(key_a, window_a), (key_b, window_b)| {
                    window_a
                        .started_at
                        .cmp(&window_b.started_at)
                        .then_with(|| key_a.cmp(key_b))
                })
                .map(|(key, _)| key.clone());
            let Some(oldest_key) = oldest_key else {
                break;
            };
            self.windows.remove(&oldest_key);
        }
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn fixed_window_limits_and_recovers_after_window() {
        let mut limiter = FixedWindowRateLimiter::new(16);
        assert_eq!(
            limiter
                .check("login", "client", 2, 60, 100)
                .expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check("login", "client", 2, 60, 101)
                .expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check("login", "client", 2, 60, 102)
                .expect("limited"),
            RateLimitDecision::Limited {
                retry_after_secs: 58
            }
        );
        // Separate clients and buckets do not share windows.
        assert_eq!(
            limiter
                .check("login", "other", 2, 60, 102)
                .expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check("other-bucket", "client", 2, 60, 102)
                .expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter
                .check("login", "client", 2, 60, 160)
                .expect("allowed"),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn tracked_buckets_are_bounded_and_invalid_inputs_fail_closed() {
        let mut limiter = FixedWindowRateLimiter::new(2);
        assert!(matches!(
            limiter.check(" ", "client", 1, 60, 100),
            Err(Error::InvalidInput(_))
        ));
        assert!(limiter.windows.is_empty());
        assert_eq!(
            limiter.check("login", "a", 1, 60, 100).expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("login", "b", 1, 60, 100).expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("login", "c", 1, 60, 100).expect("allowed"),
            RateLimitDecision::Allowed
        );
        assert_eq!(limiter.windows.len(), 2);
        assert!(!limiter
            .windows
            .contains_key(&("login".to_string(), "a".to_string())));
    }

    #[test]
    fn client_keys_canonicalize_and_group_ipv6_by_prefix() {
        let parse = |raw: &str| raw.parse::<IpAddr>().expect("valid ip");
        assert_eq!(
            rate_limit_client_key(parse("::ffff:203.0.113.10")),
            "203.0.113.10"
        );
        let first = rate_limit_client_key(parse("2001:db8:abcd:1::1"));
        let second = rate_limit_client_key(parse("2001:db8:abcd:1::ffff"));
        let other = rate_limit_client_key(parse("2001:db8:abcd:2::1"));
        assert_eq!(first, "2001:db8:abcd:1::/64");
        assert_eq!(first, second);
        assert_ne!(first, other);
    }
}
