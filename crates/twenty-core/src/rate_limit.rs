use std::collections::BTreeMap;

use crate::types::RateLimitDecision;

pub(crate) const PASSKEY_LOGIN_RATE_LIMIT_REQUESTS: u32 = 30;
pub(crate) const PASSKEY_LOGIN_RATE_LIMIT_WINDOW_SECS: i64 = 60;
const MAX_TRACKED_BUCKETS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FixedWindow {
    started_at: i64,
    window_secs: i64,
    count: u32,
}

#[derive(Debug)]
pub(crate) struct FixedWindowRateLimiter {
    max_buckets: usize,
    windows: BTreeMap<String, FixedWindow>,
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
        key: &str,
        limit: u32,
        window_secs: i64,
        now_unix: i64,
    ) -> RateLimitDecision {
        let normalized_key = if key.trim().is_empty() {
            "unknown"
        } else {
            key.trim()
        };
        let effective_limit = limit.max(1);
        let effective_window = window_secs.max(1);

        if let Some(window) = self.windows.get_mut(normalized_key) {
            let expired = now_unix < window.started_at
                || now_unix >= window.started_at.saturating_add(effective_window);
            if expired {
                *window = FixedWindow {
                    started_at: now_unix,
                    window_secs: effective_window,
                    count: 1,
                };
                return RateLimitDecision::Allowed;
            }
            window.window_secs = effective_window;
            if window.count >= effective_limit {
                let remaining = window
                    .started_at
                    .saturating_add(effective_window)
                    .saturating_sub(now_unix)
                    .max(1);
                return RateLimitDecision::Denied {
                    retry_after_secs: u64::try_from(remaining).unwrap_or(1),
                };
            }
            window.count = window.count.saturating_add(1);
            return RateLimitDecision::Allowed;
        }

        self.make_room(now_unix);
        self.windows.insert(
            normalized_key.to_string(),
            FixedWindow {
                started_at: now_unix,
                window_secs: effective_window,
                count: 1,
            },
        );
        RateLimitDecision::Allowed
    }

    fn make_room(&mut self, now_unix: i64) {
        if self.windows.len() < self.max_buckets {
            return;
        }
        self.windows.retain(|_, window| {
            now_unix >= window.started_at
                && now_unix < window.started_at.saturating_add(window.window_secs)
        });
        while self.windows.len() >= self.max_buckets {
            let Some(oldest_key) = self
                .windows
                .iter()
                .min_by(|(key_a, window_a), (key_b, window_b)| {
                    window_a
                        .started_at
                        .cmp(&window_b.started_at)
                        .then_with(|| key_a.cmp(key_b))
                })
                .map(|(key, _)| key.clone())
            else {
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
            limiter.check("client", 2, 60, 100),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("client", 2, 60, 101),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("client", 2, 60, 102),
            RateLimitDecision::Denied {
                retry_after_secs: 58
            }
        );
        assert_eq!(
            limiter.check("other", 2, 60, 102),
            RateLimitDecision::Allowed
        );
        assert_eq!(
            limiter.check("client", 2, 60, 161),
            RateLimitDecision::Allowed
        );
    }

    #[test]
    fn tracked_buckets_are_bounded() {
        let mut limiter = FixedWindowRateLimiter::new(2);
        assert_eq!(limiter.check("a", 1, 60, 100), RateLimitDecision::Allowed);
        assert_eq!(limiter.check("b", 1, 60, 100), RateLimitDecision::Allowed);
        assert_eq!(limiter.check("c", 1, 60, 100), RateLimitDecision::Allowed);
        assert_eq!(limiter.windows.len(), 2);
        assert!(!limiter.windows.contains_key("a"));
        assert_eq!(limiter.check("a", 1, 60, 100), RateLimitDecision::Allowed);
        assert_eq!(
            limiter.check("a", 1, 60, 101),
            RateLimitDecision::Denied {
                retry_after_secs: 59
            }
        );
    }
}
