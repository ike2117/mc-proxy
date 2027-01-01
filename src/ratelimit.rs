use crate::{config::Limits, proxy::Violation};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    hash::Hash,
    net::Ipv4Addr,
    num::NonZeroUsize,
    time::{Duration, Instant},
};

/// How long the old ping of a client may follow its status request. The client gives up on a
/// server that does not answer after 30 seconds, and then has to connect again.
const FALLBACK: Duration = Duration::from_secs(45);

struct Bucket {
    tokens: f64,
    at: Instant,
}
impl Bucket {
    fn full(burst: usize) -> Self {
        Self {
            tokens: burst as f64,
            at: Instant::now(),
        }
    }
    fn take(&mut self, n: usize, secs: usize, burst: usize) -> bool {
        debug_assert!(secs > 0 && burst > 0);
        let now = Instant::now();
        self.tokens = (self.tokens
            + now.duration_since(self.at).as_secs_f64() * n as f64 / secs as f64)
            .min(burst as f64);
        self.at = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}
fn take<K: Eq + Hash>(
    cache: &mut LruCache<K, Bucket>,
    key: K,
    l: &Limits,
    n: usize,
    secs: usize,
    burst: usize,
) -> bool {
    if let Some(cap) = NonZeroUsize::new(l.max_ratelimit_entries) {
        cache.resize(cap)
    }
    debug_assert!(cache.len() <= l.max_ratelimit_entries);
    cache
        .get_or_insert_mut(key, || Bucket::full(burst))
        .take(n, secs, burst)
}
pub struct Rates {
    global: Bucket,
    // Apart, so a signaling flood cannot use up the budget for Java connections.
    signaling_global: Bucket,
    signaling: LruCache<Ipv4Addr, Bucket>,
    status: LruCache<Ipv4Addr, Bucket>,
    login: LruCache<Ipv4Addr, Bucket>,
    names: LruCache<String, Bucket>,
    excess: LruCache<Ipv4Addr, Bucket>,
    // How many old pings to excuse, and until when.
    fallbacks: LruCache<Ipv4Addr, (usize, Instant)>,
}
impl Rates {
    pub fn new(l: &Limits) -> Self {
        let cap = NonZeroUsize::new(l.max_ratelimit_entries).unwrap_or(NonZeroUsize::MIN);
        Self {
            global: Bucket::full(l.global_conn_per_sec),
            signaling_global: Bucket::full(l.global_conn_per_sec),
            signaling: LruCache::new(cap),
            status: LruCache::new(cap),
            login: LruCache::new(cap),
            names: LruCache::new(cap),
            excess: LruCache::new(cap),
            fallbacks: LruCache::new(cap),
        }
    }
    pub fn admit(&mut self, l: &Limits, signaling: bool) -> bool {
        let bucket = if signaling {
            &mut self.signaling_global
        } else {
            &mut self.global
        };
        bucket.take(l.global_conn_per_sec, 1, l.global_conn_per_sec)
    }
    /// Never bans. Every join and server list refresh opens an HTTPS probe and an HTTP
    /// connection, and a ban would also cut off players in game behind the same address.
    pub fn signaling(&mut self, l: &Limits, ip: Ipv4Addr) -> Result<(), Violation> {
        let (n, burst) = (l.signaling_per_10s, l.signaling_burst);
        if take(&mut self.signaling, ip, l, n, 10, burst) {
            return Ok(());
        }
        Err(Violation("signaling_rate", 0))
    }
    pub fn excess(&mut self, l: &Limits, ip: Ipv4Addr) -> Violation {
        Violation(
            "concurrent",
            if take(&mut self.excess, ip, l, 1, 10, 3) {
                0
            } else {
                600
            },
        )
    }
    /// Notes a status request that may stay without an answer. The Java client then sends the
    /// ping of Minecraft 1.6 on a new connection, which must not get a player banned.
    pub fn expect_fallback(&mut self, l: &Limits, ip: Ipv4Addr) {
        if let Some(cap) = NonZeroUsize::new(l.max_ratelimit_entries) {
            self.fallbacks.resize(cap)
        }
        let now = Instant::now();
        let (count, until) = self.fallbacks.get_or_insert_mut(ip, || (0, now));
        if *until <= now {
            *count = 0;
        }
        *count = count.saturating_add(1).min(l.status_burst);
        *until = now + FALLBACK;
    }
    /// Uses up one expected ping, if there is one.
    pub fn take_fallback(&mut self, ip: Ipv4Addr) -> bool {
        let Some((count, until)) = self.fallbacks.get_mut(&ip) else {
            return false;
        };
        if *count == 0 || *until <= Instant::now() {
            return false;
        }
        *count -= 1;
        true
    }
    pub fn check(&mut self, l: &Limits, ip: Ipv4Addr, name: Option<&str>) -> Result<(), Violation> {
        if let Some(name) = name {
            if !take(&mut self.login, ip, l, l.login_per_60s, 60, l.login_burst) {
                return Err(Violation("login_rate", 900));
            }
            if !take(
                &mut self.names,
                name.to_ascii_lowercase(),
                l,
                l.username_login_per_60s,
                60,
                l.username_login_burst,
            ) {
                return Err(Violation("name_rate", 0));
            }
        } else if !take(
            &mut self.status,
            ip,
            l,
            l.status_per_10s,
            10,
            l.status_burst,
        ) {
            return Err(Violation("status_rate", 600));
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Counts(Mutex<HashMap<Ipv4Addr, usize>>);
#[derive(Debug, PartialEq)]
pub enum Capacity {
    Global,
    PerIp,
}
pub struct Lease<'a> {
    owner: &'a Counts,
    ip: Ipv4Addr,
}
impl Counts {
    pub fn acquire(
        &self,
        ip: Ipv4Addr,
        global: usize,
        per_ip: usize,
    ) -> Result<Lease<'_>, Capacity> {
        if global == 0 || per_ip == 0 {
            return Err(Capacity::Global);
        }
        let mut counts = self.0.lock();
        if counts.len() >= global && !counts.contains_key(&ip) {
            return Err(Capacity::Global);
        }
        let n = counts.entry(ip).or_default();
        if *n >= per_ip {
            return Err(Capacity::PerIp);
        }
        *n += 1;
        Ok(Lease { owner: self, ip })
    }
    pub fn active(&self, ip: Ipv4Addr) -> bool {
        self.0.lock().contains_key(&ip)
    }
    pub fn total(&self) -> usize {
        self.0.lock().values().sum()
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut counts = self.owner.0.lock();
        if let Some(n) = counts.get_mut(&self.ip) {
            debug_assert!(*n > 0);
            *n -= 1;
            if *n == 0 {
                let removed = counts.remove(&self.ip);
                debug_assert_eq!(removed, Some(0));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn expected_fallbacks_are_bounded_and_expire() {
        let l = Limits {
            max_ratelimit_entries: 2,
            status_burst: 2,
            ..Limits::default()
        };
        let mut rates = Rates::new(&l);
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        assert!(!rates.take_fallback(ip(1)));
        for _ in 0..5 {
            rates.expect_fallback(&l, ip(1));
        }
        assert!(rates.take_fallback(ip(1)) && rates.take_fallback(ip(1)));
        assert!(!rates.take_fallback(ip(1)) && !rates.take_fallback(ip(2)));
        // An expired one excuses nothing and does not add up.
        rates.expect_fallback(&l, ip(1));
        if let Some((_, until)) = rates.fallbacks.get_mut(&ip(1)) {
            *until = Instant::now();
        }
        assert!(!rates.take_fallback(ip(1)));
        rates.expect_fallback(&l, ip(1));
        assert!(rates.take_fallback(ip(1)) && !rates.take_fallback(ip(1)));
        // The table stays within its limit and forgets the oldest.
        for n in 1..=3 {
            rates.expect_fallback(&l, ip(n));
        }
        assert_eq!(rates.fallbacks.len(), 2);
        assert!(!rates.take_fallback(ip(1)) && rates.take_fallback(ip(3)));
    }
}
