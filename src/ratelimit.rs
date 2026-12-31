use crate::{config::Limits, proxy::Violation};
use lru::LruCache;
use parking_lot::Mutex;
use std::{collections::HashMap, hash::Hash, net::Ipv4Addr, num::NonZeroUsize, time::Instant};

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
