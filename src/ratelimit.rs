use crate::{config::Limits, proxy::Violation};
use lru::LruCache;
use parking_lot::Mutex;
use std::{
    collections::{HashMap, VecDeque},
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
/// An old ping that a status request makes the proxy expect.
struct Fallback {
    until: Instant,
    /// Kept until the request is answered, because then the ping came from another client
    /// behind the address, and its own is left over.
    used: bool,
}
fn expire(pings: &mut VecDeque<Fallback>) {
    let now = Instant::now();
    pings.retain(|ping| ping.until > now);
}
/// Forgets the oldest ones beyond the limit. The used ones are the oldest.
fn trim(pings: &mut VecDeque<Fallback>, l: &Limits) {
    pings.drain(..pings.len().saturating_sub(l.status_burst));
}
/// Uses up the one that expires first, if there is one.
fn use_first(pings: &mut VecDeque<Fallback>) -> bool {
    let first = pings.iter_mut().find(|ping| !ping.used);
    first.map(|ping| ping.used = true).is_some()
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
    // The expected old pings of each address, in order.
    fallbacks: LruCache<Ipv4Addr, VecDeque<Fallback>>,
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
    /// ping of Minecraft 1.6 on a new connection, which must not get a player banned. Returns
    /// until when it is excused.
    pub fn expect_fallback(&mut self, l: &Limits, ip: Ipv4Addr) -> Instant {
        if let Some(cap) = NonZeroUsize::new(l.max_ratelimit_entries) {
            self.fallbacks.resize(cap)
        }
        let until = Instant::now() + FALLBACK;
        let pings = self.fallbacks.get_or_insert_mut(ip, VecDeque::new);
        expire(pings);
        pings.push_back(Fallback { until, used: false });
        trim(pings, l);
        until
    }
    /// Uses up the expected ping that expires first, if there is one.
    pub fn take_fallback(&mut self, l: &Limits, ip: Ipv4Addr) -> bool {
        let Some(pings) = self.fallbacks.get_mut(&ip) else {
            return false;
        };
        expire(pings);
        // A reload may have lowered the limit.
        trim(pings, l);
        use_first(pings)
    }
    /// Takes back the ping that `expect_fallback` has excused until then.
    pub fn revoke_fallback(&mut self, ip: Ipv4Addr, until: Instant) {
        let Some(pings) = self.fallbacks.get_mut(&ip) else {
            return;
        };
        expire(pings);
        // Without an entry, it has expired or made room for newer ones, which are not its own.
        let Some(index) = pings.iter().position(|ping| ping.until == until) else {
            return;
        };
        if pings.remove(index).is_some_and(|ping| ping.used) {
            use_first(pings);
        }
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
    fn expire_first(rates: &mut Rates, ip: Ipv4Addr) {
        let pings = rates.fallbacks.get_mut(&ip);
        if let Some(ping) = pings.and_then(|p| p.iter_mut().find(|ping| !ping.used)) {
            ping.until = Instant::now();
        }
    }
    #[test]
    fn each_expected_fallback_has_its_own_lifetime() {
        let l = Limits::default();
        let mut rates = Rates::new(&l);
        let ip = Ipv4Addr::LOCALHOST;
        // A newer request does not extend an older one.
        rates.expect_fallback(&l, ip);
        rates.expect_fallback(&l, ip);
        expire_first(&mut rates, ip);
        assert!(rates.take_fallback(&l, ip) && !rates.take_fallback(&l, ip));
        // An answer takes back its own, not the one of another client.
        let old = rates.expect_fallback(&l, ip);
        std::thread::sleep(Duration::from_millis(1));
        let new = rates.expect_fallback(&l, ip);
        rates.revoke_fallback(ip, old);
        let pings = rates.fallbacks.get(&ip).into_iter().flatten();
        let left: Vec<_> = pings.filter(|p| !p.used).map(|p| p.until).collect();
        assert_eq!(left, [new]);
        // If another client has used it, its own is left over.
        rates.expect_fallback(&l, ip);
        assert!(rates.take_fallback(&l, ip));
        rates.revoke_fallback(ip, new);
        assert!(!rates.take_fallback(&l, ip));
        // An answer that comes too late takes back nothing.
        rates.expect_fallback(&l, ip);
        rates.revoke_fallback(ip, Instant::now());
        assert!(rates.take_fallback(&l, ip));
    }
    #[test]
    fn expected_fallbacks_are_bounded_and_expire() {
        let l = Limits {
            max_ratelimit_entries: 2,
            status_burst: 2,
            ..Limits::default()
        };
        let mut rates = Rates::new(&l);
        let ip = |n| Ipv4Addr::new(192, 0, 2, n);
        assert!(!rates.take_fallback(&l, ip(1)));
        for _ in 0..5 {
            rates.expect_fallback(&l, ip(1));
        }
        assert!(rates.take_fallback(&l, ip(1)) && rates.take_fallback(&l, ip(1)));
        assert!(!rates.take_fallback(&l, ip(1)) && !rates.take_fallback(&l, ip(2)));
        // An expired one excuses nothing and does not add up.
        rates.expect_fallback(&l, ip(1));
        expire_first(&mut rates, ip(1));
        assert!(!rates.take_fallback(&l, ip(1)));
        rates.expect_fallback(&l, ip(1));
        assert!(rates.take_fallback(&l, ip(1)) && !rates.take_fallback(&l, ip(1)));
        // The table stays within its limit and forgets the oldest.
        for n in 1..=3 {
            rates.expect_fallback(&l, ip(n));
        }
        assert_eq!(rates.fallbacks.len(), 2);
        assert!(!rates.take_fallback(&l, ip(1)) && rates.take_fallback(&l, ip(3)));
    }
    #[test]
    fn an_answer_takes_back_nothing_for_an_evicted_fallback() {
        let l = Limits {
            status_burst: 1,
            ..Limits::default()
        };
        let mut rates = Rates::new(&l);
        let ip = Ipv4Addr::LOCALHOST;
        let expect = |rates: &mut Rates, l: &Limits| {
            std::thread::sleep(Duration::from_millis(1));
            rates.expect_fallback(l, ip)
        };
        // The request of another client has evicted the one that is answered.
        let answered = expect(&mut rates, &l);
        expect(&mut rates, &l);
        rates.revoke_fallback(ip, answered);
        assert!(rates.take_fallback(&l, ip) && !rates.take_fallback(&l, ip));
        // The same if it was used before.
        let answered = expect(&mut rates, &l);
        assert!(rates.take_fallback(&l, ip));
        expect(&mut rates, &l);
        rates.revoke_fallback(ip, answered);
        assert!(rates.take_fallback(&l, ip) && !rates.take_fallback(&l, ip));
        // One ping for three requests. Two answers leave nothing, in either order.
        let l = Limits::default();
        for order in [[0, 1], [1, 0], [0, 2], [2, 0]] {
            let mut rates = Rates::new(&l);
            let all = [(); 3].map(|()| expect(&mut rates, &l));
            assert!(rates.take_fallback(&l, ip));
            for i in order {
                rates.revoke_fallback(ip, all[i]);
            }
            assert!(!rates.take_fallback(&l, ip), "{order:?}");
        }
    }
    #[test]
    fn a_lower_burst_applies_to_fallbacks_already_expected() {
        let mut l = Limits::default();
        let mut rates = Rates::new(&l);
        let ip = Ipv4Addr::LOCALHOST;
        for _ in 0..l.status_burst {
            rates.expect_fallback(&l, ip);
        }
        l.status_burst = 2;
        assert!(rates.take_fallback(&l, ip) && rates.take_fallback(&l, ip));
        assert!(!rates.take_fallback(&l, ip));
    }
}
