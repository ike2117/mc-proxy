//! Joins seen on a signaling route. ICE names both sides of a join in every check
//! (`server_ufrag:client_ufrag`), so a UDP route can tell a player's first datagram from a
//! forged one without comparing addresses, which may differ between TCP and UDP.
use crate::config::Limits;
use parking_lot::Mutex;
use std::{
    cmp::Reverse,
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    sync::Arc,
    time::Duration,
};
use tokio::time::Instant;

/// Who pays for the sessions of a join.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Owner {
    // The address that signaled. TCP proves it, unlike the source of a datagram.
    Address(Ipv4Addr),
    // A join from before a restart, by its number. Nothing proves which address it came from,
    // so it pays for itself.
    Resumed(u64),
}
struct Grant {
    owner: Owner,
    order: u64,
    // When the grant expires, unless a session is using it.
    until: Mutex<Instant>,
}
impl Grant {
    // The table holds one reference and each session another.
    fn used(self: &Arc<Self>) -> bool {
        Arc::strong_count(self) > 1
    }
    fn valid(self: &Arc<Self>, now: Instant) -> bool {
        self.used() || *self.until.lock() > now
    }
}
/// Keeps a grant valid for as long as a session exists, so that a player whose port changes
/// hours later is still known.
pub(crate) struct Ticket {
    grant: Arc<Grant>,
    ttl: Duration,
}
impl Ticket {
    pub(crate) fn owner(&self) -> Owner {
        self.grant.owner
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        *self.grant.until.lock() = Instant::now() + self.ttl;
    }
}
/// The index of a signaling route, and the username of its joins.
type Key = (usize, Box<[u8]>);
#[derive(Default)]
struct Table {
    next: u64,
    grants: HashMap<Key, Arc<Grant>>,
}
impl Table {
    /// Applies the limits, and leaves room for one more grant of the given owner. Drops the
    /// oldest first, but those in use last.
    fn trim(&mut self, coming: Option<Owner>, l: &Limits) {
        let now = Instant::now();
        self.grants.retain(|_, g| g.valid(now));
        let mut owned: HashMap<Owner, usize> = coming.into_iter().map(|o| (o, 1)).collect();
        let mut total = owned.len();
        let mut all: Vec<_> = self
            .grants
            .values()
            .map(|g| (g.used(), g.order, g.owner))
            .collect();
        all.sort_unstable_by_key(|(used, order, _)| Reverse((*used, *order)));
        let mut excess = HashSet::new();
        for (_, order, owner) in all {
            let n = owned.entry(owner).or_default();
            if *n >= l.max_signaling_grants_per_ip || total >= l.max_signaling_grants {
                excess.insert(order);
            } else {
                *n += 1;
                total += 1;
            }
        }
        if !excess.is_empty() {
            self.grants.retain(|_, g| !excess.contains(&g.order));
        }
        debug_assert!(self.grants.len() <= l.max_signaling_grants);
    }
    /// Replaces a grant of the same name. No owner means a join from before a restart.
    fn insert(&mut self, key: Key, owner: Option<Ipv4Addr>, l: &Limits) -> Arc<Grant> {
        debug_assert!(key.1.len() <= 2 * MAX_UFRAG + 1);
        let order = self.next;
        self.next += 1;
        let owner = owner.map_or(Owner::Resumed(order), Owner::Address);
        self.grants.remove(&key);
        self.trim(Some(owner), l);
        let grant = Arc::new(Grant {
            owner,
            order,
            until: Mutex::new(Instant::now() + ttl(l)),
        });
        self.grants.insert(key, grant.clone());
        grant
    }
}
#[derive(Default)]
pub(crate) struct Grants(Mutex<Table>);
impl Grants {
    /// Counts the joins that may still open a session.
    pub(crate) fn total(&self) -> usize {
        let now = Instant::now();
        let table = self.0.lock();
        table.grants.values().filter(|g| g.valid(now)).count()
    }
    /// Drops what exceeds the limits after a reload.
    pub(crate) fn shrink(&self, l: &Limits) {
        self.0.lock().trim(None, l);
    }
    /// Records a join on the signaling route with the given index.
    pub(crate) fn insert(&self, route: usize, name: &[u8], owner: Ipv4Addr, l: &Limits) {
        self.0.lock().insert((route, name.into()), Some(owner), l);
    }
    pub(crate) fn find(&self, route: usize, name: &[u8], l: &Limits) -> Option<Ticket> {
        let table = self.0.lock();
        let grant = table.grants.get(&(route, name.into()))?;
        grant.valid(Instant::now()).then(|| Ticket {
            grant: grant.clone(),
            ttl: ttl(l),
        })
    }
    /// Finds the grant of a join that the backend still knows, or records it. Sessions that
    /// resume the same join at once must share one grant.
    pub(crate) fn resume(&self, route: usize, name: &[u8], l: &Limits) -> Ticket {
        let mut table = self.0.lock();
        let key = (route, name.into());
        let known = table.grants.get(&key).filter(|g| g.valid(Instant::now()));
        let grant = match known.cloned() {
            Some(grant) => grant,
            None => table.insert(key, None, l),
        };
        Ticket { grant, ttl: ttl(l) }
    }
}
fn ttl(l: &Limits) -> Duration {
    Duration::from_secs(l.signaling_grant_ttl_secs as u64)
}

// RFC 8839 allows 4 to 256 characters.
const MIN_UFRAG: usize = 4;
const MAX_UFRAG: usize = 256;

/// Returns the STUN username of checks that the client sends.
pub(crate) fn username(offer: &[u8], answer: &[u8]) -> Option<Vec<u8>> {
    Some([ufrag(answer)?, ufrag(offer)?].join(&b':'))
}
/// Finds the ICE user fragment as libdatachannel does: from the first media section, or
/// from the first line that has one.
fn ufrag(sdp: &[u8]) -> Option<&[u8]> {
    let (mut found, mut media) = (None, 0);
    for line in sdp.split(|b| *b == b'\n') {
        let line = line.trim_ascii_end();
        if line.starts_with(b"m=") {
            media += 1;
        } else if let Some(value) = line.strip_prefix(b"a=ice-ufrag:") {
            if found.is_none() || media == 1 {
                found = Some(value);
            }
        }
    }
    found.filter(|v| {
        (MIN_UFRAG..=MAX_UFRAG).contains(&v.len())
            && v.iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    fn limits(total: usize, per_ip: usize) -> Limits {
        Limits {
            max_signaling_grants: total,
            max_signaling_grants_per_ip: per_ip,
            signaling_grant_ttl_secs: 10,
            ..Default::default()
        }
    }
    #[test]
    fn fragments() {
        let name = username(
            b"v=0\r\nm=application 9\r\na=ice-ufrag:clie\r\na=ice-pwd:x\r\n",
            b"v=0\na=ice-ufrag:serv+/\nm=application 9\n",
        );
        assert_eq!(name.as_deref(), Some(&b"serv+/:clie"[..]));
        // The first media section wins over the session, and later sections do not count.
        let sdp = b"a=ice-ufrag:aaaa\nm=1\na=ice-ufrag:bbbb\nm=2\na=ice-ufrag:cccc";
        assert_eq!(ufrag(sdp), Some(&b"bbbb"[..]));
        for bad in [
            &b""[..],
            b"a=ice-ufrag:abc",
            b"a=ice-ufrag:abcd:efgh",
            b"a=ice-ufrag:ab cd",
            b"x a=ice-ufrag:abcd",
            &[b"a=ice-ufrag:".as_slice(), &[b'a'; 257]].concat(),
        ] {
            assert_eq!(ufrag(bad), None);
        }
    }
    #[tokio::test(start_paused = true)]
    async fn grants_expire_only_when_unused() {
        let (grants, l) = (Grants::default(), limits(8, 8));
        grants.insert(0, b"one", A, &l);
        assert!(grants.find(1, b"one", &l).is_none());
        assert!(grants.find(0, b"two", &l).is_none());
        tokio::time::advance(Duration::from_secs(9)).await;
        let ticket = grants.find(0, b"one", &l);
        assert_eq!(ticket.as_ref().map(Ticket::owner), Some(Owner::Address(A)));
        // A long game keeps the grant. It then lasts for one more lifetime.
        tokio::time::advance(Duration::from_secs(9999)).await;
        grants.insert(0, b"two", A, &l);
        assert!(grants.find(0, b"one", &l).is_some());
        drop(ticket);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(grants.find(0, b"one", &l).is_some());
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(grants.find(0, b"one", &l).is_none());
        // Expired grants do not count, also before the next join clears them out.
        assert_eq!((grants.total(), grants.0.lock().grants.len()), (0, 2));
        grants.insert(0, b"new", A, &l);
        assert_eq!((grants.total(), grants.0.lock().grants.len()), (1, 1));
    }
    #[test]
    fn one_address_replaces_only_its_own_grants() {
        let (grants, l) = (Grants::default(), limits(5, 2));
        grants.insert(0, b"victim", B, &l);
        for i in 0..100u8 {
            grants.insert(0, &[i], A, &l);
        }
        assert_eq!(grants.total(), 3);
        assert!(grants.find(0, b"victim", &l).is_some());
        assert!(grants.find(0, &[98], &l).is_some() && grants.find(0, &[99], &l).is_some());
    }
    #[test]
    fn a_full_table_drops_the_oldest_unused_grant() {
        let (grants, l) = (Grants::default(), limits(3, 3));
        for i in 0..3u8 {
            grants.insert(0, &[i], Ipv4Addr::new(192, 0, 2, i), &l);
        }
        let playing = grants.find(0, &[0], &l);
        grants.insert(0, &[3], A, &l);
        assert_eq!(grants.total(), 3);
        assert!(grants.find(0, &[1], &l).is_none());
        assert!(playing.is_some() && grants.find(0, &[0], &l).is_some());
    }
    #[test]
    fn lower_limits_apply_at_once() {
        let (grants, l) = (Grants::default(), limits(100, 10));
        for i in 0..10u8 {
            grants.insert(0, &[i], A, &l);
            grants.insert(0, &[i, 0], B, &l);
        }
        let playing = grants.find(0, &[0], &l);
        grants.shrink(&limits(100, 3));
        assert_eq!(grants.total(), 6);
        // The one in use stays, and then the newest.
        for (i, kept) in [(0, true), (1, false), (7, false), (8, true), (9, true)] {
            assert_eq!(grants.find(0, &[i], &l).is_some(), kept, "{i}");
        }
        grants.shrink(&limits(2, 3));
        assert_eq!(grants.total(), 2);
        assert!(playing.is_some() && grants.find(0, &[0], &l).is_some());
        // A single join brings the table down as well.
        for i in 0..10u8 {
            grants.insert(0, &[i], B, &l);
        }
        grants.insert(0, b"last", A, &limits(4, 2));
        assert_eq!(grants.total(), 3);
    }
    #[test]
    fn routes_do_not_share_names() {
        let (grants, l) = (Grants::default(), limits(8, 8));
        grants.insert(0, b"same", A, &l);
        grants.insert(1, b"same", B, &l);
        for (route, owner) in [(0, Some(A)), (1, Some(B)), (2, None)] {
            let found = grants.find(route, b"same", &l).map(|t| t.owner());
            assert_eq!(found, owner.map(Owner::Address));
        }
    }
    #[test]
    fn resumed_joins_share_one_grant_and_belong_to_no_address() {
        let (grants, l) = (Grants::default(), limits(8, 1));
        grants.insert(0, b"signaled", A, &l);
        let owner = |name: &[u8]| grants.resume(0, name, &l).owner();
        assert_eq!(owner(b"signaled"), Owner::Address(A));
        let first = owner(b"old");
        assert!(matches!(first, Owner::Resumed(_)));
        assert_eq!(owner(b"old"), first);
        assert_ne!(owner(b"other"), first);
        assert_eq!(grants.total(), 3);
    }
}
