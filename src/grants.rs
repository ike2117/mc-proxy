//! Joins seen on a signaling route. ICE names both sides of a join in every check
//! (`server_ufrag:client_ufrag`), so a UDP route can tell a player's first datagram from a
//! forged one without comparing addresses, which may differ between TCP and UDP.
use crate::{config::Limits, roam::Roam, stun};
use parking_lot::Mutex;
use std::{cmp::Reverse, collections::HashMap, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::time::Instant;

struct Life {
    sessions: usize,
    // When the grant expires, unless a session is using it.
    until: Instant,
}
struct Grant {
    // The index of a signaling route, and the username of its joins.
    route: usize,
    name: Arc<[u8]>,
    // The address that signaled. TCP proves it, unlike the source of a datagram.
    owner: Ipv4Addr,
    order: u64,
    life: Mutex<Life>,
    // What the backend signs its answers to this join with.
    signer: Option<Box<[u8]>>,
    roam: Roam,
}
impl Grant {
    fn used(&self) -> bool {
        self.life.lock().sessions > 0
    }
    fn valid(&self, now: Instant) -> bool {
        let life = self.life.lock();
        life.sessions > 0 || life.until > now
    }
    /// The lowest rank goes first: the oldest, but those in use last.
    fn rank(&self) -> (bool, u64) {
        (self.used(), self.order)
    }
}
/// Keeps a grant valid for as long as a session exists, so that a player whose port changes
/// hours later is still known.
pub(crate) struct Ticket {
    grant: Arc<Grant>,
    ttl: Duration,
    opened: bool,
}
impl Ticket {
    fn new(grant: Arc<Grant>, ttl: Duration) -> Self {
        grant.life.lock().sessions += 1;
        Self {
            grant,
            ttl,
            opened: false,
        }
    }
    /// Notes that the session has opened. Until then it does not extend the grant, or refused
    /// checks could keep an unused one.
    pub(crate) fn opened(&mut self) {
        self.opened = true;
    }
    /// Who pays for the sessions of the join.
    pub(crate) fn owner(&self) -> Ipv4Addr {
        self.grant.owner
    }
    /// The full username of the join.
    pub(crate) fn name(&self) -> &[u8] {
        &self.grant.name
    }
    pub(crate) fn roam(&self) -> &Roam {
        &self.grant.roam
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        let mut life = self.grant.life.lock();
        debug_assert!(life.sessions > 0);
        life.sessions -= 1;
        if self.opened {
            life.until = Instant::now() + self.ttl;
        }
    }
}
/// A join that may take over a session of another one. It does not keep the grant valid, or
/// forged checks could do that.
#[derive(Clone)]
pub(crate) struct Candidate(Arc<Grant>);
impl Candidate {
    /// Whether the datagram is an answer of the backend to this join.
    pub(crate) fn accepted(&self, data: &[u8]) -> bool {
        let signer = self.0.signer.as_ref();
        stun::confirmed(data).is_some() && signer.is_some_and(|s| stun::signed(data, s))
    }
    /// Whether both have the same name on one signaling route.
    pub(crate) fn same(&self, other: &Self) -> bool {
        debug_assert!(self.0.route == other.0.route);
        self.0.name == other.0.name
    }
    /// The full username of the join.
    pub(crate) fn name(&self) -> &[u8] {
        &self.0.name
    }
}
/// Holds every grant twice: by route and name for a lookup, and by owner for the limits.
#[derive(Default)]
struct Table {
    next: u64,
    total: usize,
    names: HashMap<usize, HashMap<Arc<[u8]>, Arc<Grant>>>,
    owners: HashMap<Ipv4Addr, Vec<Arc<Grant>>>,
}
impl Table {
    fn get(&self, route: usize, name: &[u8]) -> Option<&Arc<Grant>> {
        self.names.get(&route)?.get(name)
    }
    fn all(&self) -> impl Iterator<Item = &Arc<Grant>> {
        self.owners.values().flatten()
    }
    fn owned(&self, ip: Ipv4Addr) -> &[Arc<Grant>] {
        self.owners.get(&ip).map_or(&[], Vec::as_slice)
    }
    fn link(&mut self, grant: Arc<Grant>) {
        let names = self.names.entry(grant.route).or_default();
        let previous = names.insert(grant.name.clone(), grant.clone());
        debug_assert!(previous.is_none());
        self.owners.entry(grant.owner).or_default().push(grant);
        self.total += 1;
    }
    fn unlink(&mut self, grant: &Arc<Grant>) {
        if let Some(names) = self.names.get_mut(&grant.route) {
            names.remove(&grant.name);
        }
        if let Some(owned) = self.owners.get_mut(&grant.owner) {
            owned.retain(|g| !Arc::ptr_eq(g, grant));
            if owned.is_empty() {
                self.owners.remove(&grant.owner);
            }
        }
        self.total -= 1;
    }
    /// Rebuilds the table within the limits. Sorts all grants, so only a reload does this.
    fn trim(&mut self, l: &Limits) {
        let now = Instant::now();
        let mut kept: Vec<_> = self.all().filter(|g| g.valid(now)).cloned().collect();
        kept.sort_by_cached_key(|g| Reverse(g.rank()));
        *self = Self {
            next: self.next,
            ..Self::default()
        };
        for grant in kept {
            let owned = self.owned(grant.owner).len();
            if self.total < l.max_signaling_grants && owned < l.max_signaling_grants_per_ip {
                self.link(grant);
            }
        }
    }
    /// Makes room for one more grant of the given owner. Looks at every grant only if the
    /// table is full.
    fn reserve(&mut self, ip: Ipv4Addr, l: &Limits) {
        // A join may race with a reload that lowers the limits.
        if self.total > l.max_signaling_grants
            || self.owned(ip).len() > l.max_signaling_grants_per_ip
        {
            self.trim(l);
        }
        let now = Instant::now();
        let expired = |g: &&Arc<Grant>| !g.valid(now);
        let mut gone: Vec<_> = self.owned(ip).iter().filter(expired).cloned().collect();
        gone.iter().for_each(|g| self.unlink(g));
        if self.owned(ip).len() >= l.max_signaling_grants_per_ip {
            let first = self.owned(ip).iter().min_by_key(|g| g.rank()).cloned();
            first.iter().for_each(|g| self.unlink(g));
        }
        if self.total >= l.max_signaling_grants {
            gone = self.all().filter(expired).cloned().collect();
            gone.iter().for_each(|g| self.unlink(g));
        }
        if self.total >= l.max_signaling_grants {
            let first = self.all().min_by_key(|g| g.rank()).cloned();
            first.iter().for_each(|g| self.unlink(g));
        }
        debug_assert!(self.total < l.max_signaling_grants);
    }
}
#[derive(Default)]
pub(crate) struct Grants(Mutex<Table>);
impl Grants {
    /// Counts the joins that may still open a session.
    pub(crate) fn total(&self) -> usize {
        let now = Instant::now();
        self.0.lock().all().filter(|g| g.valid(now)).count()
    }
    /// Drops what exceeds the limits after a reload.
    pub(crate) fn shrink(&self, l: &Limits) {
        self.0.lock().trim(l);
    }
    /// Records a join on the signaling route with the given index. Replaces one of the same
    /// name.
    pub(crate) fn insert(&self, route: usize, join: &Join, owner: Ipv4Addr, l: &Limits) {
        let name = &join.name[..];
        debug_assert!(name.len() <= 2 * MAX_UFRAG + 1);
        let mut table = self.0.lock();
        if let Some(old) = table.get(route, name).cloned() {
            table.unlink(&old);
        }
        table.reserve(owner, l);
        let order = table.next;
        table.next += 1;
        table.link(Arc::new(Grant {
            route,
            name: name.into(),
            owner,
            order,
            life: Mutex::new(Life {
                sessions: 0,
                until: Instant::now() + ttl(l),
            }),
            signer: join.signer.as_deref().map(Into::into),
            roam: Roam::new(join.password.as_deref()),
        }));
    }
    /// Runs for every check that has no session yet, so it must not allocate.
    pub(crate) fn find(&self, route: usize, name: &[u8], l: &Limits) -> Option<Ticket> {
        let table = self.0.lock();
        let grant = table.get(route, name)?;
        let valid = grant.valid(Instant::now());
        valid.then(|| Ticket::new(grant.clone(), ttl(l)))
    }
    /// Returns a join whose answers can be recognized. It may have expired, because the backend
    /// can take longer than that to accept it where an earlier connection was. Then it can only
    /// use a session that there is, see redeem(). Does not allocate either.
    pub(crate) fn candidate(&self, route: usize, name: &[u8]) -> Option<Candidate> {
        let table = self.0.lock();
        let grant = table.get(route, name)?;
        grant.signer.is_some().then(|| Candidate(grant.clone()))
    }
    /// Lets the join open a session if it still may. It may have expired or made room for
    /// another one since its check.
    pub(crate) fn redeem(&self, join: &Candidate, l: &Limits) -> Option<Ticket> {
        let ticket = self.find(join.0.route, &join.0.name, l)?;
        Arc::ptr_eq(&ticket.grant, &join.0).then_some(ticket)
    }
}
fn ttl(l: &Limits) -> Duration {
    Duration::from_secs(l.signaling_grant_ttl_secs as u64)
}

// RFC 8839 allows 4 to 256 characters.
const MIN_UFRAG: usize = 4;
const MAX_UFRAG: usize = 256;
// And 22 to 256 for a password.
const MIN_PASSWORD: usize = 22;

/// What the proxy remembers of an accepted join.
pub(crate) struct Join {
    // The STUN username of checks that the client sends.
    name: Vec<u8>,
    // What the client signs its answers with. Grants nothing without a usable one.
    password: Option<Vec<u8>>,
    // And the backend.
    signer: Option<Vec<u8>>,
}
impl Join {
    pub(crate) fn new(offer: &[u8], answer: &[u8]) -> Option<Self> {
        let password = |sdp| value(sdp, b"a=ice-pwd:", MIN_PASSWORD).map(Into::into);
        Some(Self {
            name: [ufrag(answer)?, ufrag(offer)?].join(&b':'),
            password: password(offer),
            signer: password(answer),
        })
    }
}

fn ufrag(sdp: &[u8]) -> Option<&[u8]> {
    value(sdp, b"a=ice-ufrag:", MIN_UFRAG)
}
/// Finds an ICE credential as libdatachannel does: from the first media section, or from the
/// first line that has one.
fn value<'a>(sdp: &'a [u8], attribute: &[u8], min: usize) -> Option<&'a [u8]> {
    let (mut found, mut media) = (None, 0);
    for line in sdp.split(|b| *b == b'\n') {
        // As isspace() in C, which counts a vertical tab. trim_ascii_end() does not.
        let end = line.iter().rposition(|b| !matches!(b, b' ' | 9..=13));
        let line = &line[..end.map_or(0, |i| i + 1)];
        if line.starts_with(b"m=") {
            media += 1;
        } else if let Some(value) = line.strip_prefix(attribute) {
            if found.is_none() || media == 1 {
                found = Some(value);
            }
        }
    }
    found.filter(|v| {
        (min..=MAX_UFRAG).contains(&v.len())
            && v.iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const B: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);
    fn join(name: &[u8]) -> Join {
        Join {
            name: name.into(),
            password: None,
            signer: None,
        }
    }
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
        for (password, usable) in [("abcdefghijklmnopqrst+/", true), ("short", false)] {
            let offer = format!("v=0\r\nm=1 9\r\na=ice-ufrag:clie\r\na=ice-pwd:{password}\r\n");
            let answer = b"v=0\na=ice-ufrag:serv+/\na=ice-pwd:0123456789abcdefghijkl\nm=a 9\n";
            let join = Join::new(offer.as_bytes(), answer);
            let got = join.map(|j| (j.name, j.password, j.signer));
            let expected = usable.then(|| password.into());
            let signer = Some(b"0123456789abcdefghijkl".to_vec());
            assert_eq!(got, Some((b"serv+/:clie".to_vec(), expected, signer)));
        }
        // The first media section wins over the session, and later sections do not count.
        let sdp = b"a=ice-ufrag:aaaa\nm=1\na=ice-ufrag:bbbb\nm=2\na=ice-ufrag:cccc";
        assert_eq!(ufrag(sdp), Some(&b"bbbb"[..]));
        assert_eq!(ufrag(b"a=ice-ufrag:abcd \t\x0b\x0c\r"), Some(&b"abcd"[..]));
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
        grants.insert(0, &join(b"one"), A, &l);
        assert!(grants.find(1, b"one", &l).is_none());
        assert!(grants.find(0, b"two", &l).is_none());
        tokio::time::advance(Duration::from_secs(9)).await;
        let mut ticket = grants.find(0, b"one", &l);
        assert_eq!(ticket.as_ref().map(Ticket::owner), Some(A));
        ticket.iter_mut().for_each(Ticket::opened);
        // A long game keeps the grant. It then lasts for one more lifetime.
        tokio::time::advance(Duration::from_secs(9999)).await;
        grants.insert(0, &join(b"two"), A, &l);
        assert!(grants.find(0, b"one", &l).is_some());
        drop(ticket);
        tokio::time::advance(Duration::from_secs(9)).await;
        assert!(grants.find(0, b"one", &l).is_some());
        tokio::time::advance(Duration::from_secs(11)).await;
        assert!(grants.find(0, b"one", &l).is_none());
        // Expired grants do not count, also before the next join clears them out.
        assert_eq!((grants.total(), grants.0.lock().total), (0, 2));
        grants.insert(0, &join(b"new"), A, &l);
        assert_eq!((grants.total(), grants.0.lock().total), (1, 1));
    }
    #[tokio::test(start_paused = true)]
    async fn refused_sessions_do_not_extend_a_grant() {
        let (grants, l) = (Grants::default(), limits(8, 8));
        grants.insert(0, &join(b"one"), A, &l);
        for _ in 0..9 {
            tokio::time::advance(Duration::from_secs(1)).await;
            assert!(grants.find(0, b"one", &l).is_some());
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(grants.find(0, b"one", &l).is_none());
    }
    #[test]
    fn one_address_replaces_only_its_own_grants() {
        let (grants, l) = (Grants::default(), limits(5, 2));
        grants.insert(0, &join(b"victim"), B, &l);
        for i in 0..100u8 {
            grants.insert(0, &join(&[i]), A, &l);
        }
        assert_eq!(grants.total(), 3);
        assert!(grants.find(0, b"victim", &l).is_some());
        assert!(grants.find(0, &[98], &l).is_some() && grants.find(0, &[99], &l).is_some());
    }
    #[test]
    fn a_full_table_drops_the_oldest_unused_grant() {
        let (grants, l) = (Grants::default(), limits(3, 3));
        for i in 0..3u8 {
            grants.insert(0, &join(&[i]), Ipv4Addr::new(192, 0, 2, i), &l);
        }
        let playing = grants.find(0, &[0], &l);
        grants.insert(0, &join(&[3]), A, &l);
        assert_eq!(grants.total(), 3);
        assert!(grants.find(0, &[1], &l).is_none());
        assert!(playing.is_some() && grants.find(0, &[0], &l).is_some());
    }
    #[test]
    fn lower_limits_apply_at_once() {
        let (grants, l) = (Grants::default(), limits(100, 10));
        for i in 0..10u8 {
            grants.insert(0, &join(&[i]), A, &l);
            grants.insert(0, &join(&[i, 0]), B, &l);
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
            grants.insert(0, &join(&[i]), B, &l);
        }
        grants.insert(0, &join(b"last"), A, &limits(4, 2));
        assert_eq!(grants.total(), 3);
    }
    #[test]
    fn routes_do_not_share_names() {
        let (grants, l) = (Grants::default(), limits(8, 8));
        grants.insert(0, &join(b"same"), A, &l);
        grants.insert(1, &join(b"same"), B, &l);
        for (route, owner) in [(0, Some(A)), (1, Some(B)), (2, None)] {
            let found = grants.find(route, b"same", &l).map(|t| t.owner());
            assert_eq!(found, owner);
        }
    }
    #[test]
    fn a_repeated_name_moves_to_the_new_owner() {
        let (grants, l) = (Grants::default(), limits(8, 1));
        grants.insert(0, &join(b"same"), A, &l);
        let playing = grants.find(0, b"same", &l);
        grants.insert(0, &join(b"same"), B, &l);
        grants.insert(0, &join(b"next"), A, &l);
        assert_eq!(playing.map(|t| t.owner()), Some(A));
        for name in [&b"same"[..], b"next"] {
            assert!(grants.find(0, name, &l).is_some());
        }
        assert_eq!((grants.total(), grants.0.lock().total), (2, 2));
    }
}
