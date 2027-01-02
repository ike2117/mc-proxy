//! What `mc-proxy attach` shows: recent events, the reasons behind bans and who is connected.
//! Everything is bounded and held in memory. Nothing here is touched for data that is relayed.
use anyhow::{ensure, Context, Result};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{hash_map::RandomState, BTreeSet, HashMap, VecDeque},
    hash::{BuildHasher, Hasher},
    net::Ipv4Addr,
    ops::Bound,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::{sync::oneshot, time::Instant};

const MAX_EVENTS: usize = 512;
/// What clients cause may not push out everything else, so more than this a second is only counted.
const MAX_CAUSED: usize = 10;
/// As many as the set in the kernel holds.
const MAX_BANS: usize = 65536;
/// How many a reply lists. Keeps it within the reply limit of the admin socket.
pub(crate) const PAGE: usize = 100;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Event {
    pub seq: u64,
    /// Seconds since 1970.
    pub time: u64,
    pub kind: String,
    pub ip: Option<Ipv4Addr>,
    pub text: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Ban {
    pub ip: Ipv4Addr,
    pub remaining_secs: u64,
    pub reason: String,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Kind {
    Java,
    Bedrock,
    /// Voice chat, which belongs to a Java player.
    Voice,
    Udp,
}
impl Kind {
    pub const ALL: [Self; 4] = [Self::Java, Self::Bedrock, Self::Voice, Self::Udp];
    pub fn name(self) -> &'static str {
        match self {
            Self::Java => "java",
            Self::Bedrock => "bedrock",
            Self::Voice => "voice",
            Self::Udp => "udp",
        }
    }
    /// Whether the address has been proven. Only the TCP handshake does that. The source of a
    /// UDP datagram can be forged, and an answer from the backend does not show that it arrived.
    pub fn proven(self) -> bool {
        self == Self::Java
    }
}
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Player {
    pub id: u64,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub kind: Kind,
    /// Only Java logins have one, as the client claimed it.
    pub name: Option<String>,
    /// The hostname a Java player used, or the name of the UDP route.
    pub route: String,
    pub secs: u64,
}
impl Player {
    fn label(&self) -> String {
        match &self.name {
            Some(name) => name.clone(),
            None => format!("unverified {} player on {}", self.kind.name(), self.route),
        }
    }
}
/// Why a connection is to end.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Cut {
    Kick,
    Ban,
}
struct Connected {
    player: Player,
    since: Instant,
    listed: bool,
    // None once it has been told to disconnect.
    cut: Option<oneshot::Sender<Cut>>,
}
impl Connected {
    fn end(&mut self, why: Cut) {
        // It may be ending by itself.
        let _ended = self.cut.take().map(|cut| cut.send(why));
    }
}
#[derive(Default)]
struct Events {
    last: u64,
    list: VecDeque<Event>,
    // The current second, and what clients have caused in it.
    second: u64,
    caused: usize,
}
impl Events {
    fn push(&mut self, time: u64, kind: &str, ip: Option<Ipv4Addr>, text: &str) {
        debug_assert!(self.list.len() <= MAX_EVENTS);
        self.last += 1;
        if self.list.len() >= MAX_EVENTS {
            self.list.pop_front();
        }
        self.list.push_back(Event {
            seq: self.last,
            time,
            kind: kind.into(),
            ip,
            text: clean(text, 120),
        });
    }
    /// Counts an event that a client has caused. Returns whether there is room for it.
    fn admit(&mut self, time: u64) -> bool {
        if self.second != time {
            let skipped = self.caused.saturating_sub(MAX_CAUSED);
            if skipped > 0 {
                self.push(time, "skipped", None, &format!("{skipped} more events"));
            }
            (self.second, self.caused) = (time, 0);
        }
        self.caused += 1;
        self.caused <= MAX_CAUSED
    }
}
/// Bans and when they end.
#[derive(Default)]
struct Bans {
    map: HashMap<Ipv4Addr, (Instant, String)>,
    // The same ones in order.
    ends: BTreeSet<(Instant, Ipv4Addr)>,
}
impl Bans {
    fn remove(&mut self, ip: Ipv4Addr) {
        if let Some((until, _)) = self.map.remove(&ip) {
            self.ends.remove(&(until, ip));
        }
        debug_assert_eq!(self.map.len(), self.ends.len());
    }
    fn expire(&mut self, now: Instant) {
        while let Some((_, ip)) = self.ends.first().copied().filter(|(t, _)| *t <= now) {
            self.remove(ip);
        }
    }
    /// Returns the address that had to make room, if any.
    fn insert(&mut self, ip: Ipv4Addr, until: Instant, reason: String) -> Option<Ipv4Addr> {
        self.remove(ip);
        let full = self.map.len() >= MAX_BANS;
        let evicted = self.ends.first().filter(|_| full).map(|(_, ip)| *ip);
        evicted.into_iter().for_each(|ip| self.remove(ip));
        self.map.insert(ip, (until, reason));
        self.ends.insert((until, ip));
        evicted
    }
}
/// Everybody who is connected. Each operation takes at most logarithmic time, except for
/// `disconnect`, because joining, leaving and moving wait for the same lock.
#[derive(Default)]
struct Players {
    last: u64,
    map: HashMap<u64, Connected>,
    // The IDs of those that are listed, in the order in which they connected.
    listed: BTreeSet<u64>,
    // How many of each kind are listed.
    counts: [usize; Kind::ALL.len()],
}
impl Players {
    fn listed(&mut self, run: bool, id: u64) -> Result<&mut Connected> {
        ensure!(run, "the proxy has restarted since, look again");
        let connected = self.map.get_mut(&id).filter(|c| c.listed);
        connected.context("no such player, they may have left")
    }
    fn leave(&mut self, id: u64) -> Option<Connected> {
        let left = self.map.remove(&id)?;
        if left.listed {
            self.listed.remove(&id);
            self.counts[left.player.kind as usize] -= 1;
        }
        Some(left)
    }
}
/// Differs after each start, because the IDs of players begin again at 1.
struct Run(u32);
impl Default for Run {
    fn default() -> Self {
        Self(RandomState::new().build_hasher().finish() as u32)
    }
}
#[derive(Default)]
struct Inner {
    run: Run,
    events: Mutex<Events>,
    bans: Mutex<Bans>,
    players: Mutex<Players>,
}
#[derive(Clone, Default)]
pub(crate) struct Tracker(Arc<Inner>);

/// Printable ASCII only, so that nothing a client sends can control a terminal.
pub(crate) fn clean(text: &str, max: usize) -> String {
    let printable = |c: char| match c {
        ' '..='~' => c,
        _ => '?',
    };
    text.chars().take(max).map(printable).collect()
}
/// A duration in its two largest units.
pub(crate) fn span(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    let (a, x, b, y) = match secs {
        86400.. => (d, "d", h, "h"),
        3600.. => (h, "h", m, "m"),
        60.. => (m, "m", s, "s"),
        _ => return format!("{s}s"),
    };
    if b == 0 {
        return format!("{a}{x}");
    }
    format!("{a}{x} {b}{y}")
}
fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_secs())
}

impl Tracker {
    /// Notes what the operator or the proxy itself did.
    pub fn event(&self, kind: &str, ip: Option<Ipv4Addr>, text: &str) {
        self.0.events.lock().push(now(), kind, ip, text);
    }
    /// Notes what a client did, unless there is too much of that.
    pub fn caused(&self, kind: &str, ip: Ipv4Addr, text: &str) {
        let time = now();
        let mut events = self.0.events.lock();
        if events.admit(time) {
            events.push(time, kind, Some(ip), text);
        }
    }
    /// The oldest events after the given one, at most a page of them.
    pub fn events(&self, after: u64) -> Vec<Event> {
        let events = self.0.events.lock();
        // A number from before a restart starts over.
        let after = if after > events.last { 0 } else { after };
        let newer = events.list.iter().filter(|e| e.seq > after);
        newer.take(PAGE).cloned().collect()
    }
    /// Which start of the proxy the IDs of players and events belong to.
    pub fn run(&self) -> u32 {
        self.0.run.0
    }
    pub fn banned(&self, ip: Ipv4Addr, until: Instant, reason: &str) {
        let mut bans = self.0.bans.lock();
        bans.expire(Instant::now());
        let evicted = bans.insert(ip, until, clean(reason, 64));
        drop(bans);
        // The kernel had a free place, so it has dropped one of these, such as by hand.
        if let Some(ip) = evicted {
            tracing::warn!(%ip, "list of bans is full, the next one to end is no longer listed");
        }
    }
    pub fn unbanned(&self, ip: Ipv4Addr) {
        self.0.bans.lock().remove(ip);
    }
    pub fn clear_bans(&self) {
        *self.0.bans.lock() = Bans::default();
    }
    pub fn ban_count(&self) -> usize {
        let mut bans = self.0.bans.lock();
        bans.expire(Instant::now());
        bans.map.len()
    }
    /// A page of bans, the one that lasts longest first, and how many there are.
    pub fn bans(&self, offset: usize) -> (usize, Vec<Ban>) {
        let now = Instant::now();
        let mut bans = self.0.bans.lock();
        bans.expire(now);
        let page = bans.ends.iter().rev().skip(offset).take(PAGE);
        let page = page.map(|(until, ip)| Ban {
            ip: *ip,
            remaining_secs: until.saturating_duration_since(now).as_secs(),
            reason: bans.map.get(ip).map_or("", |(_, reason)| reason).into(),
        });
        (bans.map.len(), page.collect())
    }
    /// Adds a connection until the returned entry is dropped. The receiver resolves when it is to
    /// be disconnected, and takes no lock while it waits. Connections that are not listed can
    /// still be disconnected by address.
    pub fn join(
        &self,
        ip: Ipv4Addr,
        port: u16,
        kind: Kind,
        name: Option<&str>,
        route: &str,
    ) -> (Entry, oneshot::Receiver<Cut>) {
        let (cut, ended) = oneshot::channel();
        let mut players = self.0.players.lock();
        players.last += 1;
        let id = players.last;
        let player = Player {
            id,
            ip,
            port,
            kind,
            name: name.map(|name| clean(name, 16)),
            route: clean(route, 64),
            secs: 0,
        };
        let connected = Connected {
            player,
            since: Instant::now(),
            listed: false,
            cut: Some(cut),
        };
        players.map.insert(id, connected);
        let tracker = self.clone();
        (Entry { tracker, id }, ended)
    }
    /// A page of players whose ID is after the given one, the longest connected first, and how
    /// many there are in all.
    pub fn players(&self, after: u64) -> (usize, Vec<Player>) {
        let now = Instant::now();
        let players = self.0.players.lock();
        let ids = (Bound::Excluded(after), Bound::Unbounded);
        let next = players.listed.range(ids).take(PAGE);
        let page = next.filter_map(|id| players.map.get(id)).map(|c| Player {
            secs: now.saturating_duration_since(c.since).as_secs(),
            ..c.player.clone()
        });
        (players.listed.len(), page.collect())
    }
    pub fn count(&self, kind: Kind) -> usize {
        self.0.players.lock().counts[kind as usize]
    }
    /// Disconnects a listed player.
    pub fn kick(&self, run: u32, id: u64) -> Result<Player> {
        let mut players = self.0.players.lock();
        let connected = players.listed(run == self.run(), id)?;
        connected.end(Cut::Kick);
        Ok(connected.player.clone())
    }
    /// The address by which a listed player can be banned.
    pub fn proven(&self, run: u32, id: u64) -> Result<Ipv4Addr> {
        let mut players = self.0.players.lock();
        let player = &players.listed(run == self.run(), id)?.player;
        ensure!(
            player.kind.proven(),
            "the address of a UDP player can be forged, ban the IP instead if you trust it"
        );
        Ok(player.ip)
    }
    /// Disconnects everything from addresses that have been banned, which must be sorted.
    pub fn disconnect(&self, ips: &[Ipv4Addr]) {
        debug_assert!(ips.is_sorted());
        let mut players = self.0.players.lock();
        for c in players.map.values_mut() {
            if ips.binary_search(&c.player.ip).is_ok() {
                c.end(Cut::Ban);
            }
        }
    }
}

/// A connection. Dropping it takes it off the list.
pub(crate) struct Entry {
    tracker: Tracker,
    id: u64,
}
impl Entry {
    /// Lists it as a player.
    pub fn show(&self) {
        let mut players = self.tracker.0.players.lock();
        let Some(c) = players.map.get_mut(&self.id).filter(|c| !c.listed) else {
            return;
        };
        c.listed = true;
        let (ip, label, kind) = (c.player.ip, c.player.label(), c.player.kind);
        players.counts[kind as usize] += 1;
        players.listed.insert(self.id);
        drop(players);
        self.tracker.caused("login", ip, &label);
    }
    /// Notes that the client now sends from somewhere else.
    pub fn moved(&self, ip: Ipv4Addr, port: u16) {
        let mut players = self.tracker.0.players.lock();
        if let Some(c) = players.map.get_mut(&self.id) {
            c.player.ip = ip;
            c.player.port = port;
        }
    }
}
impl Drop for Entry {
    fn drop(&mut self) {
        let left = self.tracker.0.players.lock().leave(self.id);
        if let Some(c) = left.filter(|c| c.listed) {
            let text = format!(
                "{} after {}",
                c.player.label(),
                span(c.since.elapsed().as_secs())
            );
            self.tracker.caused("logout", c.player.ip, &text);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    const IP: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[test]
    fn events_are_bounded_paged_and_printable() {
        let t = Tracker::default();
        for _ in 0..MAX_EVENTS + 5 {
            t.event("ban", Some(IP), "a\x1b[2J\n\u{9b}b");
        }
        let first = t.events(0);
        assert_eq!((first.len(), first[0].seq), (PAGE, 6));
        assert_eq!(first[0].text, "a?[2J??b");
        let last = (MAX_EVENTS + 5) as u64;
        assert!(t.events(last).is_empty());
        // The proxy has restarted since.
        assert_eq!(t.events(last + 1).len(), PAGE);
    }
    #[test]
    fn a_flood_leaves_room_for_other_events() {
        let mut events = Events::default();
        let admitted = (0..1000).filter(|_| events.admit(1)).count();
        assert_eq!(admitted, MAX_CAUSED);
        assert!(events.list.is_empty() && events.admit(2));
        assert_eq!(events.list[0].text, "990 more events");
    }
    #[test]
    fn spans_have_two_units() {
        let spans = [0, 59, 60, 61, 3600, 5400, 86400, 90000, 2592000].map(span);
        let expected = [
            "0s", "59s", "1m", "1m 1s", "1h", "1h 30m", "1d", "1d 1h", "30d",
        ];
        assert_eq!(spans, expected);
    }
    fn after(secs: u64) -> Instant {
        Instant::now() + Duration::from_secs(secs)
    }
    #[tokio::test(start_paused = true)]
    async fn bans_expire_and_are_listed_longest_first() {
        let t = Tracker::default();
        let other = Ipv4Addr::new(192, 0, 2, 2);
        t.banned(IP, after(500), "hostname");
        t.banned(IP, after(10), "hostname");
        t.banned(other, after(100), "manual");
        let (total, page) = t.bans(0);
        assert_eq!((total, page[0].ip, page[1].ip), (2, other, IP));
        assert_eq!(t.bans(1).1.len(), 1);
        tokio::time::advance(Duration::from_secs(10)).await;
        assert_eq!(t.ban_count(), 1);
        t.unbanned(other);
        assert_eq!(t.ban_count(), 0);
    }
    #[tokio::test(start_paused = true)]
    async fn a_full_ban_list_keeps_the_newest() {
        let t = Tracker::default();
        let ip = |n: usize| Ipv4Addr::from(n as u32);
        for n in 0..MAX_BANS {
            t.banned(ip(n), after(1000 - n as u64 % 500), "x");
        }
        t.banned(IP, after(5), "last");
        let (total, page) = t.bans(MAX_BANS - 1);
        assert_eq!((total, page[0].ip), (MAX_BANS, IP));
        assert!(!t.0.bans.lock().map.contains_key(&ip(499)));
        // Banning one again takes no second place.
        t.banned(ip(0), after(2000), "again");
        assert_eq!((t.ban_count(), t.bans(0).1[0].ip), (MAX_BANS, ip(0)));
    }
    #[tokio::test]
    async fn players_are_listed_counted_and_kicked() -> Result<()> {
        let t = Tracker::default();
        let run = t.run();
        let (java, mut java_kicked) = t.join(IP, 1, Kind::Java, Some("Steve"), "mc.example.com");
        let (bedrock, mut bedrock_kicked) = t.join(IP, 2, Kind::Bedrock, None, "bedrock");
        let (voice, mut voice_kicked) = t.join(IP, 3, Kind::Voice, None, "voice");
        assert_eq!(t.players(0).0, 0);
        assert!(t.kick(run, 1).is_err());
        java.show();
        bedrock.show();
        bedrock.show();
        let (total, list) = t.players(0);
        assert_eq!((total, list[0].name.as_deref()), (2, Some("Steve")));
        assert_eq!((t.count(Kind::Java), t.count(Kind::Voice)), (1, 0));
        // An ID from before a restart is another player's now.
        assert!(t.kick(run.wrapping_add(1), 1).is_err());
        assert!(t.proven(run.wrapping_add(1), 1).is_err());
        // Nobody is banned by an address that may be forged.
        assert_eq!(t.proven(run, 1)?, IP);
        assert!(t.proven(run, 2).is_err());
        assert!(java_kicked.try_recv().is_err());
        assert!(t.kick(run, 1).is_ok() && java_kicked.try_recv() == Ok(Cut::Kick));
        assert!(bedrock_kicked.try_recv().is_err());
        let others = [2, 4].map(|n| Ipv4Addr::new(192, 0, 2, n));
        let (near, mut near_kicked) = t.join(others[0], 4, Kind::Java, None, "x");
        let (far, mut far_kicked) = t.join(others[1], 5, Kind::Java, None, "x");
        t.disconnect(&[IP, others[1]]);
        for ended in [&mut bedrock_kicked, &mut voice_kicked, &mut far_kicked] {
            assert_eq!(ended.try_recv(), Ok(Cut::Ban));
        }
        assert!(near_kicked.try_recv().is_err());
        drop((java, bedrock, voice, near, far));
        let players = t.0.players.lock();
        assert!(players.map.is_empty() && players.listed.is_empty());
        assert_eq!(players.counts, [0; 4]);
        drop(players);
        let kinds: Vec<_> = t.events(0).into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, ["login", "login", "logout", "logout"]);
        assert_ne!(Tracker::default().run(), run);
        Ok(())
    }
    #[tokio::test]
    async fn pages_follow_ids_while_players_come_and_go() {
        let t = Tracker::default();
        let mut entries: Vec<_> = (0..250)
            .map(|_| t.join(IP, 1, Kind::Java, Some("x"), "y").0)
            .collect();
        // Every other one is listed.
        entries.iter().step_by(2).for_each(Entry::show);
        let (total, first) = t.players(0);
        let last = first.last().map_or(0, |p| p.id);
        assert_eq!((total, first.len(), last), (125, PAGE, 199));
        // Those who leave before the next page do not make it skip anybody.
        entries.drain(..100);
        let (total, second) = t.players(last);
        assert_eq!((total, second.len(), second[0].id), (75, 25, 201));
        assert!(t.players(u64::MAX).1.is_empty());
    }
}
