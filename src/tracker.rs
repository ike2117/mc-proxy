//! What `mc-proxy attach` shows: recent events, the reasons behind bans and who is connected.
//! Everything is bounded and held in memory. Nothing here is touched for data that is relayed.
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{sync::oneshot, time::Instant};

const MAX_EVENTS: usize = 512;
/// What clients cause may not push out everything else, so more than this a second is only counted.
const MAX_CAUSED: usize = 10;
/// As many as the set in the kernel holds.
const MAX_BANS: usize = 65536;
const MAX_KICKED: usize = 1024;
/// How many a reply lists. Keeps it within the reply limit of the admin socket.
pub(crate) const PAGE: usize = 100;
/// Longer than a Bedrock client takes to give up on a connection that has gone silent.
const KICK_HOLD: Duration = Duration::from_secs(60);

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
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Player {
    pub id: u64,
    pub ip: Ipv4Addr,
    pub port: u16,
    /// "java", "bedrock" or "udp".
    pub kind: String,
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
            None => format!("{} player on {}", self.kind, self.route),
        }
    }
}
struct Connected {
    player: Player,
    since: Instant,
    listed: bool,
    // None once it has been told to disconnect.
    kick: Option<oneshot::Sender<()>>,
}
impl Connected {
    fn kick(&mut self) {
        // It may be ending by itself.
        let _ended = self.kick.take().map(|kick| kick.send(()));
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
#[derive(Default)]
struct Players {
    last: u64,
    map: HashMap<u64, Connected>,
}
#[derive(Default)]
struct Inner {
    events: Mutex<Events>,
    bans: Mutex<HashMap<Ipv4Addr, (Instant, String)>>,
    players: Mutex<Players>,
    // UDP paths that may not open a session for a while.
    kicked: Mutex<HashMap<(Ipv4Addr, u16), Instant>>,
    // Until when that may hold any, in milliseconds since `start`. Datagrams without a session
    // may be a flood, so they look here first.
    start: OnceLock<Instant>,
    held_until: AtomicU64,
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
    pub fn banned(&self, ip: Ipv4Addr, ttl: Duration, reason: &str) {
        let now = Instant::now();
        let mut bans = self.0.bans.lock();
        if bans.len() >= MAX_BANS && !bans.contains_key(&ip) {
            bans.retain(|_, (until, _)| *until > now);
        }
        if bans.len() < MAX_BANS || bans.contains_key(&ip) {
            bans.insert(ip, (now + ttl, clean(reason, 64)));
        }
    }
    pub fn unbanned(&self, ip: Ipv4Addr) {
        self.0.bans.lock().remove(&ip);
    }
    pub fn clear_bans(&self) {
        self.0.bans.lock().clear();
    }
    pub fn ban_count(&self) -> usize {
        let now = Instant::now();
        let mut bans = self.0.bans.lock();
        bans.retain(|_, (until, _)| *until > now);
        bans.len()
    }
    /// A page of bans, the one that lasts longest first, and how many there are.
    pub fn bans(&self, offset: usize) -> (usize, Vec<Ban>) {
        let total = self.ban_count();
        let now = Instant::now();
        let bans = self.0.bans.lock();
        let mut all: Vec<_> = bans.iter().collect();
        all.sort_unstable_by(|a, b| b.1 .0.cmp(&a.1 .0).then(a.0.cmp(b.0)));
        let page = all.into_iter().skip(offset).take(PAGE);
        let page = page.map(|(ip, (until, reason))| Ban {
            ip: *ip,
            remaining_secs: until.saturating_duration_since(now).as_secs(),
            reason: reason.clone(),
        });
        (total, page.collect())
    }
    /// Adds a connection until the returned entry is dropped. The receiver resolves when it is to
    /// be disconnected, and takes no lock while it waits. Connections that are not listed can
    /// still be disconnected by address.
    pub fn join(
        &self,
        ip: Ipv4Addr,
        port: u16,
        kind: &str,
        name: Option<&str>,
        route: &str,
    ) -> (Entry, oneshot::Receiver<()>) {
        let (kick, kicked) = oneshot::channel();
        let mut players = self.0.players.lock();
        players.last += 1;
        let id = players.last;
        let player = Player {
            id,
            ip,
            port,
            kind: kind.into(),
            name: name.map(|name| clean(name, 16)),
            route: clean(route, 64),
            secs: 0,
        };
        let connected = Connected {
            player,
            since: Instant::now(),
            listed: false,
            kick: Some(kick),
        };
        players.map.insert(id, connected);
        let tracker = self.clone();
        (Entry { tracker, id }, kicked)
    }
    /// A page of players, the longest connected first, and how many there are.
    pub fn players(&self, offset: usize) -> (usize, Vec<Player>) {
        let players = self.0.players.lock();
        let mut all: Vec<_> = players.map.values().filter(|c| c.listed).collect();
        all.sort_unstable_by_key(|c| c.player.id);
        let page = all.iter().skip(offset).take(PAGE).map(|c| Player {
            secs: c.since.elapsed().as_secs(),
            ..c.player.clone()
        });
        (all.len(), page.collect())
    }
    pub fn count(&self, kind: &str) -> usize {
        let players = self.0.players.lock();
        let listed = players.map.values().filter(|c| c.listed);
        listed.filter(|c| c.player.kind == kind).count()
    }
    /// Disconnects a listed player. A UDP client may not come back from the same port for a while,
    /// because it would not even notice.
    pub fn kick(&self, id: u64) -> Option<Player> {
        let mut players = self.0.players.lock();
        let connected = players.map.get_mut(&id).filter(|c| c.listed)?;
        let player = connected.player.clone();
        if player.kind != "java" {
            self.hold(player.ip, player.port);
        }
        connected.kick();
        Some(player)
    }
    fn hold(&self, ip: Ipv4Addr, port: u16) {
        let until = Instant::now() + KICK_HOLD;
        let mut kicked = self.0.kicked.lock();
        kicked.retain(|_, until| *until > Instant::now());
        if kicked.len() < MAX_KICKED {
            kicked.insert((ip, port), until);
        }
        let start = *self.0.start.get_or_init(Instant::now);
        let end = until.duration_since(start).as_millis() as u64;
        self.0.held_until.fetch_max(end, Ordering::Release);
    }
    /// Whether a UDP client was kicked a short while ago.
    pub fn held(&self, ip: Ipv4Addr, port: u16) -> bool {
        let Some(start) = self.0.start.get() else {
            return false;
        };
        let held_until = self.0.held_until.load(Ordering::Acquire);
        if start.elapsed().as_millis() as u64 >= held_until {
            return false;
        }
        let kicked = self.0.kicked.lock();
        let until = kicked.get(&(ip, port));
        until.is_some_and(|until| *until > Instant::now())
    }
    /// Disconnects everything from an address.
    pub fn disconnect(&self, ip: Ipv4Addr) {
        let mut players = self.0.players.lock();
        let from = players.map.values_mut().filter(|c| c.player.ip == ip);
        from.for_each(Connected::kick);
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
        let (ip, label) = (c.player.ip, c.player.label());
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
        let left = self.tracker.0.players.lock().map.remove(&self.id);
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
    #[tokio::test(start_paused = true)]
    async fn bans_expire_and_are_listed_longest_first() {
        let t = Tracker::default();
        let other = Ipv4Addr::new(192, 0, 2, 2);
        t.banned(IP, Duration::from_secs(10), "hostname");
        t.banned(other, Duration::from_secs(100), "manual");
        let (total, page) = t.bans(0);
        assert_eq!((total, page[0].ip, page[1].ip), (2, other, IP));
        assert_eq!(t.bans(1).1.len(), 1);
        tokio::time::advance(Duration::from_secs(11)).await;
        assert_eq!(t.ban_count(), 1);
        t.unbanned(other);
        assert_eq!(t.ban_count(), 0);
    }
    #[tokio::test(start_paused = true)]
    async fn entries_leave_the_list_and_kicked_udp_paths_wait() {
        let t = Tracker::default();
        let (java, mut java_kicked) = t.join(IP, 1, "java", Some("Steve"), "mc.example.com");
        let (bedrock, mut bedrock_kicked) = t.join(IP, 2, "bedrock", None, "bedrock");
        let (voice, mut voice_kicked) = t.join(IP, 3, "voice", None, "voice");
        assert_eq!(t.players(0).0, 0);
        assert!(t.kick(1).is_none());
        java.show();
        bedrock.show();
        bedrock.show();
        let (total, list) = t.players(0);
        assert_eq!((total, list[0].name.as_deref()), (2, Some("Steve")));
        assert_eq!((t.count("java"), t.count("voice")), (1, 0));
        assert!(!t.held(IP, 2));
        assert!(t.kick(1).is_some() && java_kicked.try_recv().is_ok());
        assert!(bedrock_kicked.try_recv().is_err() && !t.held(IP, 1));
        assert!(t.kick(2).is_some() && bedrock_kicked.try_recv().is_ok());
        assert!(t.held(IP, 2) && !t.held(IP, 3));
        tokio::time::advance(KICK_HOLD).await;
        assert!(!t.held(IP, 2));
        t.disconnect(IP);
        assert!(voice_kicked.try_recv().is_ok());
        drop((java, bedrock, voice));
        assert_eq!(t.players(0).0, 0);
        assert!(t.0.players.lock().map.is_empty());
        let kinds: Vec<_> = t.events(0).into_iter().map(|e| e.kind).collect();
        assert_eq!(kinds, ["login", "login", "logout", "logout"]);
    }
}
