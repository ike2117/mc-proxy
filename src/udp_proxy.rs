use nix::{
    libc,
    sys::socket::{
        recvmsg, sendmsg, setsockopt, sockopt, ControlMessage, ControlMessageOwned, MsgFlags,
        SockaddrIn,
    },
};
use std::{
    io::{self, IoSlice, IoSliceMut},
    os::fd::AsRawFd,
};
use tokio::io::Interest;

use crate::{
    config::{Limits, Udp},
    grants::{Candidate, Ticket},
    ppv2,
    roam::{Id, Path},
    stun,
    tracker::{Cut, Entry, Kind},
    App, RuntimeState,
};
use anyhow::{ensure, Result};
use parking_lot::Mutex;
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    sync::oneshot,
    task::JoinSet,
    time::{sleep_until, Instant},
};

// After a start, only the backend still knows the players in game. For signaling_resume_secs
// a check without a grant may open a trial session. It ends after this time unless the
// backend, which can verify the check, has answered it. Clients repeat a lost check.
const TRIAL: Duration = Duration::from_secs(1);
// A player whose port changes needs a second session while the first one times out.
const RESUMED_SESSIONS: usize = 2;
// How long a check shows that its sender may still be where it came from.
const RECENT: Duration = Duration::from_secs(5);
/// How long a kicked client may not open a session from the same port. Longer than a Bedrock
/// client takes to give up on a connection that has gone silent, as it would not even notice.
const KICK_HOLD: Duration = Duration::from_secs(60);
const MAX_HELD: usize = 1024;

const MAGIC: [u8; 16] = [
    0, 255, 255, 0, 254, 254, 254, 254, 253, 253, 253, 253, 18, 52, 86, 120,
];
pub fn valid_magic(data: &[u8]) -> bool {
    let offset = match data.first() {
        Some(5) => 1,
        Some(1 | 2) => 9,
        _ => return false,
    };
    data.get(offset..offset + 16) == Some(&MAGIC)
}
pub fn bind(addr: SocketAddrV4) -> Result<UdpSocket> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    sock.set_recv_buffer_size(4 << 20)?;
    sock.set_send_buffer_size(4 << 20)?;
    setsockopt(&sock, sockopt::Ipv4PacketInfo, &true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    Ok(UdpSocket::from_std(sock.into())?)
}
/// Whose share of sessions one uses.
enum Share {
    // The address that signaled, or the source on a route without signaling.
    Address(Ipv4Addr),
    // A join from before a restart, by the backend's ICE name. Nothing proves which address
    // it came from, so it counts against none.
    Resumed {
        // The index of the UDP route. Each has its own backend and window.
        route: usize,
        server: Box<[u8]>,
        // The backend has answered a check of this session.
        confirmed: bool,
    },
}
#[derive(Default)]
struct Resumed {
    sessions: usize,
    // How many of them the backend has confirmed.
    confirmed: usize,
}
#[derive(Default)]
struct Usage {
    total: usize,
    addresses: HashMap<Ipv4Addr, usize>,
    // Sessions of all resumed joins, trials included.
    resuming: usize,
    // By UDP route, and then by the backend's ICE name.
    resumed: HashMap<usize, HashMap<Box<[u8]>, Resumed>>,
}
impl Usage {
    /// Hands a place on to an address, which may be the same. Changes nothing if that one has
    /// no place left.
    fn hand_over(&mut self, share: &mut Share, ip: Ipv4Addr, l: &Limits) -> bool {
        if matches!(share, Share::Address(owner) if *owner == ip) {
            return true;
        }
        let used = self.addresses.get(&ip).copied().unwrap_or(0);
        if used >= l.max_udp_sessions_per_ip {
            return false;
        }
        self.remove(share);
        self.addresses.insert(ip, used + 1);
        self.total += 1;
        *share = Share::Address(ip);
        true
    }
    fn add(&mut self, ip: Ipv4Addr, l: &Limits) -> bool {
        let used = self.addresses.get(&ip).copied().unwrap_or(0);
        if self.total >= l.max_udp_sessions || used >= l.max_udp_sessions_per_ip {
            return false;
        }
        self.addresses.insert(ip, used + 1);
        self.total += 1;
        true
    }
    /// Adds a trial session. Once the window has closed, only a join with a confirmed
    /// session may open another. An error names the metric to count.
    fn resume(
        &mut self,
        route: usize,
        server: &[u8],
        window: bool,
        l: &Limits,
    ) -> Result<(), &'static str> {
        let known = self.resumed.get(&route).and_then(|m| m.get(server));
        if !window && !known.is_some_and(|r| r.confirmed > 0) {
            return Err("signaling_grant");
        }
        // Trials and resumed joins together get a quarter of the table, and joins that the
        // proxy has seen keep the rest.
        if self.total >= l.max_udp_sessions
            || self.resuming >= l.max_udp_sessions.div_ceil(4)
            || known.is_some_and(|r| r.sessions >= RESUMED_SESSIONS)
        {
            return Err("udp_limit");
        }
        let joins = self.resumed.entry(route).or_default();
        joins.entry(server.into()).or_default().sessions += 1;
        self.resuming += 1;
        self.total += 1;
        Ok(())
    }
    /// Notes that the backend has verified a resumed session.
    fn confirm(&mut self, share: &mut Share) {
        let Share::Resumed {
            route,
            server,
            confirmed: confirmed @ false,
        } = share
        else {
            return;
        };
        let joins = self.resumed.get_mut(route);
        if let Some(r) = joins.and_then(|m| m.get_mut(server)) {
            r.confirmed += 1;
            *confirmed = true;
        }
    }
    fn remove(&mut self, share: &Share) {
        debug_assert!(self.total > 0);
        self.total -= 1;
        match share {
            Share::Address(ip) => {
                if let Some(n) = self.addresses.get_mut(ip) {
                    *n -= 1;
                    if *n == 0 {
                        self.addresses.remove(ip);
                    }
                }
            }
            Share::Resumed {
                route,
                server,
                confirmed,
            } => {
                self.resuming -= 1;
                let Some(joins) = self.resumed.get_mut(route) else {
                    return;
                };
                if let Some(r) = joins.get_mut(server) {
                    r.sessions -= 1;
                    r.confirmed -= usize::from(*confirmed);
                    if r.sessions == 0 {
                        joins.remove(server);
                    }
                }
            }
        }
    }
}
#[derive(Default)]
pub struct Quota(Mutex<Usage>);
impl Quota {
    pub fn total(&self) -> usize {
        self.0.lock().total
    }
}
/// A place in the session table.
struct Permit {
    app: Arc<App>,
    share: Share,
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.app.udp.0.lock().remove(&self.share);
    }
}
/// A session that the backend has not confirmed yet.
struct Trial {
    // The full username of its checks.
    name: Box<[u8]>,
    // The latest checks passed on. Clients may send more than one before the first answer.
    checks: [Option<stun::Transaction>; 4],
    until: Instant,
}
/// The latest other joins with a check that came to a session, and the path of that check. A
/// new join may come from an address that the backend still knows an earlier one by. Geyser
/// drops its checks until the earlier connection is gone, so an answer to one shows that the
/// session can go to the new join. The check alone does not, because its source may be forged.
/// Nor does its transaction ID in an answer, because a forged check can have the same one as a
/// check of this join. The signature tells whose check the backend has answered.
#[derive(Default)]
struct Joins([Option<Claim>; 4]);
#[derive(Clone)]
struct Claim {
    join: Candidate,
    path: Path,
    // When a check last came from where the session was.
    here: Option<Instant>,
}
impl Joins {
    /// Each join takes one place, however many checks it sends. The latest path counts, but the
    /// home of the session goes before any other. A client at another path can open a session
    /// of its own there once this one is at home, while one at home could not. So it does no
    /// harm if one of the two only copies the checks.
    fn sent(&mut self, join: Candidate, path: Path, home: Path, current: Path) {
        let now = (path == current).then(Instant::now);
        if let Some(known) = self.0.iter_mut().flatten().find(|c| c.join.same(&join)) {
            known.path = if known.path == home { home } else { path };
            known.here = now.or(known.here);
            known.join = join;
            return;
        }
        self.0.rotate_right(1);
        self.0[0] = Some(Claim {
            join,
            path,
            here: now,
        });
    }
    /// Returns a join by name, also if its grant has made room for another one since.
    fn named(&self, name: &[u8]) -> Option<Candidate> {
        let mut joins = self.0.iter().flatten().map(|c| &c.join);
        joins.find(|j| j.name() == name).cloned()
    }
    /// Returns the other join that the datagram from the backend accepts.
    fn accepted(&self, data: &[u8]) -> Option<Claim> {
        let mut claims = self.0.iter().flatten();
        claims.find(|c| c.join.accepted(data)).cloned()
    }
}
/// A new join that the backend has accepted in place of the one of a session.
struct Heir {
    // None if it may not take over the session. It then plays on with the earlier grant.
    ticket: Option<Ticket>,
    // Where its client is.
    path: Path,
}
/// Why a session has ended.
enum End {
    Over,
    Kicked,
    // Another join takes over.
    Heir(Heir),
}
/// What a session holds while it exists.
struct Admission {
    permit: Permit,
    trial: Option<Trial>,
}
impl Admission {
    /// Decides whether to pass on a datagram. A trial carries only checks with its own full
    /// username. Otherwise a client could have the backend answer a check of another join, with
    /// a transaction ID it chose, and so confirm a made-up one. Both names count: with only the
    /// backend's, a player who has just joined could resume under a made-up client name, and
    /// the session would not count against their address.
    fn sent(&mut self, data: &[u8]) -> bool {
        let Some(trial) = &mut self.trial else {
            return true;
        };
        if stun::binding_request(data) != Some(&trial.name) {
            return false;
        }
        trial.checks.rotate_right(1);
        trial.checks[0] = stun::requested(data);
        true
    }
    /// Decides whether to pass on a datagram from the backend. An answer to one of its checks
    /// ends the trial, because the backend answers only those it could verify. Other data
    /// proves nothing: the backend may still be sending to an earlier session that had the
    /// same port.
    ///
    /// The answer does not prove the player's address. Anyone in the game can send a valid
    /// check from a forged one.
    fn received(&mut self, data: &[u8]) -> bool {
        let Some(trial) = &self.trial else {
            return true;
        };
        let answered = stun::confirmed(data);
        // The datagram may be read before the timer that ends the trial.
        let late = Instant::now() >= trial.until;
        if late || answered.is_none() || !trial.checks.contains(&answered) {
            return false;
        }
        let permit = &mut self.permit;
        permit.app.udp.0.lock().confirm(&mut permit.share);
        self.trial = None;
        true
    }
}
/// What a backend sends to somebody who plays, and not to a mere ping or check.
#[derive(Clone, Copy)]
enum Play {
    // RakNet sets the highest bit once the connection is open. Anybody gets an answer to a ping.
    Raknet,
    // DTLS. Before it, and next to it, ICE only checks which paths work.
    Ice,
    // Unknown, so any datagram counts.
    Any,
}
impl Play {
    fn shows(self, data: &[u8]) -> bool {
        match self {
            Self::Raknet => data.first().is_some_and(|b| b & 0x80 != 0),
            Self::Ice => !data.is_empty() && !stun::is_stun(data),
            Self::Any => true,
        }
    }
}
/// The entry of a session in the list of players.
struct Player {
    entry: Entry,
    play: Play,
    // Whether it has been listed. The address may be forged even then.
    listed: AtomicBool,
    // Resolves when the player is kicked or banned. Held by reply() while it runs.
    kicked: tokio::sync::Mutex<oneshot::Receiver<Cut>>,
}
impl Player {
    fn new(app: &App, r: &Udp, path: Path) -> Self {
        let (kind, play) = if r.validate_stun {
            (Kind::Bedrock, Play::Ice)
        } else if r.validate_raknet_magic {
            (Kind::Bedrock, Play::Raknet)
        } else if r.require_active_tcp {
            (Kind::Voice, Play::Any)
        } else {
            (Kind::Udp, Play::Any)
        };
        let (ip, port) = (*path.peer.ip(), path.peer.port());
        let (entry, kicked) = app.tracker.join(ip, port, kind, None, &r.name);
        Self {
            entry,
            play,
            // Voice chat belongs to a Java player who is listed already.
            listed: AtomicBool::new(kind == Kind::Voice),
            kicked: tokio::sync::Mutex::new(kicked),
        }
    }
    fn moved(&self, path: Path) {
        self.entry.moved(*path.peer.ip(), path.peer.port());
    }
    /// Called for each datagram from the backend. Only the one that lists it takes a lock.
    fn answered(&self, data: &[u8]) {
        if !self.listed.load(Ordering::Relaxed) && self.play.shows(data) {
            self.listed.store(true, Ordering::Relaxed);
            self.entry.show();
        }
    }
}
struct Session {
    id: Id,
    socket: UdpSocket,
    last: Mutex<Instant>,
    route: Udp,
    // Where the client is. Only the listener changes it.
    path: Mutex<Path>,
    // Where the session was opened from. The backend knows the client by this address, and
    // would take another one for a new client. No other session declares it.
    home: Path,
    admission: Mutex<Admission>,
    // The full username of the join, on a route that requires signaling.
    name: Option<Box<[u8]>>,
    others: Mutex<Joins>,
    // Keeps the join valid. Resumed sessions have none.
    ticket: Option<Ticket>,
    player: Player,
}
/// The join that the first datagram of a session names, on a route that requires signaling.
fn join_name(r: &Udp, data: &[u8]) -> Option<Box<[u8]>> {
    r.require_signaling.as_ref()?;
    stun::binding_request(data).map(Into::into)
}
/// What the backend knows the client at a path by. With PPv2, the ICE side of Geyser looks only
/// at the client's address and port, and sends to the latest socket that brought a verified
/// check from there. It tells other clients apart by the socket.
fn declared(r: &Udp, path: Path) -> Path {
    let shared = r.validate_stun && r.proxy_protocol;
    let dst = if shared {
        Ipv4Addr::UNSPECIFIED
    } else {
        path.dst
    };
    Path { dst, ..path }
}
fn allowed(app: &App, r: &Udp, ip: Ipv4Addr) -> bool {
    let s = app.state.load();
    if s.allowed(ip) {
        return true;
    }
    if !s.config.dry_run && s.firewall.blocked_in_userspace(ip) {
        return false;
    }
    if r.require_active_tcp {
        app.voice.active(ip)
    } else {
        !s.geo_blocked(ip)
    }
}
impl Session {
    fn deadline(&self, ttl: Duration) -> Instant {
        if let Some(trial) = &self.admission.lock().trial {
            return trial.until;
        }
        *self.last.lock() + ttl
    }
    /// Names this session for its player's return to its home while it has another path.
    fn home_id(&self) -> Id {
        (self.id.0, self.id.1 + 1)
    }
    /// Takes the session out of the game.
    fn retire(&self) {
        if let Some(ticket) = &self.ticket {
            ticket.roam().closed(self.id);
            ticket.roam().closed(self.home_id());
        }
    }
    /// Lets another join that the backend has accepted here take over, if it may still open a
    /// session. Otherwise only the path of its client counts. The join of this session is over
    /// at the backend, which keeps an address for one connection until that is gone. So nobody
    /// plays at the current path, unless the new join has sent from there as well. Then this
    /// session stays, because its client could not open another one.
    fn heir(&self, app: &App, data: &[u8]) -> Option<Heir> {
        let Claim { join, path, here } = self.others.lock().accepted(data)?;
        if !allowed(app, &self.route, *path.peer.ip()) {
            return None;
        }
        let state = app.state.load();
        let l = &state.config.limits;
        let ticket = app.grants.redeem(&join, l).filter(|t| {
            let permit = &mut self.admission.lock().permit;
            let mut usage = app.udp.0.lock();
            usage.hand_over(&mut permit.share, t.owner(), l)
        });
        let stays = path == *self.path.lock() || here.is_some_and(|t| t.elapsed() < RECENT);
        (ticket.is_some() || !stays).then_some(Heir { ticket, path })
    }
    /// Runs until the session ends, or until another join takes over.
    async fn reply(&self, app: &Arc<App>, front: &UdpSocket) -> Result<End> {
        let mut buf = [0; 2049];
        let mut updates = app.reloaded.subscribe();
        let mut kicked = self.player.kicked.lock().await;
        loop {
            let state = app.state.load_full();
            if state.config.udp_routes.get(self.id.0) != Some(&self.route) {
                return Ok(End::Over);
            }
            let ttl = Duration::from_secs(state.config.limits.udp_session_timeout_secs as u64);
            drop(state);
            tokio::select! {
                _ = app.stop.cancelled() => return Ok(End::Over),
                why = &mut *kicked => return Ok(match why {
                    Ok(Cut::Kick) => End::Kicked,
                    // The firewall keeps them away for as long as the ban lasts, and no longer.
                    Ok(Cut::Ban) | Err(_) => End::Over,
                }),
                changed = updates.changed() => changed?,
                _ = sleep_until(self.deadline(ttl)) => {
                    if self.deadline(ttl) <= Instant::now() {
                        return Ok(End::Over);
                    }
                }
                result = self.socket.recv(&mut buf) => {
                    let n = result?;
                    if n > 2048 {
                        continue;
                    }
                    if let Some(heir) = self.heir(app, &buf[..n]) {
                        ensure!(respond(front, &buf[..n], heir.path).await? == n);
                        return Ok(End::Heir(heir));
                    }
                    let path = *self.path.lock();
                    if !allowed(app, &self.route, *path.peer.ip()) {
                        continue;
                    }
                    if !self.admission.lock().received(&buf[..n]) {
                        continue;
                    }
                    self.player.answered(&buf[..n]);
                    *self.last.lock() = Instant::now();
                    let to = self.ticket.as_ref().and_then(|t| {
                        t.roam().received(self.id, &buf[..n], |ip| allowed(app, &self.route, ip))
                    });
                    ensure!(respond(front, &buf[..n], to.unwrap_or(path)).await? == n);
                }
            }
        }
    }
    /// Notes a check for another join that the backend may accept here. Returns whether the
    /// datagram is one.
    fn note(&self, app: &App, path: Path, data: &[u8]) -> bool {
        let (Some(name), Some(user)) = (&self.name, stun::binding_request(data)) else {
            return false;
        };
        if user == &name[..] {
            return false;
        }
        let route = self.route.signaling;
        let join = route.and_then(|r| app.grants.candidate(r, user));
        let current = *self.path.lock();
        let mut others = self.others.lock();
        let Some(join) = join.or_else(|| others.named(user)) else {
            return false;
        };
        others.sent(join, path, self.home, current);
        true
    }
    /// Whether a datagram that came to the home of this session, which has another path, can be
    /// of its player. Until they have proven that they are back, nothing of it goes to the
    /// backend, which would take it for the address that is in use. They cannot come back by
    /// another local address, as they have one place to prove it from.
    fn returning(&self, path: Path, data: &[u8]) -> Option<&Ticket> {
        let ticket = self.ticket.as_ref().filter(|_| path == self.home)?;
        let own = stun::binding_request(data).is_some_and(|u| Some(u) == self.name.as_deref());
        (own || ticket.roam().has(self.home_id())).then_some(ticket)
    }
    async fn send(&self, app: &App, path: Path, data: &[u8]) -> Result<()> {
        if !self.admission.lock().sent(data) {
            return Ok(());
        }
        self.note(app, path, data);
        self.relay(data, false).await
    }
    async fn relay(&self, data: &[u8], first: bool) -> Result<()> {
        ensure!(data.len() <= 2048);
        let mut packet = [0; 2076];
        let payload =
            if self.route.proxy_protocol && (first || self.route.proxy_protocol_per_packet) {
                let local = SocketAddrV4::new(self.home.dst, self.route.listen_addr.port());
                packet[..28].copy_from_slice(&ppv2::header(self.home.peer, local, true));
                packet[28..28 + data.len()].copy_from_slice(data);
                &packet[..28 + data.len()]
            } else {
                data
            };
        ensure!(self.socket.send(payload).await? == payload.len());
        // An ICE peer answers every check, so a backend that stays silent has no such player,
        // and what the client sends must not keep the session open. The reverse does not hold:
        // the backend may still play through a port that the client no longer sends from.
        if !self.route.validate_stun {
            *self.last.lock() = Instant::now();
        }
        Ok(())
    }
}
struct Listener {
    app: Arc<App>,
    front: Arc<UdpSocket>,
    index: usize,
    route: Option<Udp>,
    // When the route was new or last changed, and when its resume window closes.
    since: Instant,
    resume_until: Instant,
    opened: u64,
    // By the current path.
    sessions: HashMap<Path, Arc<Session>>,
    // The same ones by what the backend knows them by, see declared().
    homes: HashMap<Path, Arc<Session>>,
    jobs: JoinSet<(Arc<Session>, End)>,
    // Clients that were kicked, and until when they may not open a session here.
    held: HashMap<SocketAddrV4, Instant>,
}
impl Listener {
    fn new(app: Arc<App>, front: UdpSocket, index: usize) -> Self {
        let mut l = Self {
            app,
            front: Arc::new(front),
            index,
            route: None,
            since: Instant::now(),
            resume_until: Instant::now(),
            opened: 0,
            sessions: HashMap::new(),
            homes: HashMap::new(),
            jobs: JoinSet::new(),
            held: HashMap::new(),
        };
        l.update();
        l
    }
    /// Starts the resume window when the route is new or has changed, which ends its sessions.
    /// Any other reload can only shorten the window, so that it never opens again.
    fn update(&mut self) {
        let state = self.app.state.load();
        let route = state.config.udp_routes.get(self.index);
        let window = Duration::from_secs(state.config.limits.signaling_resume_secs as u64);
        if self.route.as_ref() != route {
            // These sessions are ending, and must not trade places with new ones.
            for s in self.sessions.values().filter(|s| Some(&s.route) != route) {
                s.retire();
            }
            self.route = route.cloned();
            self.since = Instant::now();
            self.resume_until = self.since + window;
        }
        self.resume_until = self.resume_until.min(self.since + window);
    }
    /// Decides whether a datagram may open a session. An error names the metric to count.
    fn admit(
        &self,
        s: &RuntimeState,
        r: &Udp,
        peer: SocketAddrV4,
        data: &[u8],
    ) -> Result<(Admission, Option<Ticket>), &'static str> {
        if r.validate_raknet_magic && !valid_magic(data) {
            return Err("raknet");
        }
        let name = if r.validate_stun {
            stun::binding_request(data).ok_or("stun")?
        } else {
            &[]
        };
        if self.held.get(&peer).is_some_and(|t| *t > Instant::now()) {
            return Err("udp_kicked");
        }
        let l = &s.config.limits;
        let Some(route) = r.signaling else {
            return Ok((self.charge(*peer.ip(), l)?, None));
        };
        // The source of a datagram can be forged, so the address that signaled pays.
        if let Some(ticket) = self.app.grants.find(route, name, l) {
            return Ok((self.charge(ticket.owner(), l)?, Some(ticket)));
        }
        let server = stun::server_name(name);
        let window = Instant::now() < self.resume_until;
        let mut usage = self.app.udp.0.lock();
        usage.resume(self.index, server, window, l)?;
        drop(usage);
        let admission = Admission {
            permit: Permit {
                app: self.app.clone(),
                share: Share::Resumed {
                    route: self.index,
                    server: server.into(),
                    confirmed: false,
                },
            },
            trial: Some(Trial {
                name: name.into(),
                checks: [None; 4],
                until: Instant::now() + TRIAL,
            }),
        };
        Ok((admission, None))
    }
    fn charge(&self, ip: Ipv4Addr, l: &Limits) -> Result<Admission, &'static str> {
        if !self.app.udp.0.lock().add(ip, l) {
            return Err("udp_limit");
        }
        Ok(Admission {
            permit: Permit {
                app: self.app.clone(),
                share: Share::Address(ip),
            },
            trial: None,
        })
    }
    /// Moves the session with the game to the path that the player has moved to, and returns
    /// it. If that path has a session, the two trade places, because the old path may still
    /// work.
    fn follow(&mut self, path: Path, id: Id) -> Option<Arc<Session>> {
        let old = self.sessions.values().find(|s| s.id == id).cloned()?;
        let from = std::mem::replace(&mut *old.path.lock(), path);
        debug_assert!(from != path);
        old.player.moved(path);
        self.sessions.remove(&from);
        if let Some(new) = self.sessions.insert(path, old.clone()) {
            *new.path.lock() = from;
            new.player.moved(from);
            self.sessions.insert(from, new);
        }
        tracing::debug!(from = %from.peer, to = %path.peer, "UDP session moved");
        Some(old)
    }
    /// Keeps a kicked client away for a while.
    fn hold(&mut self, peer: SocketAddrV4) {
        let now = Instant::now();
        if self.held.len() >= MAX_HELD {
            self.held.retain(|_, until| *until > now);
        }
        if self.held.len() >= MAX_HELD {
            let first = self.held.iter().min_by_key(|(_, until)| **until);
            let first = first.map(|(peer, _)| *peer);
            first.and_then(|peer| self.held.remove(&peer));
        }
        self.held.insert(peer, now + KICK_HOLD);
        debug_assert!(self.held.len() <= MAX_HELD);
    }
    fn close(&mut self, session: &Session) {
        let removed = self.sessions.remove(&session.path.lock());
        debug_assert!(removed.is_some_and(|s| s.id == session.id));
        let removed = self.homes.remove(&declared(&session.route, session.home));
        debug_assert!(removed.is_some_and(|s| s.id == session.id));
        session.retire();
    }
    /// Ends a session, or takes it to the client of the join that the backend has accepted there,
    /// with its place, backend socket and home. A second socket would leave the home to
    /// whichever sent last.
    fn end(&mut self, session: Arc<Session>, end: End) {
        self.close(&session);
        let heir = match end {
            End::Over => return,
            End::Kicked => {
                let peer = session.path.lock().peer;
                return self.hold(peer);
            }
            End::Heir(heir) => heir,
        };
        // Nothing else holds the session anymore.
        let Some(old) = Arc::into_inner(session) else {
            return;
        };
        // The route may have changed, or the client may have a session again.
        let current = self.route.as_ref() == Some(&old.route);
        if !current || self.sessions.contains_key(&heir.path) {
            return;
        }
        // The client may have sent to another local address.
        let same = declared(&old.route, heir.path) == declared(&old.route, old.home);
        let home = if same { heir.path } else { old.home };
        let (name, others, ticket, player) = match heir.ticket {
            Some(t) => {
                let player = Player::new(&self.app, &old.route, heir.path);
                (Some(t.name().into()), Mutex::default(), Some(t), player)
            }
            None => {
                old.player.moved(heir.path);
                (old.name, old.others, old.ticket, old.player)
            }
        };
        let id = self.next_id();
        self.start(Session {
            id,
            last: Mutex::new(Instant::now()),
            path: Mutex::new(heir.path),
            home,
            name,
            others,
            ticket,
            player,
            ..old
        });
    }
    /// Each session has two, see home_id().
    fn next_id(&mut self) -> Id {
        self.opened += 2;
        (self.index, self.opened)
    }
    fn start(&mut self, mut session: Session) {
        session.ticket.iter_mut().for_each(Ticket::opened);
        let path = *session.path.lock();
        if let Some(ticket) = &session.ticket {
            let moved = ticket.roam().sent(session.id, path, &[]);
            debug_assert!(moved.is_none());
        }
        let session = Arc::new(session);
        let previous = self.sessions.insert(path, session.clone());
        debug_assert!(previous.is_none());
        let home = declared(&session.route, session.home);
        let previous = self.homes.insert(home, session.clone());
        debug_assert!(previous.is_none());
        let (app, front) = (self.app.clone(), self.front.clone());
        self.jobs.spawn(async move {
            let end = session.reply(&app, &front).await.unwrap_or_else(|e| {
                tracing::debug!(%e,"UDP session ended");
                End::Over
            });
            (session, end)
        });
    }
    /// Sends a datagram through the open session of its path, if there is one.
    async fn pass(&mut self, r: &Udp, path: Path, data: &[u8]) -> Option<Result<()>> {
        let s = self.sessions.get(&path)?;
        if &s.route != r {
            return Some(Ok(()));
        }
        let moved = |t: &Ticket| t.roam().sent(s.id, path, data);
        let Some(id) = s.ticket.as_ref().and_then(moved) else {
            return Some(s.send(&self.app, path, data).await);
        };
        let s = self.follow(path, id)?;
        Some(s.send(&self.app, path, data).await)
    }
    /// Takes a datagram from an address that a session declares to the backend but has left, or
    /// that came to another local address. A second session from there would take the game, to
    /// where a copied check may have come from. So everything goes through the one that there is.
    async fn revisit(&mut self, r: &Udp, path: Path, data: &[u8]) -> Option<Result<()>> {
        let s = self.homes.get(&declared(r, path))?.clone();
        if &s.route != r {
            return Some(Ok(()));
        }
        // A trial passes on no checks of other joins.
        let trial = s.admission.lock().trial.is_some();
        if !trial && s.note(&self.app, path, data) {
            return Some(s.relay(data, false).await);
        }
        let ticket = s.returning(path, data);
        let moved = ticket.and_then(|t| t.roam().sent(s.home_id(), path, data));
        let (Some(ticket), Some(id)) = (ticket, moved) else {
            self.app.metrics.drop_one("udp_moved");
            return Some(Ok(()));
        };
        // The path that the player has left has no session now.
        ticket.roam().closed(s.home_id());
        let Some(serving) = self.follow(path, id) else {
            return Some(Ok(()));
        };
        Some(serving.send(&self.app, path, data).await)
    }
    async fn forward(&mut self, path: Path, data: &[u8]) -> Result<()> {
        let state = self.app.state.load_full();
        let r = &state.config.udp_routes[self.index];
        let ip = *path.peer.ip();
        if !allowed(&self.app, r, ip) {
            self.app.metrics.drop_one("udp_policy");
            return Ok(());
        }
        if let Some(sent) = self.pass(r, path, data).await {
            return sent;
        }
        if let Some(sent) = self.revisit(r, path, data).await {
            return sent;
        }
        let (admission, ticket) = match self.admit(&state, r, path.peer, data) {
            Ok(admission) => admission,
            Err(reason) => {
                self.app.metrics.drop_one(reason);
                return Ok(());
            }
        };
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(r.target).await?;
        let session = Session {
            id: self.next_id(),
            socket,
            last: Mutex::new(Instant::now()),
            route: r.clone(),
            path: Mutex::new(path),
            home: path,
            admission: Mutex::new(admission),
            name: join_name(r, data),
            others: Mutex::default(),
            ticket,
            player: Player::new(&self.app, r, path),
        };
        // A trial remembers this check.
        session.admission.lock().sent(data);
        session.relay(data, true).await?;
        self.start(session);
        Ok(())
    }
}
pub async fn listen(app: Arc<App>, front: UdpSocket, index: usize) -> Result<()> {
    let mut updates = app.reloaded.subscribe();
    let mut l = Listener::new(app, front, index);
    let mut buf = [0; 2049];
    loop {
        tokio::select! {
            biased;
            _ = l.app.stop.cancelled() => return Ok(()),
            changed = updates.changed() => {
                changed?;
                l.update();
            }
            Some(done) = l.jobs.join_next() => {
                let (session, end) = done?;
                l.end(session, end);
            }
            result = receive(&l.front, &mut buf) => {
                let (n,peer,dst) = match result {
                    Ok(packet) => packet,
                    Err(e) => {
                        l.app.metrics.drop_one("udp_receive");
                        if let Some(delay)=retry_delay(e.kind()){
                            tracing::warn!(%e, "UDP receive failed");
                            tokio::time::sleep(delay).await;
                        }
                        continue;
                    }
                };
                if n > 2048 {
                    l.app.metrics.drop_one("udp_size");
                    continue;
                }
                if let Err(e) = l.forward(Path { peer, dst }, &buf[..n]).await {
                    tracing::debug!(%peer, %e, "UDP forwarding error");
                }
            }
        }
    }
}

fn retry_delay(kind: io::ErrorKind) -> Option<Duration> {
    match kind {
        io::ErrorKind::Interrupted | io::ErrorKind::InvalidData => None,
        _ => Some(Duration::from_millis(50)),
    }
}

// IP_PKTINFO keeps both the PPv2 destination and the reply source correct on wildcard binds.
async fn receive(s: &UdpSocket, buf: &mut [u8]) -> io::Result<(usize, SocketAddrV4, Ipv4Addr)> {
    let mut control = [0u8; 64];
    s.async_io(Interest::READABLE, || {
        let mut slices = [IoSliceMut::new(buf)];
        let msg = recvmsg::<SockaddrIn>(
            s.as_raw_fd(),
            &mut slices,
            Some(&mut control),
            MsgFlags::empty(),
        )?;
        let peer = msg.address.ok_or(io::ErrorKind::InvalidData)?;
        for info in msg.cmsgs()? {
            if let ControlMessageOwned::Ipv4PacketInfo(v) = info {
                let local = Ipv4Addr::from(v.ipi_spec_dst.s_addr.to_ne_bytes());
                // Linux supplies a unicast reply address even for group traffic.
                // Only accept datagrams addressed directly to this local IP.
                if v.ipi_addr.s_addr != v.ipi_spec_dst.s_addr
                    || local.is_unspecified()
                    || local.is_multicast()
                    || local.is_broadcast()
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                return Ok((msg.bytes, peer.into(), local));
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    })
    .await
}
async fn respond(s: &UdpSocket, buf: &[u8], to: Path) -> io::Result<usize> {
    let info = libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from_ne_bytes(to.dst.octets()),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    s.async_io(Interest::WRITABLE, || {
        sendmsg(
            s.as_raw_fd(),
            &[IoSlice::new(buf)],
            &[ControlMessage::Ipv4PacketInfo(&info)],
            MsgFlags::empty(),
            Some(&SockaddrIn::from(to.peer)),
        )
        .map_err(Into::into)
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        blocklist::memory::MemoryBlocklist,
        grants::{Grants, Join},
        roam::tests::{message, signed, PASSWORD},
    };

    async fn state(app: &App, target: u16) -> Result<RuntimeState> {
        let config = format!(
            "listen_addr='127.0.0.1:1'
            dry_run=true
            [routes.'test.local']
            target='127.0.0.1:2'
            [[signaling_routes]]
            name='join'
            listen_addr='127.0.0.1:3'
            target='127.0.0.1:4'
            [[udp_routes]]
            name='game'
            listen_addr='127.0.0.1:3'
            target='127.0.0.1:{target}'
            require_active_tcp=false
            validate_stun=true
            require_signaling='join'"
        );
        let file = tempfile::NamedTempFile::new()?;
        std::fs::write(file.path(), config)?;
        let (config, db) = RuntimeState::read(file.path().into(), None).await?;
        Ok(RuntimeState::new(
            config,
            db,
            &mut Default::default(),
            app.live.clone(),
        ))
    }
    /// Returns whether the game moves to a second address, after a reload in between that the
    /// first session has not noticed yet.
    async fn moves(target: u16, next: u16) -> Result<bool> {
        let firewall = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.example.toml".into(), firewall).await?;
        app.state.store(Arc::new(state(&app, target).await?));
        let join = join("serv", PASSWORD).ok_or_else(|| anyhow::anyhow!("no join"))?;
        let limits = app.state.load().config.limits.clone();
        app.grants.insert(0, &join, Ipv4Addr::LOCALHOST, &limits);
        let front = bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        let mut l = Listener::new(app.clone(), front, 0);
        let [old, new] = [5, 6].map(|port| Path {
            peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            dst: Ipv4Addr::LOCALHOST,
        });
        let name = b"\0\x06\0\x09serv:clie\0\0\0";
        let request = [&message(0, 40, 7), &name[..], &[0, 8, 0, 20], &[0; 20]].concat();
        let received = |l: &Listener, path, data: &[u8]| {
            let s = &l.sessions[&path];
            let ticket = s.ticket.as_ref();
            ticket.and_then(|t| t.roam().received(s.id, data, |_| true))
        };
        l.forward(old, &request).await?;
        received(&l, old, &[23]);
        let id = l.sessions[&old].id;
        app.state.store(Arc::new(state(&app, next).await?));
        l.update();
        l.forward(new, &request).await?;
        received(&l, new, &message(0, 0, 1));
        tokio::time::sleep(Duration::from_millis(1100)).await;
        l.forward(new, &signed(1, PASSWORD)).await?;
        Ok(l.sessions[&new].id == id)
    }
    #[tokio::test(start_paused = true)]
    async fn a_late_answer_does_not_confirm_a_trial() -> Result<()> {
        let firewall = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.example.toml".into(), firewall).await?;
        let state = state(&app, 1).await?;
        let front = bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        app.state.store(Arc::new(state));
        let l = Listener::new(app.clone(), front, 0);
        let state = app.state.load_full();
        let route = &state.config.udp_routes[0];
        let name = b"\0\x06\0\x09serv:clie\0\0\0";
        let request = [&message(0, 40, 7), &name[..], &[0, 8, 0, 20], &[0; 20]].concat();
        for (millis, confirmed) in [(999, true), (1000, false)] {
            let peer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5);
            let admitted = l.admit(&state, route, peer, &request);
            let (mut admission, _) = admitted.map_err(anyhow::Error::msg)?;
            assert!(admission.sent(&request));
            tokio::time::advance(Duration::from_millis(millis)).await;
            assert_eq!(admission.received(&message(1, 0, 7)), confirmed);
            assert_eq!(admission.trial.is_none(), confirmed);
        }
        Ok(())
    }
    fn join(server: &str, signer: &[u8]) -> Option<Join> {
        let sdp = |name, password| {
            let password = String::from_utf8_lossy(password);
            format!("m=1\na=ice-ufrag:{name}\na=ice-pwd:{password}\n")
        };
        let (offer, answer) = (sdp("clie", PASSWORD), sdp(server, signer));
        Join::new(offer.as_bytes(), answer.as_bytes())
    }
    #[test]
    fn a_place_is_handed_over_as_a_whole() -> Result<()> {
        let (a, b) = (Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2));
        let l = Limits {
            max_udp_sessions: 4,
            max_udp_sessions_per_ip: 1,
            ..Default::default()
        };
        let mut usage = Usage::default();
        let resumed = usage.resume(0, b"serv", true, &l);
        resumed.map_err(anyhow::Error::msg)?;
        let mut share = Share::Resumed {
            route: 0,
            server: b"serv"[..].into(),
            confirmed: false,
        };
        usage.confirm(&mut share);
        assert!(usage.add(a, &l));
        // No place left there, so nothing changes.
        assert!(!usage.hand_over(&mut share, a, &l));
        assert_eq!((usage.total, usage.resuming), (2, 1));
        // The second time it stays where it is, although that address has no other place.
        for _ in 0..2 {
            assert!(usage.hand_over(&mut share, b, &l));
            assert_eq!((usage.total, usage.resuming), (2, 0));
            assert_eq!(usage.addresses, HashMap::from([(a, 1), (b, 1)]));
        }
        assert!(usage.resumed.values().all(HashMap::is_empty));
        usage.remove(&share);
        assert_eq!((usage.total, usage.addresses.len()), (1, 1));
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn only_an_answer_to_another_join_names_an_heir() -> Result<()> {
        let (grants, l) = (Grants::default(), Limits::default());
        let candidate = |server: &str, signer: &[u8]| {
            let join = join(server, signer)?;
            grants.insert(0, &join, Ipv4Addr::LOCALHOST, &l);
            grants.candidate(0, format!("{server}:clie").as_bytes())
        };
        let missing = || anyhow::anyhow!("no candidate");
        let path = |port| Path {
            peer: SocketAddrV4::new(Ipv4Addr::LOCALHOST, port),
            dst: Ipv4Addr::LOCALHOST,
        };
        let (next, own) = (PASSWORD, b"another password 012345");
        let mut joins = Joins::default();
        assert!(joins.accepted(&signed(1, next)).is_none());
        let home = path(4);
        joins.sent(
            candidate("next", next).ok_or_else(missing)?,
            path(1),
            home,
            home,
        );
        // Neither a request, nor an answer without a signature or to a check of this join.
        for data in [message(0, 0, 1), message(1, 0, 1), signed(1, own)] {
            assert!(joins.accepted(&data).is_none());
        }
        // Checks of a few others do not crowd it out, however many there are.
        let others = ["evi1", "evi2", "evi3"].map(|name| candidate(name, &[b'x'; 22]));
        for other in others.iter().flatten().cycle().take(99) {
            joins.sent(other.clone(), path(2), home, home);
        }
        let heir = joins.accepted(&signed(1, next));
        assert_eq!(heir.map(|c| c.path), Some(path(1)));
        // The latest check says where the client is, but one from the home counts for good.
        for (from, expected) in [(path(3), path(3)), (home, home), (path(3), home)] {
            let next = grants.candidate(0, b"next:clie").ok_or_else(missing)?;
            joins.sent(next, from, home, home);
            let heir = joins.accepted(&signed(1, PASSWORD));
            assert_eq!(heir.map(|c| c.path), Some(expected));
        }
        let heir = joins.accepted(&signed(1, next)).ok_or_else(missing)?.join;
        // By now the join may be too old, or another one of the same name.
        assert!(grants.redeem(&heir, &l).is_some());
        let ttl = Duration::from_secs(l.signaling_grant_ttl_secs as u64);
        tokio::time::advance(ttl).await;
        assert!(grants.redeem(&heir, &l).is_none());
        assert!(candidate("next", next).is_some());
        assert!(grants.redeem(&heir, &l).is_none());
        Ok(())
    }
    #[tokio::test]
    async fn a_session_that_a_reload_ends_does_not_trade_places() -> Result<()> {
        let backend = [
            UdpSocket::bind("127.0.0.1:0").await?,
            UdpSocket::bind("127.0.0.1:0").await?,
        ];
        let [first, second] = [
            backend[0].local_addr()?.port(),
            backend[1].local_addr()?.port(),
        ];
        assert!(moves(first, first).await?);
        assert!(!moves(first, second).await?);
        Ok(())
    }
    #[test]
    fn only_play_lists_a_player() {
        // Pong and connection replies, then a frame set and an ACK.
        for (data, shown) in [
            (0x1c, false),
            (6, false),
            (8, false),
            (0x84, true),
            (0xc0, true),
        ] {
            assert_eq!(Play::Raknet.shows(&[data, 0]), shown, "{data}");
        }
        // Checks and their answers, then DTLS.
        for (data, shown) in [(0, false), (1, false), (22, true), (23, true)] {
            assert_eq!(Play::Ice.shows(&[data, 1]), shown, "{data}");
        }
        assert!(!Play::Raknet.shows(&[]) && !Play::Ice.shows(&[]) && Play::Any.shows(&[]));
    }
    #[tokio::test(start_paused = true)]
    async fn a_kicked_client_is_held_by_its_listener_only() -> Result<()> {
        let firewall = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.example.toml".into(), firewall).await?;
        app.state.store(Arc::new(state(&app, 1).await?));
        let listener = || -> Result<_> {
            let front = bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
            Ok(Listener::new(app.clone(), front, 0))
        };
        let (mut l, other) = (listener()?, listener()?);
        let peer = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let name = b"\0\x06\0\x09serv:clie\0\0\0";
        let request = [&message(0, 40, 7), &name[..], &[0, 8, 0, 20], &[0; 20]].concat();
        let state = app.state.load_full();
        let route = &state.config.udp_routes[0];
        let refused =
            |l: &Listener, port, data: &[u8]| l.admit(&state, route, peer(port), data).err();
        l.hold(peer(5));
        assert_eq!(refused(&l, 5, &request), Some("udp_kicked"));
        // What is not even the right protocol does not get that far.
        assert_eq!(refused(&l, 5, b"x"), Some("stun"));
        assert_eq!(
            (refused(&l, 6, &request), refused(&other, 5, &request)),
            (None, None)
        );
        tokio::time::advance(KICK_HOLD).await;
        assert_ne!(refused(&l, 5, &request), Some("udp_kicked"));
        // The list is bounded, and the latest count.
        (0..=MAX_HELD as u16).for_each(|port| l.hold(peer(port)));
        assert_eq!(l.held.len(), MAX_HELD);
        assert!(l.held.contains_key(&peer(MAX_HELD as u16)));
        Ok(())
    }
}
