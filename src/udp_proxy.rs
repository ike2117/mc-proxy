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
    grants::Ticket,
    ppv2,
    roam::{Id, Path},
    stun, App, RuntimeState,
};
use anyhow::{ensure, Result};
use parking_lot::Mutex;
use socket2::{Domain, Socket, Type};
use std::{
    collections::{HashMap, HashSet},
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::UdpSocket,
    task::JoinSet,
    time::{sleep_until, Instant},
};

// After a start, only the backend still knows the players in game. For signaling_resume_secs
// a check without a grant may open a trial session. It ends after this time unless the
// backend, which can verify the check, has answered it. Clients repeat a lost check.
const TRIAL: Duration = Duration::from_secs(1);
// A player whose port changes needs a second session while the first one times out.
const RESUMED_SESSIONS: usize = 2;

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
/// The latest other joins with a check that came through a session, by the password that the
/// backend signs its answers to them with. A new join may come from the address and port of an
/// earlier one. Geyser drops its checks until the earlier connection is gone, so an answer to
/// one shows that the session has to make way. The check alone does not, because its source may
/// be forged. Nor does its transaction ID in an answer, because a forged check can have the same
/// one as a check of this join. The signature tells whose check the backend has answered.
#[derive(Default)]
struct Joins([Option<Arc<[u8]>>; 4]);
impl Joins {
    /// Each join takes one place, however many checks it sends.
    fn sent(&mut self, signer: Arc<[u8]>) {
        if !self.0.iter().flatten().any(|s| *s == signer) {
            self.0.rotate_right(1);
            self.0[0] = Some(signer);
        }
    }
    /// Whether the datagram from the backend accepts another join.
    fn replaced(&self, data: &[u8]) -> bool {
        let mut signers = self.0.iter().flatten();
        stun::confirmed(data).is_some() && signers.any(|s| stun::signed(data, s))
    }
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
struct Session {
    id: Id,
    socket: UdpSocket,
    last: Mutex<Instant>,
    route: Udp,
    // Where the client is. Only the listener changes it.
    path: Mutex<Path>,
    // Where the session was opened from. The backend knows the client by this address, and
    // would take another one for a new client.
    home: Path,
    admission: Mutex<Admission>,
    // The full username of the join, on a route that requires signaling.
    name: Option<Box<[u8]>>,
    joins: Mutex<Joins>,
    // Keeps the join valid. Resumed sessions have none.
    ticket: Option<Ticket>,
}
/// The join that the first datagram of a session names, on a route that requires signaling.
fn join_name(r: &Udp, data: &[u8]) -> Option<Box<[u8]>> {
    r.require_signaling.as_ref()?;
    stun::binding_request(data).map(Into::into)
}
/// The index of the signaling route that a UDP route requires.
fn signaling_route(s: &RuntimeState, r: &Udp) -> Option<usize> {
    let wanted = r.require_signaling.as_ref()?;
    let mut routes = s.config.signaling_routes.iter();
    routes.position(|x| x.name == *wanted)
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
    async fn reply(&self, app: &Arc<App>, front: &UdpSocket) -> Result<()> {
        let mut buf = [0; 2049];
        let mut updates = app.reloaded.subscribe();
        loop {
            let state = app.state.load_full();
            if state.config.udp_routes.get(self.id.0) != Some(&self.route) {
                return Ok(());
            }
            let ttl = Duration::from_secs(state.config.limits.udp_session_timeout_secs as u64);
            drop(state);
            tokio::select! {
                _ = app.stop.cancelled() => return Ok(()),
                changed = updates.changed() => changed?,
                _ = sleep_until(self.deadline(ttl)) => {
                    if self.deadline(ttl) <= Instant::now() {
                        return Ok(());
                    }
                }
                result = self.socket.recv(&mut buf) => {
                    let n = result?;
                    let path = *self.path.lock();
                    if n > 2048 || !allowed(app, &self.route, *path.peer.ip()) {
                        continue;
                    }
                    if !self.admission.lock().received(&buf[..n]) {
                        continue;
                    }
                    // The client repeats the check, which opens a session of the new join.
                    if self.name.is_some() && self.joins.lock().replaced(&buf[..n]) {
                        return Ok(());
                    }
                    *self.last.lock() = Instant::now();
                    let to = self.ticket.as_ref().and_then(|t| {
                        t.roam().received(self.id, &buf[..n], |ip| allowed(app, &self.route, ip))
                    });
                    ensure!(respond(front, &buf[..n], to.unwrap_or(path)).await? == n);
                }
            }
        }
    }
    /// Notes a check for another join that may open a session of its own.
    fn note(&self, app: &App, data: &[u8]) {
        let (Some(name), Some(user)) = (&self.name, stun::binding_request(data)) else {
            return;
        };
        if user == &name[..] {
            return;
        }
        let route = signaling_route(&app.state.load(), &self.route);
        let signer = route.and_then(|r| app.grants.signer(r, user));
        if let Some(signer) = signer {
            self.joins.lock().sent(signer);
        }
    }
    async fn send(&self, app: &App, data: &[u8], first: bool) -> Result<()> {
        ensure!(data.len() <= 2048);
        if !self.admission.lock().sent(data) {
            return Ok(());
        }
        self.note(app, data);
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
    homes: HashSet<Path>,
    jobs: JoinSet<Arc<Session>>,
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
            homes: HashSet::new(),
            jobs: JoinSet::new(),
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
                if let Some(ticket) = &s.ticket {
                    ticket.roam().closed(s.id);
                }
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
        ip: Ipv4Addr,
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
        let l = &s.config.limits;
        if r.require_signaling.is_none() {
            return Ok((self.charge(ip, l)?, None));
        }
        let route = signaling_route(s, r).ok_or("signaling_grant")?;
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
    /// it. The two sessions trade places, because the old path may still work.
    fn follow(&mut self, path: Path, id: Id) -> Option<Arc<Session>> {
        let old = self.sessions.values().find(|s| s.id == id).cloned()?;
        let from = std::mem::replace(&mut *old.path.lock(), path);
        debug_assert!(from != path);
        if let Some(new) = self.sessions.insert(path, old.clone()) {
            *new.path.lock() = from;
            self.sessions.insert(from, new);
        }
        tracing::debug!(from = %from.peer, to = %path.peer, "UDP session moved");
        Some(old)
    }
    fn close(&mut self, session: &Session) {
        let removed = self.sessions.remove(&session.path.lock());
        debug_assert!(removed.is_some_and(|s| s.id == session.id));
        self.homes.remove(&session.home);
        if let Some(ticket) = &session.ticket {
            ticket.roam().closed(session.id);
        }
    }
    /// Sends a datagram through the open session of its path, if there is one.
    async fn pass(&mut self, r: &Udp, path: Path, data: &[u8]) -> Option<Result<()>> {
        let s = self.sessions.get(&path)?;
        if &s.route != r {
            return Some(Ok(()));
        }
        let moved = |t: &Ticket| t.roam().sent(s.id, path, data);
        let Some(id) = s.ticket.as_ref().and_then(moved) else {
            return Some(s.send(&self.app, data, false).await);
        };
        let s = self.follow(path, id)?;
        Some(s.send(&self.app, data, false).await)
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
        // The session of a player who has moved on still uses this address at the backend. A
        // second one would take the game back, to where a copied check may have come from.
        if self.homes.contains(&path) {
            self.app.metrics.drop_one("udp_moved");
            return Ok(());
        }
        let (admission, ticket) = match self.admit(&state, r, ip, data) {
            Ok(admission) => admission,
            Err(reason) => {
                self.app.metrics.drop_one(reason);
                return Ok(());
            }
        };
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(r.target).await?;
        let mut session = Session {
            id: (self.index, self.opened),
            socket,
            last: Mutex::new(Instant::now()),
            route: r.clone(),
            path: Mutex::new(path),
            home: path,
            admission: Mutex::new(admission),
            name: join_name(r, data),
            joins: Mutex::default(),
            ticket,
        };
        self.opened += 1;
        session.send(&self.app, data, true).await?;
        session.ticket.iter_mut().for_each(Ticket::opened);
        let session = Arc::new(session);
        let previous = self.sessions.insert(path, session.clone());
        debug_assert!(previous.is_none());
        self.homes.insert(path);
        if let Some(ticket) = &session.ticket {
            let moved = ticket.roam().sent(session.id, path, data);
            debug_assert!(moved.is_none());
        }
        let app = self.app.clone();
        let front = self.front.clone();
        self.jobs.spawn(async move {
            if let Err(e) = session.reply(&app, &front).await {
                tracing::debug!(%e,"UDP session ended")
            }
            session
        });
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
                l.close(&*done?);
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
        grants::Join,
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
        RuntimeState::load(file.path().into(), app.live.clone(), app.dry.clone(), None).await
    }
    /// Returns whether the game moves to a second address, after a reload in between that the
    /// first session has not noticed yet.
    async fn moves(target: u16, next: u16) -> Result<bool> {
        let firewall = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.toml".into(), firewall).await?;
        app.state.store(Arc::new(state(&app, target).await?));
        let sdp = |name| {
            let password = String::from_utf8_lossy(PASSWORD);
            format!("m=1\na=ice-ufrag:{name}\na=ice-pwd:{password}\n")
        };
        let join = Join::new(sdp("clie").as_bytes(), sdp("serv").as_bytes());
        let join = join.ok_or_else(|| anyhow::anyhow!("no join"))?;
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
        let app = App::start("config/config.toml".into(), firewall).await?;
        let state = state(&app, 1).await?;
        let front = bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0))?;
        app.state.store(Arc::new(state));
        let l = Listener::new(app.clone(), front, 0);
        let state = app.state.load_full();
        let route = &state.config.udp_routes[0];
        let name = b"\0\x06\0\x09serv:clie\0\0\0";
        let request = [&message(0, 40, 7), &name[..], &[0, 8, 0, 20], &[0; 20]].concat();
        for (millis, confirmed) in [(999, true), (1000, false)] {
            let admitted = l.admit(&state, route, Ipv4Addr::LOCALHOST, &request);
            let (mut admission, _) = admitted.map_err(anyhow::Error::msg)?;
            assert!(admission.sent(&request));
            tokio::time::advance(Duration::from_millis(millis)).await;
            assert_eq!(admission.received(&message(1, 0, 7)), confirmed);
            assert_eq!(admission.trial.is_none(), confirmed);
        }
        Ok(())
    }
    #[test]
    fn only_an_answer_to_another_join_replaces_a_session() {
        let (next, own) = (PASSWORD, b"another password 012345");
        let mut joins = Joins::default();
        assert!(!joins.replaced(&signed(1, next)));
        joins.sent(next.into());
        // Neither a request, nor an answer without a signature or to a check of this join.
        for data in [message(0, 0, 1), message(1, 0, 1), signed(1, own)] {
            assert!(!joins.replaced(&data));
        }
        // Checks of a few others do not crowd it out, however many there are.
        for i in 0..99u8 {
            joins.sent([i % 3; 22][..].into());
        }
        assert!(joins.replaced(&signed(1, next)));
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
}
