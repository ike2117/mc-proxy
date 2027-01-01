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
    ppv2, stun, App, RuntimeState,
};
use anyhow::{ensure, Result};
use parking_lot::Mutex;
use socket2::{Domain, Socket, Type};
use std::{
    collections::HashMap,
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
}
/// What a session holds while it exists.
struct Admission {
    permit: Permit,
    // Keeps the join valid. Resumed sessions have none.
    _ticket: Option<Ticket>,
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
        if answered.is_none() || !trial.checks.contains(&answered) {
            return false;
        }
        let permit = &mut self.permit;
        permit.app.udp.0.lock().confirm(&mut permit.share);
        self.trial = None;
        true
    }
}
struct Session {
    index: usize,
    socket: UdpSocket,
    last: Mutex<Instant>,
    route: Udp,
    peer: SocketAddrV4,
    dst: Ipv4Addr,
    opened: Instant,
    admission: Mutex<Admission>,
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
        if self.admission.lock().trial.is_some() {
            return self.opened + TRIAL;
        }
        *self.last.lock() + ttl
    }
    async fn reply(&self, app: &Arc<App>, front: &UdpSocket) -> Result<()> {
        let mut buf = [0; 2049];
        let mut updates = app.reloaded.subscribe();
        loop {
            let state = app.state.load_full();
            if state.config.udp_routes.get(self.index) != Some(&self.route) {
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
                    if n > 2048 || !allowed(app, &self.route, *self.peer.ip()) {
                        continue;
                    }
                    if !self.admission.lock().received(&buf[..n]) {
                        continue;
                    }
                    *self.last.lock() = Instant::now();
                    ensure!(respond(front, &buf[..n], self.peer, self.dst).await? == n);
                }
            }
        }
    }
    async fn send(&self, data: &[u8], first: bool, local: SocketAddrV4) -> Result<()> {
        ensure!(data.len() <= 2048);
        if !self.admission.lock().sent(data) {
            return Ok(());
        }
        let mut packet = [0; 2076];
        let payload =
            if self.route.proxy_protocol && (first || self.route.proxy_protocol_per_packet) {
                packet[..28].copy_from_slice(&ppv2::header(self.peer, local, true));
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
    sessions: HashMap<(SocketAddrV4, Ipv4Addr), Arc<Session>>,
    jobs: JoinSet<(SocketAddrV4, Ipv4Addr)>,
}
impl Listener {
    /// Starts the resume window when the route is new or has changed, which ends its sessions.
    /// Any other reload can only shorten the window, so that it never opens again.
    fn update(&mut self) {
        let state = self.app.state.load();
        let route = state.config.udp_routes.get(self.index);
        let window = Duration::from_secs(state.config.limits.signaling_resume_secs as u64);
        if self.route.as_ref() != route {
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
    ) -> Result<Admission, &'static str> {
        if r.validate_raknet_magic && !valid_magic(data) {
            return Err("raknet");
        }
        let name = if r.validate_stun {
            stun::binding_request(data).ok_or("stun")?
        } else {
            &[]
        };
        let l = &s.config.limits;
        let Some(wanted) = &r.require_signaling else {
            return self.charge(ip, None, l);
        };
        let mut routes = s.config.signaling_routes.iter();
        let route = routes
            .position(|x| x.name == *wanted)
            .ok_or("signaling_grant")?;
        // The source of a datagram can be forged, so the address that signaled pays.
        if let Some(ticket) = self.app.grants.find(route, name, l) {
            return self.charge(ticket.owner(), Some(ticket), l);
        }
        let server = stun::server_name(name);
        let window = Instant::now() < self.resume_until;
        let mut usage = self.app.udp.0.lock();
        usage.resume(self.index, server, window, l)?;
        drop(usage);
        Ok(Admission {
            permit: Permit {
                app: self.app.clone(),
                share: Share::Resumed {
                    route: self.index,
                    server: server.into(),
                    confirmed: false,
                },
            },
            _ticket: None,
            trial: Some(Trial {
                name: name.into(),
                checks: [None; 4],
            }),
        })
    }
    fn charge(
        &self,
        ip: Ipv4Addr,
        ticket: Option<Ticket>,
        l: &Limits,
    ) -> Result<Admission, &'static str> {
        if !self.app.udp.0.lock().add(ip, l) {
            return Err("udp_limit");
        }
        Ok(Admission {
            permit: Permit {
                app: self.app.clone(),
                share: Share::Address(ip),
            },
            _ticket: ticket,
            trial: None,
        })
    }
    async fn forward(&mut self, peer: SocketAddrV4, dst: Ipv4Addr, data: &[u8]) -> Result<()> {
        let state = self.app.state.load_full();
        let r = &state.config.udp_routes[self.index];
        let ip = *peer.ip();
        if !allowed(&self.app, r, ip) {
            self.app.metrics.drop_one("udp_policy");
            return Ok(());
        }
        let local = SocketAddrV4::new(dst, r.listen_addr.port());
        if let Some(s) = self.sessions.get(&(peer, dst)) {
            if &s.route == r {
                return s.send(data, false, local).await;
            }
            return Ok(());
        }
        let admission = match self.admit(&state, r, ip, data) {
            Ok(admission) => admission,
            Err(reason) => {
                self.app.metrics.drop_one(reason);
                return Ok(());
            }
        };
        let socket = UdpSocket::bind("0.0.0.0:0").await?;
        socket.connect(r.target).await?;
        let session = Arc::new(Session {
            index: self.index,
            socket,
            last: Mutex::new(Instant::now()),
            route: r.clone(),
            peer,
            dst,
            opened: Instant::now(),
            admission: Mutex::new(admission),
        });
        session.send(data, true, local).await?;
        let previous = self.sessions.insert((peer, dst), session.clone());
        debug_assert!(previous.is_none());
        let app = self.app.clone();
        let front = self.front.clone();
        self.jobs.spawn(async move {
            if let Err(e) = session.reply(&app, &front).await {
                tracing::debug!(%e,"UDP session ended")
            }
            (peer, dst)
        });
        Ok(())
    }
}
pub async fn listen(app: Arc<App>, front: UdpSocket, index: usize) -> Result<()> {
    let mut updates = app.reloaded.subscribe();
    let mut l = Listener {
        app,
        front: Arc::new(front),
        index,
        route: None,
        since: Instant::now(),
        resume_until: Instant::now(),
        sessions: HashMap::new(),
        jobs: JoinSet::new(),
    };
    l.update();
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
                let removed = l.sessions.remove(&done?);
                debug_assert!(removed.is_some());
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
                if let Err(e) = l.forward(peer, dst, &buf[..n]).await {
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
async fn respond(
    s: &UdpSocket,
    buf: &[u8],
    peer: SocketAddrV4,
    src: Ipv4Addr,
) -> io::Result<usize> {
    let info = libc::in_pktinfo {
        ipi_ifindex: 0,
        ipi_spec_dst: libc::in_addr {
            s_addr: u32::from_ne_bytes(src.octets()),
        },
        ipi_addr: libc::in_addr { s_addr: 0 },
    };
    s.async_io(Interest::WRITABLE, || {
        sendmsg(
            s.as_raw_fd(),
            &[IoSlice::new(buf)],
            &[ControlMessage::Ipv4PacketInfo(&info)],
            MsgFlags::empty(),
            Some(&SockaddrIn::from(peer)),
        )
        .map_err(Into::into)
    })
    .await
}
