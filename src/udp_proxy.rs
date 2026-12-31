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
    grants::{Owner, Ticket},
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
// backend, which can verify the check, has answered it.
const TRIAL: Duration = Duration::from_secs(5);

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
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Share {
    Of(Owner),
    // A source that nothing has proved. Apart, so that forged checks use up nothing of the
    // address they name.
    Trial(Ipv4Addr),
}
#[derive(Default)]
struct Usage {
    total: usize,
    trials: usize,
    counts: HashMap<Share, usize>,
}
impl Usage {
    fn add(&mut self, share: Share, l: &Limits) -> bool {
        let trial = matches!(share, Share::Trial(_));
        // Trials get a quarter of the table, so that forged ones leave room for joins.
        if self.total >= l.max_udp_sessions
            || (trial && self.trials >= l.max_udp_sessions.div_ceil(4))
            || self.counts.get(&share).copied().unwrap_or(0) >= l.max_udp_sessions_per_ip
        {
            return false;
        }
        *self.counts.entry(share).or_default() += 1;
        self.total += 1;
        self.trials += usize::from(trial);
        true
    }
    fn remove(&mut self, share: Share) {
        debug_assert!(self.total > 0);
        self.total -= 1;
        self.trials -= usize::from(matches!(share, Share::Trial(_)));
        if let Some(n) = self.counts.get_mut(&share) {
            debug_assert!(*n > 0);
            *n -= 1;
            if *n == 0 {
                let removed = self.counts.remove(&share);
                debug_assert_eq!(removed, Some(0));
            }
        }
    }
}
#[derive(Default)]
pub struct Quota(Mutex<Usage>);
struct Permit {
    app: Arc<App>,
    share: Share,
}
impl Quota {
    pub fn total(&self) -> usize {
        self.0.lock().total
    }
    fn reserve(app: &Arc<App>, share: Share, l: &Limits) -> Option<Permit> {
        let app = app.clone();
        let added = app.udp.0.lock().add(share, l);
        added.then(|| Permit { app, share })
    }
}
impl Permit {
    /// Moves the session to another share in one step, so that no other session can take its
    /// place meanwhile. Returns false, and changes nothing, if that share is used up.
    fn transfer(&mut self, share: Share, l: &Limits) -> bool {
        let mut usage = self.app.udp.0.lock();
        let used = usage.counts.get(&share).copied().unwrap_or(0);
        if used >= l.max_udp_sessions_per_ip {
            return false;
        }
        usage.remove(self.share);
        // A reload may have lowered the total. The session was there before.
        *usage.counts.entry(share).or_default() += 1;
        usage.total += 1;
        usage.trials += usize::from(matches!(share, Share::Trial(_)));
        self.share = share;
        true
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.app.udp.0.lock().remove(self.share);
    }
}
/// A session that the backend has yet to confirm.
struct Trial {
    // The signaling route and the username of the join.
    route: usize,
    name: Vec<u8>,
    // The latest checks passed on. Clients may send more before the first answer.
    checks: [Option<stun::Transaction>; 4],
}
#[derive(Debug, PartialEq)]
enum Verdict {
    Open,
    Unproven,
    Full,
}
/// What a session holds while it exists.
struct Admission {
    permit: Permit,
    ticket: Option<Ticket>,
    trial: Option<Trial>,
}
impl Admission {
    fn sent(&mut self, data: &[u8]) {
        if let (Some(trial), Some(id)) = (&mut self.trial, stun::requested(data)) {
            trial.checks.rotate_right(1);
            trial.checks[0] = Some(id);
        }
    }
    /// Turns a trial into an ordinary session once the backend answers one of its checks,
    /// because it answers only those it could verify. Other data proves nothing: the backend
    /// may still be sending to an earlier session that had the same port.
    ///
    /// The answer does not prove the player's address. Anyone in the game can send a valid
    /// check from a forged one, so the join itself pays for the session.
    fn received(&mut self, app: &App, data: &[u8]) -> Verdict {
        let Some(trial) = &self.trial else {
            return Verdict::Open;
        };
        let answered = stun::confirmed(data);
        if answered.is_none() || !trial.checks.contains(&answered) {
            return Verdict::Unproven;
        }
        let state = app.state.load();
        let l = &state.config.limits;
        let ticket = app.grants.resume(trial.route, &trial.name, l);
        if !self.permit.transfer(Share::Of(ticket.owner()), l) {
            return Verdict::Full;
        }
        debug_assert!(self.ticket.is_none());
        self.ticket = Some(ticket);
        self.trial = None;
        Verdict::Open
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
                    let verdict = self.admission.lock().received(app, &buf[..n]);
                    if verdict == Verdict::Unproven {
                        continue;
                    }
                    ensure!(verdict == Verdict::Open, "no session left for a resumed player");
                    *self.last.lock() = Instant::now();
                    ensure!(respond(front, &buf[..n], self.peer, self.dst).await? == n);
                }
            }
        }
    }
    async fn send(&self, data: &[u8], first: bool, local: SocketAddrV4) -> Result<()> {
        ensure!(data.len() <= 2048);
        self.admission.lock().sent(data);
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
        *self.last.lock() = Instant::now();
        Ok(())
    }
}
struct Listener {
    app: Arc<App>,
    front: Arc<UdpSocket>,
    index: usize,
    route: Option<Udp>,
    resume_until: Instant,
    sessions: HashMap<(SocketAddrV4, Ipv4Addr), Arc<Session>>,
    jobs: JoinSet<(SocketAddrV4, Ipv4Addr)>,
}
impl Listener {
    /// Starts the resume window when the route is new or has changed, which ends its sessions.
    fn update(&mut self) {
        let state = self.app.state.load();
        let route = state.config.udp_routes.get(self.index);
        if self.route.as_ref() != route {
            self.route = route.cloned();
            let secs = state.config.limits.signaling_resume_secs;
            self.resume_until = Instant::now() + Duration::from_secs(secs as u64);
        }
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
        let (mut share, mut ticket, mut trial) = (Share::Of(Owner::Address(ip)), None, None);
        if let Some(wanted) = &r.require_signaling {
            let mut routes = s.config.signaling_routes.iter();
            let route = routes
                .position(|x| x.name == *wanted)
                .ok_or("signaling_grant")?;
            ticket = self.app.grants.find(route, name, l);
            match &ticket {
                // The source of a datagram can be forged, so the join decides who pays.
                Some(ticket) => share = Share::Of(ticket.owner()),
                None if Instant::now() < self.resume_until => {
                    share = Share::Trial(ip);
                    trial = Some(Trial {
                        route,
                        name: name.to_vec(),
                        checks: [None; 4],
                    });
                }
                None => return Err("signaling_grant"),
            }
        }
        let permit = Quota::reserve(&self.app, share, l).ok_or("udp_limit")?;
        Ok(Admission {
            permit,
            ticket,
            trial,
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
