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
    ppv2, stun, App,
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
#[derive(Default)]
struct Usage {
    total: usize,
    counts: HashMap<Ipv4Addr, usize>,
}
#[derive(Default)]
pub struct Quota(Mutex<Usage>);
struct Permit(Arc<App>, Ipv4Addr);
impl Quota {
    pub fn total(&self) -> usize {
        self.0.lock().total
    }
    fn reserve(app: &Arc<App>, ip: Ipv4Addr, l: &Limits) -> Option<Permit> {
        let mut q = app.udp.0.lock();
        if q.total >= l.max_udp_sessions {
            return None;
        }
        let n = q.counts.entry(ip).or_default();
        if *n >= l.max_udp_sessions_per_ip {
            return None;
        }
        *n += 1;
        q.total += 1;
        Some(Permit(app.clone(), ip))
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut q = self.0.udp.0.lock();
        debug_assert!(q.total > 0);
        q.total -= 1;
        if let Some(n) = q.counts.get_mut(&self.1) {
            debug_assert!(*n > 0);
            *n -= 1;
            if *n == 0 {
                let removed = q.counts.remove(&self.1);
                debug_assert_eq!(removed, Some(0));
            }
        }
    }
}
struct Session {
    index: usize,
    socket: UdpSocket,
    last: Mutex<Instant>,
    route: Udp,
    peer: SocketAddrV4,
    dst: Ipv4Addr,
    _permit: Permit,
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
    async fn reply(&self, app: &App, front: &UdpSocket) -> Result<()> {
        let mut buf = [0; 2049];
        let mut updates = app.reloaded.subscribe();
        loop {
            let state = app.state.load_full();
            if state.config.udp_routes.get(self.index) != Some(&self.route) {
                return Ok(());
            }
            let ttl = Duration::from_secs(state.config.limits.udp_session_timeout_secs as u64);
            drop(state);
            let deadline = *self.last.lock() + ttl;
            tokio::select! {
                _ = app.stop.cancelled() => return Ok(()),
                changed = updates.changed() => changed?,
                _ = sleep_until(deadline) => {
                    if self.last.lock().elapsed() >= ttl {
                        return Ok(());
                    }
                }
                result = self.socket.recv(&mut buf) => {
                    let n = result?;
                    if n > 2048 || !allowed(app, &self.route, *self.peer.ip()) {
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
    sessions: HashMap<(SocketAddrV4, Ipv4Addr), Arc<Session>>,
    jobs: JoinSet<(SocketAddrV4, Ipv4Addr)>,
}
impl Listener {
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
        if r.validate_raknet_magic && !valid_magic(data) {
            self.app.metrics.drop_one("raknet");
            return Ok(());
        }
        if r.validate_stun && !stun::valid_binding_request(data) {
            self.app.metrics.drop_one("stun");
            return Ok(());
        }
        let Some(permit) = Quota::reserve(&self.app, ip, &state.config.limits) else {
            self.app.metrics.drop_one("udp_limit");
            return Ok(());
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
            _permit: permit,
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
    let mut l = Listener {
        app,
        front: Arc::new(front),
        index,
        sessions: HashMap::new(),
        jobs: JoinSet::new(),
    };
    let mut buf = [0; 2049];
    loop {
        tokio::select! {
            biased;
            _ = l.app.stop.cancelled() => return Ok(()),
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
