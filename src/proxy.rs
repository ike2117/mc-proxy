use crate::ratelimit::Capacity;
use crate::{
    config::{Backend, Limits},
    mc_protocol::{first_byte, status_end, Frame, STATUS_HEAD},
    ppv2, signaling,
    tracker::Kind,
    App, RuntimeState,
};
use anyhow::Result;
use std::{
    collections::HashMap,
    io::{self, ErrorKind},
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout, Instant},
};
use tokio_util::io::InspectReader;

/// A backend that is down is logged at most this often, however many players try.
const OUTAGE_INTERVAL: Duration = Duration::from_secs(60);
const MAX_OUTAGES: usize = 256;

#[derive(Debug)]
pub struct Violation(pub &'static str, pub u64);
/// Why no connection to a backend was made. Each has its own log message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Outage {
    Unreachable,
    /// This host had no local address and port to connect from, so the backend was not tried.
    NoLocalPort,
}
impl From<&io::Error> for Outage {
    fn from(error: &io::Error) -> Self {
        match error.kind() {
            ErrorKind::AddrNotAvailable => Self::NoLocalPort,
            _ => Self::Unreachable,
        }
    }
}
/// The backends that could not be reached: when that was last logged, and how many failures
/// of the same kind have followed without an entry.
#[derive(Default)]
pub(crate) struct Outages(parking_lot::Mutex<HashMap<(SocketAddrV4, Outage), (Instant, u64)>>);
impl Outages {
    /// Counts a failure. If it is to be logged, returns how many before it were not.
    fn note(&self, target: SocketAddrV4, outage: Outage) -> Option<u64> {
        let now = Instant::now();
        let recent = |at: Instant| now.duration_since(at) < OUTAGE_INTERVAL;
        let mut map = self.0.lock();
        if let Some((at, unlogged)) = map.get_mut(&(target, outage)) {
            if recent(*at) {
                *unlogged = unlogged.saturating_add(1);
                return None;
            }
            *at = now;
            return Some(std::mem::take(unlogged));
        }
        if map.len() >= MAX_OUTAGES {
            map.retain(|_, (at, _)| recent(*at));
        }
        if map.len() >= MAX_OUTAGES {
            return None;
        }
        map.insert((target, outage), (now, 0));
        Some(0)
    }
    fn log(&self, target: SocketAddrV4, error: &io::Error) {
        let outage = Outage::from(error);
        let Some(unlogged) = self.note(target, outage) else {
            return;
        };
        match outage {
            Outage::Unreachable => {
                tracing::error!(%target, %error, unlogged, "backend unreachable");
            }
            Outage::NoLocalPort => tracing::error!(
                %target, %error, unlogged,
                "no local port for backend: this host has probably used up its ports for this \
                 target, set net.ipv4.tcp_tw_reuse=1 or lower global_conn_per_sec"
            ),
        }
    }
}
pub(crate) fn ms(n: usize) -> Duration {
    Duration::from_millis(n as u64)
}
fn transient_accept_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    )
}
/// Serves Java, or the signaling route with the given index.
pub async fn listen(app: Arc<App>, tcp: TcpListener, route: Option<usize>) -> Result<()> {
    let mut jobs = JoinSet::new();
    loop {
        tokio::select! {
            _ = app.stop.cancelled() => return Ok(()),
            Some(job) = jobs.join_next() => {
                if let Err(e) = job {
                    tracing::error!(%e, "TCP task failed");
                }
            }
            accepted = tcp.accept() => match accepted {
                Ok((socket, SocketAddr::V4(peer))) => {
                    let state = app.state.load();
                    if !state.config.dry_run && state.firewall.blocked_in_userspace(*peer.ip()) {
                        continue;
                    }
                    let l = &state.config.limits;
                    let cap = route.map_or(65536, |_| l.max_signaling_connections);
                    if jobs.len() >= cap || !app.rates.lock().admit(l, route.is_some()) {
                        app.metrics.drop_one("global");
                        if route.is_none() {
                            app.rates.lock().expect_fallback(l, *peer.ip());
                        }
                        continue;
                    }
                    let shared = app.clone();
                    jobs.spawn(async move {
                        let result = match route {
                            Some(index) => signaling::handle(shared, socket, peer, index).await,
                            None => handle(shared, socket, peer).await,
                        };
                        if let Err(e) = result {
                            tracing::debug!(%peer, %e, "TCP closed");
                        }
                    });
                }
                Ok(_) => continue,
                Err(e) if transient_accept_error(e.kind()) => continue,
                Err(e) => {
                    tracing::warn!(%e, "accept failed");
                    sleep(ms(50)).await;
                }
            }
        }
    }
}
struct Replay<'a> {
    route: &'a Backend,
    status: bool,
    host: String,
    // Only a login has one.
    name: Option<String>,
    first: Frame<517>,
    second: Frame<261>,
}
/// Reads the first packet. All of it has to arrive before one deadline.
async fn first_packet(
    app: &App,
    s: &RuntimeState,
    r: &mut TcpStream,
    ip: Ipv4Addr,
) -> Result<Frame<517>, Violation> {
    let l = &s.config.limits;
    // Asked before the wait, because a player may leave during it.
    let playing = app.voice.active(ip);
    let deadline = Instant::now() + ms(l.handshake_timeout_ms);
    let first = first_byte(r, deadline).await.map_err(|violation| {
        // Mods ping the server during the game, and may fail to send the request. It costs as
        // much as one that arrives.
        if playing && app.rates.lock().check(l, ip, None).is_ok() {
            return Violation("silent_ping", 0);
        }
        violation
    })?;
    let (max, ban) = (l.max_handshake_bytes, s.config.drop_legacy_ping);
    let frame = Frame::handshake(first, r, max, ban, deadline).await;
    frame.map_err(|violation| {
        if violation.0 == "legacy" && app.rates.lock().take_fallback(l, ip) {
            return Violation("legacy_fallback", 0);
        }
        violation
    })
}
async fn inspect<'a>(
    app: &App,
    s: &'a RuntimeState,
    r: &mut TcpStream,
    peer: SocketAddrV4,
) -> Result<Replay<'a>, Violation> {
    let c = &s.config;
    let l = &c.limits;
    let ip = *peer.ip();
    let _lease = app
        .handshakes
        .acquire(
            ip,
            l.max_ratelimit_entries,
            l.max_concurrent_handshakes_per_ip,
        )
        .map_err(|cause| match cause {
            Capacity::Global => Violation("global", 0),
            Capacity::PerIp => app.rates.lock().excess(l, ip),
        })?;
    if s.geo_blocked(ip) {
        return Err(Violation("geo", c.geoip.ban_ttl_secs));
    }
    let first = first_packet(app, s, r, ip).await?;
    let (route, status, host) = first.route(c)?;
    let cap = if status { 5 } else { l.max_login_start_bytes };
    let second = timeout(ms(l.post_handshake_timeout_ms), Frame::read(r, cap))
        .await
        .map_err(|_| Violation("post_timeout", 600))??;
    let name = second.validate(status)?;
    app.rates.lock().check(l, ip, name)?;
    let name = name.map(str::to_owned);
    Ok(Replay {
        route,
        status,
        host,
        name,
        first,
        second,
    })
}
fn tune(stream: &TcpStream) -> Result<()> {
    stream.set_nodelay(true)?;
    let keepalive = socket2::TcpKeepalive::new()
        .with_time(Duration::from_secs(60))
        .with_interval(Duration::from_secs(10));
    socket2::SockRef::from(stream).set_tcp_keepalive(&keepalive)?;
    Ok(())
}
/// Holds the socket until the ban commits, so that the kernel suppresses the FIN or RST.
pub(crate) async fn deny(
    app: &App,
    client: TcpStream,
    ip: Ipv4Addr,
    Violation(reason, secs): Violation,
) -> Result<()> {
    app.metrics.drop_one(reason);
    tracing::warn!(%ip,reason,"TCP denied");
    app.tracker.caused("denied", ip, reason);
    if secs > 0 {
        if let Err(e) = app.bans.submit(ip, secs, reason).await {
            tracing::error!(%ip, %e, "ban failed before disconnect");
        }
    }
    drop(client);
    Ok(())
}
pub(crate) async fn connect(
    app: &App,
    target: SocketAddrV4,
    l: &Limits,
    client: &TcpStream,
) -> Result<TcpStream> {
    let wait = ms(l.backend_connect_timeout_ms);
    let result = match timeout(wait, TcpStream::connect(target)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(ErrorKind::TimedOut, "timed out")),
    };
    if let Err(error) = &result {
        app.outages.log(target, error);
    }
    let server = result?;
    tune(client)?;
    tune(&server)?;
    Ok(server)
}
pub(crate) async fn header(
    server: &mut TcpStream,
    client: &TcpStream,
    peer: SocketAddrV4,
) -> Result<()> {
    let SocketAddr::V4(local) = client.local_addr()? else {
        anyhow::bail!("expected an IPv4 listener");
    };
    server.write_all(&ppv2::header(peer, local, false)).await?;
    Ok(())
}
/// Copies in both directions until both are done. Returns whether the backend has sent a complete
/// status response, and keeps only its first bytes to tell.
async fn relay(client: &mut TcpStream, server: &mut TcpStream) -> Result<bool> {
    let mut head = [0; STATUS_HEAD];
    let mut used = 0;
    let (reader, writer) = server.split();
    let reader = InspectReader::new(reader, |bytes: &[u8]| {
        let n = bytes.len().min(STATUS_HEAD - used);
        head[used..used + n].copy_from_slice(&bytes[..n]);
        used += n;
    });
    let mut server = tokio::io::join(reader, writer);
    let (_, sent) = copy_bidirectional(client, &mut server).await?;
    debug_assert!(used as u64 <= sent);
    Ok(status_end(&head[..used]).is_ok_and(|end| end <= sent))
}
async fn handle(app: Arc<App>, mut client: TcpStream, peer: SocketAddrV4) -> Result<()> {
    let s = app.state.load_full();
    let ip = *peer.ip();
    let packets = match inspect(&app, &s, &mut client, peer).await {
        Ok(p) => p,
        Err(violation) => {
            // Closed without an answer, perhaps to a status request.
            if matches!(
                violation,
                Violation("global" | "concurrent" | "silent_ping", 0)
            ) {
                app.rates.lock().expect_fallback(&s.config.limits, ip);
            }
            return deny(&app, client, ip, violation).await;
        }
    };
    let (backend, status) = (packets.route, packets.status);
    // Before the client can see that the backend does not answer.
    let fallback = status.then(|| app.rates.lock().expect_fallback(&s.config.limits, ip));
    let mut server = connect(&app, backend.target, &s.config.limits, &client).await?;
    let Ok(_active) = app.active.acquire(ip, 65536, 65536) else {
        return Ok(());
    };
    let _voice = if status {
        None
    } else {
        let Ok(lease) = app.voice.acquire(ip, 65536, 65536) else {
            return Ok(());
        };
        Some(lease)
    };
    if backend.proxy_protocol {
        header(&mut server, &client, peer).await?;
    }
    server.write_all(packets.first.raw()).await?;
    server.write_all(packets.second.raw()).await?;
    // Listed as a player until the connection ends.
    let name = packets.name.as_deref();
    let player = name.map(|name| {
        let (kind, host) = (Kind::Java, &packets.host);
        app.tracker.join(ip, peer.port(), kind, Some(name), host)
    });
    drop(s);
    let answered = match player {
        Some((entry, mut kicked)) => {
            entry.show();
            tokio::select! {
                biased;
                result = relay(&mut client, &mut server) => result?,
                _ = &mut kicked => return Ok(()),
            }
        }
        None => relay(&mut client, &mut server).await?,
    };
    if let (Some(until), true) = (fallback, answered) {
        app.rates.lock().revoke_fallback(ip, until);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_transient_accept_errors_skip_backoff() {
        for kind in [
            ErrorKind::Interrupted,
            ErrorKind::ConnectionAborted,
            ErrorKind::ConnectionReset,
        ] {
            assert!(transient_accept_error(kind));
        }
        for code in [nix::libc::EMFILE, nix::libc::ENFILE] {
            assert!(!transient_accept_error(
                std::io::Error::from_raw_os_error(code).kind()
            ));
        }
    }
    #[tokio::test(start_paused = true)]
    async fn outages_are_logged_once_a_minute_for_each_backend() {
        let outages = Outages::default();
        let target = |n: usize| SocketAddrV4::new(Ipv4Addr::LOCALHOST, n as u16);
        assert_eq!(outages.note(target(0), Outage::Unreachable), Some(0));
        for _ in 0..1000 {
            assert_eq!(outages.note(target(0), Outage::Unreachable), None);
        }
        // Another backend has its own entry, until there are too many.
        for n in 1..MAX_OUTAGES {
            assert_eq!(outages.note(target(n), Outage::Unreachable), Some(0));
        }
        assert_eq!(outages.note(target(MAX_OUTAGES), Outage::Unreachable), None);
        assert_eq!(outages.0.lock().len(), MAX_OUTAGES);
        tokio::time::advance(OUTAGE_INTERVAL).await;
        assert_eq!(outages.note(target(0), Outage::Unreachable), Some(1000));
        assert_eq!(
            outages.note(target(MAX_OUTAGES), Outage::Unreachable),
            Some(0)
        );
        assert_eq!(outages.0.lock().len(), 2);
    }
    #[derive(Clone, Default)]
    struct Log(Arc<parking_lot::Mutex<Vec<u8>>>);
    impl io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            io::Write::write(&mut *self.0.lock(), bytes)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    #[tokio::test(start_paused = true)]
    async fn a_lack_of_local_ports_is_not_logged_as_an_unreachable_backend() -> Result<()> {
        let log = Log::default();
        let writer = log.clone();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let outages = Outages::default();
        let target = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 25566);
        let refused = io::Error::from_raw_os_error(nix::libc::ECONNREFUSED);
        let no_port = io::Error::from_raw_os_error(nix::libc::EADDRNOTAVAIL);
        // Neither message holds back the other, and each is limited on its own.
        for _ in 0..5 {
            outages.log(target, &refused);
            outages.log(target, &no_port);
        }
        tokio::time::advance(OUTAGE_INTERVAL).await;
        outages.log(target, &no_port);
        let log = String::from_utf8(log.0.lock().clone())?;
        let lines: Vec<_> = log.lines().collect();
        assert_eq!(lines.len(), 3, "{log}");
        assert!(lines[0].contains("backend unreachable"));
        for (line, unlogged) in [(lines[1], 0), (lines[2], 4)] {
            assert!(!line.contains("unreachable") && line.contains("no local port for backend"));
            assert!(line.contains("net.ipv4.tcp_tw_reuse=1 or lower global_conn_per_sec"));
            assert!(line.contains(&target.to_string()));
            assert!(line.contains(&format!("\"unlogged\":{unlogged}")));
        }
        Ok(())
    }
    #[tokio::test]
    async fn socket_options() -> Result<()> {
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let client = TcpStream::connect(server.local_addr()?).await?;
        let (peer, _) = server.accept().await?;
        for stream in [client, peer] {
            tune(&stream)?;
            let socket = socket2::SockRef::from(&stream);
            assert!(socket.keepalive()? && stream.nodelay()?);
            assert_eq!(socket.keepalive_time()?, Duration::from_secs(60));
            assert_eq!(socket.keepalive_interval()?, Duration::from_secs(10));
        }
        Ok(())
    }
}
