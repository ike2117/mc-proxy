use crate::ratelimit::Capacity;
use crate::{
    config::{Backend, Limits},
    mc_protocol::{status_end, Frame, STATUS_HEAD},
    ppv2, signaling, App, RuntimeState,
};
use anyhow::{anyhow, Result};
use std::{
    collections::HashMap,
    io::ErrorKind,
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
/// The backends that could not be reached: when that was last logged, and how many failures
/// have followed without an entry.
#[derive(Default)]
pub(crate) struct Outages(parking_lot::Mutex<HashMap<SocketAddrV4, (Instant, u64)>>);
impl Outages {
    /// Counts a failure. If it is to be logged, returns how many before it were not.
    fn note(&self, target: SocketAddrV4) -> Option<u64> {
        let now = Instant::now();
        let recent = |at: Instant| now.duration_since(at) < OUTAGE_INTERVAL;
        let mut map = self.0.lock();
        if let Some((at, unlogged)) = map.get_mut(&target) {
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
        map.insert(target, (now, 0));
        Some(0)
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
    first: Frame<517>,
    second: Frame<261>,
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
    let first = Frame::handshake(
        r,
        l.max_handshake_bytes,
        c.drop_legacy_ping,
        ms(l.handshake_timeout_ms),
    )
    .await
    .map_err(|violation| {
        if violation.0 == "legacy" && app.rates.lock().take_fallback(l, ip) {
            return Violation("legacy_fallback", 0);
        }
        violation
    })?;
    let (route, status) = first.route(c)?;
    let cap = if status { 5 } else { l.max_login_start_bytes };
    let second = timeout(ms(l.post_handshake_timeout_ms), Frame::read(r, cap))
        .await
        .map_err(|_| Violation("post_timeout", 600))??;
    let name = second.validate(status)?;
    app.rates.lock().check(l, ip, name)?;
    Ok(Replay {
        route,
        status,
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
    if secs > 0 {
        if let Err(e) = app.bans.submit(ip, secs).await {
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
        Ok(result) => result.map_err(anyhow::Error::from),
        Err(_) => Err(anyhow!("timed out")),
    };
    if let Err(error) = &result {
        if let Some(unlogged) = app.outages.note(target) {
            tracing::error!(%target, %error, unlogged, "backend unreachable");
        }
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
            // Closed for lack of room, perhaps before a status request.
            if matches!(violation, Violation("global" | "concurrent", 0)) {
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
    drop(s);
    let answered = relay(&mut client, &mut server).await?;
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
        assert_eq!(outages.note(target(0)), Some(0));
        for _ in 0..1000 {
            assert_eq!(outages.note(target(0)), None);
        }
        // Another backend has its own entry, until there are too many.
        for n in 1..MAX_OUTAGES {
            assert_eq!(outages.note(target(n)), Some(0));
        }
        assert_eq!(outages.note(target(MAX_OUTAGES)), None);
        assert_eq!(outages.0.lock().len(), MAX_OUTAGES);
        tokio::time::advance(OUTAGE_INTERVAL).await;
        assert_eq!(outages.note(target(0)), Some(1000));
        assert_eq!(outages.note(target(MAX_OUTAGES)), Some(0));
        assert_eq!(outages.0.lock().len(), 2);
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
