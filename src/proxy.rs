use crate::ratelimit::Capacity;
use crate::{config::Backend, mc_protocol::Frame, ppv2, App, RuntimeState};
use anyhow::Result;
use std::{
    io::ErrorKind,
    net::{SocketAddr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{copy_bidirectional, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::JoinSet,
    time::{sleep, timeout},
};

#[derive(Debug)]
pub struct Violation(pub &'static str, pub u64);
fn ms(n: usize) -> Duration {
    Duration::from_millis(n as u64)
}
fn transient_accept_error(kind: ErrorKind) -> bool {
    matches!(
        kind,
        ErrorKind::Interrupted | ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
    )
}
pub async fn listen(app: Arc<App>, tcp: TcpListener) -> Result<()> {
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
                    if jobs.len() >= 65536 || !app.rates.lock().admit(&state.config.limits) {
                        app.metrics.drop_one("global");
                        continue;
                    }
                    let shared = app.clone();
                    jobs.spawn(async move {
                        if let Err(e) = handle(shared, socket, peer).await {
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
    .await?;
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
async fn handle(app: Arc<App>, mut client: TcpStream, peer: SocketAddrV4) -> Result<()> {
    let s = app.state.load_full();
    let ip = *peer.ip();
    let packets = match inspect(&app, &s, &mut client, peer).await {
        Ok(p) => p,
        Err(Violation(reason, secs)) => {
            app.metrics.drop_one(reason);
            tracing::warn!(%ip,reason,"TCP denied");
            if secs > 0 {
                if let Err(e) = app.bans.submit(ip, secs).await {
                    tracing::error!(%ip, %e, "ban failed before disconnect");
                }
            }
            drop(client);
            return Ok(());
        }
    };
    let backend = packets.route;
    let wait = ms(s.config.limits.backend_connect_timeout_ms);
    let mut server = timeout(wait, TcpStream::connect(backend.target)).await??;
    tune(&client)?;
    tune(&server)?;
    let Ok(_active) = app.active.acquire(ip, 65536, 65536) else {
        return Ok(());
    };
    let _voice = if packets.status {
        None
    } else {
        let Ok(lease) = app.voice.acquire(ip, 65536, 65536) else {
            return Ok(());
        };
        Some(lease)
    };
    if backend.proxy_protocol {
        let SocketAddr::V4(local) = client.local_addr()? else {
            return Ok(());
        };
        server.write_all(&ppv2::header(peer, local, false)).await?;
    }
    server.write_all(packets.first.raw()).await?;
    server.write_all(packets.second.raw()).await?;
    drop(s);
    copy_bidirectional(&mut client, &mut server).await?;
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
