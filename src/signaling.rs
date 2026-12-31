//! NetherNet HTTP signaling. Bedrock clients ask `GET /v1/join` whether the server speaks
//! NetherNet, then exchange WebRTC descriptions with `POST /v1/join/{id}`. The proxy checks
//! the first request head and relays the rest of the connection to the backend.
use crate::{
    config::Limits,
    proxy::{connect, deny, header, ms, Violation},
    App, RuntimeState,
};
use anyhow::Result;
use std::{net::SocketAddrV4, sync::Arc, time::Duration};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    time::timeout,
};

// Geyser caps both the headers and the body of a request at this size.
const HEAD: usize = 8192;
// Client bytes relayed after the first head. Bounds the joins on one kept connection.
const UPLOAD: u64 = 64 * 1024;
// Geyser closes idle connections after 30 seconds. This also ends ones that trickle.
const LIFETIME: Duration = Duration::from_secs(120);
const LINGER: Duration = Duration::from_secs(1);
const GET: &[u8] = b"GET /v1/join";
const POST: &[u8] = b"POST /v1/join/";

#[derive(Debug, PartialEq)]
enum First {
    Tls,
    Join,
    Partial,
    Other,
}
fn classify(data: &[u8]) -> First {
    if data.starts_with(&[0x16, 3]) {
        return First::Tls;
    }
    let status = data
        .strip_prefix(GET)
        .is_some_and(|rest| matches!(rest.first(), Some(b' ' | b'?')));
    if status || (data.starts_with(POST) && data.len() > POST.len()) {
        return First::Join;
    }
    if [GET, POST, &[0x16]].iter().any(|p| p.starts_with(data)) {
        return First::Partial;
    }
    First::Other
}
/// Reads up to the end of the first request head and returns the bytes read. None means a
/// TLS handshake.
async fn read_head(
    r: &mut (impl AsyncRead + Unpin),
    head: &mut [u8],
    used: &mut usize,
) -> Result<Option<usize>, Violation> {
    for _ in 0..HEAD {
        // Clients may probe and leave, so an early close is not an offense.
        let n = r.read(&mut head[*used..]).await.unwrap_or(0);
        if n == 0 {
            return Err(Violation("signaling_closed", 0));
        }
        let recent = used.saturating_sub(3);
        *used += n;
        match classify(&head[..*used]) {
            First::Tls => return Ok(None),
            First::Other => return Err(Violation("signaling_request", 1800)),
            First::Join | First::Partial => {}
        }
        if head[recent..*used].windows(4).any(|w| w == b"\r\n\r\n") {
            return Ok(Some(*used));
        }
        if *used == head.len() {
            break;
        }
    }
    Err(Violation("signaling_size", 900))
}
async fn inspect(
    app: &App,
    s: &RuntimeState,
    client: &mut TcpStream,
    peer: SocketAddrV4,
    head: &mut [u8],
) -> Result<Option<usize>, Violation> {
    debug_assert_eq!(head.len(), HEAD);
    let l: &Limits = &s.config.limits;
    if s.geo_blocked(*peer.ip()) {
        return Err(Violation("geo", s.config.geoip.ban_ttl_secs));
    }
    app.rates.lock().signaling(l, *peer.ip())?;
    let mut used = 0;
    let wait = ms(l.signaling_timeout_ms);
    match timeout(wait, read_head(client, head, &mut used)).await {
        Ok(result) => result,
        // Never ban a TLS probe or a connection that has sent nothing.
        Err(_) if used == 0 || head[0] == 0x16 => Err(Violation("signaling_idle", 0)),
        Err(_) => Err(Violation("signaling_timeout", 300)),
    }
}
/// Clients try HTTPS first and fall back to HTTP when the peer closes instead of speaking
/// TLS. Closing with unread data would send a reset. Geyser ends the probe with FIN, so do
/// the same and drain what the client still sends.
async fn refuse_tls(mut client: TcpStream) -> Result<()> {
    client.shutdown().await?;
    let mut rest = client.take(UPLOAD);
    let drained = timeout(LINGER, tokio::io::copy(&mut rest, &mut tokio::io::sink())).await;
    tracing::debug!(clean = drained.is_ok(), "TLS probe refused");
    Ok(())
}
pub(crate) async fn handle(
    app: Arc<App>,
    mut client: TcpStream,
    peer: SocketAddrV4,
    index: usize,
) -> Result<()> {
    let s = app.state.load_full();
    let l = &s.config.limits;
    let ip = *peer.ip();
    let Ok(_lease) = app
        .signaling
        .acquire(ip, l.max_signaling_connections, l.max_signaling_per_ip)
    else {
        return deny(&app, client, ip, Violation("signaling_limit", 0)).await;
    };
    let mut head = vec![0; HEAD];
    let used = match inspect(&app, &s, &mut client, peer, &mut head).await {
        Ok(Some(used)) => used,
        Ok(None) => {
            app.metrics.drop_one("signaling_tls");
            return refuse_tls(client).await;
        }
        Err(violation) => return deny(&app, client, ip, violation).await,
    };
    let Some(route) = s.config.signaling_routes.get(index) else {
        return Ok(());
    };
    let mut server = connect(route.target, l, &client).await?;
    if route.proxy_protocol {
        header(&mut server, &client, peer).await?;
    }
    server.write_all(&head[..used]).await?;
    drop((head, s));
    let (read, write) = client.split();
    let mut front = tokio::io::join(read.take(UPLOAD), write);
    timeout(LIFETIME, copy_bidirectional(&mut front, &mut server)).await??;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn first_bytes() {
        for (data, expected) in [
            (&b""[..], First::Partial),
            (b"G", First::Partial),
            (b"GET /v1/join", First::Partial),
            (b"GET /v1/join HTTP/1.1", First::Join),
            (b"GET /v1/join?id=1 HTTP/1.1", First::Join),
            (b"GET /v1/joined", First::Other),
            (b"GET /", First::Partial),
            (b"GET / HTTP/1.1", First::Other),
            (b"POST /v1/join/", First::Partial),
            (b"POST /v1/join/12", First::Join),
            (b"POST /v1/join HTTP/1.1", First::Other),
            (&[0x16], First::Partial),
            (&[0x16, 3, 1], First::Tls),
            (&[0x16, 1], First::Other),
            (&[0xfe, 1], First::Other),
        ] {
            assert_eq!(classify(data), expected, "{data:?}");
        }
    }
    #[tokio::test]
    async fn heads_are_bounded_and_may_carry_a_body() {
        let mut head = vec![0; HEAD];
        let raw = b"POST /v1/join/1 HTTP/1.1\r\nHost: a\r\n\r\nv=0";
        let got = read_head(&mut &raw[..], &mut head, &mut 0).await;
        assert!(matches!(got, Ok(Some(n)) if n == raw.len()));
        let mut long = b"GET /v1/join HTTP/1.1\r\nX: ".to_vec();
        long.resize(HEAD + 1, b'x');
        let got = read_head(&mut &long[..], &mut head, &mut 0).await;
        assert!(matches!(got, Err(Violation("signaling_size", 900))));
        let got = read_head(&mut &long[..100], &mut head, &mut 0).await;
        assert!(matches!(got, Err(Violation("signaling_closed", 0))));
    }
}
