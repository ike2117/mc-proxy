//! NetherNet HTTP signaling. Bedrock clients ask `GET /v1/join` whether the server speaks
//! NetherNet, then exchange WebRTC descriptions with `POST /v1/join/{id}`. The proxy checks
//! each request, relays one exchange at a time and records the ICE names of accepted joins.
use crate::{
    config::Limits,
    grants::Join,
    http::{self, Body, Decoder, Malformed, HEAD},
    proxy::{connect, deny, header, ms, Violation},
    App, RuntimeState,
};
use anyhow::{ensure, Result};
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{
        tcp::{ReadHalf, WriteHalf},
        TcpStream,
    },
    time::timeout,
};

// Client bytes on one kept connection. Bounds the joins it can carry.
const UPLOAD: usize = 64 * 1024;
// Backend bytes on one connection, and in one answer. Geyser's take about 4 KiB.
const DOWNLOAD: usize = 1024 * 1024;
const ANSWER: usize = 32 * 1024;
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
/// One side of a relayed connection.
struct Peer<R> {
    stream: R,
    // Received and not yet passed on.
    data: Vec<u8>,
    // What the peer may still send.
    left: usize,
}
impl<R: AsyncRead + Unpin> Peer<R> {
    fn new(stream: R, left: usize) -> Self {
        Self {
            stream,
            data: Vec::new(),
            left,
        }
    }
    /// Reads once. Returns zero when the peer has finished or used up its allowance.
    async fn fill(&mut self) -> std::io::Result<usize> {
        let mut buf = [0; 2048];
        let size = self.left.min(buf.len());
        let n = self.stream.read(&mut buf[..size]).await?;
        debug_assert!(n <= self.left);
        self.left -= n;
        self.data.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn take(&mut self, n: usize) -> Vec<u8> {
        debug_assert!(n <= self.data.len());
        self.data.drain(..n).collect()
    }
}
/// Reads up to the end of a request head and returns its length. None means a TLS handshake.
async fn read_head<R: AsyncRead + Unpin>(r: &mut Peer<R>) -> Result<Option<usize>, Violation> {
    let mut searched = 0;
    for _ in 0..=HEAD {
        match classify(&r.data) {
            First::Tls => return Ok(None),
            First::Other => return Err(Violation("signaling_request", 1800)),
            First::Join | First::Partial => {}
        }
        match http::head_end(&r.data, searched) {
            Some(end) if end <= HEAD => return Ok(Some(end)),
            Some(_) => break,
            None if r.data.len() >= HEAD => break,
            None => searched = r.data.len().saturating_sub(3),
        }
        // Clients may probe and leave, so an early close is not an offense.
        if r.fill().await.unwrap_or(0) == 0 {
            return Err(Violation("signaling_closed", 0));
        }
    }
    Err(Violation("signaling_size", 900))
}
async fn inspect(
    app: &App,
    s: &RuntimeState,
    client: &mut Peer<&mut TcpStream>,
    peer: SocketAddrV4,
) -> Result<Option<Request>, Violation> {
    debug_assert!(client.data.is_empty());
    let l: &Limits = &s.config.limits;
    if s.geo_blocked(*peer.ip()) {
        return Err(Violation("geo", s.config.geoip.ban_ttl_secs));
    }
    app.rates.lock().signaling(l, *peer.ip())?;
    let end = match timeout(ms(l.signaling_timeout_ms), read_head(client)).await {
        Ok(result) => result?,
        // Never ban a TLS probe or a connection that has sent nothing.
        Err(_) if matches!(client.data.first(), None | Some(0x16)) => {
            return Err(Violation("signaling_idle", 0));
        }
        Err(_) => return Err(Violation("signaling_timeout", 300)),
    };
    match end.map(|n| Request::next(client, n)).transpose() {
        Ok(request) => Ok(request),
        Err(_) => Err(Violation("signaling_http", 0)),
    }
}
/// Clients try HTTPS first and fall back to HTTP when the peer closes instead of speaking
/// TLS. Closing with unread data would send a reset. Geyser ends the probe with FIN, so do
/// the same and drain what the client still sends.
async fn refuse_tls(mut client: TcpStream) -> Result<()> {
    client.shutdown().await?;
    let mut rest = client.take(UPLOAD as u64);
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
    let mut input = Peer::new(&mut client, UPLOAD);
    let first = match inspect(&app, &s, &mut input, peer).await {
        Ok(Some(request)) => request,
        Ok(None) => {
            app.metrics.drop_one("signaling_tls");
            return refuse_tls(client).await;
        }
        Err(violation) => return deny(&app, client, ip, violation).await,
    };
    let (data, left) = (input.data, input.left);
    let Some(route) = s.config.signaling_routes.get(index) else {
        return Ok(());
    };
    let mut server = connect(&app, route.target, l, &client).await?;
    if route.proxy_protocol {
        header(&mut server, &client, peer).await?;
    }
    drop(s);
    let (stream, client_out) = client.split();
    let (backend, server_out) = server.split();
    let relay = Relay {
        client: Peer { stream, data, left },
        client_out,
        server: Peer::new(backend, DOWNLOAD),
        server_out,
    };
    let result = timeout(LIFETIME, relay.run(&app, first, ip, index)).await?;
    if result.as_ref().is_err_and(|e| e.is::<Malformed>()) {
        app.metrics.drop_one("signaling_http");
    }
    result
}
struct Request {
    head: Vec<u8>,
    body: Body,
}
impl Request {
    /// Takes the head that ends at the given offset.
    fn next<R: AsyncRead + Unpin>(from: &mut Peer<R>, end: usize) -> Result<Self, Malformed> {
        let head = from.take(end);
        let body = http::request_body(&head)?;
        Ok(Self { head, body })
    }
}
struct Answer {
    status: u16,
    raw: Vec<u8>,
    content: Vec<u8>,
    last: bool,
}
struct Relay<'a> {
    client: Peer<ReadHalf<'a>>,
    client_out: WriteHalf<'a>,
    server: Peer<ReadHalf<'a>>,
    server_out: WriteHalf<'a>,
}
impl Relay<'_> {
    /// Sends the next request only after the answer to the previous one. Geyser answers a
    /// join later than a status request that follows it, so the order of pipelined answers
    /// would not say which join they belong to.
    async fn run(mut self, app: &App, first: Request, ip: Ipv4Addr, route: usize) -> Result<()> {
        let mut request = first;
        // Every request takes some of the client's allowance.
        for _ in 0..UPLOAD / GET.len() {
            let join = request.head.starts_with(POST);
            self.server_out.write_all(&request.head).await?;
            let (offer, answer) = self.exchange(request.body).await?;
            let Some(offer) = offer else {
                return self.reject(&answer.raw).await;
            };
            if join && matches!(answer.status, 200..=299) {
                record(app, route, ip, &offer, &answer.content);
            }
            // The client may send its first check as soon as it has this.
            self.client_out.write_all(&answer.raw).await?;
            if answer.last {
                return Ok(());
            }
            let Some(next) = self.next().await? else {
                return Ok(());
            };
            // The first request paid with its connection.
            let state = app.state.load();
            let paid = app.rates.lock().signaling(&state.config.limits, ip);
            if let Err(Violation(reason, _)) = paid {
                app.metrics.drop_one(reason);
                return Ok(());
            }
            request = next;
        }
        Ok(())
    }
    /// Passes on a body and reads the answer. Clients may wait for "100 Continue" before the
    /// body, so do both at once. Returns no content if the answer came before the body ended.
    async fn exchange(&mut self, body: Body) -> Result<(Option<Vec<u8>>, Answer)> {
        let sending = transfer(&mut self.client, body, HEAD, &mut self.server_out);
        let answering = receive(&mut self.server, &mut self.client_out);
        tokio::pin!(answering);
        let sent = tokio::select! {
            // A finished body counts first, so that a prompt answer is not taken for an early one.
            biased;
            sent = sending => sent,
            answer = &mut answering => return Ok((None, answer?)),
        };
        match sent {
            Ok(offer) => Ok((Some(offer), answering.await?)),
            // The backend may have answered before it closed.
            Err(e) if e.is::<Unsent>() => Ok((None, timeout(LINGER, answering).await??)),
            Err(e) => Err(e),
        }
    }
    /// Passes on an answer that came before the end of the body, then closes. The backend may
    /// read what is left of the body as another request, so nothing else may follow. Unread
    /// data would turn the close into a reset, which can cost the client the answer.
    async fn reject(&mut self, raw: &[u8]) -> Result<()> {
        self.client_out.write_all(raw).await?;
        self.client_out.shutdown().await?;
        let mut rest = (&mut self.client.stream).take(self.client.left as u64);
        let drained = timeout(LINGER, tokio::io::copy(&mut rest, &mut tokio::io::sink())).await;
        tracing::debug!(clean = drained.is_ok(), "request answered early");
        Ok(())
    }
    /// Waits for another request. None means that either side is done.
    async fn next(&mut self) -> Result<Option<Request>> {
        ensure!(self.server.data.is_empty(), Malformed("answer"));
        tokio::select! {
            head = read_head(&mut self.client) => match head {
                Ok(Some(end)) => Ok(Some(Request::next(&mut self.client, end)?)),
                Err(Violation("signaling_closed", _)) => Ok(None),
                // Not banned. The first request was valid.
                _ => Err(Malformed("request").into()),
            },
            read = self.server.fill() => {
                ensure!(read? == 0, Malformed("answer"));
                Ok(None)
            }
        }
    }
}
/// The receiver of a body closed before its end.
#[derive(Debug)]
struct Unsent;
impl std::fmt::Display for Unsent {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("closed before the end of a body")
    }
}
impl std::error::Error for Unsent {}
/// Passes on one body as it arrives, and returns its content.
async fn transfer<R, W>(from: &mut Peer<R>, body: Body, limit: usize, to: &mut W) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut decoder = Decoder::new(body, limit);
    // Every read uses some of the allowance.
    for _ in 0..=from.left {
        let used = decoder.push(&from.data)?;
        to.write_all(&from.take(used)).await.map_err(|_| Unsent)?;
        if decoder.done() {
            break;
        }
        if from.fill().await? == 0 {
            ensure!(decoder.may_close(), "closed within a body");
            break;
        }
    }
    Ok(decoder.content)
}
/// Reads the answer to one request. Passes on interim answers at once.
async fn receive<R, W>(server: &mut Peer<R>, client: &mut W) -> Result<Answer>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    for _ in 0..8 {
        let mut raw = answer_head(server).await?;
        let (status, body) = http::response(&raw)?;
        // After 101 the connection would no longer carry HTTP.
        ensure!(status != 101, Malformed("status"));
        if status < 200 {
            client.write_all(&raw).await?;
            continue;
        }
        let content = transfer(server, body, ANSWER, &mut raw).await?;
        return Ok(Answer {
            status,
            raw,
            content,
            last: body == Body::UntilClose,
        });
    }
    Err(Malformed("status").into())
}
async fn answer_head<R: AsyncRead + Unpin>(server: &mut Peer<R>) -> Result<Vec<u8>> {
    let mut searched = 0;
    for _ in 0..=HEAD {
        if let Some(end) = http::head_end(&server.data, searched) {
            ensure!(end <= HEAD, Malformed("answer"));
            return Ok(server.take(end));
        }
        ensure!(server.data.len() < HEAD, Malformed("answer"));
        searched = server.data.len().saturating_sub(3);
        ensure!(server.fill().await? > 0, "closed without an answer");
    }
    Err(Malformed("answer").into())
}
/// Lets the UDP routes behind this signaling route recognize the player.
fn record(app: &App, route: usize, ip: Ipv4Addr, offer: &[u8], answer: &[u8]) {
    let Some(join) = Join::new(offer, answer) else {
        app.metrics.drop_one("signaling_ufrag");
        tracing::warn!(%ip, "no ICE names in an accepted join");
        return;
    };
    let state = app.state.load();
    app.grants.insert(route, &join, ip, &state.config.limits);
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
    async fn answer_heads_are_bounded() {
        for (padding, expected) in [(HEAD - 24, true), (HEAD - 23, false), (HEAD, false)] {
            let raw = format!("HTTP/1.1 200 OK\r\nX: {}\r\n\r\n", "x".repeat(padding));
            assert_eq!(raw.len(), padding + 24);
            let mut peer = Peer::new(raw.as_bytes(), DOWNLOAD);
            assert_eq!(answer_head(&mut peer).await.is_ok(), expected);
        }
    }
    async fn head(data: &[u8]) -> (Result<Option<usize>, Violation>, usize) {
        let mut peer = Peer::new(data, UPLOAD);
        let result = read_head(&mut peer).await;
        (result, peer.data.len())
    }
    #[tokio::test]
    async fn heads_are_bounded_and_may_carry_a_body() {
        let raw = b"POST /v1/join/1 HTTP/1.1\r\nHost: a\r\n\r\nv=0";
        let got = head(raw).await;
        assert!(matches!(got, (Ok(Some(n)), all) if n + 3 == raw.len() && all == raw.len()));
        let mut long = b"GET /v1/join HTTP/1.1\r\nX: ".to_vec();
        long.resize(HEAD + 1, b'x');
        let got = head(&long).await.0;
        assert!(matches!(got, Err(Violation("signaling_size", 900))));
        let got = head(&long[..100]).await.0;
        assert!(matches!(got, Err(Violation("signaling_closed", 0))));
        // The end of the head counts too, not only a head without one.
        long.extend(b"\r\n\r\n");
        let got = head(&long).await.0;
        assert!(matches!(got, Err(Violation("signaling_size", 900))));
    }
}
