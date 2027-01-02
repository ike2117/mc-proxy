use anyhow::{ensure, Result};
use mc_proxy::{
    admin::{client, Request},
    blocklist::{memory::MemoryBlocklist, Blocklist, Ipv4Range},
    geoip::Lookup,
    App,
};
use ring::hmac;
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

const LOCAL: &str = "127.0.0.1:0";
const HOST: &str = "mc.example.com";
const WAIT: Duration = Duration::from_secs(2);
const QUIET: Duration = Duration::from_millis(60);
struct Mock;
impl Lookup for Mock {
    fn lookup(&self, _: Ipv4Addr) -> (Option<&str>, Option<u32>) {
        (Some("US"), Some(123))
    }
}
fn in_use(e: &anyhow::Error) -> bool {
    let e = e.downcast_ref::<std::io::Error>();
    e.is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse)
}
struct Server {
    app: Arc<App>,
    fw: Arc<MemoryBlocklist>,
    addr: SocketAddr,
    backend: TcpListener,
    path: PathBuf,
    sock: PathBuf,
    job: JoinHandle<Result<()>>,
    _dir: tempfile::TempDir,
}
impl Server {
    async fn run(extra: &str) -> Result<Self> {
        // The config needs a concrete port. Another parallel test can claim it
        // between releasing the reservation and the proxy binding its listener.
        for _ in 0..4 {
            match Self::start(extra).await {
                Err(e) if in_use(&e) => continue,
                result => return result,
            }
        }
        Self::start(extra).await
    }
    async fn start(extra: &str) -> Result<Self> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("test.toml");
        let sock = dir.path().join("admin.sock");
        let backend = TcpListener::bind(LOCAL).await?;
        let target = backend.local_addr()?;
        let addr = TcpListener::bind(LOCAL).await?.local_addr()?;
        fs::write(
            &path,
            format!(
                r#"
 listen_addr="{addr}"
 admin_socket={sock:?}
 {extra}
 [routes."{HOST}"]
 target="{target}"
 proxy_protocol=true
 allowed_protocol_range=[763,770]
 "#
            ),
        )?;
        let fw = Arc::new(MemoryBlocklist::default());
        let app = App::with_lookup(path.clone(), fw.clone(), Some(Arc::new(Mock))).await?;
        let job = tokio::spawn(app.clone().serve());
        for _ in 0..200 {
            if job.is_finished() {
                job.await??;
                anyhow::bail!("daemon exited during startup");
            }
            if sock.exists() {
                break;
            }
            sleep(Duration::from_millis(5)).await;
        }
        ensure!(sock.exists(), "startup failed");
        Ok(Self {
            app,
            fw,
            addr,
            backend,
            path,
            sock,
            job,
            _dir: dir,
        })
    }
    async fn close(self) -> Result<()> {
        self.app.stop.cancel();
        timeout(WAIT, self.job).await???;
        assert!(!self.sock.exists());
        Ok(())
    }
    async fn accept(&self, raw: &[u8], backend: &TcpListener) -> Result<(TcpStream, TcpStream)> {
        let mut c = TcpStream::connect(self.addr).await?;
        c.write_all(raw).await?;
        let (mut b, _) = timeout(WAIT, backend.accept()).await??;
        let mut out = vec![0; 28 + raw.len()];
        timeout(WAIT, b.read_exact(&mut out)).await??;
        check_header(&out, c.local_addr()?, self.addr, 17);
        assert_eq!(&out[28..], raw);
        Ok((c, b))
    }
    async fn login(&self) -> Result<(TcpStream, TcpStream)> {
        self.accept(&login(HOST, "Player"), &self.backend).await
    }
    async fn denied(&self, raw: &[u8], ban: bool) -> Result<()> {
        let mut c = TcpStream::connect(self.addr).await?;
        c.write_all(raw).await?;
        let result = timeout(WAIT, c.read(&mut [0])).await?;
        assert!(matches!(result, Ok(0) | Err(_)));
        assert_eq!(self.fw.active_ban_count().await?, usize::from(ban));
        assert!(timeout(QUIET, self.backend.accept()).await.is_err());
        Ok(())
    }
}
fn check_header(out: &[u8], src: SocketAddr, dst: SocketAddr, kind: u8) {
    assert_eq!(&out[..13], b"\r\n\r\n\0\r\nQUIT\n\x21");
    assert_eq!(&out[13..16], &[kind, 0, 12]);
    assert_eq!(&out[16..20], &[127, 0, 0, 1]);
    assert_eq!(&out[20..24], &[127, 0, 0, 1]);
    assert_eq!(&out[24..26], &src.port().to_be_bytes());
    assert_eq!(&out[26..28], &dst.port().to_be_bytes());
}
fn handshake(host: &str, state: u8) -> Vec<u8> {
    let mut v = vec![0, 0, 0xfd, 5, host.len() as u8];
    v.extend(host.as_bytes());
    v.extend([99, 221, state]);
    v[0] = v.len() as u8 - 1;
    v
}
fn login(host: &str, name: &str) -> Vec<u8> {
    let mut v = handshake(host, 2);
    v.extend([name.len() as u8 + 18, 0, name.len() as u8]);
    v.extend(name.as_bytes());
    v.extend([13; 16]);
    v
}
#[tokio::test]
async fn vanilla_modded_transfer_and_stream() -> Result<()> {
    let s = Server::run("").await?;
    for host in [
        HOST,
        "MC.Example.COM.\0FML2\0",
        "mc.example.com\0FML3\0",
        "mc.example.com\0FORGE",
    ] {
        let mut raw = login(host, "Player_1");
        if host.ends_with("FORGE") {
            raw[handshake(host, 2).len() - 1] = 3
        }
        let (mut c, mut b) = s.accept(&raw, &s.backend).await?;
        b.write_all(b"ok").await?;
        assert_eq!(timeout(WAIT, c.read_u16()).await??, 0x6f6b);
    }
    s.close().await
}
#[tokio::test]
async fn invalid_handshakes_and_logins_never_connect() -> Result<()> {
    let mut version = handshake(HOST, 2);
    version[2] = 0xaa;
    for raw in [
        handshake("127.0.0.1", 2),
        handshake("unknown", 1),
        handshake(HOST, 4),
        version,
        login(HOST, "bad!name"),
        login(HOST, "12345678901234567"),
        vec![0x81, 4],
        vec![0x80; 5],
        vec![0xfe, 1, 0xfa],
        vec![1, 2],
    ] {
        let s = Server::run("").await?;
        s.denied(&raw, true).await?;
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn both_deadlines() -> Result<()> {
    for raw in [vec![], handshake(HOST, 1)] {
        let s =
            Server::run("[limits]\nhandshake_timeout_ms=80\npost_handshake_timeout_ms=80").await?;
        let start = tokio::time::Instant::now();
        s.denied(&raw, true).await?;
        assert!(start.elapsed() >= Duration::from_millis(135));
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn status_flood_and_username_limit() -> Result<()> {
    let s = Server::run("[limits]\nstatus_burst=1\nusername_login_burst=1").await?;
    drop(s.login().await?);
    s.denied(&login(HOST, "pLAYER"), false).await?;
    let mut raw = handshake(HOST, 1);
    raw.extend([1, 0]);
    drop(s.accept(&raw, &s.backend).await?);
    s.denied(&raw, true).await?;
    s.close().await
}
#[tokio::test]
async fn geo_policies() -> Result<()> {
    for (rule, deny) in [
        ("country_mode='allowlist'\ncountries=['CA']", true),
        ("country_mode='blocklist'\ncountries=['CA']", false),
        ("asn_mode='allowlist'\nasns=[123]", false),
        ("asn_mode='blocklist'\nasns=[123]", true),
    ] {
        let s = Server::run(&format!("[geoip]\n{rule}")).await?;
        if deny {
            s.denied(&[], true).await?
        } else {
            drop(s.login().await?)
        }
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn feed_merge_allowlist_precedence_and_failed_refresh() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let file = dir.path().join("feed");
    fs::write(&file,"# comment\n\ninvalid\n127.0.1.0/24\n127.0.0.0/24\n127.0.0.0/26\n127.0.0.1 # overlap\n255.255.255.255\n")?;
    let s=Server::run(&format!("allowlist_cidrs=['127.0.0.1/32']\n[geoip]\nasn_mode='blocklist'\nasns=[123]\n[external_blocklists]\nenabled=true\nmax_entries=5\nsources=[{file:?}]")).await?;
    let ranges = s.fw.external();
    assert_eq!(ranges.len(), 2);
    assert_eq!(
        ranges[0],
        Ipv4Range {
            start: "127.0.0.0".parse()?,
            end: "127.0.1.255".parse()?
        }
    );
    assert!(!s.fw.blocked(Ipv4Addr::LOCALHOST));
    assert!(s.fw.blocked("127.0.1.4".parse()?));
    drop(s.login().await?);
    s.denied(&[0], false).await?;
    fs::write(&file, "1.2.3.4\n".repeat(6))?;
    assert!(s.app.reload().await.is_err());
    assert_eq!(s.fw.external(), ranges);
    s.close().await
}
#[tokio::test]
async fn admin_and_atomic_reload() -> Result<()> {
    let s = Server::run("").await?;
    let ip = Ipv4Addr::LOCALHOST;
    assert_eq!(
        client(
            &s.sock,
            Request::Ban {
                ip,
                ttl_secs: 60,
                reason: "test".into(),
                force: false
            }
        )
        .await?["ok"],
        true
    );
    assert_eq!(
        client(&s.sock, Request::Status).await?["data"]["active_bans"],
        1
    );
    assert_eq!(client(&s.sock, Request::Unban { ip }).await?["ok"], true);
    assert!(!s.fw.blocked(ip));
    let (mut c, mut b) = s.login().await?;
    let new = TcpListener::bind(LOCAL).await?;
    let config = fs::read_to_string(&s.path)?.replace(
        &s.backend.local_addr()?.to_string(),
        &new.local_addr()?.to_string(),
    );
    fs::write(&s.path, config)?;
    assert_eq!(client(&s.sock, Request::Reload).await?["ok"], true);
    drop(s.accept(&login(HOST, "New"), &new).await?);
    fs::write(&s.path, "invalid = [")?;
    assert_eq!(client(&s.sock, Request::Reload).await?["ok"], false);
    drop(s.accept(&login(HOST, "Again"), &new).await?);
    c.write_all(b"live").await?;
    assert_eq!(timeout(WAIT, b.read_u32()).await??, 0x6c697665);
    s.close().await
}

async fn udp(gated: bool, per_packet: bool) -> Result<(Server, UdpSocket, UdpSocket, SocketAddr)> {
    let backend = UdpSocket::bind(LOCAL).await?;
    let client = UdpSocket::bind(LOCAL).await?;
    let addr = UdpSocket::bind(LOCAL).await?.local_addr()?;
    let s = Server::run(&format!(
        r#"
 [limits]
 max_udp_sessions_per_ip=1
 udp_session_timeout_secs=1
 [[udp_routes]]
 name="test"
 listen_addr="0.0.0.0:{}"
 target="{}"
 require_active_tcp={gated}
 proxy_protocol={}
 proxy_protocol_per_packet={per_packet}
 validate_raknet_magic={}
 "#,
        addr.port(),
        backend.local_addr()?,
        !gated,
        !gated
    ))
    .await?;
    client.connect(addr).await?;
    Ok((s, client, backend, addr))
}
async fn active(s: &Server, n: usize) {
    for _ in 0..100 {
        if s.app.active.total() == n {
            return;
        }
        sleep(Duration::from_millis(5)).await
    }
    assert_eq!(s.app.active.total(), n);
}
#[tokio::test]
async fn voice_refcounts_and_revocation() -> Result<()> {
    let (s, c, b, _) = udp(true, false).await?;
    let mut buf = [0; 128];
    c.send(b"no").await?;
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    let one = s.login().await?;
    let two = s.login().await?;
    active(&s, 2).await;
    c.send(b"yes").await?;
    let (n, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    assert_eq!(&buf[..n], b"yes");
    drop(one);
    active(&s, 1).await;
    c.send(b"again").await?;
    assert_eq!(timeout(WAIT, b.recv(&mut buf)).await??, 5);
    drop(two);
    active(&s, 0).await;
    c.send(b"no").await?;
    b.send_to(b"no", peer).await?;
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    assert!(timeout(QUIET, c.recv(&mut buf)).await.is_err());
    assert_eq!(s.fw.active_ban_count().await?, 0);
    s.close().await
}
const OPEN: [u8; 17] = [
    5, 0, 255, 255, 0, 254, 254, 254, 254, 253, 253, 253, 253, 18, 52, 86, 120,
];
#[tokio::test]
async fn raknet_header_reply_and_session_limits() -> Result<()> {
    for every in [true, false] {
        let (s, c, b, addr) = udp(false, every).await?;
        let mut buf = [0; 128];
        c.send(&OPEN[..16]).await?;
        c.send(&[1; 25]).await?;
        assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
        assert_eq!(
            client(&s.sock, Request::Status).await?["data"]["active_udp"],
            0
        );
        c.send(&OPEN).await?;
        let (n, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
        check_header(&buf, c.local_addr()?, addr, 18);
        assert_eq!(&buf[28..n], OPEN);
        b.send_to(b"pong", peer).await?;
        let n = timeout(WAIT, c.recv(&mut buf)).await??;
        assert_eq!(&buf[..n], b"pong");
        c.send(b"next").await?;
        let n = timeout(WAIT, b.recv(&mut buf)).await??;
        if every {
            check_header(&buf, c.local_addr()?, addr, 18)
        }
        assert_eq!(&buf[if every { 28 } else { 0 }..n], b"next");
        UdpSocket::bind(LOCAL).await?.send_to(&OPEN, addr).await?;
        assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
        assert_eq!(s.fw.active_ban_count().await?, 0);
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn udp_expiry_requires_new_magic() -> Result<()> {
    let (s, c, b, _) = udp(false, false).await?;
    let mut buf = [0; 128];
    c.send(&OPEN).await?;
    timeout(WAIT, b.recv(&mut buf)).await??;
    sleep(Duration::from_millis(1100)).await;
    c.send(b"old").await?;
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    let mut ping = vec![1; 9];
    ping.extend(&OPEN[1..]);
    c.send(&ping).await?;
    assert_eq!(timeout(WAIT, b.recv(&mut buf)).await??, 53);
    s.close().await
}
#[tokio::test]
async fn dry_run_reload_and_cli_exit_codes() -> Result<()> {
    let s = Server::run("dry_run=true").await?;
    s.denied(&[0], false).await?;
    let cli = |cmd: &str| {
        let mut c = tokio::process::Command::new(env!("CARGO_BIN_EXE_mc-proxy"));
        c.arg("--config").arg(&s.path).arg(cmd);
        c
    };
    assert!(cli("status").output().await?.status.success());
    let raw = fs::read_to_string(&s.path)?;
    fs::write(&s.path, raw.replace("dry_run=true", "dry_run=false"))?;
    assert!(cli("reload").output().await?.status.success());
    s.denied(&[0], true).await?;
    let mut status = cli("status");
    s.close().await?;
    assert!(!status.output().await?.status.success());
    Ok(())
}

#[tokio::test]
async fn bounded_admin_and_prometheus() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let metrics = TcpListener::bind(LOCAL).await?.local_addr()?;
    let s = Server::run(&format!("metrics_addr='{metrics}'")).await?;
    assert_eq!(fs::metadata(&s.sock)?.permissions().mode() & 0o777, 0o600);
    let mut admin = tokio::net::UnixStream::connect(&s.sock).await?;
    admin.write_all(&[b'x'; 1024]).await?;
    let mut reply = String::new();
    timeout(WAIT, admin.read_to_string(&mut reply)).await??;
    assert!(reply.len() <= 1024 && reply.ends_with('\n'));
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&reply)?["ok"],
        false
    );
    s.denied(&[0], true).await?;
    let mut stream = TcpStream::connect(metrics).await?;
    stream.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
    let mut body = String::new();
    timeout(WAIT, stream.read_to_string(&mut body)).await??;
    assert!(body.contains("mc_proxy_active_bans 1\n"));
    assert!(body.contains("mc_proxy_drops_total{reason=\"malformed\"} 1"));
    s.close().await
}

#[tokio::test]
async fn periodic_refresh_after_reload() -> Result<()> {
    let s = Server::run("").await?;
    let feed = s.path.with_extension("txt");
    fs::write(&feed, "127.0.0.1\n")?;
    let config = fs::read_to_string(&s.path)?;
    fs::write(&s.path,format!("{config}\n[external_blocklists]\nenabled=true\nsources=[{feed:?}]\nrefresh_interval_secs=1"))?;
    s.app.reload().await?;
    s.denied(&login(HOST, "User"), false).await?;
    fs::write(feed, "192.0.2.1\n")?;
    for _ in 0..100 {
        if !s.fw.blocked(Ipv4Addr::LOCALHOST) {
            break;
        }
        sleep(Duration::from_millis(20)).await
    }
    assert!(s.fw.blocked("192.0.2.1".parse()?));
    drop(s.login().await?);
    s.close().await
}

#[tokio::test]
async fn concurrent_and_per_ip_login_limits() -> Result<()> {
    let s = Server::run("[limits]\nlogin_burst=1").await?;
    drop(s.login().await?);
    s.denied(&login(HOST, "Another"), true).await?;
    s.close().await?;
    let s = Server::run("[limits]\nmax_concurrent_handshakes_per_ip=1").await?;
    let mut first = TcpStream::connect(s.addr).await?;
    first.write_all(&handshake(HOST, 1)).await?;
    sleep(Duration::from_millis(25)).await;
    for n in 1..=4 {
        s.denied(&[], n == 4).await?
    }
    drop(first);
    s.close().await
}

#[tokio::test]
async fn listener_changes_and_bad_ranges_keep_old_config() -> Result<()> {
    let s = Server::run("").await?;
    let raw = fs::read_to_string(&s.path)?;
    for invalid in [
        raw.replace("admin.sock", "other.sock"),
        raw.replace("[763,770]", "[770,763]"),
        format!("{raw}\n[limits]\nmax_handshake_bytes=513"),
    ] {
        fs::write(&s.path, invalid)?;
        assert!(s.app.reload().await.is_err());
        drop(s.login().await?);
    }
    s.close().await
}

#[tokio::test]
async fn status_never_grants_voice_access() -> Result<()> {
    let (s, c, b, _) = udp(true, false).await?;
    let mut raw = handshake(HOST, 1);
    raw.extend([1, 0]);
    let _status = s.accept(&raw, &s.backend).await?;
    c.send(b"no").await?;
    assert!(timeout(QUIET, b.recv(&mut [0; 32])).await.is_err());
    let login = s.login().await?;
    c.send(b"yes").await?;
    assert_eq!(timeout(WAIT, b.recv(&mut [0; 32])).await??, 3);
    drop(login);
    active(&s, 1).await;
    c.send(b"no").await?;
    assert!(timeout(QUIET, b.recv(&mut [0; 32])).await.is_err());
    s.close().await
}
#[tokio::test]
async fn legacy_opt_out_and_oversized_login() -> Result<()> {
    let s = Server::run("drop_legacy_ping=false\n[limits]\nhandshake_timeout_ms=100").await?;
    s.denied(&[0xfe], false).await?;
    s.denied(&[0xfe, 1], false).await?;
    s.denied(&[0xfe, 1, 0xfa], false).await?;
    let mut large = handshake(HOST, 2);
    large.extend([0x81, 2]);
    s.denied(&large, true).await?;
    s.close().await
}
/// The ping that the vanilla client sends after a status request without an answer.
const FALLBACK: &[u8] =
    b"\xfe\x01\xfa\0\x0b\0M\0C\0|\0P\0i\0n\0g\0H\0o\0s\0t\0\x07\x7f\0\0\0\0\x63\xdd";
fn status() -> Vec<u8> {
    let mut raw = handshake(HOST, 1);
    raw.extend([1, 0]);
    raw
}
/// A complete status response.
const ANSWER: &[u8] = b"\x0a\0\x08{\"a\":11}";
#[tokio::test]
async fn an_outage_does_not_ban_players_for_the_fallback_ping() -> Result<()> {
    for accepts in [false, true] {
        let mut s = Server::run("").await?;
        if accepts {
            // The backend takes the connection and closes it without an answer.
            let (mut c, b) = s.accept(&status(), &s.backend).await?;
            drop(b);
            assert!(matches!(
                timeout(WAIT, c.read(&mut [0])).await?,
                Ok(0) | Err(_)
            ));
            s.denied(FALLBACK, false).await?;
        } else {
            let target = s.backend.local_addr()?;
            drop(std::mem::replace(
                &mut s.backend,
                TcpListener::bind(LOCAL).await?,
            ));
            assert!(TcpStream::connect(target).await.is_err());
            // Two players behind one address.
            s.denied(&status(), false).await?;
            s.denied(&status(), false).await?;
            s.denied(FALLBACK, false).await?;
            s.denied(FALLBACK, false).await?;
        }
        // Each request excuses one ping, and nothing else.
        s.denied(FALLBACK, true).await?;
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn a_fallback_ping_is_expected_only_without_an_answer() -> Result<()> {
    // While a backend hangs, the client gives up by itself.
    let s = Server::run("").await?;
    let hanging = s.accept(&status(), &s.backend).await?;
    s.denied(FALLBACK, false).await?;
    drop(hanging);
    s.close().await?;
    // After an answer, and after a failed login, the old ping is an offense.
    let s = Server::run("").await?;
    let (mut c, mut b) = s.accept(&status(), &s.backend).await?;
    for part in [&ANSWER[..1], &ANSWER[1..]] {
        b.write_all(part).await?;
        let mut out = vec![0; part.len()];
        timeout(WAIT, c.read_exact(&mut out)).await??;
        assert_eq!(out, part);
    }
    drop(c);
    // The proxy closes its side once it is done with both.
    assert_eq!(timeout(WAIT, b.read(&mut [0])).await??, 0);
    drop(b);
    active_tcp(&s, 0).await?;
    drop(s.login().await?);
    s.denied(FALLBACK, true).await?;
    s.close().await
}
#[tokio::test]
async fn a_bad_answer_does_not_ban_players_for_the_fallback_ping() -> Result<()> {
    // Cut off, or with a frame length that the client rejects.
    for answer in [
        &ANSWER[..1],
        &ANSWER[..2],
        &ANSWER[..3],
        &ANSWER[..ANSWER.len() - 1],
        b"\x84\x80\x80\0\0\x02{}",
    ] {
        let s = Server::run("").await?;
        let (mut c, mut b) = s.accept(&status(), &s.backend).await?;
        b.write_all(answer).await?;
        drop(b);
        let mut out = vec![];
        timeout(WAIT, c.read_to_end(&mut out)).await??;
        assert_eq!(out, answer);
        drop(c);
        active_tcp(&s, 0).await?;
        s.denied(FALLBACK, false).await?;
        s.denied(FALLBACK, true).await?;
        s.close().await?;
    }
    Ok(())
}
async fn active_tcp(s: &Server, n: usize) -> Result<()> {
    for _ in 0..200 {
        if s.app.active.total() == n {
            return Ok(());
        }
        sleep(Duration::from_millis(5)).await;
    }
    anyhow::bail!("{} connections are open", s.app.active.total())
}
#[tokio::test]
async fn full_capacity_does_not_ban_players_for_the_fallback_ping() -> Result<()> {
    let s = Server::run("[limits]\nglobal_conn_per_sec=1").await?;
    let _pair = s.login().await?;
    s.denied(&status(), false).await?;
    sleep(Duration::from_millis(1100)).await;
    s.denied(FALLBACK, false).await?;
    sleep(Duration::from_millis(1100)).await;
    s.denied(FALLBACK, true).await?;
    s.close().await
}
#[tokio::test]
async fn table_exhaustion_is_not_an_ip_violation() -> Result<()> {
    let s = Server::run("[limits]\nmax_ratelimit_entries=1\nhandshake_timeout_ms=5000").await?;
    let socket = tokio::net::TcpSocket::new_v4()?;
    socket.bind("127.0.0.2:0".parse()?)?;
    let mut held = socket.connect(s.addr).await?;
    held.write_all(&handshake(HOST, 1)).await?;
    sleep(QUIET).await;
    for _ in 0..5 {
        s.denied(&[], false).await?;
    }
    held.write_all(&[1, 0]).await?;
    timeout(WAIT, s.backend.accept()).await??;
    s.close().await
}
#[tokio::test]
async fn fallback_without_ppv2_and_failed_connect() -> Result<()> {
    let other = TcpListener::bind(LOCAL).await?;
    let s = Server::run(&format!(
        "strict_hostname=false\n[default_backend]\ntarget='{}'\nproxy_protocol=false",
        other.local_addr()?
    ))
    .await?;
    let raw = login("other.example.com", "Player");
    let mut tcp = TcpStream::connect(s.addr).await?;
    tcp.write_all(&raw).await?;
    let (mut b, _) = timeout(WAIT, other.accept()).await??;
    let mut out = vec![0; raw.len()];
    timeout(WAIT, b.read_exact(&mut out)).await??;
    assert_eq!(out, raw);
    drop(other);
    s.denied(&raw, false).await?;
    s.close().await
}
#[tokio::test]
async fn global_limit_and_manual_force() -> Result<()> {
    let s = Server::run("[limits]\nglobal_conn_per_sec=1").await?;
    let _pair = s.login().await?;
    s.denied(&[], false).await?;
    s.close().await?;
    let s = Server::run("allowlist_cidrs=['127.0.0.1/32']").await?;
    let ip = Ipv4Addr::LOCALHOST;
    for force in [false, true] {
        let reply = client(
            &s.sock,
            Request::Ban {
                ip,
                ttl_secs: 60,
                reason: "manual".into(),
                force,
            },
        )
        .await?;
        assert_eq!(reply["ok"], force);
        assert_eq!(s.fw.active_ban_count().await?, usize::from(force));
        assert!(!s.fw.blocked(ip));
    }
    s.close().await
}
#[tokio::test]
async fn dry_run_wins_over_an_inflight_handshake() -> Result<()> {
    let s = Server::run("").await?;
    let raw = fs::read_to_string(&s.path)?;
    let mut c = TcpStream::connect(s.addr).await?;
    c.write_all(&handshake(HOST, 2)).await?;
    sleep(QUIET).await;
    fs::write(&s.path, format!("dry_run=true\n{raw}"))?;
    s.app.reload().await?;
    c.write_all(&[0]).await?;
    assert_eq!(timeout(WAIT, c.read(&mut [0])).await??, 0);
    assert_eq!(
        client(&s.sock, Request::Status).await?["data"]["active_bans"],
        0
    );
    assert_eq!(s.fw.active_ban_count().await?, 0);
    s.close().await
}
#[tokio::test]
async fn udp_policy_and_backend_reload() -> Result<()> {
    let (s, c, b, _) = udp(false, false).await?;
    let raw = fs::read_to_string(&s.path)?;
    let mut buf = [0; 128];
    fs::write(
        &s.path,
        format!("{raw}\n[geoip]\nasn_mode='blocklist'\nasns=[123]"),
    )?;
    s.app.reload().await?;
    c.send(&OPEN).await?;
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    assert_eq!(s.fw.active_ban_count().await?, 0);
    fs::write(&s.path, &raw)?;
    s.app.reload().await?;
    c.send(&OPEN).await?;
    timeout(WAIT, b.recv(&mut buf)).await??;
    let new = UdpSocket::bind(LOCAL).await?;
    fs::write(
        &s.path,
        raw.replace(&b.local_addr()?.to_string(), &new.local_addr()?.to_string()),
    )?;
    s.app.reload().await?;
    for _ in 0..50 {
        if client(&s.sock, Request::Status).await?["data"]["active_udp"] == 0 {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    c.send(&OPEN).await?;
    assert_eq!(timeout(WAIT, new.recv(&mut buf)).await??, 45);
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    s.close().await
}
#[tokio::test]
async fn concurrent_metrics_and_split_headers() -> Result<()> {
    let addr = TcpListener::bind(LOCAL).await?.local_addr()?;
    let s = Server::run(&format!("metrics_addr='{addr}'")).await?;
    let mut first = TcpStream::connect(addr).await?;
    first.write_all(b"GET /metrics HTTP/1.1\r\n").await?;
    let mut second = TcpStream::connect(addr).await?;
    second.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
    let mut data = String::new();
    timeout(WAIT, second.read_to_string(&mut data)).await??;
    assert!(data.contains("200 OK"));
    first.write_all(b"Host: localhost\r\n\r\n").await?;
    data.clear();
    timeout(WAIT, first.read_to_string(&mut data)).await??;
    assert!(data.contains("mc_proxy_active_bans"));
    s.close().await
}
#[test]
fn real_mmdb_decoding_and_validation() -> Result<()> {
    use mc_proxy::geoip::{Databases, Mode, Policy};
    let mut policy = Policy {
        country_mode: Mode::Allowlist,
        asn_mode: Mode::Blocklist,
        ..Default::default()
    };
    assert!(Databases::open(&policy).is_err());
    policy.country_db_path = "tests/fixtures/GeoLite2-Country.mmdb".into();
    assert!(Databases::open(&policy).is_err());
    policy.asn_db_path = "tests/fixtures/GeoLite2-ASN.mmdb".into();
    let db = Databases::open(&policy)?;
    assert_eq!(db.lookup("192.0.2.1".parse()?), (Some("US"), Some(64512)));
    assert_eq!(db.lookup(Ipv4Addr::LOCALHOST), (None, None));
    policy.asn_db_path = policy.country_db_path.clone();
    assert!(Databases::open(&policy).is_err());
    // The file behind a path is only needed while its policy is on.
    policy.asn_db_path = "tests/fixtures/missing.mmdb".into();
    assert!(Databases::open(&policy).is_err());
    policy.asn_mode = Mode::Disabled;
    let db = Databases::open(&policy)?;
    assert_eq!(db.lookup("192.0.2.1".parse()?), (Some("US"), None));
    Ok(())
}
#[tokio::test]
async fn feed_byte_cap_and_insecure_url() -> Result<()> {
    let file = tempfile::NamedTempFile::new()?;
    file.as_file().set_len(10 * 1024 * 1024 + 1)?;
    let mut f = mc_proxy::feeds::Feeds {
        enabled: true,
        sources: vec![file.path().display().to_string()],
        ..Default::default()
    };
    let cache = mc_proxy::feed_cache::Cache::new()?;
    let dir = tempfile::tempdir()?;
    let purpose = mc_proxy::feeds::Purpose::Startup;
    let file = dir.path().join("feeds");
    assert!(f.load(&cache, &file, purpose).await.is_err());
    f.sources = vec!["http://example.invalid/list".into()];
    assert!(f.validate().is_err());
    Ok(())
}

// A plain UDP socket has no IP_PKTINFO. Exercise the actual missing-control-data
// error and then enable the option on the same open file description.
#[tokio::test]
async fn listener_recovers_after_missing_packet_info() -> Result<()> {
    use nix::sys::socket::{setsockopt, sockopt};
    let (s, _, backend, _) = udp(false, false).await?;
    let plain = std::net::UdpSocket::bind(LOCAL)?;
    plain.set_nonblocking(true)?;
    let listener = UdpSocket::from_std(plain.try_clone()?)?;
    let task = tokio::spawn(mc_proxy::udp_proxy::listen(s.app.clone(), listener, 0));
    let sender = UdpSocket::bind(LOCAL).await?;
    sender.send_to(&OPEN, plain.local_addr()?).await?;
    let mut buf = [0; 128];
    assert!(timeout(QUIET, backend.recv(&mut buf)).await.is_err());
    assert!(!task.is_finished());
    setsockopt(&plain, sockopt::Ipv4PacketInfo, &true)?;
    sender.send_to(&OPEN, plain.local_addr()?).await?;
    assert_eq!(timeout(WAIT, backend.recv(&mut buf)).await??, 45);
    s.close().await?;
    timeout(WAIT, task).await???;
    Ok(())
}

#[tokio::test]
async fn modern_fe_lengths_replay_in_both_modes() -> Result<()> {
    for ban in [true, false] {
        let s = Server::run(&format!("drop_legacy_ping={ban}")).await?;
        for n in [254usize, 382, 510] {
            let size = n - 8;
            let mut raw = vec![
                0xfe,
                (n >> 7) as u8,
                0,
                253,
                5,
                (size as u8) | 128,
                (size >> 7) as u8,
            ];
            raw.extend(HOST.as_bytes());
            raw.push(0);
            raw.resize(2 + n - 3, b'X');
            raw.extend([99, 221, 1, 1, 0]);
            drop(s.accept(&raw, &s.backend).await?);
        }
        assert_eq!(s.fw.active_ban_count().await?, 0);
        s.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn wildcard_udp_secondary_address() -> Result<()> {
    let (s, c, b, addr) = udp(false, false).await?;
    let broadcast = UdpSocket::bind("127.0.0.1:0").await?;
    broadcast.set_broadcast(true)?;
    broadcast
        .send_to(&OPEN, ("127.255.255.255", addr.port()))
        .await?;
    assert!(
        timeout(Duration::from_millis(100), b.recv_from(&mut [0; 128]))
            .await
            .is_err()
    );
    socket2::SockRef::from(&broadcast).set_multicast_if_v4(&std::net::Ipv4Addr::LOCALHOST)?;
    broadcast.send_to(&OPEN, ("224.0.0.1", addr.port())).await?;
    assert!(
        timeout(Duration::from_millis(100), b.recv_from(&mut [0; 128]))
            .await
            .is_err()
    );
    let other = SocketAddr::from(([127, 0, 0, 2], addr.port()));
    let raw = fs::read_to_string(&s.path)?;
    fs::write(&s.path, raw.replace("per_ip=1", "per_ip=2"))?;
    s.app.reload().await?;
    let mut buf = [0; 128];
    c.send(&OPEN).await?;
    let (_, first) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    c.connect(other).await?;
    c.send(&OPEN).await?;
    let (_, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    assert_eq!(&buf[20..24], &[127, 0, 0, 2]);
    // The RakNet side of Geyser tells clients apart by the socket of the proxy.
    assert_ne!(first, peer);
    b.send_to(b"pong", peer).await?;
    let (n, from) = timeout(WAIT, c.recv_from(&mut buf)).await??;
    assert_eq!((n, from), (4, other));
    s.close().await
}

#[tokio::test]
async fn startup_errors_name_the_file() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proxy.toml");
    let fixture = "tests/fixtures/GeoLite2-Country.mmdb";
    let base = "listen_addr='127.0.0.1:25565'\n[routes.test]\ntarget='127.0.0.1:25566'\n";
    let asn = |file: &str| format!("{base}[geoip]\nasn_mode='blocklist'\nasn_db_path='{file}'");
    let bad = dir.path().join("bad.mmdb").display().to_string();
    fs::write(&bad, "not a database")?;
    let missing = "proxy.toml: No such file";
    for (raw, want) in [
        (None, missing),
        (Some("listen_addr=1".into()), "proxy.toml: "),
        (
            Some(format!("{base}[limits]\nsyn_burst=0")),
            "proxy.toml: invalid limit",
        ),
        (Some(asn("/none/asn.mmdb")), "ASN database /none/asn.mmdb: "),
        (Some(asn(&bad)), "bad.mmdb: "),
        (Some(asn(fixture)), "GeoLite2-Country.mmdb: unexpected type"),
        (
            Some(format!(
                "{base}[external_blocklists]\nenabled=true\nsources=['/none/list']"
            )),
            "blocklist /none/list: No such file",
        ),
    ] {
        if let Some(raw) = raw {
            fs::write(&path, raw)?;
        }
        let result = App::start(path.clone(), Arc::new(MemoryBlocklist::default())).await;
        let e = result.err().map(|e| format!("{e:#}")).unwrap_or_default();
        assert!(e.contains(want), "{e:?} lacks {want:?}");
        // The command finds the same error.
        let checked = mc_proxy::check(path.clone()).await.err();
        assert_eq!(checked.map(|e| format!("{e:#}")), Some(e));
    }
    Ok(())
}

#[tokio::test]
async fn check_reads_everything_and_leaves_no_trace() -> Result<()> {
    use tokio::process::Command;
    let dir = tempfile::tempdir()?;
    let (path, list) = (dir.path().join("proxy.toml"), dir.path().join("list"));
    // A running proxy has these ports. Checking a config for it must work all the same.
    let java = TcpListener::bind(LOCAL).await?;
    let source = TcpListener::bind(LOCAL).await?;
    let config = format!(
        r#"listen_addr="{}"
admin_socket={:?}
[routes.test]
target="127.0.0.1:25566"
[geoip]
country_db_path="tests/fixtures/GeoLite2-Country.mmdb"
country_mode="allowlist"
countries=["US"]
[external_blocklists]
enabled=true
sources=["https://{}/list", {list:?}]
"#,
        java.local_addr()?,
        dir.path().join("run/admin.sock"),
        source.local_addr()?
    );
    fs::write(&path, &config)?;
    fs::write(&list, "192.0.2.0/24\nnonsense\n")?;
    let check = || {
        let mut c = Command::new(env!("CARGO_BIN_EXE_mc-proxy"));
        c.arg("--config").arg(&path).arg("check");
        c
    };
    let out = check().output().await?;
    let (stdout, stderr) = (
        String::from_utf8(out.stdout)?,
        String::from_utf8(out.stderr)?,
    );
    assert!(out.status.success(), "{stderr}");
    assert!(stdout.ends_with("is valid\n") && stderr.contains("skipped invalid feed lines"));
    assert!(timeout(QUIET, source.accept()).await.is_err());
    assert!(timeout(QUIET, java.accept()).await.is_err());
    assert_eq!(fs::read_dir(dir.path())?.count(), 2);
    for (raw, lines, want) in [
        (config.replace("allowlist", "allow"), "", "line 7: "),
        (config.clone(), "nonsense", "no valid entry in 1 lines"),
    ] {
        fs::write(&path, raw)?;
        fs::write(&list, lines)?;
        let out = check().output().await?;
        let stderr = String::from_utf8(out.stderr)?;
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.is_empty() && stderr.contains(want), "{stderr}");
    }
    let version = Command::new(env!("CARGO_BIN_EXE_mc-proxy"))
        .arg("--version")
        .output()
        .await?;
    let want = format!("mc-proxy {}\n", env!("CARGO_PKG_VERSION"));
    assert_eq!(String::from_utf8(version.stdout)?, want);
    Ok(())
}

#[tokio::test]
async fn database_wiring_and_reload() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proxy.toml");
    let config = r#"listen_addr="127.0.0.1:25565"
[routes.test]
target="127.0.0.1:25566"
[geoip]
country_db_path="tests/fixtures/GeoLite2-Country.mmdb"
asn_db_path="tests/fixtures/GeoLite2-ASN.mmdb"
country_mode="allowlist"
countries=["US"]
asn_mode="blocklist"
asns=[64511]
"#;
    fs::write(&path, config)?;
    let app = App::start(path.clone(), Arc::new(MemoryBlocklist::default())).await?;
    let ip = "192.0.2.1".parse()?;
    assert!(!app.state.load().geo_blocked(ip));
    fs::write(&path, config.replace("64511", "64512"))?;
    app.reload().await?;
    assert!(app.state.load().geo_blocked(ip));
    fs::write(&path, config.replace("GeoLite2-ASN", "missing"))?;
    assert!(app.reload().await.is_err());
    assert!(app.state.load().geo_blocked(ip));
    Ok(())
}

#[tokio::test]
async fn legacy_opt_out_still_bans_invalid_modern_frames() -> Result<()> {
    for probe in [
        &[0xfe, 4, 0][..],
        &[0xfe, 0x99, 0x88, 0x80, 0xff],
        &[0xfe, 0, 1],
    ] {
        let s = Server::run("drop_legacy_ping=false\n[limits]\nhandshake_timeout_ms=100").await?;
        s.denied(probe, true).await?;
        s.close().await?;
    }
    Ok(())
}

#[tokio::test]
async fn fe_prefix_preserves_violation_reason_and_ttl() -> Result<()> {
    use mc_proxy::mc_protocol::Frame;
    for ban in [true, false] {
        let legacy_ttl = if ban { 1800 } else { 0 };
        for (bytes, reason, ttl) in [
            (&[0xfe][..], "legacy", legacy_ttl),
            (&[0xfe, 1], "legacy", legacy_ttl),
            (&[0xfe, 1, 0xfa], "legacy", legacy_ttl),
            (&[0xfe, 4], "oversize", 900),
            (&[0xfe, 2], "malformed", 1800),
            (&[0xfe, 1, 3], "malformed", 1800),
        ] {
            let (first, mut rest) = (bytes[0], &bytes[1..]);
            let deadline = tokio::time::Instant::now() + WAIT;
            let frame = Frame::<517>::handshake(first, &mut rest, 512, ban, deadline).await;
            let Err(violation) = frame else {
                anyhow::bail!("accepted invalid frame {bytes:?}");
            };
            assert_eq!((violation.0, violation.1), (reason, ttl));
        }
    }
    Ok(())
}

const JOIN: &[u8] = b"GET /v1/join?id=1 HTTP/1.1\r\nHost: 192.0.2.1:19132\r\n\r\n";
const OFFER: &[u8] = b"POST /v1/join/1 HTTP/1.1\r\nContent-Length: 3\r\n\r\nv=0";
const HELLO: &[u8] = &[0x16, 3, 1, 0, 5, 1, 0, 0, 1, 3];
/// Returns the proxy, its signaling address and the mock Geyser.
async fn signaling(extra: &str) -> Result<(Server, SocketAddr, TcpListener)> {
    let geyser = TcpListener::bind(LOCAL).await?;
    let addr = TcpListener::bind(LOCAL).await?.local_addr()?;
    let s = Server::run(&format!(
        "{extra}\n[[signaling_routes]]\nname='bedrock'\nlisten_addr='{addr}'\ntarget='{}'\nproxy_protocol=true",
        geyser.local_addr()?
    ))
    .await?;
    Ok((s, addr, geyser))
}
/// Sends the bytes and expects a close that never reached the backend.
async fn refused(s: &Server, addr: SocketAddr, geyser: &TcpListener, raw: &[u8]) -> Result<bool> {
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(raw).await?;
    let result = timeout(WAIT, c.read(&mut [0])).await?;
    assert!(matches!(result, Ok(0) | Err(_)));
    assert!(timeout(QUIET, geyser.accept()).await.is_err());
    Ok(s.fw.active_ban_count().await? > 0)
}
#[tokio::test]
async fn signaling_replays_with_ppv2_and_keeps_the_connection() -> Result<()> {
    let (s, addr, geyser) = signaling("").await?;
    let mut c = TcpStream::connect(addr).await?;
    // A head split across segments arrives whole.
    c.write_all(&JOIN[..7]).await?;
    sleep(QUIET).await;
    c.write_all(&JOIN[7..]).await?;
    let (mut b, _) = timeout(WAIT, geyser.accept()).await??;
    let mut out = vec![0; 28 + JOIN.len()];
    timeout(WAIT, b.read_exact(&mut out)).await??;
    check_header(&out, c.local_addr()?, addr, 17);
    assert_eq!(&out[28..], JOIN);
    let motd = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nmotd";
    b.write_all(motd).await?;
    let mut reply = vec![0; motd.len()];
    timeout(WAIT, c.read_exact(&mut reply)).await??;
    assert_eq!(reply, motd);
    // The offer follows on the same connection without a second header.
    c.write_all(OFFER).await?;
    let mut out = vec![0; OFFER.len()];
    timeout(WAIT, b.read_exact(&mut out)).await??;
    assert_eq!(out, OFFER);
    let status = client(&s.sock, Request::Status).await?;
    assert_eq!(status["data"]["active_signaling"], 1);
    // The next request waits for the answer. Garbage then ends the connection, without a
    // ban because the client may be a player.
    c.write_all(b"GET /admin HTTP/1.1\r\n\r\n").await?;
    assert!(timeout(QUIET, b.read(&mut [0])).await.is_err());
    b.write_all(b"HTTP/1.1 403 No\r\nContent-Length: 0\r\n\r\n")
        .await?;
    let mut rest = Vec::new();
    timeout(WAIT, c.read_to_end(&mut rest)).await??;
    assert!(rest.starts_with(b"HTTP/1.1 403"));
    assert_eq!(timeout(WAIT, b.read(&mut [0])).await??, 0);
    assert_eq!(s.fw.active_ban_count().await?, 0);
    s.close().await
}
#[tokio::test]
async fn tls_probe_ends_cleanly_and_is_never_banned() -> Result<()> {
    let (s, addr, geyser) =
        signaling("[limits]\nsignaling_burst=100\nsignaling_timeout_ms=80").await?;
    for size in [HELLO.len(), 1800, 9000] {
        let mut hello = HELLO.to_vec();
        hello.resize(size, 7);
        let mut c = TcpStream::connect(addr).await?;
        c.write_all(&hello).await?;
        // EOF, not a reset. Clients fall back to HTTP on the same port only after this.
        assert_eq!(timeout(WAIT, c.read(&mut [0])).await??, 0);
        drop(c);
    }
    assert!(!refused(&s, addr, &geyser, &HELLO[..1]).await?);
    assert!(!refused(&s, addr, &geyser, b"").await?);
    drop(TcpStream::connect(addr).await?);
    for _ in 0..30 {
        assert!(!refused(&s, addr, &geyser, HELLO).await?);
    }
    // The plaintext retry from the same address goes through.
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(JOIN).await?;
    timeout(WAIT, geyser.accept()).await??;
    s.close().await
}
#[tokio::test]
async fn signaling_bans_scanners_and_stalled_heads() -> Result<()> {
    let huge = [&JOIN[..JOIN.len() - 2], &[b'x'; 9000]].concat();
    for raw in [
        &b"GET / HTTP/1.1\r\n\r\n"[..],
        b"POST /v1/join HTTP/1.1\r\n\r\n",
        b"CONNECT a:443 HTTP/1.1\r\n\r\n",
        &OPEN,
        &handshake(HOST, 1),
        b"GET /v1/join HTTP/1.1\r\nHost: slow",
        &huge,
    ] {
        let (s, addr, geyser) = signaling("[limits]\nsignaling_timeout_ms=80").await?;
        assert!(refused(&s, addr, &geyser, raw).await?);
        s.close().await?;
    }
    let (s, addr, geyser) = signaling("allowlist_cidrs=['127.0.0.1/32']").await?;
    assert!(!refused(&s, addr, &geyser, b"GET / HTTP/1.1\r\n\r\n").await?);
    s.close().await
}
#[tokio::test]
async fn signaling_limits_drop_without_banning() -> Result<()> {
    let (s, addr, geyser) = signaling("[limits]\nsignaling_burst=2").await?;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = TcpStream::connect(addr).await?;
        c.write_all(JOIN).await?;
        held.push((c, timeout(WAIT, geyser.accept()).await??));
    }
    for _ in 0..5 {
        assert!(!refused(&s, addr, &geyser, JOIN).await?);
    }
    // Java has its own budget.
    drop(s.login().await?);
    s.close().await?;
    let (s, addr, geyser) = signaling("[limits]\nmax_signaling_per_ip=1").await?;
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(JOIN).await?;
    let backend = timeout(WAIT, geyser.accept()).await??;
    assert!(!refused(&s, addr, &geyser, JOIN).await?);
    drop((c, backend));
    sleep(QUIET).await;
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(JOIN).await?;
    timeout(WAIT, geyser.accept()).await??;
    s.close().await
}
#[tokio::test]
async fn signaling_geo_policy_and_target_reload() -> Result<()> {
    let (s, addr, geyser) = signaling("[geoip]\nasn_mode='blocklist'\nasns=[123]").await?;
    assert!(refused(&s, addr, &geyser, b"").await?);
    s.close().await?;
    let (s, addr, geyser) = signaling("").await?;
    let raw = fs::read_to_string(&s.path)?;
    let new = TcpListener::bind(LOCAL).await?;
    let next = raw.replace(
        &geyser.local_addr()?.to_string(),
        &new.local_addr()?.to_string(),
    );
    fs::write(&s.path, &next)?;
    s.app.reload().await?;
    let mut c = TcpStream::connect(addr).await?;
    c.write_all(JOIN).await?;
    timeout(WAIT, new.accept()).await??;
    // Moving a listener needs a restart. Sharing one is invalid.
    for other in ["127.0.0.9:19132".to_string(), s.addr.to_string()] {
        fs::write(&s.path, next.replace(&addr.to_string(), &other))?;
        assert!(s.app.reload().await.is_err());
    }
    s.close().await
}
#[tokio::test]
async fn stun_route_forwards_only_ice_sessions() -> Result<()> {
    let backend = UdpSocket::bind(LOCAL).await?;
    let c = UdpSocket::bind(LOCAL).await?;
    let addr = UdpSocket::bind(LOCAL).await?.local_addr()?;
    let route = format!(
        "[[udp_routes]]\nname='nethernet'\nlisten_addr='{addr}'\ntarget='{}'\nproxy_protocol=true\nproxy_protocol_per_packet=true\nrequire_active_tcp=false\nvalidate_stun=true",
        backend.local_addr()?
    );
    let s = Server::run(&route).await?;
    c.connect(addr).await?;
    let mut buf = [0; 128];
    let mut check = vec![0, 1, 0, 32, 0x21, 0x12, 0xa4, 0x42];
    check.extend([7; 12]);
    check.extend(b"\0\x06\0\x03a:b\0\0\x08\0\x14");
    check.extend([9; 20]);
    for bad in [&OPEN[..], &[22, 254, 253], &check[..51]] {
        c.send(bad).await?;
    }
    assert!(timeout(QUIET, backend.recv(&mut buf)).await.is_err());
    assert_eq!(
        client(&s.sock, Request::Status).await?["data"]["active_udp"],
        0
    );
    // DTLS flows once a check opened the session. Every datagram carries the header.
    for data in [&check[..], &[22, 254, 253]] {
        c.send(data).await?;
        let (n, peer) = timeout(WAIT, backend.recv_from(&mut buf)).await??;
        check_header(&buf, c.local_addr()?, addr, 18);
        assert_eq!(&buf[28..n], data);
        backend.send_to(b"raw", peer).await?;
        assert_eq!(timeout(WAIT, c.recv(&mut buf)).await??, 3);
    }
    assert_eq!(s.fw.active_ban_count().await?, 0);
    let both = fs::read_to_string(&s.path)?.replace(
        "validate_stun=true",
        "validate_stun=true\nvalidate_raknet_magic=true",
    );
    fs::write(&s.path, both)?;
    assert!(s.app.reload().await.is_err());
    s.close().await
}

/// A Binding Request as ICE sends it, with the given username.
fn check(name: &str) -> Vec<u8> {
    let mut v = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    v.extend([7; 12]);
    v.extend([0, 6, 0, name.len() as u8]);
    v.extend(name.as_bytes());
    v.resize(v.len().next_multiple_of(4), 0);
    v.extend([0, 8, 0, 20]);
    v.extend([9; 20]);
    v[3] = (v.len() - 20) as u8;
    v
}
const PASSWORD: &str = "0123456789abcdefghijkl";
/// The answer of a player to a check of the backend.
fn signed(check: &[u8]) -> Vec<u8> {
    signed_with(check, PASSWORD)
}
fn signed_with(check: &[u8], password: &str) -> Vec<u8> {
    let mut data = [&[1, 1, 0, 24], &check[4..20]].concat();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let mac = hmac::sign(&key, &data);
    data.extend([0, 8, 0, 20]);
    data.extend(mac.as_ref());
    data
}
/// The answer of a backend that could verify the check.
fn success(check: &[u8]) -> Vec<u8> {
    [&[1, 1, 0, 0], &check[4..20]].concat()
}
fn post(body: &str) -> Vec<u8> {
    let size = body.len();
    format!("POST /v1/join/1 HTTP/1.1\r\nHost: a\r\nContent-Length: {size}\r\n\r\n{body}").into()
}
fn answer(status: &str, body: &str) -> Vec<u8> {
    let size = body.len();
    format!("HTTP/1.1 {status}\r\ncontent-length: {size}\r\n\r\n{body}").into()
}
fn sdp(ufrag: &str) -> String {
    sdp_with(ufrag, PASSWORD)
}
fn sdp_with(ufrag: &str, password: &str) -> String {
    format!("v=0\r\nm=application 9\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{password}\r\n")
}
/// What the mock Geyser signs its answers to a join with. Each join has its own.
fn backend_password(server: &str) -> String {
    format!("{server}{PASSWORD}")
}
/// A proxy whose Bedrock UDP route requires signaling, with a mock Geyser on both planes.
struct Gate {
    s: Server,
    signaling: SocketAddr,
    media: SocketAddr,
    tcp: TcpListener,
    udp: UdpSocket,
}
impl Gate {
    async fn run(limits: &str) -> Result<Self> {
        Self::listen("127.0.0.1", limits).await
    }
    /// Receives media on the given local address, or on all of them.
    async fn listen(ip: &str, limits: &str) -> Result<Self> {
        // Server::run() cannot replace the ports that are chosen here.
        for _ in 0..4 {
            match Self::start(ip, limits).await {
                Err(e) if in_use(&e) => continue,
                result => return result,
            }
        }
        Self::start(ip, limits).await
    }
    async fn start(ip: &str, limits: &str) -> Result<Self> {
        let udp = UdpSocket::bind(LOCAL).await?;
        let media = UdpSocket::bind((ip, 0)).await?.local_addr()?;
        let (s, signaling, tcp) = signaling(&format!(
            "[limits]\n{limits}\n[[udp_routes]]\nname='media'\nlisten_addr='{media}'\ntarget='{}'\nproxy_protocol=true\nproxy_protocol_per_packet=true\nrequire_active_tcp=false\nvalidate_stun=true\nrequire_signaling='bedrock'",
            udp.local_addr()?
        ))
        .await?;
        Ok(Self {
            s,
            signaling,
            media,
            tcp,
            udp,
        })
    }
    async fn connect(&self, ip: &str) -> Result<TcpStream> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        socket.bind(format!("{ip}:0").parse()?)?;
        Ok(socket.connect(self.signaling).await?)
    }
    /// Takes the connection that the proxy opened, and the PPv2 header.
    async fn accept(&self) -> Result<TcpStream> {
        let (mut b, _) = timeout(WAIT, self.tcp.accept()).await??;
        timeout(WAIT, b.read_exact(&mut [0; 28])).await??;
        Ok(b)
    }
    /// Joins from the address and leaves a grant for "serv:client".
    async fn join(&self, ip: &str, server: &str, client: &str) -> Result<()> {
        let mut c = self.connect(ip).await?;
        let offer = post(&sdp(client));
        c.write_all(&offer).await?;
        let mut b = self.accept().await?;
        exact(&mut b, &offer).await?;
        let reply = answer("200 OK", &sdp_with(server, &backend_password(server)));
        b.write_all(&reply).await?;
        exact(&mut c, &reply).await
    }
    async fn sender(&self, ip: &str) -> Result<UdpSocket> {
        let u = UdpSocket::bind(format!("{ip}:0")).await?;
        u.connect(self.media).await?;
        Ok(u)
    }
    /// Returns the proxy's socket for this sender if the datagram arrived.
    async fn arrives(&self, from: &UdpSocket, data: &[u8]) -> Result<Option<SocketAddr>> {
        from.send(data).await?;
        let mut buf = [0; 256];
        let Ok(got) = timeout(QUIET, self.udp.recv_from(&mut buf)).await else {
            return Ok(None);
        };
        let (n, relay) = got?;
        assert_eq!(&buf[24..26], &from.local_addr()?.port().to_be_bytes());
        assert_eq!(&buf[28..n], data);
        Ok(Some(relay))
    }
    /// Sends a check that the mock Geyser verifies, and returns whether the answer came back.
    async fn verified(&self, from: &UdpSocket, name: &str) -> Result<bool> {
        let data = check(name);
        let Some(relay) = self.arrives(from, &data).await? else {
            return Ok(false);
        };
        self.udp.send_to(&success(&data), relay).await?;
        Ok(timeout(QUIET, from.recv(&mut [0; 64])).await.is_ok())
    }
    async fn sessions(&self) -> Result<u64> {
        let status = client(&self.s.sock, Request::Status).await?;
        Ok(status["data"]["active_udp"].as_u64().unwrap_or(u64::MAX))
    }
}
async fn exact(s: &mut TcpStream, expected: &[u8]) -> Result<()> {
    let mut out = vec![0; expected.len()];
    timeout(WAIT, s.read_exact(&mut out)).await??;
    assert_eq!(out, expected);
    Ok(())
}
const STRICT: &str = "signaling_resume_secs=0";
#[tokio::test]
async fn only_a_join_opens_a_gated_session() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let player = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&player, &check("serv:clie")).await?.is_none());
    g.join("127.0.0.1", "serv", "clie").await?;
    // The address that signaled is no pass, and both names must match in order.
    for forged in ["serv:xxxx", "xxxx:clie", "clie:serv", "serv:clie1", "serv:"] {
        assert!(g.arrives(&player, &check(forged)).await?.is_none());
    }
    assert!(g.arrives(&player, &[22, 254, 253]).await?.is_none());
    assert_eq!(g.sessions().await?, 0);
    let relay = g.arrives(&player, &check("serv:clie")).await?;
    assert!(relay.is_some());
    // DTLS and later checks flow both ways.
    for data in [&[22, 254, 253][..], &check("serv:clie")] {
        assert_eq!(g.arrives(&player, data).await?, relay);
    }
    if let Some(relay) = relay {
        g.udp.send_to(b"raw", relay).await?;
        assert_eq!(timeout(WAIT, player.recv(&mut [0; 9])).await??, 3);
    }
    // A new client port, or a UDP address other than the TCP one, belongs to the same join.
    for ip in ["127.0.0.1", "127.0.0.9"] {
        let moved = g.sender(ip).await?;
        let next = g.arrives(&moved, &check("serv:clie")).await?;
        assert!(next.is_some() && next != relay);
    }
    assert_eq!(g.s.fw.active_ban_count().await?, 0);
    g.s.close().await
}
#[tokio::test]
async fn sessions_count_against_the_address_that_signaled() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=0\nmax_udp_sessions_per_ip=2").await?;
    g.join("127.0.0.1", "serv", "evil").await?;
    let mut open = Vec::new();
    // One join replayed from many forged sources gets no more than its owner's share.
    for i in 10..20 {
        let u = g.sender(&format!("127.0.0.{i}")).await?;
        open.push(g.arrives(&u, &check("serv:evil")).await?.is_some());
    }
    assert_eq!(open.iter().filter(|o| **o).count(), 2);
    // Those sources used up nothing of a player at one of these addresses.
    g.join("127.0.0.10", "serv", "good").await?;
    let u = g.sender("127.0.0.10").await?;
    assert!(g.arrives(&u, &check("serv:good")).await?.is_some());
    g.s.close().await
}
#[tokio::test]
async fn joins_survive_fragments_keep_alive_and_chunks() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let mut c = g.connect("127.0.0.1").await?;
    c.set_nodelay(true)?;
    c.write_all(JOIN).await?;
    let mut b = g.accept().await?;
    b.set_nodelay(true)?;
    exact(&mut b, JOIN).await?;
    let motd = answer("200 OK", "{\"a\":\"a=ice-ufrag:motd\"}");
    b.write_all(&motd).await?;
    exact(&mut c, &motd).await?;
    // The offer arrives byte by byte and the answer in pieces.
    let offer = post(&sdp("one1"));
    for byte in &offer {
        c.write_all(&[*byte]).await?;
        tokio::task::yield_now().await;
    }
    exact(&mut b, &offer).await?;
    let reply = answer("200 OK", &sdp("serv"));
    for part in reply.chunks(7) {
        b.write_all(part).await?;
        sleep(Duration::from_millis(1)).await;
    }
    exact(&mut c, &reply).await?;
    // The client holds the body back until it sees "100 Continue", and then chunks it.
    let head =
        b"POST /v1/join/1 HTTP/1.1\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    c.write_all(head).await?;
    exact(&mut b, head).await?;
    let interim = b"HTTP/1.1 100 Continue\r\n\r\n";
    b.write_all(interim).await?;
    exact(&mut c, interim).await?;
    let body = sdp("two2");
    let (x, y) = body.split_at(25);
    let chunks = format!("{:x}\r\n{x}\r\n{:X}\r\n{y}\r\n0\r\n\r\n", x.len(), y.len());
    c.write_all(chunks.as_bytes()).await?;
    exact(&mut b, chunks.as_bytes()).await?;
    b.write_all(&reply).await?;
    exact(&mut c, &reply).await?;
    let player = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&player, &check("serv:one1")).await?.is_some());
    let player = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&player, &check("serv:two2")).await?.is_some());
    g.s.close().await
}
#[tokio::test]
async fn pipelined_joins_pair_with_their_own_answers() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let mut c = g.connect("127.0.0.1").await?;
    let (first, second) = (post(&sdp("aaaa")), post(&sdp("bbbb")));
    c.write_all(&[&first[..], &second, JOIN].concat()).await?;
    let mut b = g.accept().await?;
    exact(&mut b, &first).await?;
    // Nothing else reaches the backend before it answers.
    assert!(timeout(QUIET, b.read(&mut [0])).await.is_err());
    let refusal = answer("403 Forbidden", &sdp("sss1"));
    b.write_all(&refusal).await?;
    exact(&mut b, &second).await?;
    let accepted = answer("200 OK", &sdp("sss2"));
    b.write_all(&accepted).await?;
    exact(&mut b, JOIN).await?;
    exact(&mut c, &[refusal, accepted].concat()).await?;
    let u = g.sender("127.0.0.1").await?;
    // A refused join grants nothing, and neither do mixed pairs.
    for name in ["sss1:aaaa", "sss1:bbbb", "sss2:aaaa"] {
        assert!(g.arrives(&u, &check(name)).await?.is_none(), "{name}");
    }
    assert!(g.arrives(&u, &check("sss2:bbbb")).await?.is_some());
    // An answer that nobody asked for ends the connection.
    let status = answer("200 OK", "{}");
    b.write_all(&[&status[..], b"HTTP/1.1 200"].concat())
        .await?;
    exact(&mut c, &status).await?;
    assert_eq!(timeout(WAIT, c.read(&mut [0])).await??, 0);
    g.s.close().await
}
#[tokio::test]
async fn ambiguous_requests_never_reach_the_backend() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    for headers in [
        "Content-Length: 3\r\nContent-Length: 30",
        "Content-Length: 3\r\nTransfer-Encoding: chunked",
        "Transfer-Encoding: xchunked",
        "Content-Length: 3\nX: a",
        "Content-Length: \u{c}3",
        "Transfer-Encoding: chunked\u{b}",
        "Expect: other\r\nContent-Length: 3",
        "X: a\r\n Content-Length: 3",
    ] {
        let raw = format!("POST /v1/join/1 HTTP/1.1\r\n{headers}\r\n\r\nv=0");
        assert!(!refused(&g.s, g.signaling, &g.tcp, raw.as_bytes()).await?);
    }
    for line in [
        "POST /v1/join/1 HTTP/1.0\r\nTransfer-Encoding: chunked",
        "POST /v1/join/ HTTP/1.1",
        "POST /v1/join/../../x HTTP/1.1",
        "GET /v1/join garbage",
    ] {
        let raw = format!("{line}\r\n\r\n");
        assert!(!refused(&g.s, g.signaling, &g.tcp, raw.as_bytes()).await?);
    }
    // Geyser takes at most 8 KiB.
    let raw = post(&"x".repeat(8193));
    assert!(!refused(&g.s, g.signaling, &g.tcp, &raw).await?);
    // Without a declared size, the rest of a larger offer is not forwarded.
    let mut c = g.connect("127.0.0.1").await?;
    let head = "POST /v1/join/1 HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n2100\r\n";
    c.write_all(&[head.as_bytes(), &[b'x'; 0x2100]].concat())
        .await?;
    let mut b = g.accept().await?;
    let mut sent = Vec::new();
    timeout(WAIT, b.read_to_end(&mut sent)).await??;
    assert!(sent.len() <= head.len() + 8192);
    g.s.close().await
}
#[tokio::test]
async fn players_in_game_resume_after_a_restart() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=1\nmax_udp_sessions=12").await?;
    let player = g.sender("127.0.0.1").await?;
    // Nothing but a check can start a trial, and the backend decides what becomes of it.
    assert!(g.arrives(&player, &[22, 254, 253]).await?.is_none());
    assert!(g.verified(&player, "serv:clie").await?);
    let relay = g.arrives(&player, &[22, 254, 253]).await?;
    assert!(relay.is_some());
    // Trials and resumed players share a quarter of the table.
    let mut open = 0;
    for i in 10..20 {
        let u = g.sender(&format!("127.0.0.{i}")).await?;
        let data = check(&format!("fk{i}:clie"));
        open += usize::from(g.arrives(&u, &data).await?.is_some());
    }
    assert_eq!((open, g.sessions().await?), (2, 3));
    // Trials end on their own. The player stays, and may change ports after the window.
    sleep(Duration::from_millis(1100)).await;
    assert_eq!(g.sessions().await?, 1);
    let late = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&late, &check("late:late")).await?.is_none());
    let moved = g.sender("127.0.0.9").await?;
    assert!(g.verified(&moved, "serv:clie").await?);
    assert!(g.arrives(&late, &check("serv:clie")).await?.is_none());
    assert_eq!(g.arrives(&player, &[22]).await?, relay);
    assert_eq!(g.sessions().await?, 2);
    g.s.close().await
}
#[tokio::test]
async fn resumed_joins_leave_room_for_new_ones() -> Result<()> {
    let limits = "signaling_resume_secs=60\nmax_udp_sessions=12\nmax_udp_sessions_per_ip=9";
    let g = Gate::run(limits).await?;
    // Even with checks that the backend verifies.
    let mut resumed = 0;
    for i in 10..20 {
        let u = g.sender("127.0.0.1").await?;
        resumed += usize::from(g.verified(&u, &format!("sv{i}:clie")).await?);
    }
    assert_eq!(resumed, 3);
    g.join("127.0.0.1", "serv", "good").await?;
    for _ in 0..9 {
        let u = g.sender("127.0.0.1").await?;
        assert!(g.arrives(&u, &check("serv:good")).await?.is_some());
    }
    assert_eq!(g.sessions().await?, 12);
    g.s.close().await
}
#[tokio::test]
async fn only_the_backend_keeps_an_ice_session() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=0\nudp_session_timeout_secs=1").await?;
    g.join("127.0.0.1", "serv", "clie").await?;
    // It does so for longer than the timeout, also alone. The client does not.
    for (client, backend, kept) in [(true, true, 1), (true, false, 0), (false, true, 1)] {
        let player = g.sender("127.0.0.1").await?;
        let relay = g.arrives(&player, &check("serv:clie")).await?;
        let relay = relay.ok_or_else(|| anyhow::anyhow!("no session"))?;
        for _ in 0..6 {
            sleep(Duration::from_millis(250)).await;
            if client {
                player.send(&[22]).await?;
            }
            if backend {
                g.udp.send_to(b"raw", relay).await?;
            }
        }
        assert_eq!(g.sessions().await?, kept, "{client} {backend}");
        // Let the session end, and clear what the mock backend has received.
        sleep(Duration::from_millis(1100)).await;
        while timeout(QUIET, g.udp.recv(&mut [0; 256])).await.is_ok() {}
        assert_eq!(g.sessions().await?, 0);
    }
    g.s.close().await
}
#[tokio::test]
async fn gate_reload_and_validation() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let raw = fs::read_to_string(&g.s.path)?;
    g.join("127.0.0.1", "serv", "clie").await?;
    let player = g.sender("127.0.0.1").await?;
    let relay = g.arrives(&player, &check("serv:clie")).await?;
    assert!(relay.is_some());
    for (from, to) in [
        ("require_signaling='bedrock'", "require_signaling='other'"),
        ("name='bedrock'", "name='renamed'"),
        ("validate_stun=true", "validate_stun=false"),
        ("require_active_tcp=false", "require_active_tcp=true"),
        (STRICT, "signaling_resume_secs=301"),
        (STRICT, "max_signaling_grants=65537"),
        (STRICT, "max_signaling_grants_per_ip=0"),
    ] {
        fs::write(&g.s.path, raw.replace(from, to))?;
        assert!(g.s.app.reload().await.is_err(), "{to}");
    }
    // A reload that leaves the route alone keeps the session.
    fs::write(
        &g.s.path,
        raw.replace(STRICT, "signaling_resume_secs=0\nlogin_burst=6"),
    )?;
    g.s.app.reload().await?;
    assert_eq!(g.arrives(&player, &[22]).await?, relay);
    // Opening the gate ends it. Closing the gate again keeps the joins seen meanwhile.
    let open = raw.replace("require_signaling='bedrock'", "");
    let other = g.sender("127.0.0.1").await?;
    for (config, expected) in [(&open, true), (&raw, false)] {
        fs::write(&g.s.path, config)?;
        g.s.app.reload().await?;
        sleep(QUIET).await;
        assert_eq!(g.sessions().await?, 0);
        assert_eq!(
            g.arrives(&other, &check("none:none")).await?.is_some(),
            expected
        );
    }
    assert!(g.arrives(&player, &check("serv:clie")).await?.is_some());
    g.s.close().await
}
#[tokio::test]
async fn forged_checks_use_up_nothing_of_the_address_they_name() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60\nmax_udp_sessions_per_ip=2").await?;
    // Every source port of the victim's address looks like another trial.
    for i in 10..15 {
        let u = g.sender("127.0.0.1").await?;
        let data = check(&format!("fk{i}:clie"));
        assert!(g.arrives(&u, &data).await?.is_some());
    }
    // A player in game at that address still resumes, and another can join.
    let resumed = g.sender("127.0.0.1").await?;
    assert!(g.verified(&resumed, "serv:old1").await?);
    g.join("127.0.0.1", "serv", "good").await?;
    for _ in 0..2 {
        let player = g.sender("127.0.0.1").await?;
        assert!(g.arrives(&player, &check("serv:good")).await?.is_some());
    }
    g.s.close().await
}
#[tokio::test]
async fn a_resumed_join_pays_for_itself() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60\nmax_udp_sessions_per_ip=2").await?;
    // The attacker is in game, so the check is valid, but its source is the victim's address.
    let forged = g.sender("127.0.0.1").await?;
    assert!(g.verified(&forged, "serv:evil").await?);
    let mut open = 1;
    for i in 10..15 {
        let u = g.sender(&format!("127.0.0.{i}")).await?;
        open += usize::from(g.arrives(&u, &check("serv:evil")).await?.is_some());
    }
    assert_eq!((open, g.sessions().await?), (2, 2));
    // Nothing of this counts against the victim.
    g.join("127.0.0.1", "serv", "good").await?;
    for _ in 0..2 {
        let player = g.sender("127.0.0.1").await?;
        assert!(g.arrives(&player, &check("serv:good")).await?.is_some());
    }
    g.s.close().await
}
#[tokio::test]
async fn only_an_answer_to_the_check_confirms_a_trial() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60\nmax_udp_sessions=4").await?;
    // Confirming works while the table is full.
    let mut open = Vec::new();
    for name in ["aaaa", "bbbb", "cccc"] {
        g.join("127.0.0.2", "serv", name).await?;
        let u = g.sender("127.0.0.2").await?;
        let data = check(&format!("serv:{name}"));
        assert!(g.arrives(&u, &data).await?.is_some());
        open.push(u);
    }
    let fake = g.sender("127.0.0.1").await?;
    let data = check("fake:name");
    let relay = g.arrives(&fake, &data).await?;
    assert!(relay.is_some());
    let mut other = success(&data);
    other[19] ^= 1;
    let mut error = success(&data);
    error[1] = 0x11;
    for stray in [&b"\x17\xfe\xfdgame data"[..], &other, &error, &data] {
        if let Some(relay) = relay {
            g.udp.send_to(stray, relay).await?;
        }
        assert!(timeout(QUIET, fake.recv(&mut [0; 64])).await.is_err());
    }
    // A later check counts as well.
    assert_eq!(g.sessions().await?, 4);
    let mut later = data.clone();
    later[19] = 1;
    assert_eq!(g.arrives(&fake, &later).await?, relay);
    if let Some(relay) = relay {
        g.udp.send_to(&success(&later), relay).await?;
    }
    assert_eq!(timeout(WAIT, fake.recv(&mut [0; 64])).await??, 20);
    // A username longer than ICE allows never starts one.
    let long = g.sender("127.0.0.3").await?;
    let mut huge = check("serv:clie");
    huge.truncate(20);
    huge.extend([0, 6, 2, 4]);
    huge.extend([b':'; 516]);
    huge.extend([0, 8, 0, 20]);
    huge.extend([9; 20]);
    huge[2..4].copy_from_slice(&544u16.to_be_bytes());
    drop(open);
    long.send(&huge).await?;
    assert!(timeout(QUIET, g.udp.recv(&mut [0; 999])).await.is_err());
    g.s.close().await
}
#[tokio::test]
async fn early_refusals_reach_the_client_at_once() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let head = b"POST /v1/join/1 HTTP/1.1\r\nExpect: 100-continue\r\nContent-Length: 90\r\n\r\n";
    let refusal = answer("403 Forbidden", "no");
    for (sent, backend_closes) in [(0, false), (5, false), (5, true)] {
        let mut c = g.connect("127.0.0.1").await?;
        let part = [&head[..], &vec![b'x'; sent]].concat();
        c.write_all(&part).await?;
        let mut b = g.accept().await?;
        exact(&mut b, &part).await?;
        b.write_all(&refusal).await?;
        if backend_closes {
            b.shutdown().await?;
        }
        exact(&mut c, &refusal).await?;
        assert_eq!(timeout(QUIET, c.read(&mut [0])).await??, 0);
        // The rest of the body never becomes another request.
        c.write_all(JOIN).await?;
        let mut rest = Vec::new();
        timeout(WAIT, b.read_to_end(&mut rest)).await??;
        assert!(rest.is_empty());
    }
    // An early success is no join.
    let mut c = g.connect("127.0.0.1").await?;
    let offer = post(&sdp("clie"));
    c.write_all(&offer[..offer.len() - 1]).await?;
    let mut b = g.accept().await?;
    b.write_all(&answer("200 OK", &sdp("serv"))).await?;
    timeout(WAIT, c.read_to_end(&mut Vec::new())).await??;
    let u = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&u, &check("serv:clie")).await?.is_none());
    g.s.close().await
}
#[tokio::test]
async fn kept_connections_share_the_request_rate() -> Result<()> {
    let (s, addr, geyser) = signaling("[limits]\nsignaling_burst=3\nsignaling_per_10s=1").await?;
    let mut c = TcpStream::connect(addr).await?;
    let motd = answer("200 OK", "{}");
    c.write_all(JOIN).await?;
    let (mut b, _) = timeout(WAIT, geyser.accept()).await??;
    timeout(WAIT, b.read_exact(&mut [0; 28])).await??;
    for i in 0..3 {
        if i > 0 {
            c.write_all(JOIN).await?;
        }
        exact(&mut b, JOIN).await?;
        b.write_all(&motd).await?;
        exact(&mut c, &motd).await?;
    }
    c.write_all(JOIN).await?;
    assert_eq!(timeout(WAIT, b.read(&mut [0])).await??, 0);
    assert!(!refused(&s, addr, &geyser, JOIN).await?);
    s.close().await
}
#[tokio::test]
async fn a_reload_shrinks_the_remembered_joins() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    for name in ["aaaa", "bbbb", "cccc"] {
        g.join("127.0.0.1", "serv", name).await?;
    }
    let raw = fs::read_to_string(&g.s.path)?;
    let next = format!("{STRICT}\nmax_signaling_grants_per_ip=1");
    fs::write(&g.s.path, raw.replace(STRICT, &next))?;
    g.s.app.reload().await?;
    for (name, kept) in [("aaaa", false), ("bbbb", false), ("cccc", true)] {
        let u = g.sender("127.0.0.1").await?;
        let data = check(&format!("serv:{name}"));
        assert_eq!(g.arrives(&u, &data).await?.is_some(), kept, "{name}");
    }
    g.s.close().await
}
#[tokio::test]
async fn a_trial_carries_only_checks_of_its_own_join() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60").await?;
    let u = g.sender("127.0.0.1").await?;
    let made_up = check("made:upup");
    let relay = g.arrives(&u, &made_up).await?;
    assert!(relay.is_some());
    // The backend would answer the client's genuine check. The client picks the transaction
    // ID, so it can be that of the made-up one.
    let same = check("serv:real");
    assert_eq!(same[8..20], made_up[8..20]);
    let mut other = same.clone();
    other[19] = 1;
    for data in [&same[..], &other, &[22, 254, 253]] {
        assert!(g.arrives(&u, data).await?.is_none());
    }
    assert_eq!(g.arrives(&u, &made_up).await?, relay);
    // Once the made-up trial is over, the genuine check gets its own.
    sleep(Duration::from_millis(1100)).await;
    assert!(g.verified(&u, "serv:real").await?);
    g.s.close().await
}
#[tokio::test]
async fn trials_cannot_outlive_the_confirmed_session() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=1\nudp_session_timeout_secs=2").await?;
    let player = g.sender("127.0.0.1").await?;
    assert!(g.verified(&player, "serv:clie").await?);
    // The window is over, but the join may still change ports.
    sleep(Duration::from_millis(1300)).await;
    let trial = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&trial, &check("serv:clie")).await?.is_some());
    assert_eq!(g.sessions().await?, 2);
    // The confirmed session times out first. Its trial must not admit the next one.
    timeout(WAIT, async {
        while g.sessions().await? == 2 {
            sleep(Duration::from_millis(5)).await;
        }
        anyhow::Ok(())
    })
    .await??;
    assert_eq!(g.sessions().await?, 1);
    let next = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&next, &check("serv:clie")).await?.is_none());
    g.s.close().await
}
#[tokio::test]
async fn a_new_join_cannot_pass_as_a_resumed_one() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60\nmax_udp_sessions_per_ip=1").await?;
    g.join("127.0.0.1", "serv", "real").await?;
    let u = g.sender("127.0.0.1").await?;
    // The backend would answer the second check, and nobody would pay for the session.
    assert!(g.arrives(&u, &check("serv:fake")).await?.is_some());
    assert!(g.arrives(&u, &check("serv:real")).await?.is_none());
    let mut open = 0;
    for _ in 0..2 {
        let u = g.sender("127.0.0.1").await?;
        open += usize::from(g.arrives(&u, &check("serv:real")).await?.is_some());
    }
    assert_eq!(open, 1);
    // Other client names still share the two sessions of the server's name.
    let (second, third) = (g.sender("127.0.0.1").await?, g.sender("127.0.0.1").await?);
    assert!(g.arrives(&second, &check("serv:two2")).await?.is_some());
    assert!(g.arrives(&third, &check("serv:thr3")).await?.is_none());
    g.s.close().await
}
/// Replaces part of the config and reloads it.
async fn reconfigure(g: &Gate, from: &str, to: &str) -> Result<()> {
    let raw = fs::read_to_string(&g.s.path)?;
    assert!(raw.contains(from));
    fs::write(&g.s.path, raw.replace(from, to))?;
    g.s.app.reload().await
}
#[tokio::test]
async fn resumed_joins_belong_to_one_udp_route() -> Result<()> {
    let backend = UdpSocket::bind(LOCAL).await?;
    let addr = UdpSocket::bind(LOCAL).await?.local_addr()?;
    let g = Gate::run(&format!(
        "signaling_resume_secs=60\n[[udp_routes]]\nname='other'\nlisten_addr='{addr}'\ntarget='{}'\nrequire_active_tcp=false\nvalidate_stun=true\nrequire_signaling='bedrock'",
        backend.local_addr()?
    ))
    .await?;
    let other = |name: &'static str| {
        let backend = &backend;
        async move {
            let u = UdpSocket::bind(LOCAL).await?;
            u.send_to(&check(name), addr).await?;
            anyhow::Ok(timeout(QUIET, backend.recv(&mut [0; 99])).await.is_ok())
        }
    };
    // Both sessions of the name on one route leave those on the other.
    let (a, b) = (g.sender("127.0.0.1").await?, g.sender("127.0.0.1").await?);
    for u in [&a, &b] {
        assert!(g.arrives(u, &check("full:clie")).await?.is_some());
    }
    assert!(other("full:clie").await?);
    // A join confirmed on one route is unknown on the other after the window.
    let player = g.sender("127.0.0.1").await?;
    assert!(g.verified(&player, "serv:clie").await?);
    reconfigure(&g, "signaling_resume_secs=60", STRICT).await?;
    assert!(!other("serv:clie").await?);
    let moved = g.sender("127.0.0.1").await?;
    assert!(g.arrives(&moved, &check("serv:clie")).await?.is_some());
    g.s.close().await
}
#[tokio::test]
async fn a_reload_can_only_shorten_the_resume_window() -> Result<()> {
    let g = Gate::run("signaling_resume_secs=60").await?;
    let player = g.sender("127.0.0.1").await?;
    assert!(g.verified(&player, "serv:clie").await?);
    let late = g.sender("127.0.0.1").await?;
    // Raising the value again does not open the window a second time.
    for (from, to) in [(60, 0), (0, 60)] {
        let line = |n| format!("signaling_resume_secs={n}");
        reconfigure(&g, &line(from), &line(to)).await?;
        assert!(g.arrives(&late, &check("late:late")).await?.is_none());
    }
    assert!(g.arrives(&player, &[22]).await?.is_some());
    g.s.close().await
}

/// Whether the datagram from the backend reaches the client.
async fn reaches(g: &Gate, relay: SocketAddr, data: &[u8], to: &UdpSocket) -> Result<bool> {
    g.udp.send_to(data, relay).await?;
    let mut buf = [0; 256];
    let got = timeout(QUIET, to.recv(&mut buf)).await;
    Ok(got.is_ok_and(|n| n.is_ok_and(|n| &buf[..n] == data)))
}
/// A player in game whose first address has been silent for a while and who sends from a
/// second one. Returns both with their sockets at the backend.
async fn readdressed(g: &Gate) -> Result<[(UdpSocket, SocketAddr); 2]> {
    g.join("127.0.0.1", "serv", "clie").await?;
    let (old, new) = (g.sender("127.0.0.1").await?, g.sender("127.0.0.2").await?);
    let first = g.arrives(&old, &check("serv:clie")).await?;
    let first = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
    assert!(reaches(g, first, &[23], &old).await?);
    // The backend does not notice at once.
    for _ in 0..3 {
        sleep(Duration::from_millis(350)).await;
        assert!(reaches(g, first, &[23], &old).await?);
    }
    let second = g.arrives(&new, &check("serv:clie")).await?;
    let second = second.ok_or_else(|| anyhow::anyhow!("no second session"))?;
    assert_ne!(first, second);
    Ok([(old, first), (new, second)])
}
#[tokio::test]
async fn a_player_in_game_keeps_the_backend_socket_on_a_new_address() -> Result<()> {
    let g = Gate::run(&format!("{STRICT}\nudp_session_timeout_secs=1")).await?;
    let [(old, first), (new, second)] = readdressed(&g).await?;
    // The backend goes on using the first session, which still leads to the old address.
    assert!(reaches(&g, first, &[23], &old).await?);
    let request = check("clie:serv");
    assert!(reaches(&g, second, &request, &new).await?);
    let proof = signed(&request);
    new.send(&proof).await?;
    // From here on the backend sees the player at the old address and port.
    let mut buf = [0; 256];
    let (n, relay) = timeout(WAIT, g.udp.recv_from(&mut buf)).await??;
    assert_eq!((relay, &buf[28..n]), (first, &proof[..]));
    assert_eq!(&buf[16..20], &[127, 0, 0, 1]);
    assert_eq!(&buf[24..26], &old.local_addr()?.port().to_be_bytes());
    assert!(reaches(&g, first, &[23], &new).await?);
    // The old address may still work, so it has the other session.
    assert!(reaches(&g, second, &[24], &old).await?);
    old.send(&[25]).await?;
    assert_eq!(timeout(WAIT, g.udp.recv_from(&mut buf)).await??.1, second);
    // Once that one has ended, a copied check cannot take the game back to the old address.
    for _ in 0..5 {
        sleep(QUIET).await;
        assert!(reaches(&g, first, &[23], &new).await?);
        sleep(Duration::from_millis(250)).await;
    }
    assert_eq!(g.sessions().await?, 1);
    assert!(g.arrives(&old, &check("serv:clie")).await?.is_none());
    assert!(reaches(&g, first, &[23], &new).await?);
    // It can be used again after the game.
    sleep(Duration::from_millis(1100)).await;
    assert_eq!(g.sessions().await?, 0);
    assert!(g.arrives(&old, &check("serv:clie")).await?.is_some());
    g.s.close().await
}
/// A player who joins again from the same address and port, before the old session has ended.
#[tokio::test]
async fn a_new_join_on_the_same_port_gets_its_own_session() -> Result<()> {
    let g = Gate::run(&format!("{STRICT}\nmax_udp_sessions_per_ip=1")).await?;
    g.join("127.0.0.1", "serv", "clie").await?;
    g.join("127.0.0.2", "next", "clie").await?;
    let player = g.sender("127.0.0.9").await?;
    let first = g.arrives(&player, &check("serv:clie")).await?;
    let mut again = check("next:clie");
    again[19] ^= 1;
    // Until the backend accepts it, it may be forged, so the session stays.
    for _ in 0..2 {
        assert_eq!(g.arrives(&player, &again).await?, first);
    }
    let first = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
    assert!(reaches(&g, first, &[23], &player).await?);
    // Nor do checks of someone else's join get in the way, with the same ID or the same name.
    g.join("127.0.0.3", "evil", "clie").await?;
    for forged in [check("evil:clie"), check("next:clie")] {
        for _ in 0..8 {
            assert_eq!(g.arrives(&player, &forged).await?, Some(first));
        }
    }
    let accepted = signed_with(&again, &backend_password("next"));
    assert!(reaches(&g, first, &accepted, &player).await?);
    // The new join goes on with the backend socket, and the address that signaled it pays.
    assert_eq!(g.sessions().await?, 1);
    assert_eq!(g.arrives(&player, &again).await?, Some(first));
    let other = g.sender("127.0.0.9").await?;
    assert!(g.arrives(&other, &check("next:clie")).await?.is_none());
    assert!(g.arrives(&other, &check("serv:clie")).await?.is_some());
    g.s.close().await
}
/// The backend accepts a new join that cannot have a session of its own anymore.
#[tokio::test]
async fn a_session_stays_if_the_new_join_cannot_replace_it() -> Result<()> {
    for (limits, pause) in [
        ("signaling_grant_ttl_secs=1", 1100),
        ("max_signaling_grants_per_ip=1", 0),
        ("max_udp_sessions_per_ip=1", 0),
    ] {
        let g = Gate::run(&format!("{STRICT}\n{limits}")).await?;
        g.join("127.0.0.1", "serv", "clie").await?;
        let player = g.sender("127.0.0.9").await?;
        let first = g.arrives(&player, &check("serv:clie")).await?;
        let relay = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
        g.join("127.0.0.2", "next", "clie").await?;
        let again = check("next:clie");
        assert_eq!(g.arrives(&player, &again).await?, first);
        // It is too old, or it has to make room for another one, or that one has the only place.
        sleep(Duration::from_millis(pause)).await;
        g.join("127.0.0.2", "more", "clie").await?;
        let other = g.sender("127.0.0.8").await?;
        assert!(g.arrives(&other, &check("more:clie")).await?.is_some());
        let accepted = signed_with(&again, &backend_password("next"));
        for _ in 0..2 {
            assert!(reaches(&g, relay, &accepted, &player).await?);
            assert!(reaches(&g, relay, &[23], &player).await?);
        }
        assert_eq!(g.arrives(&player, &check("serv:clie")).await?, first);
        assert_eq!(g.sessions().await?, 2);
        g.s.close().await?;
    }
    Ok(())
}
/// Someone with a join of their own reads the player's check and forges the player's address.
#[tokio::test]
async fn forged_checks_of_another_join_do_not_end_a_session() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    g.join("127.0.0.1", "serv", "clie").await?;
    g.join("127.0.0.2", "evil", "clie").await?;
    let player = g.sender("127.0.0.9").await?;
    let own = check("serv:clie");
    let first = g.arrives(&player, &own).await?;
    let relay = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
    // All of them have the transaction ID of the player's check, before and after it.
    for forged in [check("evil:clie"), check("none:clie")] {
        for _ in 0..8 {
            assert_eq!(g.arrives(&player, &forged).await?, first);
        }
        let answer = signed_with(&own, &backend_password("serv"));
        assert!(reaches(&g, relay, &answer, &player).await?);
        assert_eq!(g.arrives(&player, &own).await?, first);
        assert!(reaches(&g, relay, &answer, &player).await?);
    }
    // An answer without a signature or to a join that the proxy does not know changes nothing.
    for answer in [success(&own), signed_with(&own, &backend_password("none"))] {
        assert!(reaches(&g, relay, &answer, &player).await?);
    }
    assert_eq!(g.arrives(&player, &[23]).await?, first);
    assert_eq!(g.sessions().await?, 1);
    g.s.close().await
}
#[tokio::test]
async fn a_player_stays_put_without_proof_of_the_new_address() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let [(old, first), (new, second)] = readdressed(&g).await?;
    // Someone with a copied check sees the request but cannot sign the answer.
    let request = check("clie:serv");
    assert!(reaches(&g, second, &request, &new).await?);
    let mut forged = signed(&request);
    forged[40] ^= 1;
    for bad in [forged, success(&request)] {
        assert!(g.arrives(&new, &bad).await?.is_some());
        assert!(reaches(&g, first, &[23], &old).await?);
    }
    // A player can sign, but knows the request only where it went.
    let other = g.sender("127.0.0.3").await?;
    let third = g.arrives(&other, &check("serv:clie")).await?;
    let third = third.ok_or_else(|| anyhow::anyhow!("no third session"))?;
    assert!(g.arrives(&other, &signed(&request)).await?.is_some());
    assert!(reaches(&g, first, &[23], &old).await?);
    // Nor does an address borrow a check while the one it got itself has no answer.
    let mut request = request;
    request[19] ^= 2;
    assert!(reaches(&g, third, &request, &other).await?);
    request[19] ^= 1;
    assert!(reaches(&g, first, &request, &old).await?);
    g.s.close().await
}
#[tokio::test]
async fn a_player_cannot_move_to_a_blocked_address() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let raw = fs::read_to_string(&g.s.path)?;
    let [(old, first), (new, second)] = readdressed(&g).await?;
    let request = check("clie:serv");
    assert!(reaches(&g, second, &request, &new).await?);
    fs::write(
        &g.s.path,
        format!("{raw}\n[geoip]\nasn_mode='blocklist'\nasns=[123]"),
    )?;
    g.s.app.reload().await?;
    assert!(g.arrives(&new, &signed(&request)).await?.is_none());
    assert!(!reaches(&g, first, &[23], &old).await?);
    fs::write(&g.s.path, &raw)?;
    g.s.app.reload().await?;
    assert!(reaches(&g, first, &[23], &old).await?);
    new.send(&signed(&request)).await?;
    assert!(reaches(&g, first, &[23], &new).await?);
    g.s.close().await
}
/// Moves the player of `readdressed` to the second address.
async fn moved(g: &Gate) -> Result<[(UdpSocket, SocketAddr); 2]> {
    let [(old, first), (new, second)] = readdressed(g).await?;
    let request = check("clie:serv");
    assert!(reaches(g, second, &request, &new).await?);
    assert_eq!(passes(g, &new, &signed(&request)).await?, Some(first));
    assert!(reaches(g, first, &[23], &new).await?);
    Ok([(old, first), (new, second)])
}
/// Returns the proxy's socket if the datagram arrives, whatever address it declares.
async fn passes(g: &Gate, from: &UdpSocket, data: &[u8]) -> Result<Option<SocketAddr>> {
    from.send(data).await?;
    let mut buf = [0; 256];
    let got = timeout(QUIET, g.udp.recv_from(&mut buf)).await;
    let Ok(got) = got else { return Ok(None) };
    let (n, relay) = got?;
    assert_eq!(&buf[28..n], data);
    Ok(Some(relay))
}
#[tokio::test]
async fn a_player_who_has_moved_can_join_again_at_once() -> Result<()> {
    let g = Gate::run(STRICT).await?;
    let [(old, first), (new, second)] = moved(&g).await?;
    g.join("127.0.0.2", "next", "clie").await?;
    let again = check("next:clie");
    // The backend knows each address by the other one.
    for (player, relay) in [(&new, first), (&old, second)] {
        assert_eq!(passes(&g, player, &again).await?, Some(relay));
        let accepted = signed_with(&again, &backend_password("next"));
        assert!(reaches(&g, relay, &accepted, player).await?);
        // The next check arrives, without a wait for the other session to expire.
        assert_eq!(passes(&g, player, &again).await?, Some(relay));
        assert!(reaches(&g, relay, &[23], player).await?);
    }
    assert_eq!(g.sessions().await?, 2);
    g.s.close().await
}
/// The address that the game started from, after its session has ended.
#[tokio::test]
async fn the_first_address_stays_usable_during_the_game() -> Result<()> {
    let g = Gate::run(&format!("{STRICT}\nudp_session_timeout_secs=1")).await?;
    let [(old, first), (new, _)] = moved(&g).await?;
    for _ in 0..8 {
        sleep(Duration::from_millis(200)).await;
        assert!(reaches(&g, first, &[23], &new).await?);
    }
    assert_eq!(g.sessions().await?, 1);
    // Nothing of this join passes, nor of one that the proxy does not know.
    for copy in [&check("serv:clie")[..], &[23], &check("none:clie")] {
        assert!(passes(&g, &old, copy).await?.is_none());
        assert!(reaches(&g, first, &[23], &new).await?);
    }
    // Another join gets to the backend, which does not answer while the game is there.
    g.join("127.0.0.2", "next", "clie").await?;
    assert_eq!(passes(&g, &old, &check("next:clie")).await?, Some(first));
    assert!(reaches(&g, first, &[23], &new).await?);
    // The player comes back, and has to prove it. The new address has been silent for long.
    let mut request = check("clie:serv");
    assert!(passes(&g, &old, &check("serv:clie")).await?.is_none());
    assert!(reaches(&g, first, &request, &old).await?);
    assert!(passes(&g, &old, &success(&request)).await?.is_none());
    assert!(reaches(&g, first, &[23], &new).await?);
    assert_eq!(passes(&g, &old, &signed(&request)).await?, Some(first));
    assert!(reaches(&g, first, &[23], &old).await?);
    assert_eq!(g.sessions().await?, 1);
    // The address in between is free, and the way back there is as before.
    let second = passes(&g, &new, &check("serv:clie")).await?;
    let second = second.ok_or_else(|| anyhow::anyhow!("no session"))?;
    assert_ne!(second, first);
    request[19] ^= 1;
    assert!(reaches(&g, second, &request, &new).await?);
    for _ in 0..3 {
        sleep(Duration::from_millis(350)).await;
        assert!(reaches(&g, first, &[23], &old).await?);
        assert!(reaches(&g, second, &request, &new).await?);
    }
    assert_eq!(passes(&g, &new, &signed(&request)).await?, Some(first));
    assert!(reaches(&g, first, &[23], &new).await?);
    g.s.close().await
}
#[tokio::test]
async fn a_new_join_takes_over_the_address_that_the_game_started_from() -> Result<()> {
    let g = Gate::run(&format!("{STRICT}\nudp_session_timeout_secs=1")).await?;
    let [(old, first), (new, _)] = moved(&g).await?;
    for _ in 0..8 {
        sleep(Duration::from_millis(200)).await;
        assert!(reaches(&g, first, &[23], &new).await?);
    }
    g.join("127.0.0.2", "next", "clie").await?;
    let again = check("next:clie");
    assert_eq!(passes(&g, &old, &again).await?, Some(first));
    let accepted = signed_with(&again, &backend_password("next"));
    assert!(reaches(&g, first, &accepted, &old).await?);
    assert!(reaches(&g, first, &[23], &old).await?);
    assert_eq!(passes(&g, &old, &[23]).await?, Some(first));
    // The address that the earlier game was at is free.
    assert!(g.arrives(&new, &check("next:clie")).await?.is_some());
    g.s.close().await
}

/// Plays on at the second address until only the session of the game is left.
async fn settled(g: &Gate) -> Result<[(UdpSocket, SocketAddr); 2]> {
    let [(old, first), (new, second)] = moved(g).await?;
    for _ in 0..8 {
        sleep(Duration::from_millis(200)).await;
        assert!(reaches(g, first, &[23], &new).await?);
    }
    assert_eq!(g.sessions().await?, 1);
    Ok([(old, first), (new, second)])
}
/// The backend accepts a new join at the address that the game started from, and the join
/// cannot have a session of its own anymore.
async fn refused_after_a_move(limits: &str, pause: u64, copied: bool) -> Result<()> {
    let g = Gate::run(&format!("{STRICT}\nudp_session_timeout_secs=1\n{limits}")).await?;
    let [(old, first), (new, _)] = settled(&g).await?;
    g.join("127.0.0.2", "next", "clie").await?;
    let again = check("next:clie");
    let (player, other) = if copied { (&new, &old) } else { (&old, &new) };
    assert_eq!(passes(&g, player, &again).await?, Some(first));
    // It is too old, or it has to make room for another one, or that one has the last place.
    // The backend still plays to the last address that it knows to work.
    for _ in 0..=pause / 200 {
        sleep(Duration::from_millis(200)).await;
        assert!(reaches(&g, first, &[23], &new).await?);
    }
    g.join("127.0.0.2", "more", "clie").await?;
    let mut others = Vec::new();
    for ip in ["127.0.0.7", "127.0.0.8"] {
        let u = g.sender(ip).await?;
        assert!(g.arrives(&u, &check("more:clie")).await?.is_some());
        others.push(u);
    }
    // The client repeats its check until the backend answers, and someone may copy it.
    assert_eq!(passes(&g, player, &again).await?, Some(first));
    if copied {
        assert_eq!(passes(&g, other, &again).await?, Some(first));
    }
    let accepted = signed_with(&again, &backend_password("next"));
    for _ in 0..2 {
        assert!(reaches(&g, first, &accepted, player).await?);
        assert!(reaches(&g, first, &[23], player).await?);
        // The checks of the backend as well.
        assert!(reaches(&g, first, &check("clie:next"), player).await?);
        for data in [&again[..], &[23]] {
            assert_eq!(passes(&g, player, data).await?, Some(first));
        }
    }
    g.s.close().await
}
const REFUSALS: [(&str, u64); 3] = [
    ("signaling_grant_ttl_secs=1", 1100),
    ("max_signaling_grants_per_ip=1", 0),
    ("max_udp_sessions_per_ip=2", 0),
];
#[tokio::test]
async fn a_refused_join_plays_on_from_the_address_that_the_game_started_from() -> Result<()> {
    let [a, b, c] = REFUSALS.map(|(limits, pause)| refused_after_a_move(limits, pause, false));
    tokio::try_join!(a, b, c).map(|_| ())
}
/// Otherwise a copy could take the only session from a player who cannot open another one.
#[tokio::test]
async fn copied_checks_of_a_refused_join_do_not_move_the_session() -> Result<()> {
    let [a, b, c] = REFUSALS.map(|(limits, pause)| refused_after_a_move(limits, pause, true));
    tokio::try_join!(a, b, c).map(|_| ())
}

/// Its first checks may have gone through a session that has ended since.
#[tokio::test]
async fn a_join_that_has_expired_can_still_use_a_session_that_there_is() -> Result<()> {
    let limits = "udp_session_timeout_secs=1\nsignaling_grant_ttl_secs=1";
    let g = Gate::run(&format!("{STRICT}\n{limits}")).await?;
    let [(old, first), (new, _)] = settled(&g).await?;
    g.join("127.0.0.2", "next", "clie").await?;
    for _ in 0..6 {
        sleep(Duration::from_millis(200)).await;
        assert!(reaches(&g, first, &[23], &new).await?);
    }
    // It cannot open one.
    let again = check("next:clie");
    let other = g.sender("127.0.0.3").await?;
    assert!(g.arrives(&other, &again).await?.is_none());
    assert_eq!(passes(&g, &old, &again).await?, Some(first));
    assert!(reaches(&g, first, &[23], &new).await?);
    let accepted = signed_with(&again, &backend_password("next"));
    for data in [&accepted[..], &[23]] {
        assert!(reaches(&g, first, data, &old).await?);
    }
    assert!(g.arrives(&other, &again).await?.is_none());
    g.s.close().await
}

/// Sends to the given local address of the proxy. Returns its socket if the datagram arrives.
async fn passes_to(g: &Gate, from: &UdpSocket, ip: u8, data: &[u8]) -> Result<Option<SocketAddr>> {
    let to = SocketAddr::from(([127, 0, 0, ip], g.media.port()));
    from.send_to(data, to).await?;
    let mut buf = [0; 256];
    let got = timeout(QUIET, g.udp.recv_from(&mut buf)).await;
    let Ok(got) = got else { return Ok(None) };
    let (n, relay) = got?;
    assert_eq!(&buf[24..26], &from.local_addr()?.port().to_be_bytes());
    assert_eq!(&buf[28..n], data);
    Ok(Some(relay))
}
/// Returns the local address of the proxy that a datagram of the backend reaches the client from.
async fn source(g: &Gate, relay: SocketAddr, data: &[u8], to: &UdpSocket) -> Result<Option<u8>> {
    g.udp.send_to(data, relay).await?;
    let mut buf = [0; 256];
    let got = timeout(QUIET, to.recv_from(&mut buf)).await;
    let Ok(got) = got else { return Ok(None) };
    let (n, from) = got?;
    assert_eq!((&buf[..n], from.port()), (data, g.media.port()));
    let SocketAddr::V4(from) = from else {
        return Ok(None);
    };
    Ok(Some(from.ip().octets()[3]))
}
/// Geyser looks only at the client's address and port, and sends to the proxy's socket that
/// brought the latest verified check from there.
#[tokio::test]
async fn one_client_address_has_one_backend_socket_for_all_local_addresses() -> Result<()> {
    for refused in [false, true] {
        let limits = format!("{STRICT}\nsignaling_grant_ttl_secs=1");
        let g = Gate::listen("0.0.0.0", &limits).await?;
        g.join("127.0.0.1", "serv", "clie").await?;
        let player = UdpSocket::bind(LOCAL).await?;
        let first = passes_to(&g, &player, 1, &check("serv:clie")).await?;
        let relay = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
        assert_eq!(source(&g, relay, &[23], &player).await?, Some(1));
        // Copies to another local address neither open a session nor move the game.
        for copy in [&check("serv:clie")[..], &[23], &check("none:clie")] {
            assert_eq!(passes_to(&g, &player, 2, copy).await?, None);
            assert_eq!(source(&g, relay, &[23], &player).await?, Some(1));
        }
        assert_eq!(g.sessions().await?, 1);
        // A new join gets to the backend, and until that accepts it, nothing changes.
        g.join("127.0.0.1", "next", "clie").await?;
        let again = check("next:clie");
        assert_eq!(passes_to(&g, &player, 2, &again).await?, first);
        assert_eq!(source(&g, relay, &[23], &player).await?, Some(1));
        if refused {
            sleep(Duration::from_millis(1100)).await;
        }
        let accepted = signed_with(&again, &backend_password("next"));
        for data in [&accepted[..], &[23], &check("clie:next")] {
            assert_eq!(source(&g, relay, data, &player).await?, Some(2));
        }
        assert_eq!(passes_to(&g, &player, 2, &again).await?, first);
        assert_eq!(passes_to(&g, &player, 1, &[23]).await?, None);
        assert_eq!(g.sessions().await?, 1);
        g.s.close().await?;
    }
    Ok(())
}
/// Two signaling listeners trade names, so the UDP route takes the joins of the other one.
#[tokio::test]
async fn a_reload_that_swaps_signaling_names_ends_the_sessions() -> Result<()> {
    let addr = TcpListener::bind(LOCAL).await?.local_addr()?;
    let backend = TcpListener::bind(LOCAL).await?;
    let g = Gate::run(&format!(
        "{STRICT}\n[[signaling_routes]]\nname='other'\nlisten_addr='{addr}'\ntarget='{}'\nproxy_protocol=true",
        backend.local_addr()?
    ))
    .await?;
    g.join("127.0.0.1", "serv", "clie").await?;
    g.join("127.0.0.1", "next", "clie").await?;
    let player = g.sender("127.0.0.1").await?;
    let first = g.arrives(&player, &check("serv:clie")).await?;
    let relay = first.ok_or_else(|| anyhow::anyhow!("no session"))?;
    let again = check("next:clie");
    assert_eq!(g.arrives(&player, &again).await?, first);
    for (from, to) in [
        ("'other'", "'x'"),
        ("name='bedrock'", "name='other'"),
        ("'x'", "'bedrock'"),
    ] {
        let raw = fs::read_to_string(&g.s.path)?;
        assert!(raw.contains(from));
        fs::write(&g.s.path, raw.replace(from, to))?;
    }
    g.s.app.reload().await?;
    // The earlier join came from a listener that this route no longer takes joins from.
    let accepted = signed_with(&again, &backend_password("next"));
    assert!(!reaches(&g, relay, &accepted, &player).await?);
    assert!(g.arrives(&player, &again).await?.is_none());
    assert_eq!(g.sessions().await?, 0);
    let g = Gate {
        signaling: addr,
        tcp: backend,
        ..g
    };
    g.join("127.0.0.1", "last", "clie").await?;
    assert!(g.arrives(&player, &check("last:clie")).await?.is_some());
    g.s.close().await
}

#[tokio::test]
async fn an_unreachable_backend_is_logged_once() -> Result<()> {
    use tokio::process::Command;
    let dir = tempfile::tempdir()?;
    let (path, sock) = (dir.path().join("proxy.toml"), dir.path().join("admin.sock"));
    let free = || -> Result<SocketAddr> { Ok(std::net::TcpListener::bind(LOCAL)?.local_addr()?) };
    let (addr, target) = (free()?, free()?);
    fs::write(
        &path,
        format!("listen_addr='{addr}'\nadmin_socket={sock:?}\ndry_run=true\n[routes.\"{HOST}\"]\ntarget='{target}'\n"),
    )?;
    let proxy = Command::new(env!("CARGO_BIN_EXE_mc-proxy"))
        .arg("--config")
        .arg(&path)
        .env_remove("RUST_LOG")
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    for _ in 0..5 {
        let mut c = TcpStream::connect(addr).await?;
        c.write_all(&status()).await?;
        let end = timeout(WAIT, c.read(&mut [0])).await?;
        assert!(matches!(end, Ok(0) | Err(_)));
    }
    let pid = proxy.id().ok_or_else(|| anyhow::anyhow!("proxy exited"))?;
    let kill = Command::new("kill").arg(pid.to_string()).status().await?;
    assert!(kill.success());
    let out = timeout(WAIT, proxy.wait_with_output()).await??;
    let log = String::from_utf8(out.stdout)?;
    let lines: Vec<_> = log
        .lines()
        .filter(|l| l.contains("backend unreachable"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    assert!(lines[0].contains(&target.to_string()) && lines[0].contains("refused"));
    Ok(())
}
async fn data(s: &Server, request: Request) -> Result<serde_json::Value> {
    let mut reply = client(&s.sock, request).await?;
    assert_eq!(reply["ok"], true, "{reply}");
    Ok(reply["data"].take())
}
/// Waits for this many listed players.
async fn players(s: &Server, count: usize) -> Result<Vec<serde_json::Value>> {
    for _ in 0..400 {
        let list = data(s, Request::Players { after: 0 }).await?;
        if list["total"] == count {
            return Ok(list["players"].as_array().cloned().unwrap_or_default());
        }
        sleep(Duration::from_millis(5)).await;
    }
    anyhow::bail!("expected {count} players")
}
async fn run(s: &Server) -> Result<u32> {
    let stats = data(s, Request::Stats).await?;
    Ok(u32::try_from(stats["run"].as_u64().unwrap_or(0))?)
}
async fn kinds(s: &Server) -> Result<Vec<String>> {
    let list = data(s, Request::Events { after: 0 }).await?;
    let list = list["events"].as_array().cloned().unwrap_or_default();
    let kinds = list.iter().filter_map(|e| e["kind"].as_str());
    Ok(kinds.map(Into::into).collect())
}
async fn closed(c: &mut TcpStream) -> Result<()> {
    let result = timeout(WAIT, c.read(&mut [0])).await?;
    assert!(matches!(result, Ok(0) | Err(_)));
    Ok(())
}
#[tokio::test]
async fn java_players_are_listed_and_kicked() -> Result<()> {
    let s = Server::run("").await?;
    let (_status, _b) = s
        .accept(&[handshake(HOST, 1), vec![1, 0]].concat(), &s.backend)
        .await?;
    let (mut c, mut b) = s.login().await?;
    let (mut other, mut other_b) = s.login().await?;
    let list = players(&s, 2).await?;
    assert_eq!(
        (&list[0]["name"], &list[0]["kind"]),
        (&"Player".into(), &"java".into())
    );
    assert_eq!(list[0]["route"], HOST);
    let id = list[0]["id"].as_u64().unwrap_or(0);
    let run = run(&s).await?;
    // The number is from before a restart.
    let old = Request::Kick {
        run: run.wrapping_add(1),
        id,
    };
    assert_eq!(client(&s.sock, old).await?["ok"], false);
    data(&s, Request::Kick { run, id }).await?;
    closed(&mut c).await?;
    closed(&mut b).await?;
    players(&s, 1).await?;
    assert_eq!(
        client(&s.sock, Request::Kick { run, id }).await?["ok"],
        false
    );
    other.write_all(b"live").await?;
    assert_eq!(timeout(WAIT, other_b.read_u32()).await??, 0x6c697665);
    let stats = data(&s, Request::Stats).await?;
    assert_eq!((&stats["java"], &stats["bedrock"]), (&1.into(), &0.into()));
    assert_eq!(kinds(&s).await?, ["login", "login", "kick", "logout"]);
    s.close().await
}
#[tokio::test]
async fn a_java_player_is_banned_by_id() -> Result<()> {
    let s = Server::run("").await?;
    let (mut c, _b) = s.login().await?;
    let list = players(&s, 1).await?;
    let ban = |run| Request::BanPlayer {
        run,
        id: list[0]["id"].as_u64().unwrap_or(0),
        ttl_secs: 60,
        reason: "rude".into(),
    };
    let run = run(&s).await?;
    assert_eq!(client(&s.sock, ban(run ^ 1)).await?["ok"], false);
    data(&s, ban(run)).await?;
    closed(&mut c).await?;
    let bans = data(&s, Request::Bans { offset: 0 }).await?;
    assert_eq!(bans["bans"][0]["ip"], "127.0.0.1");
    s.close().await
}
#[tokio::test]
async fn a_manual_ban_disconnects_unless_nothing_is_blocked() -> Result<()> {
    for (extra, ends) in [
        ("", true),
        ("dry_run=true", false),
        ("allowlist_cidrs=['127.0.0.1/32']", false),
    ] {
        let s = Server::run(extra).await?;
        let (mut c, mut b) = s.login().await?;
        players(&s, 1).await?;
        let ban = Request::Ban {
            ip: Ipv4Addr::LOCALHOST,
            ttl_secs: 60,
            reason: "rude\x1b[2J".into(),
            force: true,
        };
        data(&s, ban).await?;
        let bans = data(&s, Request::Bans { offset: 0 }).await?;
        assert_eq!(
            (&bans["total"], &bans["bans"][0]["reason"]),
            (&1.into(), &"rude?[2J".into())
        );
        if ends {
            closed(&mut b).await?;
            closed(&mut c).await?;
        } else {
            c.write_all(b"live").await?;
            assert_eq!(timeout(WAIT, b.read_u32()).await??, 0x6c697665);
        }
        let ip = Ipv4Addr::LOCALHOST;
        data(&s, Request::Unban { ip }).await?;
        assert_eq!(data(&s, Request::Stats).await?["bans"], 0);
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn automatic_bans_are_listed_with_their_reason() -> Result<()> {
    let s = Server::run("").await?;
    s.denied(&login("unknown", "Player"), true).await?;
    let bans = data(&s, Request::Bans { offset: 0 }).await?;
    assert_eq!(bans["bans"][0]["reason"], "hostname");
    assert_eq!(kinds(&s).await?, ["denied", "ban"]);
    s.app.reload().await?;
    fs::write(&s.path, "invalid = [")?;
    assert!(s.app.reload().await.is_err());
    assert_eq!(kinds(&s).await?, ["denied", "ban", "reload", "error"]);
    s.close().await
}
#[tokio::test]
async fn a_long_player_list_fits_a_reply() -> Result<()> {
    let s = Server::run("[limits]\nusername_login_burst=500\nlogin_burst=500").await?;
    let mut open = Vec::new();
    for _ in 0..130 {
        open.push(s.login().await?);
    }
    assert_eq!(players(&s, 130).await?.len(), 100);
    let rest = data(&s, Request::Players { after: 100 }).await?;
    assert_eq!(rest["players"].as_array().map(Vec::len), Some(30));
    s.close().await
}
#[tokio::test]
async fn bedrock_players_are_listed_once_answered_and_stay_away_after_a_kick() -> Result<()> {
    let (s, c, b, addr) = udp(false, false).await?;
    let mut buf = [0; 128];
    c.send(&OPEN).await?;
    let (_, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    // The address may be forged until the backend answers, and even then.
    players(&s, 0).await?;
    // Anybody gets an answer to a ping. Only an open connection makes a player.
    for (reply, count) in [(&b"\x1c pong"[..], 0), (&b"\x84 frames"[..], 1)] {
        b.send_to(reply, peer).await?;
        timeout(WAIT, c.recv(&mut buf)).await??;
        players(&s, count).await?;
    }
    let list = players(&s, 1).await?;
    assert_eq!(
        (&list[0]["kind"], &list[0]["name"]),
        (&"bedrock".into(), &serde_json::Value::Null)
    );
    let id = list[0]["id"].as_u64().unwrap_or(0);
    let run = run(&s).await?;
    // The address may be somebody else's.
    let ban = Request::BanPlayer {
        run,
        id,
        ttl_secs: 60,
        reason: String::new(),
    };
    let refused = client(&s.sock, ban).await?;
    let error = refused["error"].as_str().unwrap_or("");
    assert!(error.contains("can be forged"), "{refused}");
    assert_eq!(data(&s, Request::Stats).await?["bans"], 0);
    data(&s, Request::Kick { run, id }).await?;
    players(&s, 0).await?;
    c.send(&OPEN).await?;
    assert!(timeout(QUIET, b.recv(&mut buf)).await.is_err());
    // Anyone else can still join.
    let other = UdpSocket::bind(LOCAL).await?;
    other.send_to(&OPEN, addr).await?;
    timeout(WAIT, b.recv(&mut buf)).await??;
    s.close().await
}
#[tokio::test]
async fn a_ban_keeps_a_udp_player_away_only_while_it_lasts() -> Result<()> {
    let (s, c, b, _) = udp(false, false).await?;
    let mut buf = [0; 128];
    c.send(&OPEN).await?;
    let (_, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    b.send_to(b"\x84 frames", peer).await?;
    players(&s, 1).await?;
    let ip = Ipv4Addr::LOCALHOST;
    let ban = Request::Ban {
        ip,
        ttl_secs: 60,
        reason: String::new(),
        force: false,
    };
    data(&s, ban).await?;
    players(&s, 0).await?;
    data(&s, Request::Unban { ip }).await?;
    // From the same port, and at once.
    c.send(&OPEN).await?;
    // The backend has read the first request already, so this is the new one.
    let n = timeout(WAIT, b.recv(&mut buf)).await??;
    assert!(buf[..n].ends_with(&OPEN));
    s.close().await
}
/// Runs an admin command as its users do. Returns whether it succeeded, and what it printed.
async fn cli(s: &Server, args: &[&str]) -> Result<(bool, String, String)> {
    let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_mc-proxy"));
    command.arg("--admin-socket").arg(&s.sock).args(args);
    let out = timeout(Duration::from_secs(10), command.output()).await??;
    let text = |bytes| String::from_utf8_lossy(bytes).into_owned();
    Ok((out.status.success(), text(&out.stdout), text(&out.stderr)))
}
#[tokio::test]
async fn admin_commands_print_json_unless_a_person_reads() -> Result<()> {
    let s = Server::run("dry_run=true").await?;
    let (ok, out, error) = cli(&s, &["status"]).await?;
    let json: serde_json::Value = serde_json::from_str(&out)?;
    assert!(
        ok && json["ok"] == true && out.contains("\"active_bans\":0"),
        "{out}"
    );
    assert_eq!((out.lines().count(), &error[..]), (1, ""));
    let (ok, out, error) = cli(&s, &["status", "--human"]).await?;
    assert!(
        ok && out.starts_with("Mode: dry run (nobody is banned)\n"),
        "{out}"
    );
    assert_eq!(error, "");
    let (ok, out, _) = cli(&s, &["--human", "ban", "192.0.2.1", "60", "rude"]).await?;
    assert!(ok);
    let text = "Banned 192.0.2.1 for 1m (reason: rude).\nDry run is on, so the ban is only recorded and nobody is blocked.\n";
    assert_eq!(out, text);
    // After `--`, options are words.
    for reason in ["--json", "--human"] {
        let args = ["--human", "ban", "192.0.2.1", "60", "--", reason];
        let (ok, out, _) = cli(&s, &args).await?;
        assert!(ok && out.contains(&format!("(reason: {reason})")), "{out}");
    }
    // Both fail, and say so in their own place.
    let (ok, out, error) = cli(&s, &["kick", "1", "1"]).await?;
    assert!(!ok && out.contains("\"ok\":false"), "{out}");
    assert_eq!(error.trim(), "Error: admin command failed");
    let (ok, out, error) = cli(&s, &["--human", "kick", "1", "1"]).await?;
    assert_eq!((ok, &out[..]), (false, ""));
    assert_eq!(error, "Error: the proxy has restarted since, look again\n");
    s.close().await
}
#[tokio::test]
async fn servers_follow_the_config_and_are_left_alone() -> Result<()> {
    let s = Server::run("[default_backend]\ntarget='127.0.0.1:9'").await?;
    let list = data(&s, Request::Servers { offset: 0 }).await?;
    // Nobody gets to the default backend as long as hostnames must be known.
    let target = s.backend.local_addr()?.to_string();
    let java = serde_json::json!({
        "names": [HOST], "more": 0, "target": target, "udp": false, "own": false
    });
    let expected = serde_json::json!({ "total": 1, "tcp": 1, "servers": [java] });
    assert_eq!(list, expected);
    let raw = fs::read_to_string(&s.path)?;
    let udp = "[[udp_routes]]\nname='v'\nlisten_addr='127.0.0.1:1'\ntarget='127.0.0.1:2'\nrequire_active_tcp=true\n";
    fs::write(&s.path, format!("strict_hostname=false\n{raw}"))?;
    s.app.reload().await?;
    let list = data(&s, Request::Servers { offset: 0 }).await?;
    assert_eq!(list["servers"][1]["names"][0], "default_backend");
    assert_eq!(list["servers"][1]["target"], "127.0.0.1:9");
    fs::write(&s.path, format!("{raw}{udp}"))?;
    assert!(s.app.reload().await.is_err());
    assert_eq!(data(&s, Request::Servers { offset: 0 }).await?["total"], 2);
    assert!(timeout(QUIET, s.backend.accept()).await.is_err());
    s.close().await
}

#[derive(Clone, Copy, Debug)]
enum Silence {
    Stall,
    Close,
    Reset,
}
const SILENCES: [Silence; 3] = [Silence::Stall, Silence::Close, Silence::Reset];
/// Why connections were refused, in order.
async fn refusals(s: &Server) -> Result<Vec<String>> {
    let list = data(s, Request::Events { after: 0 }).await?;
    let list = list["events"].as_array().cloned().unwrap_or_default();
    let refused = list.iter().filter(|e| e["kind"] == "denied");
    let text = refused.filter_map(|e| e["text"].as_str());
    Ok(text.map(Into::into).collect())
}
/// Sends nothing, and expects to be refused for this reason.
async fn silent(s: &Server, how: Silence, expected: &str) -> Result<()> {
    let before = refusals(s).await?.len();
    let mut c = TcpStream::connect(s.addr).await?;
    match how {
        Silence::Stall => closed(&mut c).await?,
        Silence::Close => {
            c.shutdown().await?;
            closed(&mut c).await?;
        }
        Silence::Reset => {
            socket2::SockRef::from(&c).set_linger(Some(Duration::ZERO))?;
            drop(c);
        }
    }
    for _ in 0..200 {
        if let Some(reason) = refusals(s).await?.get(before) {
            assert_eq!(reason, expected, "{how:?}");
            return Ok(());
        }
        sleep(Duration::from_millis(5)).await;
    }
    anyhow::bail!("{how:?} was not refused")
}
/// The reason for which a client without an excuse is banned.
fn offense(how: Silence) -> &'static str {
    match how {
        Silence::Stall => "handshake_timeout",
        Silence::Close | Silence::Reset => "malformed",
    }
}
/// Waits for the only ban.
async fn banned(s: &Server, reason: &str) -> Result<()> {
    for _ in 0..200 {
        let bans = data(s, Request::Bans { offset: 0 }).await?;
        if bans["total"] == 1 {
            assert_eq!(bans["bans"][0]["reason"], reason);
            return Ok(());
        }
        sleep(Duration::from_millis(5)).await;
    }
    anyhow::bail!("nobody was banned for {reason}")
}
async fn relays(c: &mut TcpStream, b: &mut TcpStream) -> Result<()> {
    c.write_all(b"live").await?;
    assert_eq!(timeout(WAIT, b.read_u32()).await??, 0x6c697665);
    Ok(())
}
const SHORT: &str = "[limits]\nhandshake_timeout_ms=80\nstatus_burst=2\nstatus_per_10s=1";
#[tokio::test]
async fn a_silent_ping_of_a_player_is_not_banned() -> Result<()> {
    for how in SILENCES {
        let s = Server::run(SHORT).await?;
        let (mut c, mut b) = s.login().await?;
        players(&s, 1).await?;
        silent(&s, how, "silent_ping").await?;
        // One old ping may follow it.
        s.denied(FALLBACK, false).await?;
        assert_eq!(refusals(&s).await?, ["silent_ping", "legacy_fallback"]);
        silent(&s, how, "silent_ping").await?;
        assert_eq!(s.fw.active_ban_count().await?, 0);
        relays(&mut c, &mut b).await?;
        // The limit is used up, so this one is banned, which also ends the game.
        silent(&s, how, offense(how)).await?;
        banned(&s, offense(how)).await?;
        closed(&mut b).await?;
        closed(&mut c).await?;
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn silent_pings_and_status_requests_share_a_limit() -> Result<()> {
    let s = Server::run(SHORT).await?;
    let _player = s.login().await?;
    players(&s, 1).await?;
    drop(s.accept(&status(), &s.backend).await?);
    silent(&s, Silence::Close, "silent_ping").await?;
    s.denied(&status(), true).await?;
    banned(&s, "status_rate").await?;
    s.close().await
}
#[tokio::test]
async fn only_a_player_who_sends_nothing_is_excused() -> Result<()> {
    // Nobody plays, or has played until just now, or only asks for the status.
    for before in 0..3 {
        for how in SILENCES {
            let s = Server::run(SHORT).await?;
            let mut open = None;
            match before {
                1 => {
                    drop(s.login().await?);
                    players(&s, 0).await?;
                    active_tcp(&s, 0).await?;
                }
                2 => open = Some(s.accept(&status(), &s.backend).await?),
                _ => {}
            }
            silent(&s, how, offense(how)).await?;
            banned(&s, offense(how)).await?;
            drop(open);
            s.close().await?;
        }
    }
    // A single byte, and a stall after the handshake.
    for (raw, reason) in [
        (vec![16], "handshake_timeout"),
        (handshake(HOST, 1), "post_timeout"),
    ] {
        let s = Server::run(&format!("{SHORT}\npost_handshake_timeout_ms=80")).await?;
        let _player = s.login().await?;
        s.denied(&raw, true).await?;
        banned(&s, reason).await?;
        s.close().await?;
    }
    Ok(())
}
#[tokio::test]
async fn the_first_byte_does_not_extend_the_deadline() -> Result<()> {
    let s = Server::run("[limits]\nhandshake_timeout_ms=1000").await?;
    let _player = s.login().await?;
    let mut c = TcpStream::connect(s.addr).await?;
    let start = tokio::time::Instant::now();
    sleep(Duration::from_millis(700)).await;
    c.write_all(&[16]).await?;
    closed(&mut c).await?;
    // A second deadline would end after 1700 ms.
    assert!(start.elapsed() < Duration::from_millis(1500));
    banned(&s, "handshake_timeout").await?;
    s.close().await
}
#[tokio::test]
async fn a_player_who_leaves_during_a_silent_ping_is_not_banned() -> Result<()> {
    let s = Server::run("[limits]\nhandshake_timeout_ms=1000\nmax_concurrent_handshakes_per_ip=1")
        .await?;
    let player = s.login().await?;
    let mut c = TcpStream::connect(s.addr).await?;
    // There is no room for another one, so the proxy is waiting for data from the first.
    silent(&s, Silence::Stall, "concurrent").await?;
    drop(player);
    active_tcp(&s, 0).await?;
    assert_eq!(refusals(&s).await?, ["concurrent"]);
    closed(&mut c).await?;
    assert_eq!(refusals(&s).await?, ["concurrent", "silent_ping"]);
    assert_eq!(s.fw.active_ban_count().await?, 0);
    s.close().await
}
#[tokio::test]
async fn an_automatic_ban_disconnects_unless_nothing_is_blocked() -> Result<()> {
    for (extra, ends) in [
        ("", true),
        ("dry_run=true", false),
        ("allowlist_cidrs=['127.0.0.1/32']", false),
    ] {
        let s = Server::run(extra).await?;
        let (mut c, mut b) = s.login().await?;
        players(&s, 1).await?;
        s.denied(&[0], ends).await?;
        if ends {
            closed(&mut b).await?;
            closed(&mut c).await?;
            players(&s, 0).await?;
            assert_eq!(kinds(&s).await?[..3], ["login", "denied", "ban"]);
        } else {
            relays(&mut c, &mut b).await?;
        }
        s.close().await?;
    }
    Ok(())
}
