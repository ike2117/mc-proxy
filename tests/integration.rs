use anyhow::{ensure, Result};
use mc_proxy::{
    admin::{client, Request},
    blocklist::{memory::MemoryBlocklist, Blocklist, Ipv4Range},
    geoip::Lookup,
    App,
};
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
                Err(e)
                    if e.downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
                {
                    continue
                }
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
    policy.country_db_path = Some("tests/fixtures/GeoLite2-Country.mmdb".into());
    assert!(Databases::open(&policy).is_err());
    policy.asn_db_path = Some("tests/fixtures/GeoLite2-ASN.mmdb".into());
    let db = Databases::open(&policy)?;
    assert_eq!(db.lookup("192.0.2.1".parse()?), (Some("US"), Some(64512)));
    assert_eq!(db.lookup(Ipv4Addr::LOCALHOST), (None, None));
    policy.asn_db_path = policy.country_db_path.clone();
    assert!(Databases::open(&policy).is_err());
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
    assert!(f.load().await.is_err());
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
    c.connect(other).await?;
    c.send(&OPEN).await?;
    let mut buf = [0; 128];
    let (_, peer) = timeout(WAIT, b.recv_from(&mut buf)).await??;
    assert_eq!(&buf[20..24], &[127, 0, 0, 2]);
    b.send_to(b"pong", peer).await?;
    let (n, from) = timeout(WAIT, c.recv_from(&mut buf)).await??;
    assert_eq!((n, from), (4, other));
    s.close().await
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
            let mut stream = bytes;
            let Err(violation) = Frame::<517>::handshake(&mut stream, 512, ban, WAIT).await else {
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
    b.write_all(b"motd").await?;
    let mut reply = [0; 4];
    timeout(WAIT, c.read_exact(&mut reply)).await??;
    assert_eq!(&reply, b"motd");
    // The offer follows on the same connection without a second header.
    c.write_all(OFFER).await?;
    let mut out = vec![0; OFFER.len()];
    timeout(WAIT, b.read_exact(&mut out)).await??;
    assert_eq!(out, OFFER);
    let status = client(&s.sock, Request::Status).await?;
    assert_eq!(status["data"]["active_signaling"], 1);
    // One connection cannot send joins without end.
    c.write_all(&[b'x'; 64 * 1024]).await?;
    let mut rest = Vec::new();
    timeout(WAIT, b.read_to_end(&mut rest)).await??;
    assert_eq!(rest.len(), 64 * 1024 - OFFER.len());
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
