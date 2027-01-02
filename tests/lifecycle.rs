//! Reproduce shutdown and batching races without depending on nft process timing.
use anyhow::Result;
use async_trait::async_trait;
use mc_proxy::{
    blocklist::{Blocklist, Full, Ipv4Range, RECLAIM},
    config::Config,
    App,
};
use std::{
    fs,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream},
    sync::Notify,
    time::{sleep, timeout, Instant},
};

const WAIT: Duration = Duration::from_secs(2);
#[derive(Default)]
struct Firewall {
    installed: AtomicBool,
    fail_apply: AtomicBool,
    fail_cleanup: AtomicBool,
    fail_batch: AtomicBool,
    applied: Notify,
    pause_apply: AtomicBool,
    pause_cleanup: AtomicBool,
    cleaning: Notify,
    batch: Notify,
    release: Notify,
}
#[async_trait]
impl Blocklist for Firewall {
    async fn init(&self) -> Result<()> {
        Ok(())
    }
    async fn sync_allowlist_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn sync_external_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn apply(&self, _: &Config, _: &[Ipv4Range], _: &[Ipv4Range], _: bool) -> Result<()> {
        self.installed.store(true, Ordering::Release);
        self.applied.notify_one();
        anyhow::ensure!(
            !self.fail_apply.load(Ordering::Acquire),
            "failed after installation"
        );
        if self.pause_apply.load(Ordering::Acquire) {
            std::future::pending::<()>().await
        }
        Ok(())
    }
    async fn ban_ipv4(&self, _: Ipv4Addr, _: Duration, _: &str) -> Result<()> {
        anyhow::bail!("expected automatic batch")
    }
    async fn ban_batch(&self, entries: &[(Ipv4Addr, Duration)]) -> Result<Vec<Instant>> {
        assert_eq!(entries, &[(Ipv4Addr::LOCALHOST, Duration::from_secs(1800))]);
        self.batch.notify_one();
        anyhow::ensure!(
            !self.fail_batch.load(Ordering::Acquire),
            "simulated batch error"
        );
        self.release.notified().await;
        Ok(vec![Instant::now(); entries.len()])
    }
    async fn unban_ipv4(&self, _: Ipv4Addr) -> Result<()> {
        Ok(())
    }
    async fn active_ban_count(&self) -> Result<usize> {
        Ok(0)
    }
    async fn cleanup(&self) -> Result<()> {
        anyhow::ensure!(!self.fail_cleanup.load(Ordering::Acquire), "cleanup failed");
        self.installed.store(false, Ordering::Release);
        if self.pause_cleanup.load(Ordering::Acquire) {
            self.cleaning.notify_one();
            self.release.notified().await;
        }
        Ok(())
    }
}
// Reserving a port by binding and releasing it races with other processes and with
// child processes that briefly inherit the socket. Give each proxy its own loopback
// address and a fixed port below the ephemeral range instead.
fn listen_ip() -> Ipv4Addr {
    static NEXT: AtomicU8 = AtomicU8::new(2);
    let [_, _, hi, lo] = std::process::id().to_be_bytes();
    Ipv4Addr::new(127, hi, lo, NEXT.fetch_add(1, Ordering::Relaxed))
}
async fn fixture(dry: bool) -> Result<(tempfile::TempDir, Arc<Firewall>, Arc<App>)> {
    fixture_with(dry).await
}
async fn fixture_with<F: Blocklist + Default + 'static>(
    dry: bool,
) -> Result<(tempfile::TempDir, Arc<F>, Arc<App>)> {
    let dir = tempfile::tempdir()?;
    let addr = std::net::SocketAddrV4::new(listen_ip(), 20565);
    let path = dir.path().join("proxy.toml");
    let sock = dir.path().join("admin.sock");
    fs::write(&path,format!("listen_addr='{addr}'\nadmin_socket={sock:?}\ndry_run={dry}\n[routes.test]\ntarget='127.0.0.1:25566'"))?;
    let fw = Arc::new(F::default());
    let app = App::start(path, fw.clone()).await?;
    Ok((dir, fw, app))
}

#[tokio::test]
async fn shutdown_cleans_up_interrupted_activation() -> Result<()> {
    let (dir, fw, app) = fixture(true).await?;
    fw.pause_apply.store(true, Ordering::Release);
    let daemon = tokio::spawn(app.clone().serve());
    for _ in 0..100 {
        if dir.path().join("admin.sock").exists() {
            break;
        }
        sleep(Duration::from_millis(5)).await;
    }
    let path = dir.path().join("proxy.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace("dry_run=true", "dry_run=false"),
    )?;
    let shared = app.clone();
    let reload = tokio::spawn(async move { shared.reload().await });
    timeout(WAIT, fw.applied.notified()).await?;
    assert!(fw.installed.load(Ordering::Acquire));
    assert!(app.state.load().config.dry_run);
    reload.abort();
    assert!(reload.await.is_err());
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    assert!(!fw.installed.load(Ordering::Acquire));
    Ok(())
}

#[tokio::test]
async fn duplicate_bans_wait_for_one_kernel_commit() -> Result<()> {
    let (_dir, fw, app) = fixture(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let addr = app.state.load().config.listen_addr;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(TcpStream::connect(addr).await?)
    }
    for (i, c) in clients.iter_mut().enumerate() {
        // Mix 900s oversize violations with an 1800s malformed frame.
        c.write_all(if i == 1 { &[0] } else { &[0x81, 4] }).await?
    }
    timeout(WAIT, fw.batch.notified()).await?;
    assert!(
        timeout(Duration::from_millis(30), clients[0].read(&mut [0]))
            .await
            .is_err()
    );
    fw.release.notify_one();
    for c in &mut clients {
        assert_eq!(timeout(WAIT, c.read(&mut [0])).await??, 0);
    }
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    Ok(())
}

#[tokio::test]
async fn failed_activation_rolls_back_before_returning() -> Result<()> {
    let (dir, fw, app) = fixture(true).await?;
    fw.fail_apply.store(true, Ordering::Release);
    let path = dir.path().join("proxy.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace("dry_run=true", "dry_run=false"),
    )?;
    assert!(app.reload().await.is_err());
    assert!(!fw.installed.load(Ordering::Acquire));
    assert!(app.state.load().config.dry_run);
    app.stop.cancel();
    assert!(app
        .ban(Ipv4Addr::LOCALHOST, 30, "test", false)
        .await
        .is_err());
    assert!(app.unban(Ipv4Addr::LOCALHOST).await.is_err());
    Ok(())
}

#[tokio::test]
async fn failed_batch_wakes_all_waiters_and_worker_recovers() -> Result<()> {
    let (_dir, fw, app) = fixture(false).await?;
    fw.fail_batch.store(true, Ordering::Release);
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let addr = app.state.load().config.listen_addr;
    let mut clients = Vec::new();
    for _ in 0..3 {
        clients.push(TcpStream::connect(addr).await?)
    }
    for c in &mut clients {
        c.write_all(&[0]).await?
    }
    for c in &mut clients {
        assert_eq!(timeout(WAIT, c.read(&mut [0])).await??, 0);
    }
    timeout(WAIT, fw.batch.notified()).await?;
    fw.fail_batch.store(false, Ordering::Release);
    let mut client = TcpStream::connect(addr).await?;
    client.write_all(&[0]).await?;
    timeout(WAIT, fw.batch.notified()).await?;
    fw.release.notify_one();
    assert_eq!(timeout(WAIT, client.read(&mut [0])).await??, 0);
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    Ok(())
}

#[tokio::test]
async fn status_waits_for_mode_publication() -> Result<()> {
    use mc_proxy::admin::{client, Request};
    let (dir, fw, app) = fixture(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let path = dir.path().join("proxy.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace("dry_run=false", "dry_run=true"),
    )?;
    fw.pause_cleanup.store(true, Ordering::Release);
    let shared = app.clone();
    let reload = tokio::spawn(async move { shared.reload().await });
    timeout(WAIT, fw.cleaning.notified()).await?;
    let socket = dir.path().join("admin.sock");
    let status = client(&socket, Request::Status);
    tokio::pin!(status);
    assert!(timeout(Duration::from_millis(30), &mut status)
        .await
        .is_err());
    fw.release.notify_one();
    timeout(WAIT, reload).await???;
    assert_eq!(timeout(WAIT, status).await??["data"]["dry_run"], true);
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    Ok(())
}

#[tokio::test]
async fn expired_waiter_is_reported_when_worker_finishes() -> Result<()> {
    let (_dir, fw, app) = fixture(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let addr = app.state.load().config.listen_addr;
    let mut client = TcpStream::connect(addr).await?;
    client.write_all(&[0]).await?;
    timeout(WAIT, fw.batch.notified()).await?;
    tokio::time::pause();
    tokio::time::advance(Duration::from_secs(9)).await;
    tokio::time::resume();
    assert_eq!(timeout(WAIT, client.read(&mut [0])).await??, 0);
    fw.release.notify_one();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let metrics_addr = listener.local_addr()?;
    let server = tokio::spawn(mc_proxy::metrics::listen(app.clone(), listener));
    // A released firewall call can finish after the first scrape.
    timeout(WAIT, async {
        loop {
            let mut metrics = TcpStream::connect(metrics_addr).await?;
            metrics.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
            let mut response = String::new();
            metrics.read_to_string(&mut response).await?;
            if response
                .lines()
                .any(|line| line == r#"mc_proxy_drops_total{reason="ban_wait_expired"} 1"#)
            {
                return Ok::<_, std::io::Error>(());
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    app.stop.cancel();
    timeout(WAIT, server).await???;
    timeout(WAIT, daemon).await???;
    Ok(())
}

#[tokio::test]
async fn rollback_failure_preserves_activation_error() -> Result<()> {
    let (dir, fw, app) = fixture(true).await?;
    fw.fail_apply.store(true, Ordering::Release);
    fw.fail_cleanup.store(true, Ordering::Release);
    let path = dir.path().join("proxy.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)?.replace("dry_run=true", "dry_run=false"),
    )?;
    let error = app.reload().await.unwrap_err();
    assert_eq!(error.to_string(), "failed after installation");
    assert!(app.state.load().config.dry_run);
    assert!(fw.installed.load(Ordering::Acquire));
    Ok(())
}

#[tokio::test]
async fn startup_feed_can_be_interrupted() -> Result<()> {
    use tokio::process::Command;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proxy.toml");
    let stalled = TcpListener::bind("127.0.0.1:0").await?;
    fs::write(
        &path,
        format!(
            r#"listen_addr="127.0.0.1:25565"
admin_socket={:?}
dry_run=true
[routes.test]
target="127.0.0.1:25566"
[external_blocklists]
enabled=true
sources=["https://{}"]
"#,
            dir.path().join("admin.sock"),
            stalled.local_addr()?
        ),
    )?;
    for signal in ["-TERM", "-INT"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mc-proxy"))
            .arg("--config")
            .arg(&path)
            .env("NO_PROXY", "127.0.0.1")
            .kill_on_drop(true)
            .spawn()?;
        let (connection, _) = timeout(WAIT, stalled.accept()).await??;
        let pid = child
            .id()
            .ok_or_else(|| anyhow::anyhow!("proxy exited early"))?;
        assert!(Command::new("kill")
            .arg(signal)
            .arg(pid.to_string())
            .status()
            .await?
            .success());
        assert!(timeout(WAIT, child.wait()).await??.success());
        drop(connection);
        // The interrupted attempt is on record, and would delay the next one.
        fs::remove_file(dir.path().join("admin.sock.feeds"))?;
    }
    Ok(())
}

// The real binary starts without a list that it cannot download. A restart does not ask again
// at once, and the signals still work.
#[tokio::test]
async fn unreachable_feed_does_not_stop_startup() -> Result<()> {
    use tokio::process::Command;
    let dir = tempfile::tempdir()?;
    let (path, sock) = (dir.path().join("proxy.toml"), dir.path().join("admin.sock"));
    let peer = TcpListener::bind("127.0.0.1:0").await?;
    let listen = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    fs::write(
        &path,
        format!(
            "listen_addr='{listen}'\nadmin_socket={sock:?}\ndry_run=true\n[routes.test]\n\
             target='127.0.0.1:25566'\n[external_blocklists]\nenabled=true\nsources=['https://{}/']",
            peer.local_addr()?
        ),
    )?;
    for (signal, asked) in [("-TERM", true), ("-INT", false)] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mc-proxy"))
            .arg("--config")
            .arg(&path)
            .env("NO_PROXY", "127.0.0.1")
            .kill_on_drop(true)
            .spawn()?;
        if asked {
            drop(timeout(WAIT, peer.accept()).await??);
        }
        timeout(WAIT, async {
            while !sock.exists() {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        if !asked {
            let again = timeout(Duration::from_millis(200), peer.accept()).await;
            assert!(again.is_err());
        }
        let pid = child
            .id()
            .ok_or_else(|| anyhow::anyhow!("proxy exited early"))?;
        let mut kill = Command::new("kill");
        assert!(kill
            .args([signal, &pid.to_string()])
            .status()
            .await?
            .success());
        assert!(timeout(WAIT, child.wait()).await??.success());
    }
    Ok(())
}

// A blocking call such as getaddrinfo cannot be cancelled. Opening a FIFO without
// a writer blocks the config reader the same way without depending on a resolver.
#[tokio::test]
async fn blocked_startup_thread_does_not_delay_exit() -> Result<()> {
    use tokio::process::Command;
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("proxy.toml");
    assert!(Command::new("mkfifo").arg(&path).status().await?.success());
    for signal in ["-TERM", "-INT"] {
        let mut child = Command::new(env!("CARGO_BIN_EXE_mc-proxy"))
            .arg("--config")
            .arg(&path)
            .kill_on_drop(true)
            .spawn()?;
        let pid = child
            .id()
            .ok_or_else(|| anyhow::anyhow!("proxy exited early"))?;
        // Opening the write end succeeds only once the proxy is reading. Hold it
        // open so the reader stays blocked.
        let writer = timeout(WAIT, async {
            loop {
                match tokio::net::unix::pipe::OpenOptions::new().open_sender(&path) {
                    Ok(writer) => return writer,
                    Err(_) => sleep(Duration::from_millis(5)).await,
                }
            }
        })
        .await?;
        assert!(Command::new("kill")
            .arg(signal)
            .arg(pid.to_string())
            .status()
            .await?
            .success());
        assert!(timeout(WAIT, child.wait()).await??.success());
        drop(writer);
    }
    Ok(())
}

#[tokio::test]
async fn shutdown_during_initial_apply_is_clean() -> Result<()> {
    let (dir, fw, app) = fixture(false).await?;
    fw.pause_apply.store(true, Ordering::Release);
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    assert!(!fw.installed.load(Ordering::Acquire));
    assert!(!dir.path().join("admin.sock").exists());

    // A failed cleanup or a genuine startup failure must still be reported.
    let (_dir, fw, app) = fixture(false).await?;
    fw.pause_apply.store(true, Ordering::Release);
    fw.fail_cleanup.store(true, Ordering::Release);
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    app.stop.cancel();
    let error = timeout(WAIT, daemon).await??.unwrap_err();
    assert_eq!(error.to_string(), "cleanup failed");
    let (_dir, fw, app) = fixture(false).await?;
    fw.fail_apply.store(true, Ordering::Release);
    let error = timeout(WAIT, app.serve()).await?.unwrap_err();
    assert_eq!(error.to_string(), "failed after installation");
    Ok(())
}

/// A ban set whose free slots are controlled by the test.
#[derive(Default)]
struct Crowded {
    free: AtomicUsize,
    applied: Notify,
    refused: Notify,
}
impl Crowded {
    fn take(&self, wanted: usize) -> usize {
        let taken = self.free.load(Ordering::Acquire).min(wanted);
        self.free.fetch_sub(taken, Ordering::AcqRel);
        if taken < wanted {
            self.refused.notify_one();
        }
        taken
    }
}
#[async_trait]
impl Blocklist for Crowded {
    async fn init(&self) -> Result<()> {
        Ok(())
    }
    async fn sync_allowlist_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn sync_external_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn apply(&self, _: &Config, _: &[Ipv4Range], _: &[Ipv4Range], _: bool) -> Result<()> {
        self.applied.notify_one();
        Ok(())
    }
    async fn ban_ipv4(&self, _: Ipv4Addr, _: Duration, _: &str) -> Result<()> {
        if self.take(1) == 0 {
            return Err(Full.into());
        }
        Ok(())
    }
    async fn ban_batch(&self, entries: &[(Ipv4Addr, Duration)]) -> Result<Vec<Instant>> {
        Ok(vec![Instant::now(); self.take(entries.len())])
    }
    async fn unban_ipv4(&self, _: Ipv4Addr) -> Result<()> {
        Ok(())
    }
    async fn active_ban_count(&self) -> Result<usize> {
        Ok(0)
    }
    async fn cleanup(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn full_ban_set_retry_does_not_block_other_changes() -> Result<()> {
    let (_dir, fw, app) = fixture_with::<Crowded>(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let mut client = TcpStream::connect(app.state.load().config.listen_addr).await?;
    client.write_all(&[0]).await?;
    timeout(WAIT, fw.refused.notified()).await?;
    // The worker is now waiting for a slot. It must not hold the change lock.
    timeout(RECLAIM / 2, app.unban(Ipv4Addr::LOCALHOST)).await??;
    fw.free.store(1, Ordering::Release);
    assert_eq!(timeout(WAIT, client.read(&mut [0])).await??, 0);
    assert_eq!(fw.free.load(Ordering::Acquire), 0, "slot was not reused");
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    Ok(())
}

/// A player with this last byte in their address, and their connection to the backend.
async fn play(addr: SocketAddr, backend: &TcpListener, ip: u8) -> Result<[TcpStream; 2]> {
    let mut c = from(addr, ip).await?;
    c.write_all(b"\x0a\0\x01\x04test\0\0\x02\x15\0\x03Bob\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0")
        .await?;
    let (mut b, _) = timeout(WAIT, backend.accept()).await??;
    timeout(WAIT, b.read_exact(&mut [0; 33])).await??;
    Ok([c, b])
}
async fn from(addr: SocketAddr, ip: u8) -> Result<TcpStream> {
    let socket = TcpSocket::new_v4()?;
    socket.bind((Ipv4Addr::new(127, 0, 0, ip), 0).into())?;
    Ok(socket.connect(addr).await?)
}
#[tokio::test]
async fn only_committed_bans_disconnect() -> Result<()> {
    let (dir, fw, app) = fixture_with::<Crowded>(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let backend = TcpListener::bind("127.0.0.1:0").await?;
    let path = dir.path().join("proxy.toml");
    let target = backend.local_addr()?.to_string();
    let config = fs::read_to_string(&path)?.replace("127.0.0.1:25566", &target);
    fs::write(&path, config)?;
    app.reload().await?;
    let addr = app.state.load().config.listen_addr.into();
    let [mut c1, mut b1] = play(addr, &backend, 1).await?;
    let [mut c2, mut b2] = play(addr, &backend, 2).await?;
    fw.free.store(1, Ordering::Release);
    let mut offenders = [from(addr, 1).await?, from(addr, 2).await?];
    for c in &mut offenders {
        c.write_all(&[0]).await?;
    }
    timeout(WAIT, fw.refused.notified()).await?;
    assert_eq!(timeout(WAIT, b1.read(&mut [0])).await??, 0);
    assert_eq!(timeout(WAIT, c1.read(&mut [0])).await??, 0);
    c2.write_all(b"live").await?;
    assert_eq!(timeout(WAIT, b2.read_u32()).await??, 0x6c697665);
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    Ok(())
}

#[tokio::test]
async fn manual_ban_waits_for_expired_slots() -> Result<()> {
    let (_dir, fw, app) = fixture_with::<Crowded>(false).await?;
    let shared = app.clone();
    let ban =
        tokio::spawn(async move { shared.ban(Ipv4Addr::LOCALHOST, 60, "manual", false).await });
    timeout(WAIT, fw.refused.notified()).await?;
    timeout(RECLAIM / 2, app.unban(Ipv4Addr::LOCALHOST)).await??;
    fw.free.store(1, Ordering::Release);
    timeout(WAIT, ban).await???;
    let error = timeout(WAIT, app.ban(Ipv4Addr::LOCALHOST, 60, "manual", false))
        .await?
        .unwrap_err();
    assert!(error.is::<Full>());
    Ok(())
}

/// A ban set whose listing finishes only when the test allows it.
#[derive(Default)]
struct SlowListing {
    applied: Notify,
    listing: Notify,
    listings: AtomicUsize,
    release: Notify,
}
#[async_trait]
impl Blocklist for SlowListing {
    async fn init(&self) -> Result<()> {
        Ok(())
    }
    async fn sync_allowlist_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn sync_external_ranges(&self, _: &[Ipv4Range]) -> Result<()> {
        Ok(())
    }
    async fn apply(&self, _: &Config, _: &[Ipv4Range], _: &[Ipv4Range], _: bool) -> Result<()> {
        self.applied.notify_one();
        Ok(())
    }
    async fn ban_ipv4(&self, _: Ipv4Addr, _: Duration, _: &str) -> Result<()> {
        Ok(())
    }
    async fn unban_ipv4(&self, _: Ipv4Addr) -> Result<()> {
        Ok(())
    }
    async fn active_ban_count(&self) -> Result<usize> {
        self.listings.fetch_add(1, Ordering::AcqRel);
        self.listing.notify_one();
        self.release.notified().await;
        Ok(7)
    }
    async fn cleanup(&self) -> Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn slow_listing_reaches_every_caller_without_blocking_changes() -> Result<()> {
    use mc_proxy::admin::{client, Request};
    let (dir, fw, app) = fixture_with::<SlowListing>(false).await?;
    let daemon = tokio::spawn(app.clone().serve());
    timeout(WAIT, fw.applied.notified()).await?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let metrics_addr = listener.local_addr()?;
    let server = tokio::spawn(mc_proxy::metrics::listen(app.clone(), listener));
    let socket = dir.path().join("admin.sock");
    let path = socket.clone();
    let first = tokio::spawn(async move { client(&path, Request::Status).await });
    timeout(WAIT, fw.listing.notified()).await?;
    let mut scrapes = Vec::new();
    for _ in 0..3 {
        let mut c = TcpStream::connect(metrics_addr).await?;
        c.write_all(b"GET /metrics HTTP/1.0\r\n\r\n").await?;
        scrapes.push(c);
    }
    // Let the scrapes queue behind the listing in progress.
    sleep(Duration::from_millis(100)).await;
    for _ in 0..2 {
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(29)).await;
        tokio::time::resume();
        timeout(WAIT, app.ban(Ipv4Addr::LOCALHOST, 60, "manual", true)).await??;
        timeout(WAIT, app.unban(Ipv4Addr::LOCALHOST)).await??;
        fw.release.notify_one();
        if fw.listings.load(Ordering::Acquire) == 1 {
            timeout(WAIT, fw.listing.notified()).await?;
        }
    }
    assert_eq!(timeout(WAIT, first).await???["data"]["active_bans"], 7);
    for mut c in scrapes {
        let mut body = String::new();
        timeout(WAIT, c.read_to_string(&mut body)).await??;
        assert!(body.contains("mc_proxy_active_bans 7\n"), "{body}");
    }
    // The queued scrapes shared one listing.
    assert_eq!(fw.listings.load(Ordering::Acquire), 2);

    // Leaving live mode waits for the listing but must not hold up bans.
    let path = socket.clone();
    let pending = tokio::spawn(async move { client(&path, Request::Status).await });
    timeout(WAIT, fw.listing.notified()).await?;
    let config = dir.path().join("proxy.toml");
    let text = fs::read_to_string(&config)?;
    fs::write(&config, text.replace("dry_run=false", "dry_run=true"))?;
    let shared = app.clone();
    let reload = tokio::spawn(async move { shared.reload().await });
    sleep(Duration::from_millis(100)).await;
    assert!(!reload.is_finished());
    timeout(WAIT, app.ban(Ipv4Addr::LOCALHOST, 60, "manual", true)).await??;
    // Nor may the unfinished listing hold up shutdown.
    reload.abort();
    app.stop.cancel();
    timeout(WAIT, daemon).await???;
    timeout(WAIT, server).await???;
    assert!(timeout(WAIT, pending).await??.is_err());
    Ok(())
}
