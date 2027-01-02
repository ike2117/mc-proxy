#![forbid(unsafe_code)]
#![deny(warnings)]
#![deny(clippy::all)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub mod admin;
mod bans;
use std::sync::atomic::{AtomicBool, Ordering};
pub mod blocklist;
pub mod config;
pub mod feed_cache;
pub mod feeds;
pub mod geoip;
mod grants;
mod http;
pub mod human;
pub mod mc_protocol;
pub mod metrics;
pub mod ppv2;
pub mod proxy;
pub mod ratelimit;
mod roam;
mod signaling;
pub mod stun;
mod tracker;
pub mod tui;
pub mod udp_proxy;
mod wireguard;

use anyhow::{ensure, Result};
use arc_swap::ArcSwap;
use blocklist::{contains, memory::MemoryBlocklist, Blocklist, Full, Ipv4Range, RECLAIM, RETRIES};
use config::Config;
use feeds::{Loaded, Purpose};
use ratelimit::{Counts, Rates};
use std::{
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, OnceLock},
    time::Duration,
};
use tokio::{net::TcpListener, sync::Mutex, task::JoinSet, time::Instant};
use tokio_util::sync::CancellationToken;

pub struct RuntimeState {
    pub config: Config,
    db: Arc<dyn geoip::Lookup>,
    allow: Vec<Ipv4Range>,
    pub external: Vec<Ipv4Range>,
    /// When to refresh `external`. `None` while there is nothing to refresh.
    refresh_at: Option<Instant>,
    pub firewall: Arc<dyn Blocklist>,
    /// What `attach` lists of the config. Built when it first asks.
    servers: OnceLock<admin::Servers>,
}
impl RuntimeState {
    /// Reads the config and opens its databases.
    async fn read(
        path: PathBuf,
        lookup: Option<Arc<dyn geoip::Lookup>>,
    ) -> Result<(Config, Arc<dyn geoip::Lookup>)> {
        tokio::task::spawn_blocking(move || -> Result<_> {
            let c = Config::read(&path)?;
            let db: Arc<dyn geoip::Lookup> = match lookup {
                Some(db) => db,
                None => Arc::new(geoip::Databases::open(&c.geoip)?),
            };
            Ok((c, db))
        })
        .await?
    }
    fn new(
        config: Config,
        db: Arc<dyn geoip::Lookup>,
        loaded: &mut Loaded,
        firewall: Arc<dyn Blocklist>,
    ) -> Self {
        Self {
            allow: feeds::merge(&config.allowlist_cidrs),
            config,
            db,
            external: std::mem::take(&mut loaded.ranges),
            refresh_at: loaded.due,
            firewall,
            servers: OnceLock::new(),
        }
    }
    pub fn allowed(&self, ip: Ipv4Addr) -> bool {
        contains(&self.allow, ip)
    }
    pub fn geo_blocked(&self, ip: Ipv4Addr) -> bool {
        !self.allowed(ip) && self.config.geoip.blocked(ip, self.db.as_ref())
    }
}
fn firewall(
    config: &Config,
    live: &Arc<dyn Blocklist>,
    dry: &Arc<MemoryBlocklist>,
) -> Arc<dyn Blocklist> {
    if config.dry_run {
        dry.clone()
    } else {
        live.clone()
    }
}
// A shutdown request interrupted the operation. This is not a failure.
#[derive(Debug)]
struct Stopping;
impl std::fmt::Display for Stopping {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("proxy stopping")
    }
}
impl std::error::Error for Stopping {}
// While an allowlist replacement is committing, protect both generations.
// The reload lock guarantees only one pending generation, including on abort.
struct PendingAllow<'a>(&'a parking_lot::Mutex<Vec<Ipv4Range>>);
impl Drop for PendingAllow<'_> {
    fn drop(&mut self) {
        self.0.lock().clear();
    }
}
// Weak, so that a cached count does not keep a replaced feed in memory.
struct Report {
    started: Instant,
    state: std::sync::Weak<RuntimeState>,
    bans: Result<usize, String>,
}
pub struct App {
    path: PathBuf,
    live: Arc<dyn Blocklist>,
    dry: Arc<MemoryBlocklist>,
    lookup: Option<Arc<dyn geoip::Lookup>>,
    feeds: feed_cache::Cache,
    pub state: ArcSwap<RuntimeState>,
    changes: Mutex<()>,
    pending_allow: parking_lot::Mutex<Vec<Ipv4Range>>,
    reporting: Mutex<Option<Report>>,
    reload_lock: Mutex<()>,
    live_owned: AtomicBool,
    bans: bans::Bans,
    voice: Counts,
    reloading: tokio::sync::watch::Sender<()>,
    reloaded: tokio::sync::watch::Sender<()>,
    pub active: Counts,
    handshakes: Counts,
    signaling: Counts,
    grants: grants::Grants,
    rates: parking_lot::Mutex<Rates>,
    udp: udp_proxy::Quota,
    metrics: metrics::Metrics,
    tracker: tracker::Tracker,
    wireguard: wireguard::Wireguard,
    started: Instant,
    outages: proxy::Outages,
    pub stop: CancellationToken,
}
impl App {
    pub async fn start(path: PathBuf, live: Arc<dyn Blocklist>) -> Result<Arc<Self>> {
        Self::with_lookup(path, live, None).await
    }
    pub async fn with_lookup(
        path: PathBuf,
        live: Arc<dyn Blocklist>,
        lookup: Option<Arc<dyn geoip::Lookup>>,
    ) -> Result<Arc<Self>> {
        let dry = Arc::new(MemoryBlocklist::default());
        let feeds = feed_cache::Cache::new()?;
        let (config, db) = RuntimeState::read(path.clone(), lookup.clone()).await?;
        let (lists, file) = (&config.external_blocklists, config.feed_file());
        let mut loaded = lists.load(&feeds, &file, Purpose::Startup).await?;
        let firewall = firewall(&config, &live, &dry);
        let state = RuntimeState::new(config, db, &mut loaded, firewall);
        feeds.publish(loaded);
        feeds.store(&file).await;
        let rates = parking_lot::Mutex::new(Rates::new(&state.config.limits));
        Ok(Arc::new(Self {
            path,
            live,
            dry,
            lookup,
            feeds,
            state: ArcSwap::from_pointee(state),
            changes: Mutex::new(()),
            pending_allow: Default::default(),
            reporting: Mutex::new(None),
            reload_lock: Mutex::new(()),
            live_owned: AtomicBool::new(false),
            bans: Default::default(),
            voice: Counts::default(),
            reloading: tokio::sync::watch::channel(()).0,
            reloaded: tokio::sync::watch::channel(()).0,
            active: Counts::default(),
            handshakes: Counts::default(),
            signaling: Counts::default(),
            grants: Default::default(),
            rates,
            udp: Default::default(),
            metrics: Default::default(),
            tracker: Default::default(),
            wireguard: Default::default(),
            started: Instant::now(),
            outages: Default::default(),
            stop: CancellationToken::new(),
        }))
    }
    /// Loads the next state. Before it touches any blocklist, it checks that the config can
    /// replace the old one without a restart.
    async fn load_next(&self, old: &RuntimeState) -> Result<(RuntimeState, Loaded)> {
        let (config, db) = RuntimeState::read(self.path.clone(), self.lookup.clone()).await?;
        if !config.same_listeners(&old.config) {
            tracing::warn!("listener changes require restart");
            anyhow::bail!("listener changes require restart")
        }
        let (lists, file) = (&config.external_blocklists, config.feed_file());
        let mut loaded = lists.load(&self.feeds, &file, Purpose::Reload).await?;
        let firewall = firewall(&config, &self.live, &self.dry);
        let next = RuntimeState::new(config, db, &mut loaded, firewall);
        Ok((next, loaded))
    }
    pub async fn reload(&self) -> Result<()> {
        let _reload = self.reload_lock.lock().await;
        if let Err(e) = self.replace().await {
            self.tracker.event("error", None, &format!("reload: {e:#}"));
            return Err(e);
        }
        self.tracker.event("reload", None, "configuration reloaded");
        // A slow disk then holds up neither bans nor reports.
        let file = self.state.load().config.feed_file();
        self.feeds.store(&file).await;
        tracing::info!("configuration reloaded");
        Ok(())
    }
    /// Loads the config and puts it to use. The caller holds the reload lock.
    async fn replace(&self) -> Result<()> {
        // Take over from a scheduled download instead of waiting for it.
        self.reloading.send_replace(());
        let old = self.state.load_full();
        let (next, loaded) = tokio::select! {
            _ = self.stop.cancelled() => anyhow::bail!("proxy stopping"),
            result = self.load_next(&old) => result?,
        };
        ensure!(!self.stop.is_cancelled(), "proxy stopping");
        let switched = old.config.dry_run != next.config.dry_run;
        // Listing live bans can take many seconds. When leaving live mode, wait for
        // it before blocking bans. Dry-run listings are immediate, so when entering
        // live mode, keep reports available until the firewall is installed.
        let mut reports = None;
        if switched && next.config.dry_run {
            reports = Some(self.reporting.lock().await);
        }
        let _mode = if switched {
            Some(self.changes.lock().await)
        } else {
            None
        };
        let _pending = if !switched && old.allow != next.allow {
            let _guard = self.changes.lock().await;
            *self.pending_allow.lock() = next.allow.clone();
            Some(PendingAllow(&self.pending_allow))
        } else {
            None
        };
        if let Err(e) = self.apply(&next, switched).await {
            if switched && self.live_owned.load(Ordering::Acquire) && old.config.dry_run {
                if let Err(cleanup) = self.release_live().await {
                    tracing::error!(%cleanup, activation = %e, "firewall activation rollback failed");
                }
            }
            return Err(e);
        }
        // Wait for readers of the retiring firewall and publish the new mode
        // before allowing another status or metrics query.
        if switched {
            if reports.is_none() {
                reports = Some(self.reporting.lock().await);
            }
            if next.config.dry_run {
                self.release_live().await?;
            } else {
                self.dry.cleanup().await?;
            }
        }
        self.state.store(Arc::new(next));
        if switched {
            self.tracker.clear_bans();
        }
        self.feeds.publish(loaded);
        self.grants.shrink(&self.state.load().config.limits);
        drop(reports);
        self.reloaded.send_replace(());
        Ok(())
    }
    // Mark ownership before starting nft. Cancellation after a kernel commit
    // can precede publication of the new ArcSwap snapshot.
    async fn apply(&self, state: &RuntimeState, initial: bool) -> Result<()> {
        if initial && !state.config.dry_run {
            state.firewall.check_access().await?;
            self.live_owned.store(true, Ordering::Release);
        }
        tokio::select! {
            _ = self.stop.cancelled() => Err(Stopping.into()),
            result = state.firewall.apply(&state.config, &state.allow, &state.external, initial) => result,
        }
    }
    async fn release_live(&self) -> Result<()> {
        self.live.cleanup().await?;
        self.live_owned.store(false, Ordering::Release);
        Ok(())
    }
    // Callers that arrive during a listing share the next one, so each waits for
    // at most two.
    async fn report(&self) -> Result<(Arc<RuntimeState>, usize)> {
        let arrived = Instant::now();
        let mut last = self.reporting.lock().await;
        ensure!(!self.stop.is_cancelled(), "proxy stopping");
        let state = self.state.load_full();
        let shared = last
            .as_ref()
            .filter(|r| r.started > arrived && r.state.as_ptr() == Arc::as_ptr(&state))
            .map(|r| r.bans.clone());
        let bans = match shared {
            Some(bans) => bans,
            None => {
                let started = Instant::now();
                let bans = state.firewall.active_ban_count().await;
                let bans = bans.map_err(|e| e.to_string());
                *last = Some(Report {
                    started,
                    state: Arc::downgrade(&state),
                    bans: bans.clone(),
                });
                bans
            }
        };
        Ok((state, bans.map_err(anyhow::Error::msg)?))
    }
    fn immune(&self, ip: Ipv4Addr) -> bool {
        let pending = self.pending_allow.lock();
        self.state.load().allowed(ip) || contains(&pending, ip)
    }
    pub async fn unban(&self, ip: Ipv4Addr) -> Result<()> {
        let _guard = self.changes.lock().await;
        ensure!(!self.stop.is_cancelled(), "proxy stopping");
        self.state.load_full().firewall.unban_ipv4(ip).await?;
        self.tracker.unbanned(ip);
        self.tracker.event("unban", Some(ip), "");
        Ok(())
    }
    async fn cleanup(&self) -> Result<()> {
        if self.live_owned.load(Ordering::Acquire) {
            self.release_live().await?;
        }
        self.dry.cleanup().await
    }
    pub async fn ban(&self, ip: Ipv4Addr, secs: u64, reason: &str, force: bool) -> Result<()> {
        ensure!((1..=31536000).contains(&secs), "invalid ban ttl");
        // Wait for expired bans to release their slots without blocking others.
        for _ in 0..RETRIES {
            match self.try_ban(ip, secs, reason, force).await {
                Err(e) if e.is::<Full>() => tokio::time::sleep(RECLAIM).await,
                result => return result,
            }
        }
        self.try_ban(ip, secs, reason, force).await
    }
    async fn try_ban(&self, ip: Ipv4Addr, secs: u64, reason: &str, force: bool) -> Result<()> {
        let _guard = self.changes.lock().await;
        ensure!(!self.stop.is_cancelled(), "proxy stopping");
        let s = self.state.load_full();
        ensure!(force || !self.immune(ip), "address is allowlisted");
        let (begun, ttl) = (Instant::now(), Duration::from_secs(secs));
        s.firewall.ban_ipv4(ip, ttl, reason).await?;
        tracing::info!(%ip,secs,reason,"ban added");
        let text = format!("{reason} for {}", tracker::span(secs));
        self.tracker.event("ban", Some(ip), &text);
        self.tracker.banned(ip, begun + ttl, reason);
        // The firewall lets an allowlisted address through, and a dry run blocks nobody.
        if !s.config.dry_run && !self.immune(ip) {
            self.tracker.disconnect(&[ip]);
        }
        Ok(())
    }
    async fn periodic(&self) -> Result<()> {
        let mut changes = self.reloaded.subscribe();
        let mut reloads = self.reloading.subscribe();
        let (mut failures, mut retry_at) = (0u32, None);
        loop {
            let state = self.state.load_full();
            let at = retry_at.or(state.refresh_at);
            let secs = state.config.external_blocklists.refresh_interval_secs;
            let interval = Duration::from_secs(secs);
            drop(state);
            let due = async {
                match at {
                    Some(at) => tokio::time::sleep_until(at).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                _ = self.stop.cancelled() => return Ok(()),
                changed = changes.changed() => {
                    changed?;
                    (failures, retry_at) = (0, None);
                    continue;
                }
                _ = due => {}
            }
            tokio::select! {
                _ = self.stop.cancelled() => return Ok(()),
                changed = reloads.changed() => changed?,
                result = self.refresh_feeds() => match result {
                    Ok(()) => (failures, retry_at) = (0, None),
                    Err(e) => {
                        failures = failures.saturating_add(1);
                        let delay = feed_cache::backoff(failures).min(interval);
                        retry_at = Some(Instant::now() + delay);
                        tracing::error!(error = %format!("{e:#}"), retry_secs = delay.as_secs(),
                            "feed update failed");
                    }
                }
            }
        }
    }
    async fn refresh_feeds(&self) -> Result<()> {
        // A reload in progress loads the feeds itself.
        drop(self.reload_lock.lock().await);
        let old = self.state.load_full();
        let feeds = &old.config.external_blocklists;
        if !feeds.enabled {
            return Ok(());
        }
        let file = old.config.feed_file();
        let mut loaded = feeds.load(&self.feeds, &file, Purpose::Refresh).await?;
        let _reload = self.reload_lock.lock().await;
        // Discard a download that raced with publication of a newer config.
        if !Arc::ptr_eq(&old, &self.state.load_full()) || self.stop.is_cancelled() {
            return Ok(());
        }
        old.firewall.sync_external_ranges(&loaded.ranges).await?;
        self.state.store(Arc::new(RuntimeState {
            config: old.config.clone(),
            db: old.db.clone(),
            allow: old.allow.clone(),
            external: std::mem::take(&mut loaded.ranges),
            refresh_at: loaded.due,
            firewall: old.firewall.clone(),
            servers: OnceLock::new(),
        }));
        self.feeds.publish(loaded);
        self.feeds.store(&file).await;
        Ok(())
    }
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let startup = self.reload_lock.lock().await;
        let s = self.state.load_full();
        let c = &s.config;
        let tcp = bind_tcp(c).await?;
        let mut udp = Vec::new();
        for route in &c.udp_routes {
            udp.push(udp_proxy::bind(route.listen_addr)?)
        }
        let metrics = match c.metrics_addr {
            Some(a) => Some(TcpListener::bind(a).await?),
            None => None,
        };
        let (admin, _socket) = admin::bind(&c.admin_socket).await?;
        if let Err(e) = self.apply(&s, true).await {
            let cleaned = self.cleanup().await;
            if e.is::<Stopping>() {
                return cleaned;
            }
            if let Err(err) = cleaned {
                tracing::error!(%err,"startup cleanup failed")
            }
            return Err(e);
        }
        drop(startup);
        let mut jobs = JoinSet::new();
        jobs.spawn(bans::Bans::run(self.clone()));
        for (i, socket) in tcp.into_iter().enumerate() {
            jobs.spawn(proxy::listen(self.clone(), socket, i.checked_sub(1)));
        }
        jobs.spawn(admin::listen(self.clone(), admin));
        for (i, socket) in udp.into_iter().enumerate() {
            jobs.spawn(udp_proxy::listen(self.clone(), socket, i));
        }
        if let Some(m) = metrics {
            jobs.spawn(metrics::listen(self.clone(), m));
        }
        let app = self.clone();
        jobs.spawn(async move { app.periodic().await });
        tracing::info!(addr=%c.listen_addr,dry_run=c.dry_run,"listening");
        drop(s);
        let result = tokio::select! {
            _ = self.stop.cancelled() => Ok(()),
            job = jobs.join_next() => match job {
                Some(Ok(r)) => r,
                Some(Err(e)) => Err(e.into()),
                None => Ok(()),
            }
        };
        self.stop.cancel();
        jobs.shutdown().await;
        let _reload = self.reload_lock.lock().await;
        let _guard = self.changes.lock().await;
        self.cleanup().await?;
        result
    }
}

/// Checks the config, its databases and its local blocklists like a start does, without any
/// effect on the host or a running proxy. Does not look at stored blocklists or download any.
pub async fn check(path: PathBuf) -> Result<()> {
    let (config, _) = RuntimeState::read(path, None).await?;
    config.external_blocklists.check_files().await
}

// Java first, then the signaling routes in order.
async fn bind_tcp(c: &Config) -> Result<Vec<TcpListener>> {
    let mut listeners = Vec::new();
    for addr in c.tcp_listeners() {
        listeners.push(TcpListener::bind(addr).await?)
    }
    Ok(listeners)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::timeout;
    /// Puts a source into the running config that Config::read would not accept.
    fn use_source(app: &App, source: String, refresh_at: Option<Instant>) {
        let old = app.state.load_full();
        let mut config = old.config.clone();
        config.external_blocklists.enabled = true;
        config.external_blocklists.sources = vec![source];
        app.state.store(Arc::new(RuntimeState {
            config,
            db: old.db.clone(),
            allow: old.allow.clone(),
            external: vec![],
            refresh_at,
            firewall: old.firewall.clone(),
            servers: OnceLock::new(),
        }));
    }
    #[tokio::test]
    async fn slow_tls_feed_does_not_hold_reload_lock() -> Result<()> {
        let fw = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.example.toml".into(), fw).await?;
        let stalled = TcpListener::bind("127.0.0.1:0").await?;
        use_source(&app, format!("https://{}/", stalled.local_addr()?), None);
        let worker = app.clone();
        let task = tokio::spawn(async move { worker.refresh_feeds().await });
        let (connection, _) = timeout(Duration::from_secs(2), stalled.accept()).await??;
        timeout(Duration::from_secs(1), app.reload()).await??;
        assert!(!app.state.load().config.external_blocklists.enabled);
        drop(connection);
        // The late result belongs to a retired config and is discarded.
        task.await??;
        assert!(!app.state.load().config.external_blocklists.enabled);
        Ok(())
    }

    async fn answer(server: &TcpListener, body: &str) -> Result<()> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut c, _) = timeout(Duration::from_secs(5), server.accept()).await??;
        ensure!(c.read(&mut [0; 1024]).await? > 0);
        let n = body.len();
        let head = format!("HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {n}\r\n\r\n");
        c.write_all((head + body).as_bytes()).await?;
        Ok(())
    }
    #[tokio::test]
    async fn failed_startup_download_is_retried_in_the_background() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("proxy.toml");
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let text = format!(
            "listen_addr='127.0.0.1:25565'\nadmin_socket={:?}\n[routes.test]\ntarget='127.0.0.1:25566'\n\
             [external_blocklists]\nenabled=true\nrefresh_interval_secs=1\nsources=['https://{}/']\n",
            dir.path().join("admin.sock"),
            server.local_addr()?
        );
        std::fs::write(&path, &text)?;
        let fw = Arc::new(MemoryBlocklist::default());
        // The peer does not speak TLS, so the first download fails and the proxy starts anyway.
        let refuse = async { server.accept().await.map(drop) };
        let (refused, app) = tokio::join!(refuse, App::start(path.clone(), fw.clone()));
        refused?;
        let mut app = app?;
        assert!(app.state.load().external.is_empty());
        // From now on it speaks plain HTTP.
        let shared = Arc::get_mut(&mut app).ok_or_else(|| anyhow::anyhow!("app in use"))?;
        shared.feeds.client = reqwest::Client::builder().no_proxy().build()?;
        let source = format!("http://{}/", server.local_addr()?);
        let due = app.state.load().refresh_at;
        use_source(&app, source, due);
        let worker = app.clone();
        let job = tokio::spawn(async move { worker.periodic().await });
        for body in ["<html>", "192.0.2.0/24"] {
            answer(&server, body).await?;
        }
        for _ in 0..100 {
            if fw.blocked("192.0.2.1".parse()?) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(fw.blocked("192.0.2.1".parse()?));
        // The refresh holds this lock until the file says which list is in use.
        drop(app.reload_lock.lock().await);
        let stored = std::fs::read_to_string(app.state.load().config.feed_file())?;
        assert!(stored.contains(r#""current":{"nets":["192.0.2.0/24"]"#));
        // A dead feed does not hold up other changes.
        drop(server);
        std::fs::write(
            &path,
            format!("strict_hostname=true\ndrop_legacy_ping=false\n{text}"),
        )?;
        app.reload().await?;
        assert!(!app.state.load().config.drop_legacy_ping);
        app.stop.cancel();
        timeout(Duration::from_secs(2), job).await??
    }

    #[tokio::test]
    async fn refused_listener_change_leaves_the_blocklists_alone() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("proxy.toml");
        let text = format!(
            "listen_addr='127.0.0.1:25565'\nadmin_socket={:?}\n[routes.test]\ntarget='127.0.0.1:25566'\n",
            dir.path().join("admin.sock")
        );
        std::fs::write(&path, &text)?;
        let app = App::start(path.clone(), Arc::new(MemoryBlocklist::default())).await?;
        let server = TcpListener::bind("127.0.0.1:0").await?;
        let source = format!(
            "[external_blocklists]\nenabled=true\nsources=['https://{}/']\n",
            server.local_addr()?
        );
        std::fs::write(&path, text.replace(":25565", ":25567") + &source)?;
        let error = app.reload().await.err().map(|e| e.to_string());
        assert_eq!(error.as_deref(), Some("listener changes require restart"));
        let asked = timeout(Duration::from_millis(50), server.accept()).await;
        assert!(asked.is_err());
        assert!(app.feeds.state.lock().entries.is_empty());
        assert!(!app.state.load().config.feed_file().exists());
        Ok(())
    }
}
