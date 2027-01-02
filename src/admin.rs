use crate::{
    config::Config,
    tracker::{Kind, PAGE},
    App,
};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    fs,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, SocketAddrV4, UdpSocket},
    os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{UnixListener, UnixStream},
    time::timeout,
};

#[derive(clap::Subcommand, Clone, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "cmd", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    /// Show connections, bans and blocklist ranges
    Status,
    /// Apply config changes without restarting
    Reload,
    /// Ban an IP address
    Ban {
        ip: Ipv4Addr,
        ttl_secs: u64,
        #[arg(default_value = "manual")]
        #[serde(default)]
        reason: String,
        #[arg(long)]
        #[serde(default)]
        force: bool,
    },
    /// Ban the current address of a connected player. `players` shows both numbers
    ///
    /// Only for Java players. A UDP address can be forged, so ban the IP if you trust it.
    BanPlayer {
        run: u32,
        id: u64,
        ttl_secs: u64,
        #[arg(default_value = "manual")]
        #[serde(default)]
        reason: String,
    },
    /// Remove a ban
    Unban { ip: Ipv4Addr },
    /// Quick summary of players, bans, uptime and WireGuard
    Stats,
    /// List bans and their reasons, 100 at a time
    Bans {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        offset: usize,
    },
    /// List recent events after the given number
    Events {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        after: u64,
    },
    /// List the addresses that the running config forwards to, 100 at a time
    Servers {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        offset: usize,
    },
    /// List connected players after the given ID, 100 at a time
    Players {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        after: u64,
    },
    /// Disconnect a player. `players` shows both numbers, and `run` changes with each start
    Kick { run: u32, id: u64 },
}
pub struct SocketFile(PathBuf);
impl Drop for SocketFile {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_file(&self.0) {
            tracing::warn!(%e,"socket cleanup failed")
        }
    }
}
pub async fn bind(path: &Path) -> Result<(UnixListener, SocketFile)> {
    let bound = open(path).await;
    bound.with_context(|| format!("admin socket {}", path.display()))
}
async fn open(path: &Path) -> Result<(UnixListener, SocketFile)> {
    if let Some(parent) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)?
    }
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(meta.file_type().is_socket(), "admin path occupied");
        match UnixStream::connect(path).await {
            Err(e) if e.kind() == ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            _ => anyhow::bail!("admin socket in use"),
        }
    }
    // A bound stream socket cannot accept clients until listen(2).
    let socket = socket2::Socket::new(socket2::Domain::UNIX, socket2::Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    socket.bind(&socket2::SockAddr::unix(path)?)?;
    let guard = SocketFile(path.to_owned());
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    socket.listen(16)?;
    Ok((UnixListener::from_std(socket.into())?, guard))
}
async fn read(s: &mut UnixStream) -> Result<Request> {
    let mut buf = [0; 1024];
    for i in 0..buf.len() {
        buf[i] = s.read_u8().await?;
        if buf[i] == b'\n' {
            return Ok(serde_json::from_slice(&buf[..i])?);
        }
    }
    anyhow::bail!("line exceeds 1024 bytes")
}
/// Replies that list things are longer than requests may be.
const REPLY: usize = 64 * 1024;
async fn read_reply(s: &mut UnixStream) -> Result<Value> {
    let mut line = Vec::new();
    let mut limited = BufReader::new(s).take(REPLY as u64);
    limited.read_until(b'\n', &mut line).await?;
    ensure!(line.pop() == Some(b'\n'), "incomplete or oversized reply");
    Ok(serde_json::from_slice(&line)?)
}
async fn write(s: &mut UnixStream, v: &impl Serialize, limit: usize) -> Result<()> {
    let mut line = serde_json::to_vec(v)?;
    ensure!(line.len() < limit, "line exceeds {limit} bytes");
    line.push(b'\n');
    s.write_all(&line).await?;
    Ok(())
}
/// How many names a listed server has. Keeps a page within the reply limit.
const NAMES: usize = 3;
/// An address behind the proxy, with the routes that lead there.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Server {
    pub names: Vec<String>,
    /// How many more names it has.
    pub more: usize,
    pub target: SocketAddrV4,
    pub udp: bool,
    /// Whether the proxy itself listens there. None if that could not be found out.
    pub own: Option<bool>,
}
/// Each address once. Those that can be checked come first.
#[derive(Debug)]
pub(crate) struct Servers {
    list: Vec<Server>,
    tcp: usize,
}
impl Servers {
    fn new(c: &Config) -> Self {
        let mut names: Vec<_> = c.routes.iter().collect();
        names.sort_unstable_by_key(|(name, _)| *name);
        let java = names.into_iter().map(|(name, b)| (&name[..], b.target));
        // Unknown hostnames are banned otherwise, so nobody gets there.
        let default = c.default_backend.iter().filter(|_| !c.strict_hostname);
        let default = default.map(|b| ("default_backend", b.target));
        let signaling = c.signaling_routes.iter().map(|r| (&r.name[..], r.target));
        let mut list = Vec::new();
        group(&mut list, java.chain(default).chain(signaling), false);
        let tcp = list.len();
        let udp = c.udp_routes.iter().map(|r| (&r.name[..], r.target));
        group(&mut list, udp, true);
        Self { list, tcp }
    }
    fn page(&self, c: &Config, offset: usize) -> Vec<Server> {
        let page = self.list.iter().skip(offset).take(PAGE).cloned();
        // The host may have got another address since the last reload.
        page.map(|s| Server {
            own: if s.udp { Some(false) } else { own(c, s.target) },
            ..s
        })
        .collect()
    }
}
fn group<'a>(
    list: &mut Vec<Server>,
    routes: impl Iterator<Item = (&'a str, SocketAddrV4)>,
    udp: bool,
) {
    let mut known = HashMap::new();
    for (name, target) in routes {
        let index = *known.entry(target).or_insert(list.len());
        if index == list.len() {
            list.push(Server {
                names: vec![],
                more: 0,
                target,
                udp,
                own: Some(false),
            });
        }
        let server = &mut list[index];
        if server.names.len() < NAMES {
            server.names.push(crate::tracker::clean(name, 100));
        } else {
            server.more += 1;
        }
    }
}
/// Whether a connection to the target would come back to the proxy, which would ban the host.
fn own(c: &Config, target: SocketAddrV4) -> Option<bool> {
    // Linux takes 0.0.0.0 for 127.0.0.1.
    let ip = match *target.ip() {
        Ipv4Addr::UNSPECIFIED => Ipv4Addr::LOCALHOST,
        ip => ip,
    };
    let listeners = c.tcp_listeners().chain(c.metrics_addr);
    let mut wildcard = false;
    for l in listeners.filter(|l| l.port() == target.port()) {
        if *l.ip() == ip {
            return Some(true);
        }
        wildcard |= l.ip().is_unspecified();
    }
    if wildcard {
        local(ip, source(ip))
    } else {
        Some(false)
    }
}
/// The address that this host would send from. Sends nothing.
fn source(ip: Ipv4Addr) -> std::io::Result<IpAddr> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.connect((ip, 1))?;
    Ok(socket.local_addr()?.ip())
}
/// Whether the address is one of this host, by the source that it would use. Only for an address
/// of its own does Linux choose the same one.
fn local(ip: Ipv4Addr, source: std::io::Result<IpAddr>) -> Option<bool> {
    if ip.is_loopback() {
        return Some(true);
    }
    match source {
        Ok(source) => Some(source == ip),
        // There is always a route to an own address.
        Err(e) => match e.kind() {
            ErrorKind::NetworkUnreachable | ErrorKind::HostUnreachable => Some(false),
            // Such as a lack of file descriptors, which says nothing.
            _ => None,
        },
    }
}
async fn stats(app: &App) -> Value {
    let interface = app.state.load().config.wireguard_interface.clone();
    let wireguard = app.wireguard.tunnel(interface.as_deref()).await;
    json!({
        "run": app.tracker.run(),
        "wireguard": wireguard,
        "uptime_secs": app.started.elapsed().as_secs(),
        "bans": app.tracker.ban_count(),
        "java": app.tracker.count(Kind::Java),
        "bedrock": app.tracker.count(Kind::Bedrock),
        "dry_run": app.state.load().config.dry_run
    })
}
async fn command(app: &App, cmd: Request) -> Result<Value> {
    match cmd {
        Request::Status => {
            let (s, bans) = app.report().await?;
            return Ok(json!({
                "active_bans": bans,
                "external_ranges": s.external.len(),
                "active_tcp": app.active.total(),
                "active_udp": app.udp.total(),
                "active_signaling": app.signaling.total(),
                "dry_run": s.config.dry_run
            }));
        }
        Request::Reload => app.reload().await?,
        Request::Ban {
            ip,
            ttl_secs,
            reason,
            force,
        } => app.ban(ip, ttl_secs, &reason, force).await?,
        Request::BanPlayer {
            run,
            id,
            ttl_secs,
            reason,
        } => {
            let ip = app.tracker.proven(run, id)?;
            app.ban(ip, ttl_secs, &reason, false).await?
        }
        Request::Unban { ip } => app.unban(ip).await?,
        Request::Stats => return Ok(stats(app).await),
        Request::Bans { offset } => {
            let (total, bans) = app.tracker.bans(offset);
            return Ok(json!({ "total": total, "bans": bans }));
        }
        Request::Events { after } => {
            let events = app.tracker.events(after);
            return Ok(json!({ "run": app.tracker.run(), "events": events }));
        }
        Request::Servers { offset } => {
            let state = app.state.load_full();
            let all = state.servers.get_or_init(|| Servers::new(&state.config));
            let page = all.page(&state.config, offset);
            return Ok(json!({ "total": all.list.len(), "tcp": all.tcp, "servers": page }));
        }
        Request::Players { after } => {
            let (total, players) = app.tracker.players(after);
            let run = app.tracker.run();
            return Ok(json!({ "run": run, "total": total, "players": players }));
        }
        Request::Kick { run, id } => {
            let player = app.tracker.kick(run, id)?;
            let name = player.name.as_deref().unwrap_or(player.kind.name());
            tracing::info!(ip = %player.ip, name, "player kicked");
            app.tracker.event("kick", Some(player.ip), name);
        }
    }
    Ok(json!({}))
}
async fn handle(app: &App, mut s: UnixStream) -> Result<()> {
    let result = match timeout(Duration::from_secs(2), read(&mut s)).await? {
        Ok(cmd) => command(app, cmd).await,
        Err(e) => Err(e),
    };
    let v = match result {
        Ok(data) => json!({"ok":true,"data":data}),
        Err(e) => {
            let e = format!("{e:#}");
            tracing::warn!(e, "admin request failed");
            json!({"ok":false,"error":e.chars().take(150).collect::<String>()})
        }
    };
    timeout(Duration::from_secs(2), write(&mut s, &v, REPLY)).await??;
    Ok(())
}
pub async fn listen(app: Arc<App>, listener: UnixListener) -> Result<()> {
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = app.stop.cancelled() => return Ok(()),
            Some(job) = jobs.join_next() => {
                if let Err(e) = job {
                    tracing::error!(%e, "admin task failed");
                }
            }
            result = listener.accept(), if jobs.len() < 16 => {
                let (s, _) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(%e, "admin accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let shared = app.clone();
                jobs.spawn(async move {
                    if let Err(e) = handle(&shared, s).await {
                        tracing::warn!(%e, "admin I/O failed");
                    }
                });
            }
        }
    }
}
pub async fn client(path: &Path, cmd: Request) -> Result<Value> {
    let mut s = UnixStream::connect(path).await?;
    write(&mut s, &cmd, 1024).await?;
    // Status may wait for a ban listing already in progress and then its own.
    let seconds = if matches!(cmd, Request::Reload | Request::Status) {
        120
    } else {
        60
    };
    timeout(Duration::from_secs(seconds), read_reply(&mut s)).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(text: &str) -> Result<Config> {
        Ok(toml::from_str(text)?)
    }
    fn target(text: &str) -> Result<SocketAddrV4> {
        Ok(text.parse()?)
    }
    #[test]
    fn each_address_is_listed_once_and_checkable_ones_first() -> Result<()> {
        let mut text = String::from("listen_addr='127.0.0.1:1'\n");
        // More names of one server than `attach` takes addresses, and then another server.
        for n in 0..1200 {
            text += &format!("[routes.'a{n:04}.test']\ntarget='127.0.0.1:2'\n");
        }
        text += "[routes.'z.test']\ntarget='127.0.0.1:3'\n";
        text += "[[udp_routes]]\nname='v'\nlisten_addr='127.0.0.1:1'\ntarget='127.0.0.1:2'\nrequire_active_tcp=true\n";
        let all = Servers::new(&config(&text)?);
        assert_eq!((all.list.len(), all.tcp), (3, 2));
        let first = &all.list[0];
        assert_eq!(first.names, ["a0000.test", "a0001.test", "a0002.test"]);
        assert_eq!((first.more, first.udp), (1197, false));
        assert_eq!(all.list[1].names, ["z.test"]);
        assert!(all.list[2].udp);
        Ok(())
    }
    #[test]
    fn a_target_that_leads_back_to_the_proxy_is_known() -> Result<()> {
        let c = config(
            "listen_addr='0.0.0.0:1'
            metrics_addr='127.0.0.1:2'
            [[signaling_routes]]
            name='s'
            listen_addr='192.0.2.1:3'
            target='192.0.2.9:3'",
        )?;
        for own_target in [
            "127.0.0.1:1",
            "127.9.9.9:1",
            "0.0.0.0:1",
            "127.0.0.1:2",
            "0.0.0.0:2",
            "192.0.2.1:3",
        ] {
            assert_eq!(own(&c, target(own_target)?), Some(true), "{own_target}");
        }
        // Another host, another port, or a loopback address that nothing listens on.
        for other in ["192.0.2.1:1", "127.0.0.1:4", "127.0.0.2:2", "192.0.2.9:3"] {
            assert_eq!(own(&c, target(other)?), Some(false), "{other}");
        }
        // The address of an interface, if this host has any.
        let socket = UdpSocket::bind("0.0.0.0:0")?;
        if socket.connect("192.0.2.1:1").is_ok() {
            if let std::net::SocketAddr::V4(a) = socket.local_addr()? {
                assert_eq!(own(&c, SocketAddrV4::new(*a.ip(), 1)), Some(true));
            }
        }
        Ok(())
    }
    #[test]
    fn an_error_does_not_make_an_address_remote() {
        let ip = Ipv4Addr::new(192, 0, 2, 1);
        let failed = |code| local(ip, Err(std::io::Error::from_raw_os_error(code)));
        for code in [nix::libc::EMFILE, nix::libc::ENFILE, nix::libc::ENOBUFS] {
            assert_eq!(failed(code), None);
        }
        // Without a route, such as while the tunnel is down, it is another host.
        assert_eq!(failed(nix::libc::ENETUNREACH), Some(false));
        assert_eq!(local(ip, Ok(ip.into())), Some(true));
        assert_eq!(local(ip, Ok(Ipv4Addr::LOCALHOST.into())), Some(false));
    }
}
