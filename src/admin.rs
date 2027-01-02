use crate::{config::Config, tracker::PAGE, App};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddrV4},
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

#[derive(clap::Subcommand, Debug, PartialEq, Deserialize, Serialize)]
#[serde(tag = "cmd", rename_all = "lowercase", deny_unknown_fields)]
pub enum Request {
    Status,
    Reload,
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
    Unban {
        ip: Ipv4Addr,
    },
    /// Counters that are cheap to read, unlike `status`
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
    /// List the servers that the running config forwards to, 100 at a time
    Servers {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        offset: usize,
    },
    /// List connected players, 100 at a time
    Players {
        #[arg(default_value_t = 0)]
        #[serde(default)]
        offset: usize,
    },
    /// Disconnect a player by the ID that `players` shows
    Kick {
        id: u64,
    },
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
/// A server behind the proxy, under one of its names.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
pub(crate) struct Server {
    pub name: String,
    pub target: SocketAddrV4,
    pub udp: bool,
}
fn servers(c: &Config) -> Vec<Server> {
    let server = |name: &str, target, udp| Server {
        name: crate::tracker::clean(name, 100),
        target,
        udp,
    };
    let mut names: Vec<_> = c.routes.iter().collect();
    names.sort_unstable_by_key(|(name, _)| *name);
    // Unknown hostnames are banned otherwise, so nobody gets there.
    let default = c.default_backend.iter().filter(|_| !c.strict_hostname);
    let java = names
        .into_iter()
        .map(|(name, b)| server(name, b.target, false));
    java.chain(default.map(|b| server("default_backend", b.target, false)))
        .chain(
            c.signaling_routes
                .iter()
                .map(|r| server(&r.name, r.target, false)),
        )
        .chain(c.udp_routes.iter().map(|r| server(&r.name, r.target, true)))
        .collect()
}
async fn stats(app: &App) -> Value {
    let interface = app.state.load().config.wireguard_interface.clone();
    let wireguard = app.wireguard.tunnel(interface.as_deref()).await;
    json!({
        "wireguard": wireguard,
        "uptime_secs": app.started.elapsed().as_secs(),
        "bans": app.tracker.ban_count(),
        "java": app.tracker.count("java"),
        "bedrock": app.tracker.count("bedrock"),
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
        Request::Unban { ip } => app.unban(ip).await?,
        Request::Stats => return Ok(stats(app).await),
        Request::Bans { offset } => {
            let (total, bans) = app.tracker.bans(offset);
            return Ok(json!({ "total": total, "bans": bans }));
        }
        Request::Events { after } => return Ok(json!({ "events": app.tracker.events(after) })),
        Request::Servers { offset } => {
            let all = servers(&app.state.load().config);
            let total = all.len();
            let page: Vec<_> = all.into_iter().skip(offset).take(PAGE).collect();
            return Ok(json!({ "total": total, "servers": page }));
        }
        Request::Players { offset } => {
            let (total, players) = app.tracker.players(offset);
            return Ok(json!({ "total": total, "players": players }));
        }
        Request::Kick { id } => {
            let player = app.tracker.kick(id).context("no such player")?;
            let name = player.name.as_deref().unwrap_or(&player.kind);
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
