//! Whether the servers behind the proxy can be reached. This program connects to them itself, and
//! only while it runs, so an unattended proxy leaves them alone and nothing counts in the proxy.
use super::{ask, MAX_SERVERS};
use crate::{
    admin::{Request, Server},
    tracker::{clean, span, PAGE},
};
use anyhow::Result;
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    net::TcpStream,
    sync::{mpsc, Notify, Semaphore},
    task::JoinSet,
    time::{timeout, Instant},
};

const INTERVAL: Duration = Duration::from_secs(10);
/// A lost first packet is sent again after a second, which is no outage.
const LIMIT: Duration = Duration::from_secs(3);
const AT_ONCE: usize = 16;

#[derive(Deserialize)]
struct ServerList {
    servers: Vec<Server>,
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum State {
    Up(Duration),
    Down {
        since: Instant,
        /// Whether it was down at the first check already, and perhaps long before.
        always: bool,
    },
    /// UDP does not tell.
    Unknown,
}
#[derive(Clone, Debug)]
pub struct Checked {
    name: String,
    target: SocketAddrV4,
    state: State,
}

/// Every server that the running config names.
async fn list(path: &Path) -> Result<Vec<Server>> {
    let mut servers = Vec::new();
    for page in 0..MAX_SERVERS / PAGE {
        let offset = page * PAGE;
        let list: ServerList = ask(path, Request::Servers { offset }).await?;
        let last = list.servers.len() < PAGE;
        servers.extend(list.servers);
        if last {
            break;
        }
    }
    Ok(servers)
}
/// Opens a connection and closes it without a word. Returns how long the server took to accept.
async fn connect(target: SocketAddrV4) -> Option<Duration> {
    let start = Instant::now();
    let stream = timeout(LIMIT, TcpStream::connect(target))
        .await
        .ok()?
        .ok()?;
    let time = start.elapsed();
    drop(stream);
    Some(time)
}
/// Connects to each address once, however many names it has.
async fn connect_all(servers: &[Server]) -> HashMap<SocketAddrV4, Option<Duration>> {
    let mut jobs = JoinSet::new();
    let room = Arc::new(Semaphore::new(AT_ONCE));
    let mut targets: Vec<_> = servers
        .iter()
        .filter(|s| !s.udp)
        .map(|s| s.target)
        .collect();
    targets.sort_unstable();
    targets.dedup();
    for target in targets {
        let room = room.clone();
        jobs.spawn(async move {
            let _permit = room.acquire().await;
            (target, connect(target).await)
        });
    }
    let mut times = HashMap::new();
    while let Some(done) = jobs.join_next().await {
        times.extend(done);
    }
    times
}
/// Combines the results with what was known before.
fn judge(
    servers: Vec<Server>,
    times: &HashMap<SocketAddrV4, Option<Duration>>,
    known: &mut HashMap<SocketAddrV4, State>,
) -> Vec<Checked> {
    let now = Instant::now();
    let states = times.iter().map(|(target, time)| {
        let state = match (time, known.get(target)) {
            (Some(time), _) => State::Up(*time),
            (None, Some(down @ State::Down { .. })) => *down,
            (None, before) => State::Down {
                since: now,
                always: before.is_none(),
            },
        };
        (*target, state)
    });
    *known = states.collect();
    let checked = servers.into_iter().map(|s| Checked {
        state: match known.get(&s.target) {
            Some(state) if !s.udp => *state,
            _ => State::Unknown,
        },
        name: clean(&s.name, 100),
        target: s.target,
    });
    checked.collect()
}
/// Checks at intervals, or at once after a reload.
pub async fn watch(path: PathBuf, tx: mpsc::Sender<Vec<Checked>>, reloaded: Arc<Notify>) {
    let mut known = HashMap::new();
    loop {
        // The other requests tell when the proxy does not answer.
        if let Ok(Ok(servers)) = timeout(super::WAIT, list(&path)).await {
            let times = connect_all(&servers).await;
            if tx.send(judge(servers, &times, &mut known)).await.is_err() {
                return;
            }
        }
        let _early = timeout(INTERVAL, reloaded.notified()).await;
    }
}

pub struct Summary {
    pub up: usize,
    pub all: usize,
    /// The slowest that is up.
    pub slowest: Duration,
    /// The names of the first address that is down.
    pub down: Option<String>,
}
/// Counts addresses, not names.
pub fn summary(servers: &[Checked]) -> Summary {
    let mut seen = HashMap::new();
    let (mut slowest, mut down) = (Duration::ZERO, None);
    for server in servers {
        match server.state {
            State::Unknown => continue,
            State::Up(time) => slowest = slowest.max(time),
            State::Down { .. } => down = down.or_else(|| Some(server.name.clone())),
        }
        seen.insert(server.target, matches!(server.state, State::Up(_)));
    }
    Summary {
        up: seen.values().filter(|up| **up).count(),
        all: seen.len(),
        slowest,
        down,
    }
}
pub fn millis(time: Duration) -> String {
    match time.as_micros() {
        0..1000 => "<1ms".into(),
        us => format!("{}ms", us / 1000),
    }
}
impl Checked {
    /// A sign and what to say, for the log.
    pub fn line(&self) -> (&'static str, String) {
        let (sign, state) = match self.state {
            State::Up(time) => ("✓", millis(time)),
            State::Down { since, always } => {
                let time = span(since.elapsed().as_secs());
                let more = if always { " or longer" } else { "" };
                ("✗", format!("down for {time}{more}"))
            }
            State::Unknown => ("-", "UDP, not checked".into()),
        };
        (sign, format!("{} {} {state}", self.name, self.target))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn server(name: &str, port: u16, udp: bool) -> Server {
        Server {
            name: name.into(),
            target: SocketAddrV4::new([10, 10, 0, 2].into(), port),
            udp,
        }
    }
    /// Results for two names of one address, another address and a UDP route of the first.
    pub fn checked(first: Option<u64>, second: Option<u64>) -> Vec<Checked> {
        let servers = vec![
            server("a.example.com", 1, false),
            server("b.example.com", 1, false),
            server("c.example.com", 2, false),
            server("voice", 1, true),
        ];
        let time = |ms: Option<u64>| ms.map(Duration::from_millis);
        let times = [
            (servers[0].target, time(first)),
            (servers[2].target, time(second)),
        ];
        judge(servers, &HashMap::from(times), &mut HashMap::new())
    }
    #[test]
    fn a_summary_counts_addresses() {
        let all = summary(&checked(Some(3), Some(24)));
        assert_eq!((all.up, all.all, all.down), (2, 2, None));
        assert_eq!(millis(all.slowest), "24ms");
        let one = summary(&checked(Some(3), None));
        assert_eq!(
            (one.up, one.all, one.down.as_deref()),
            (1, 2, Some("c.example.com"))
        );
        let udp = judge(
            vec![server("x", 1, true)],
            &HashMap::new(),
            &mut HashMap::new(),
        );
        assert_eq!(summary(&udp).all, 0);
        assert_eq!(udp[0].line().1, "x 10.10.0.2:1 UDP, not checked");
    }
    #[tokio::test(start_paused = true)]
    async fn an_outage_keeps_its_start() {
        let target = server("a", 1, false).target;
        let mut known = HashMap::new();
        let mut check = |time| {
            let times = HashMap::from([(target, time)]);
            judge(vec![server("a", 1, false)], &times, &mut known)[0].line()
        };
        assert!(check(None).1.ends_with("down for 0s or longer"));
        tokio::time::advance(Duration::from_secs(70)).await;
        assert!(check(None).1.ends_with("down for 1m 10s or longer"));
        assert_eq!(check(Some(Duration::ZERO)).1, "a 10.10.0.2:1 <1ms");
        check(None);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert!(check(None).1.ends_with("down for 5s"));
        // A server that a reload removes is forgotten.
        judge(vec![], &HashMap::new(), &mut known);
        assert!(known.is_empty());
    }
    #[tokio::test]
    async fn each_address_gets_one_silent_connection() -> Result<()> {
        use tokio::io::AsyncReadExt;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let std::net::SocketAddr::V4(target) = listener.local_addr()? else {
            anyhow::bail!("not IPv4");
        };
        let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let server = |name: &str, target, udp| {
            let name = name.into();
            Server { name, target, udp }
        };
        let mut servers = vec![
            server("a", target, false),
            server("b", target, false),
            server("c", target, true),
        ];
        if let std::net::SocketAddr::V4(closed) = closed {
            servers.push(server("d", closed, false));
        }
        let times = connect_all(&servers).await;
        assert_eq!((times.len(), times[&target].is_some()), (2, true));
        let (mut peer, _) = listener.accept().await?;
        // An orderly end, not a reset.
        assert_eq!(peer.read(&mut [0; 8]).await?, 0);
        let more = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(more.is_err());
        Ok(())
    }
}
