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
    total: usize,
    /// How many of them can be checked. These come first.
    tcp: usize,
    servers: Vec<Server>,
}
#[derive(Debug, Default)]
struct Listed {
    servers: Vec<Server>,
    /// How many that could be checked have found no room.
    unlisted: usize,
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
    /// The proxy listens there itself, and would ban whoever opens an empty connection.
    Own,
    /// It may do so. The proxy could not find out.
    Unsure,
}
#[derive(Clone, Debug)]
pub struct Checked {
    name: String,
    target: SocketAddrV4,
    state: State,
}
#[derive(Clone, Debug, Default)]
pub struct Checks {
    pub list: Vec<Checked>,
    pub unlisted: usize,
}

/// Every address that the running config names, each once.
async fn list(path: &Path) -> Result<Listed> {
    let (mut servers, mut tcp) = (Vec::new(), 0);
    for page in 0..MAX_SERVERS / PAGE {
        let offset = page * PAGE;
        let list: ServerList = ask(path, Request::Servers { offset }).await?;
        servers.extend(list.servers);
        tcp = list.tcp;
        if servers.len() >= list.total {
            break;
        }
    }
    let unlisted = tcp.saturating_sub(servers.len());
    Ok(Listed { servers, unlisted })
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
/// Connects to each address that can be checked.
async fn connect_all(servers: &[Server]) -> HashMap<SocketAddrV4, Option<Duration>> {
    let mut jobs = JoinSet::new();
    let room = Arc::new(Semaphore::new(AT_ONCE));
    for target in servers
        .iter()
        .filter(|s| !s.udp && s.own == Some(false))
        .map(|s| s.target)
    {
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
            _ if s.own == Some(true) => State::Own,
            _ if s.own.is_none() => State::Unsure,
            Some(state) if !s.udp => *state,
            _ => State::Unknown,
        },
        name: names(&s),
        target: s.target,
    });
    checked.collect()
}
fn names(s: &Server) -> String {
    let names = clean(&s.names.join(", "), 320);
    match s.more {
        0 => names,
        more => format!("{names} and {more} more"),
    }
}
/// Checks at intervals, or at once after a reload.
pub async fn watch(path: PathBuf, tx: mpsc::Sender<Checks>, reloaded: Arc<Notify>) {
    let mut known = HashMap::new();
    loop {
        // The other requests tell when the proxy does not answer.
        if let Ok(Ok(Listed { servers, unlisted })) = timeout(super::WAIT, list(&path)).await {
            let times = connect_all(&servers).await;
            let list = judge(servers, &times, &mut known);
            if tx.send(Checks { list, unlisted }).await.is_err() {
                return;
            }
        }
        let _early = timeout(INTERVAL, reloaded.notified()).await;
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Summary {
    pub up: usize,
    /// How many have been checked.
    pub all: usize,
    /// How many could be, but have not been.
    pub skipped: usize,
    /// The slowest that is up.
    pub slowest: Duration,
    /// The names of the first address that is down.
    pub down: Option<String>,
}
pub fn summary(checks: &Checks) -> Summary {
    let mut sum = Summary {
        skipped: checks.unlisted,
        ..Default::default()
    };
    for server in &checks.list {
        match server.state {
            State::Unknown => {}
            State::Own | State::Unsure => sum.skipped += 1,
            State::Up(time) => {
                sum.up += 1;
                sum.all += 1;
                sum.slowest = sum.slowest.max(time);
            }
            State::Down { .. } => {
                sum.all += 1;
                sum.down.get_or_insert_with(|| server.name.clone());
            }
        }
    }
    sum
}
pub fn millis(time: Duration) -> String {
    match time.as_micros() {
        0..1000 => "<1ms".into(),
        us => format!("{}ms", us / 1000),
    }
}
impl Checked {
    /// A word for the state and what to say, for the log.
    pub fn line(&self) -> (&'static str, String) {
        let (word, state) = match self.state {
            State::Up(time) => ("ok", millis(time)),
            State::Down { since, always } => {
                let time = span(since.elapsed().as_secs());
                let more = if always { " or longer" } else { "" };
                ("DOWN", format!("for {time}{more}"))
            }
            State::Unknown => ("-", "UDP, not checked".into()),
            State::Own => ("skipped", "mc-proxy itself listens there".into()),
            State::Unsure => ("skipped", "could be mc-proxy itself".into()),
        };
        (word, format!("{} {} {state}", self.name, self.target))
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn server(name: &str, port: u16, udp: bool) -> Server {
        Server {
            names: vec![name.into()],
            more: 0,
            target: SocketAddrV4::new([10, 10, 0, 2].into(), port),
            udp,
            own: Some(false),
        }
    }
    /// Results for an address with two names, another address and a UDP route of the first.
    pub fn checked(first: Option<u64>, second: Option<u64>) -> Checks {
        let mut servers = vec![
            server("a.example.com", 1, false),
            server("c.example.com", 2, false),
            server("voice", 1, true),
        ];
        servers[0].names.push("b.example.com".into());
        let time = |ms: Option<u64>| ms.map(Duration::from_millis);
        let times = [
            (servers[0].target, time(first)),
            (servers[1].target, time(second)),
        ];
        let list = judge(servers, &HashMap::from(times), &mut HashMap::new());
        Checks { list, unlisted: 0 }
    }
    #[test]
    fn a_summary_counts_what_was_checked() {
        let all = summary(&checked(Some(3), Some(24)));
        assert_eq!((all.up, all.all, all.skipped, all.down), (2, 2, 0, None));
        assert_eq!(millis(all.slowest), "24ms");
        let one = summary(&checked(Some(3), None));
        assert_eq!(
            (one.up, one.all, one.down.as_deref()),
            (1, 2, Some("c.example.com"))
        );
        let mut servers = vec![server("x", 1, true), server("loop", 3, false)];
        servers[1].own = Some(true);
        servers[1].more = 2;
        servers.push(server("unsure", 4, false));
        servers[2].own = None;
        let list = judge(servers, &HashMap::new(), &mut HashMap::new());
        assert_eq!(list[0].line().1, "x 10.10.0.2:1 UDP, not checked");
        let text = "loop and 2 more 10.10.0.2:3 mc-proxy itself listens there";
        assert_eq!(list[1].line(), ("skipped", text.into()));
        let text = "unsure 10.10.0.2:4 could be mc-proxy itself";
        assert_eq!(list[2].line(), ("skipped", text.into()));
        let sum = summary(&Checks { list, unlisted: 4 });
        assert_eq!((sum.all, sum.skipped), (0, 6));
    }
    #[tokio::test(start_paused = true)]
    async fn an_outage_keeps_its_start() {
        let target = server("a", 1, false).target;
        let mut known = HashMap::new();
        let mut check = |time| {
            let times = HashMap::from([(target, time)]);
            judge(vec![server("a", 1, false)], &times, &mut known)[0].line()
        };
        assert!(check(None).1.ends_with("for 0s or longer"));
        tokio::time::advance(Duration::from_secs(70)).await;
        assert!(check(None).1.ends_with("for 1m 10s or longer"));
        let up = check(Some(Duration::ZERO));
        assert_eq!(up, ("ok", "a 10.10.0.2:1 <1ms".into()));
        check(None);
        tokio::time::advance(Duration::from_secs(5)).await;
        assert_eq!(check(None), ("DOWN", "a 10.10.0.2:1 for 5s".into()));
        // A server that a reload removes is forgotten.
        judge(vec![], &HashMap::new(), &mut known);
        assert!(known.is_empty());
    }
    #[tokio::test]
    async fn each_address_gets_one_silent_connection() -> Result<()> {
        use tokio::io::AsyncReadExt;
        let (listener, own, unsure) = (
            TcpListener::bind("127.0.0.1:0").await?,
            TcpListener::bind("127.0.0.1:0").await?,
            TcpListener::bind("127.0.0.1:0").await?,
        );
        let closed = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
        let mut servers = Vec::new();
        for address in [
            listener.local_addr()?,
            own.local_addr()?,
            unsure.local_addr()?,
            closed,
        ] {
            let std::net::SocketAddr::V4(target) = address else {
                anyhow::bail!("not IPv4");
            };
            servers.push(Server {
                target,
                ..server("a", 1, false)
            });
        }
        servers[1].own = Some(true);
        servers[2].own = None;
        let target = servers[0].target;
        servers.push(Server {
            target,
            ..server("c", 1, true)
        });
        let times = connect_all(&servers).await;
        assert_eq!((times.len(), times[&target].is_some()), (2, true));
        let (mut peer, _) = listener.accept().await?;
        // An orderly end, not a reset.
        assert_eq!(peer.read(&mut [0; 8]).await?, 0);
        for quiet in [&listener, &own, &unsure] {
            let more = timeout(Duration::from_millis(50), quiet.accept()).await;
            assert!(more.is_err());
        }
        Ok(())
    }
}
