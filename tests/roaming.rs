//! Plays through the ways in which a player can change addresses and join again. They run here
//! and not in integration.rs, because their many sockets could take ports that its tests have
//! just picked.
use anyhow::{ensure, Result};
use mc_proxy::{blocklist::memory::MemoryBlocklist, App};
use ring::hmac;
use std::{
    collections::HashMap,
    fs,
    net::{Ipv4Addr, SocketAddr},
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::{sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(5);
const PASSWORD: &str = "0123456789abcdefghijkl";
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
/// An answer to a check.
fn signed_with(check: &[u8], password: &str) -> Vec<u8> {
    let mut data = [&[1, 1, 0, 24], &check[4..20]].concat();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password.as_bytes());
    let mac = hmac::sign(&key, &data);
    data.extend([0, 8, 0, 20]);
    data.extend(mac.as_ref());
    data
}
fn sdp_with(ufrag: &str, password: &str) -> String {
    format!("v=0\r\nm=application 9\r\na=ice-ufrag:{ufrag}\r\na=ice-pwd:{password}\r\n")
}
/// What the mock Geyser signs its answers to a join with. Each join has its own.
fn backend_password(server: &str) -> String {
    format!("{server}{PASSWORD}")
}

/// A proxy whose Bedrock UDP route requires signaling, and the sockets of a mock Geyser. Each
/// has a loopback address of its own. Its fixed ports stay free during a restart, and many of
/// these can run at once.
struct Gate {
    dir: tempfile::TempDir,
    app: Arc<App>,
    job: JoinHandle<Result<()>>,
    front: SocketAddr,
    tcp: TcpListener,
    udp: UdpSocket,
}
impl Gate {
    async fn run(limits: &str) -> Result<Self> {
        static COUNT: AtomicU16 = AtomicU16::new(0);
        let [high, low] = COUNT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
        // Another run of the tests may be active.
        let run = (std::process::id() % 250 + 2) as u8;
        let ip = Ipv4Addr::new(127, run, high, low);
        let (front, geyser) = (SocketAddr::from((ip, 19132)), SocketAddr::from((ip, 19133)));
        let dir = tempfile::tempdir()?;
        fs::write(
            dir.path().join("test.toml"),
            format!(
                "listen_addr='{ip}:25565'
                admin_socket={:?}
                [limits]
                {limits}
                [routes.'mc.example.com']
                target='{ip}:25566'
                [[signaling_routes]]
                name='bedrock'
                listen_addr='{front}'
                target='{geyser}'
                proxy_protocol=true
                [[udp_routes]]
                name='media'
                listen_addr='{front}'
                target='{geyser}'
                proxy_protocol=true
                proxy_protocol_per_packet=true
                require_active_tcp=false
                validate_stun=true
                require_signaling='bedrock'",
                dir.path().join("admin.sock")
            ),
        )?;
        let (app, job) = Self::start(&dir).await?;
        Ok(Self {
            dir,
            app,
            job,
            front,
            tcp: TcpListener::bind(geyser).await?,
            udp: UdpSocket::bind(geyser).await?,
        })
    }
    async fn start(dir: &tempfile::TempDir) -> Result<(Arc<App>, JoinHandle<Result<()>>)> {
        // Sessions of a proxy that has just stopped may still hold the port. In reality they
        // end with the process.
        for _ in 0..40 {
            let firewall = Arc::new(MemoryBlocklist::default());
            let app = App::start(dir.path().join("test.toml"), firewall).await?;
            let job = tokio::spawn(app.clone().serve());
            for _ in 0..1000 {
                if dir.path().join("admin.sock").exists() {
                    return Ok((app, job));
                }
                if job.is_finished() {
                    break;
                }
                sleep(Duration::from_millis(5)).await;
            }
            ensure!(job.is_finished(), "the proxy hangs at the start");
            sleep(Duration::from_millis(25)).await;
        }
        anyhow::bail!("the proxy does not start")
    }
    async fn stop(&mut self) -> Result<()> {
        self.app.stop.cancel();
        timeout(WAIT, &mut self.job).await??
    }
    async fn restart(&mut self) -> Result<()> {
        self.stop().await?;
        (self.app, self.job) = Self::start(&self.dir).await?;
        Ok(())
    }
    async fn reconfigure(&self, from: &str, to: &str) -> Result<()> {
        let path = self.dir.path().join("test.toml");
        let raw = fs::read_to_string(&path)?;
        ensure!(raw.contains(from), "no {from}");
        fs::write(&path, raw.replace(from, to))?;
        self.app.reload().await
    }
    /// Joins and leaves a grant for "server:clie".
    async fn join(&self, server: &str) -> Result<()> {
        let mut c = TcpStream::connect(self.front).await?;
        let offer = sdp_with("clie", PASSWORD);
        let size = offer.len();
        let head = format!("POST /v1/join/1 HTTP/1.1\r\nHost: a\r\nContent-Length: {size}");
        c.write_all(format!("{head}\r\n\r\n{offer}").as_bytes())
            .await?;
        let (mut b, _) = timeout(WAIT, self.tcp.accept()).await??;
        // With a PPv2 header.
        let sent = 28 + head.len() + 4 + size;
        timeout(WAIT, b.read_exact(&mut vec![0; sent])).await??;
        let body = sdp_with(server, &backend_password(server));
        let reply = format!(
            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
            body.len()
        );
        b.write_all(reply.as_bytes()).await?;
        timeout(WAIT, c.read_exact(&mut vec![0; reply.len()])).await??;
        Ok(())
    }
    async fn sender(&self, ip: &str) -> Result<UdpSocket> {
        let u = UdpSocket::bind(format!("{ip}:0")).await?;
        u.connect(self.front).await?;
        Ok(u)
    }
}

/// How long the mock Geyser keeps a connection whose address does not answer.
const CONSENT: Duration = Duration::from_secs(3);
const MOVE: Duration = Duration::from_millis(2700);
const TICK: Duration = Duration::from_millis(100);
/// A connection of the mock Geyser.
struct Agent {
    alive: bool,
    // The addresses it knows, with its check of each, and whether that was answered.
    pairs: Vec<(SocketAddr, Vec<u8>, bool)>,
    // The first address that answered gets the game, for good.
    serving: Option<SocketAddr>,
    checked: Instant,
    answered: Instant,
}
/// A player with several addresses, of which one works at a time, and a Geyser that follows the
/// rules of libjuice: an address belongs to one connection until that one is gone, and its data
/// goes to the proxy's socket that sent the latest verified check from there.
struct World {
    g: Gate,
    places: Vec<UdpSocket>,
    at: usize,
    // Whether someone repeats the player's checks from the other addresses.
    copies: bool,
    agents: Vec<Agent>,
    owners: HashMap<SocketAddr, usize>,
    relays: HashMap<SocketAddr, SocketAddr>,
    count: u8,
    // When the player last got data of the latest join.
    played: Option<Instant>,
}
impl World {
    async fn new(copies: bool, expiry: u64) -> Result<Self> {
        let g = Gate::run(&format!(
            "signaling_resume_secs=2\nudp_session_timeout_secs={expiry}"
        ))
        .await?;
        let mut places = Vec::new();
        for i in 1..=3 {
            places.push(g.sender(&format!("127.0.0.{i}")).await?);
        }
        Ok(Self {
            g,
            places,
            at: 0,
            copies,
            agents: Vec::new(),
            owners: HashMap::new(),
            relays: HashMap::new(),
            count: 0,
            played: None,
        })
    }
    fn fresh(&mut self, name: &str) -> Vec<u8> {
        self.count = self.count.wrapping_add(1);
        let mut data = check(name);
        data[19] = self.count;
        data
    }
    /// The player leaves, which Geyser may notice at once, and joins again.
    async fn join(&mut self, at: usize, clean: bool) -> Result<()> {
        if let Some(last) = self.agents.last_mut() {
            last.alive &= !clean;
        }
        self.at = at;
        self.played = None;
        let server = format!("srv{}", self.agents.len());
        self.g.join(&server).await?;
        self.agents.push(Agent {
            alive: true,
            pairs: Vec::new(),
            serving: None,
            checked: Instant::now(),
            answered: Instant::now(),
        });
        Ok(())
    }
    async fn player_sends(&mut self) -> Result<()> {
        let name = format!("srv{}:clie", self.agents.len() - 1);
        let data = self.fresh(&name);
        let place = &self.places[self.at];
        place.send(&data).await?;
        place.send(&[23]).await?;
        for (i, other) in self.places.iter().enumerate() {
            if self.copies && i != self.at {
                other.send(&data).await?;
            }
        }
        Ok(())
    }
    async fn geyser_sends(&mut self) -> Result<()> {
        for i in 0..self.agents.len() {
            let agent = &mut self.agents[i];
            if agent.serving.is_some() && agent.answered.elapsed() > CONSENT {
                agent.alive = false;
            }
            if !agent.alive {
                continue;
            }
            let consent = self.fresh(&format!("clie:srv{i}"));
            let agent = &mut self.agents[i];
            for (address, request, answered) in &mut agent.pairs {
                let serving = agent.serving == Some(*address);
                // Every other check is repeated until it is answered.
                let due = serving && agent.checked.elapsed() > TICK * 3;
                if due {
                    (*request, agent.checked) = (consent.clone(), Instant::now());
                }
                let relay = self.relays[address];
                if due || !serving && !*answered {
                    self.g.udp.send_to(request, relay).await?;
                }
                if serving {
                    self.g.udp.send_to(&[24, i as u8], relay).await?;
                }
            }
        }
        Ok(())
    }
    async fn geyser_gets(&mut self, data: &[u8], relay: SocketAddr) -> Result<()> {
        // A port may have belonged to another test before.
        if data.len() < 29 || data[..4] != [13, 10, 13, 10] || data[28] < 2 && data.len() < 61 {
            return Ok(());
        }
        let port = u16::from_be_bytes([data[24], data[25]]);
        let from = SocketAddr::from(([data[16], data[17], data[18], data[19]], port));
        let data = &data[28..];
        let owner = self.owners.get(&from).copied();
        let owner = owner.filter(|i| self.agents[*i].alive);
        if data[0] == 1 {
            let Some(agent) = owner.map(|i| &mut self.agents[i]) else {
                return Ok(());
            };
            let asked =
                |p: &&mut (SocketAddr, Vec<u8>, bool)| p.0 == from && p.1[8..20] == data[8..20];
            if let Some(pair) = agent.pairs.iter_mut().find(asked) {
                pair.2 = true;
                let serving = *agent.serving.get_or_insert(from);
                if serving == from {
                    agent.answered = Instant::now();
                }
            }
        } else if data[0] == 0 {
            let named = std::str::from_utf8(&data[24..33])?;
            let Some(i) = named[3..4]
                .parse::<usize>()
                .ok()
                .filter(|i| *i < self.agents.len())
            else {
                return Ok(());
            };
            if !self.agents[i].alive || owner.is_some_and(|o| o != i) {
                return Ok(());
            }
            self.owners.insert(from, i);
            self.relays.insert(from, relay);
            let answer = signed_with(data, &backend_password(&format!("srv{i}")));
            self.g.udp.send_to(&answer, relay).await?;
            if !self.agents[i].pairs.iter().any(|p| p.0 == from) {
                let request = self.fresh(&format!("clie:srv{i}"));
                self.agents[i].pairs.push((from, request, false));
            }
        }
        Ok(())
    }
    async fn player_gets(&mut self, data: &[u8]) -> Result<()> {
        let latest = self.agents.len() - 1;
        if data[0] == 0 && data[24..33] == *format!("clie:srv{latest}").as_bytes() {
            self.places[self.at]
                .send(&signed_with(data, PASSWORD))
                .await?;
        } else if data == [24, latest as u8] {
            self.played = Some(Instant::now());
        }
        Ok(())
    }
    async fn run(&mut self, time: Duration) -> Result<()> {
        let end = Instant::now() + time;
        let mut tick = tokio::time::interval(TICK);
        let (mut up, mut down) = ([0; 512], [0; 512]);
        while Instant::now() < end {
            tokio::select! {
                _ = tick.tick() => {
                    self.player_sends().await?;
                    self.geyser_sends().await?;
                }
                got = self.g.udp.recv_from(&mut up) => {
                    let (n, relay) = got?;
                    self.geyser_gets(&up[..n], relay).await?;
                }
                got = self.places[self.at].recv(&mut down) => {
                    self.player_gets(&down[..got?]).await?;
                }
            }
        }
        // Nothing that came to the other addresses gets there.
        for (i, place) in self.places.iter().enumerate() {
            // More than a receive buffer can hold.
            let mut left = 0..10_000;
            while i != self.at && place.try_recv(&mut down).is_ok() {
                ensure!(left.next().is_some(), "address {i} never falls silent");
            }
        }
        Ok(())
    }
    /// Whether the player is in game within the time, and stays there for a while.
    async fn plays(&mut self, within: Duration) -> Result<bool> {
        self.played = None;
        let start = Instant::now();
        while self.played.is_none() && start.elapsed() < within {
            self.run(TICK).await?;
        }
        // The next move may come once Geyser has an answer from here. Until then the time that
        // the last one took counts against the connection.
        let answered = |w: &Self| w.agents.last().is_some_and(|a| a.answered > start);
        while !answered(self) && start.elapsed() < within + TICK * 10 {
            self.run(TICK).await?;
        }
        self.run(TICK * 3).await?;
        Ok(self.played.is_some_and(|t| t.elapsed() < TICK * 3))
    }
    /// Waits until Geyser has dropped the earlier connections. They keep their addresses, and
    /// a player who moves to one of those within seconds of joining may be too late.
    async fn alone(&mut self) -> Result<()> {
        let end = Instant::now() + CONSENT * 2;
        while self.agents.iter().filter(|a| a.alive).count() > 1 && Instant::now() < end {
            self.run(TICK).await?;
        }
        Ok(())
    }
}
/// What happens to the proxy before the player joins again.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Event {
    Nothing,
    // The route stays as it is, so the game goes on.
    Reload,
    // Likewise, but from now on a grant expires before Geyser has noticed that the player left.
    ShortGrants,
    // These end the sessions. A player who has moved cannot resume, but can join again.
    RouteChange,
    Restart,
}
/// What surrounds the steps of a journey.
#[derive(Clone, Copy, Debug)]
struct Trip {
    path: &'static [usize],
    // Where the player joins again, and whether Geyser notices at once that they left.
    back: usize,
    clean: bool,
    // Whether sessions of the addresses before it expire after each move.
    rest: bool,
    copies: bool,
    // The timeout of the proxy.
    expiry: u64,
    event: Event,
}
/// Plays at each address of a path, joins again, and then visits every address once more.
async fn journey(t: Trip) -> Result<()> {
    let mut w = World::new(t.copies, t.expiry).await?;
    w.join(t.path[0], true).await?;
    for (step, at) in t.path.iter().enumerate() {
        w.at = *at;
        ensure!(w.plays(MOVE).await?, "move {step} to {at}");
        if t.rest {
            w.run(Duration::from_millis(t.expiry * 1000 + 300)).await?;
            ensure!(w.plays(TICK).await?, "stay {step} at {at}");
        }
    }
    match t.event {
        Event::Nothing => {}
        Event::Reload => {
            w.g.reconfigure("[limits]", "[limits]\nsignaling_burst=40")
                .await?
        }
        Event::ShortGrants => {
            w.g.reconfigure("[limits]", "[limits]\nsignaling_grant_ttl_secs=1")
                .await?
        }
        Event::RouteChange => w.g.reconfigure("name='media'", "name='other'").await?,
        Event::Restart => w.g.restart().await?,
    }
    let resumes = w.plays(Duration::from_millis(1500)).await?;
    let ended = matches!(t.event, Event::RouteChange | Event::Restart);
    let stayed = t.path.len() == 1 || !ended;
    ensure!(resumes || !stayed, "after the event");
    w.join(t.back, t.clean).await?;
    let wait = if t.clean { Duration::ZERO } else { CONSENT };
    let plays = w.plays(wait + Duration::from_millis(1500)).await?;
    ensure!(plays, "join again at {}", t.back);
    if t.event == Event::ShortGrants && !t.clean {
        // Without a grant of its own, the join cannot follow another move.
        return w.g.stop().await;
    }
    w.alone().await?;
    for at in [t.back + 1, t.back + 2, t.back].map(|at| at % 3) {
        w.at = at;
        ensure!(w.plays(MOVE).await?, "move to {at} after the new join");
    }
    w.g.stop().await
}
const PATHS: [&[usize]; 6] = [
    &[0],
    &[0, 1],
    &[0, 1, 0],
    &[0, 1, 2],
    &[0, 1, 2, 0],
    &[0, 1, 2, 1],
];
async fn journeys(rest: bool, copies: bool, expiry: u64, event: Event) -> Result<()> {
    let mut jobs = tokio::task::JoinSet::new();
    for case in 0..PATHS.len() * 6 {
        let trip = Trip {
            path: PATHS[case / 6],
            back: case % 3,
            clean: case % 2 == 0,
            rest,
            copies,
            expiry,
            event,
        };
        jobs.spawn(async move { journey(trip).await.map_err(|e| format!("{trip:?}: {e}")) });
    }
    let done = jobs.join_all().await;
    let failed: Vec<_> = done.into_iter().filter_map(|r| r.err()).collect();
    assert!(failed.is_empty(), "{} failed: {failed:#?}", failed.len());
    Ok(())
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_way_to_move_and_join_again_works() -> Result<()> {
    journeys(false, false, 4, Event::Nothing).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_sessions_do_not_get_in_the_way_of_a_move_or_a_join() -> Result<()> {
    journeys(true, false, 2, Event::Nothing).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn copied_checks_do_not_get_in_the_way_of_a_move_or_a_join() -> Result<()> {
    journeys(false, true, 2, Event::Nothing).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nor_do_they_after_a_long_stay() -> Result<()> {
    journeys(true, true, 2, Event::Nothing).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reload_changes_nothing_for_a_move_or_a_join() -> Result<()> {
    journeys(false, false, 2, Event::Reload).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_player_can_join_again_after_a_route_change() -> Result<()> {
    journeys(false, true, 4, Event::RouteChange).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_player_can_join_again_after_a_restart() -> Result<()> {
    journeys(false, false, 4, Event::Restart).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_player_can_join_again_although_the_grant_expires_meanwhile() -> Result<()> {
    journeys(true, false, 2, Event::ShortGrants).await
}
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nor_do_open_sessions_of_the_earlier_join_keep_them_out() -> Result<()> {
    journeys(false, false, 10, Event::ShortGrants).await
}
