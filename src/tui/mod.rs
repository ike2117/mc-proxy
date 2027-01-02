//! `mc-proxy attach`: a terminal screen that shows what the proxy does and sends it commands over
//! the admin socket. It runs in a process of its own, so the proxy neither draws nor fetches.
mod command;
mod faces;
mod servers;
mod system;
mod view;
pub(crate) mod zone;

use crate::{
    admin::{client, Request},
    tracker::{clean, span, Ban, Event, Player, PAGE},
    wireguard::Tunnel,
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use command::Command;
use faces::Faces;
use ratatui::crossterm::{
    event::{self, DisableBracketedPaste, EnableBracketedPaste, KeyCode, KeyEvent, KeyModifiers},
    execute,
};
use serde::{de::DeserializeOwned, Deserialize};
use serde_json::Value;
use servers::Checks;
use std::{
    collections::VecDeque,
    io::{stdin, stdout, IsTerminal},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use system::{Sampler, System};
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::{mpsc, Notify},
    time::{sleep_until, timeout, Instant},
};
use zone::Zone;

const MAX_LOG: usize = 1000;
const MAX_INPUT: usize = 200;
/// Longer lists are cut off.
const MAX_PLAYERS: usize = 2000;
const MAX_SERVERS: usize = 1000;
const MAX_BANNED: usize = 200;
const POLL: Duration = Duration::from_secs(1);
const WAIT: Duration = Duration::from_secs(5);
/// Docker keeps a program running when its terminal is gone, so one that nobody uses ends.
const IDLE: Duration = Duration::from_secs(12 * 3600);

#[derive(Clone, Copy, Debug, Default, Deserialize)]
struct Stats {
    run: u32,
    uptime_secs: u64,
    bans: usize,
    java: usize,
    bedrock: usize,
    dry_run: bool,
    wireguard: Option<Tunnel>,
}
#[derive(Deserialize)]
struct EventList {
    run: u32,
    events: Vec<Event>,
}
#[derive(Deserialize)]
struct PlayerList {
    run: u32,
    players: Vec<Player>,
}
#[derive(Deserialize)]
struct BanList {
    total: usize,
    bans: Vec<Ban>,
}
/// What the proxy reports in one round.
struct Report {
    stats: Stats,
    players: Vec<Player>,
    events: Vec<Event>,
}
/// Sends a request and returns the data of the reply.
async fn ask<T: DeserializeOwned>(path: &Path, request: Request) -> Result<T> {
    let mut reply = client(path, request).await?;
    if reply["ok"] != true {
        let error = reply["error"].as_str().unwrap_or("failed");
        return Err(anyhow!("{}", clean(error, 150)));
    }
    Ok(serde_json::from_value(reply["data"].take())?)
}
/// How far the events have been read, and of which run of the proxy.
#[derive(Clone, Copy, Default)]
struct Seen {
    run: u32,
    event: u64,
}
/// Asks for the current state and the events that have not been seen.
async fn report(path: &Path, seen: &mut Seen) -> Result<Report> {
    let stats: Stats = ask(path, Request::Stats).await?;
    let run = stats.run;
    // After a restart, the proxy counts its events from the start.
    let mut event = if run == seen.run { seen.event } else { 0 };
    let same = |other: u32| -> Result<()> {
        ensure!(other == run, "the proxy has just restarted");
        Ok(())
    };
    let (mut players, mut events) = (Vec::<Player>::new(), Vec::new());
    for _ in 0..MAX_PLAYERS / PAGE {
        let after = players.last().map_or(0, |p| p.id);
        let list: PlayerList = ask(path, Request::Players { after }).await?;
        same(list.run)?;
        let last = list.players.len() < PAGE;
        players.extend(list.players);
        if last {
            break;
        }
    }
    // The proxy keeps fewer pages than that.
    for _ in 0..10 {
        let list: EventList = ask(path, Request::Events { after: event }).await?;
        same(list.run)?;
        let last = list.events.len() < PAGE;
        event = list.events.last().map_or(event, |e| e.seq);
        events.extend(list.events);
        if last {
            break;
        }
    }
    *seen = Seen { run, event };
    Ok(Report {
        stats,
        players,
        events,
    })
}
/// Reports once a second, or at once when something was changed.
async fn poll(path: PathBuf, tx: mpsc::Sender<(Result<Report>, System)>, changed: Arc<Notify>) {
    let mut seen = Seen::default();
    let mut sampler = Sampler::default();
    // The root shows the disk that Docker uses, and the proxy writes next to its socket.
    let directory = path.parent().unwrap_or(Path::new("/"));
    loop {
        let round = timeout(WAIT, report(&path, &mut seen)).await;
        let round = round.unwrap_or_else(|_| Err(anyhow!("the proxy does not answer")));
        let system = sampler.sample(&[Path::new("/"), directory]);
        if tx.send((round, system)).await.is_err() {
            return;
        }
        let _early = timeout(POLL, changed.notified()).await;
    }
}

/// A line of the log. Those of this program have no time.
struct Entry {
    time: Option<u64>,
    kind: String,
    text: String,
}
/// What Tab is going through: the line before the word, the offers and the current one.
struct Tab {
    before: String,
    offers: Vec<String>,
    index: usize,
}
/// Players and the run of the proxy that their IDs belong to.
#[derive(Default)]
struct Meant {
    run: u32,
    players: Vec<Player>,
}
#[derive(Default)]
struct Screen {
    stats: Option<Stats>,
    lost: Option<String>,
    players: Vec<Player>,
    selected: usize,
    log: VecDeque<Entry>,
    /// How many lines the log is scrolled up.
    scroll: usize,
    /// Printable ASCII only.
    input: String,
    /// Who was listed when the input was begun. It can only mean one of these, whoever has
    /// come, gone or taken over a name since, and however it is edited.
    meant: Meant,
    cursor: usize,
    tab: Option<Tab>,
    /// Recently banned addresses, for Tab.
    banned: VecDeque<Ipv4Addr>,
    busy: bool,
    /// Tells the task that checks the servers.
    reloaded: Arc<Notify>,
    faces: Option<Faces>,
    zone: Zone,
    system: System,
    /// None before the first check.
    servers: Option<Checks>,
}
impl Screen {
    fn note(&mut self, time: Option<u64>, kind: &str, text: &str) {
        self.push(time, clean(kind, 8), clean(text, 300));
    }
    /// Takes clean text only.
    fn push(&mut self, time: Option<u64>, kind: String, text: String) {
        debug_assert!(text.is_ascii());
        if self.log.len() >= MAX_LOG {
            self.log.pop_front();
        }
        self.log.push_back(Entry { time, kind, text });
    }
    fn selected(&self) -> Option<&Player> {
        self.players.get(self.selected)
    }
    fn select(&mut self, index: usize) {
        self.selected = index.min(self.players.len().saturating_sub(1));
        let name = self.players.get(self.selected);
        let name = name.and_then(|p| p.name.as_deref());
        if let Some(faces) = &mut self.faces {
            faces.select(name);
        }
    }
    fn remember(&mut self, ip: Ipv4Addr) {
        self.banned.retain(|known| *known != ip);
        self.banned.push_front(ip);
        self.banned.truncate(MAX_BANNED);
    }
    fn happened(&mut self, event: Event) {
        let Event { kind, ip, text, .. } = &event;
        match (kind.as_str(), ip) {
            ("ban", Some(ip)) => self.remember(*ip),
            // Not for those from before this program started.
            ("reload", _) if self.stats.is_some() => self.reloaded.notify_one(),
            ("unban", Some(ip)) => self.banned.retain(|known| known != ip),
            _ => {}
        }
        let text = match (kind.as_str(), ip) {
            ("login" | "logout" | "kick", Some(ip)) => format!("{text} ({ip})"),
            (_, Some(ip)) => format!("{ip} {text}"),
            (_, None) => text.clone(),
        };
        self.note(Some(event.time), kind, &text);
    }
    fn reported(&mut self, report: Result<Report>) {
        let report = match report {
            Ok(report) => report,
            Err(e) => {
                self.lost = Some(clean(&format!("{e:#}"), 100));
                self.servers = None;
                // The IDs may be those of others when the proxy is back.
                self.players.clear();
                self.select(0);
                self.tab = None;
                return;
            }
        };
        self.lost = None;
        if self.stats.map(|stats| stats.run) != Some(report.stats.run) {
            // The same ID is another player now.
            self.players.clear();
            self.selected = 0;
            self.tab = None;
        }
        // Keep the same player selected, or the place in the list if they have left.
        let id = self.selected().map(|p| p.id);
        self.players = report.players;
        for player in &mut self.players {
            player.name = player.name.as_deref().map(|name| clean(name, 16));
            player.route = clean(&player.route, 64);
        }
        let index = self.players.iter().position(|p| Some(p.id) == id);
        self.select(index.unwrap_or(self.selected));
        report.events.into_iter().for_each(|e| self.happened(e));
        self.stats = Some(report.stats);
    }
    /// Called before something is added to the input. Notes who is listed if it is empty.
    fn begin(&mut self) {
        if self.input.is_empty() {
            self.meant = Meant {
                run: self.stats.map_or(0, |stats| stats.run),
                players: self.players.clone(),
            };
        }
    }
    fn insert(&mut self, text: &str) {
        self.begin();
        let room = MAX_INPUT.saturating_sub(self.input.len());
        // A pasted line break must not run anything.
        let text = text.replace(['\r', '\n', '\t'], " ");
        let plain = text.chars().filter(|c| matches!(c, ' '..='~'));
        let text: String = plain.take(room).collect();
        self.input.insert_str(self.cursor, &text);
        self.cursor += text.len();
        self.tab = None;
    }
    fn complete(&mut self) {
        self.begin();
        if let Some(tab) = &mut self.tab {
            tab.index = (tab.index + 1) % tab.offers.len();
        } else {
            self.input.truncate(self.cursor);
            let banned = self.banned.make_contiguous();
            let players = &self.meant.players;
            let selected = self.players.get(self.selected);
            let selected = selected.and_then(|s| players.iter().find(|p| p.id == s.id));
            let offers = command::complete(&self.input, players, selected, banned);
            if offers.is_empty() {
                return;
            }
            let start = self.input.rfind(' ').map_or(0, |i| i + 1);
            self.tab = Some(Tab {
                before: self.input[..start].into(),
                offers,
                index: 0,
            });
        }
        let Some(tab) = &self.tab else { return };
        let only = tab.offers.len() == 1;
        let space = if only { " " } else { "" };
        self.input = format!("{}{}{space}", tab.before, tab.offers[tab.index]);
        self.cursor = self.input.len();
        if only {
            self.tab = None;
        }
    }
    /// Edits the prompt or moves around. Returns the line to run.
    fn key(&mut self, key: KeyEvent) -> Option<String> {
        if key.code == KeyCode::Tab {
            self.complete();
            return None;
        }
        self.tab = None;
        if key.modifiers.contains(KeyModifiers::CONTROL) {
            match key.code {
                KeyCode::Char('c' | 'd') => return Some("quit".into()),
                KeyCode::Char('u') => {
                    self.input.drain(..self.cursor);
                    self.cursor = 0;
                }
                KeyCode::Char('w') => {
                    let before = self.input[..self.cursor].trim_end();
                    let start = before.rfind(' ').map_or(0, |i| i + 1);
                    self.input.drain(start..self.cursor);
                    self.cursor = start;
                }
                _ => {}
            }
            return None;
        }
        match key.code {
            KeyCode::Enter => {
                self.cursor = 0;
                self.scroll = 0;
                return Some(std::mem::take(&mut self.input));
            }
            KeyCode::Char(c) => self.insert(c.encode_utf8(&mut [0; 4])),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.input.remove(self.cursor);
            }
            KeyCode::Delete if self.cursor < self.input.len() => {
                self.input.remove(self.cursor);
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.input.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.input.len(),
            KeyCode::Up => self.select(self.selected.saturating_sub(1)),
            KeyCode::Down => self.select(self.selected + 1),
            // The view limits it to what there is.
            KeyCode::PageUp => self.scroll += 10,
            KeyCode::PageDown => self.scroll = self.scroll.saturating_sub(10),
            _ => {}
        }
        None
    }
    fn list_servers(&mut self) {
        let Some(servers) = self.servers.take() else {
            self.note(None, "error", "the servers have not been checked yet");
            return;
        };
        for server in &servers.list {
            let (state, text) = server.line();
            self.push(None, state.into(), text);
        }
        if servers.unlisted > 0 {
            let text = format!("{} more addresses are not checked", servers.unlisted);
            self.note(None, "skipped", &text);
        }
        self.servers = Some(servers);
    }
    fn listed(&mut self, list: BanList, page: usize) {
        let pages = list.total.div_ceil(PAGE).max(1);
        let title = format!("Bans: {}, page {} of {pages}", list.total, page + 1);
        self.note(None, "", &title);
        // The first line of the list is the last one in the log.
        for ban in list.bans.iter().rev() {
            self.remember(ban.ip);
        }
        for ban in &list.bans {
            let left = span(ban.remaining_secs);
            let text = format!("{:<15} {left:<8} {}", ban.ip, ban.reason);
            self.note(None, "", &text);
        }
    }
}

enum Done {
    Said(Result<String>),
    Bans(Result<BanList>, usize),
}
struct Attached {
    path: PathBuf,
    screen: Screen,
    done: mpsc::Sender<Done>,
    changed: Arc<Notify>,
}
impl Attached {
    /// Returns whether to go on.
    fn run(&mut self, line: &str) -> bool {
        let s = &mut self.screen;
        if line.trim().is_empty() {
            return true;
        }
        // The proxy refuses to kick or ban a player who has left or is of another run.
        let command = command::parse(line, &s.meant.players, s.meant.run);
        if command != Ok(Command::Quit) {
            s.note(None, ">", line);
        }
        match command {
            Ok(Command::Quit) => return false,
            Ok(Command::Clear) => s.log.clear(),
            Ok(Command::Servers) => s.list_servers(),
            Ok(Command::Help) => {
                for line in command::HELP {
                    s.note(None, "", line);
                }
            }
            Err(e) => s.note(None, "error", &e),
            Ok(_) if s.busy => s.note(None, "error", "the last command is still running"),
            Ok(Command::Bans(page)) => {
                let offset = page * PAGE;
                let path = self.path.clone();
                self.spawn(
                    async move { Done::Bans(ask(&path, Request::Bans { offset }).await, page) },
                );
            }
            Ok(Command::Send(request, text)) => {
                let path = self.path.clone();
                self.spawn(async move {
                    let reply = ask::<Value>(&path, request).await;
                    Done::Said(reply.map(|_| text))
                });
            }
        }
        true
    }
    fn spawn(&mut self, job: impl std::future::Future<Output = Done> + Send + 'static) {
        self.screen.busy = true;
        let done = self.done.clone();
        tokio::spawn(async move {
            // Nobody waits for it after quitting.
            let _sent = done.send(job.await).await;
        });
    }
    fn finish(&mut self, done: Done) {
        self.screen.busy = false;
        match done {
            Done::Bans(Ok(list), page) => self.screen.listed(list, page),
            Done::Said(Ok(text)) => self.screen.note(None, "ok", &text),
            Done::Bans(Err(e), _) | Done::Said(Err(e)) => {
                self.screen.note(None, "error", &format!("{e:#}"));
            }
        }
        self.changed.notify_one();
    }
    /// Returns whether to go on.
    fn input(&mut self, event: event::Event) -> bool {
        match event {
            event::Event::Key(key) if key.kind != event::KeyEventKind::Release => {
                let line = self.screen.key(key);
                line.is_none_or(|line| self.run(&line))
            }
            event::Event::Paste(text) => {
                self.screen.insert(&text);
                true
            }
            _ => true,
        }
    }
}

/// Puts the terminal back as it was.
struct Terminal(ratatui::DefaultTerminal);
impl Terminal {
    fn open() -> Result<Self> {
        let terminal = Self(ratatui::try_init()?);
        execute!(stdout(), EnableBracketedPaste)?;
        Ok(terminal)
    }
}
impl Drop for Terminal {
    fn drop(&mut self) {
        // The terminal may be gone.
        let _paste = execute!(stdout(), DisableBracketedPaste);
        let _restored = ratatui::try_restore();
    }
}
/// Reads the keyboard on a thread of its own. The channel closes when the terminal is gone.
fn keyboard() -> mpsc::Receiver<event::Event> {
    let (tx, rx) = mpsc::channel(64);
    std::thread::spawn(move || {
        while let Ok(event) = event::read() {
            if tx.blocking_send(event).is_err() {
                return;
            }
        }
    });
    rx
}
async fn next<T>(rx: &mut Option<mpsc::Receiver<T>>) -> Option<T> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}
/// Shows the screen until the user quits, with times in the zone of that IANA name.
pub async fn attach(path: PathBuf, faces: bool, zone: Option<String>) -> Result<()> {
    let interactive = stdin().is_terminal() && stdout().is_terminal();
    ensure!(interactive, "attach needs a terminal");
    let first: Result<Stats> = ask(&path, Request::Stats).await;
    first.with_context(|| format!("admin socket {}", path.display()))?;
    let (mut screen, mut found) = (Screen::default(), None);
    let (zone, unknown) = Zone::load(zone.as_deref());
    screen.zone = zone;
    if let Some(unknown) = unknown {
        screen.note(None, "error", &unknown);
    }
    if faces {
        let (faces, rx) = Faces::start()?;
        (screen.faces, found) = (Some(faces), Some(rx));
    }
    let (done, mut finished) = mpsc::channel(4);
    let (tx, mut reports) = mpsc::channel(1);
    let changed = Arc::new(Notify::new());
    tokio::spawn(poll(path.clone(), tx, changed.clone()));
    let (tx, mut checks) = mpsc::channel(1);
    tokio::spawn(servers::watch(path.clone(), tx, screen.reloaded.clone()));
    let mut term = signal(SignalKind::terminate())?;
    let mut hup = signal(SignalKind::hangup())?;
    let mut attached = Attached {
        path,
        screen,
        done,
        changed,
    };
    let mut terminal = Terminal::open()?;
    let mut keys = keyboard();
    let mut used = Instant::now();
    loop {
        terminal.0.draw(|f| view::draw(f, &mut attached.screen))?;
        tokio::select! {
            _ = term.recv() => return Ok(()),
            _ = hup.recv() => return Ok(()),
            _ = sleep_until(used + IDLE) => bail!("closed after 12 hours without a key"),
            event = keys.recv() => {
                used = Instant::now();
                if !event.is_some_and(|event| attached.input(event)) {
                    return Ok(());
                }
            }
            Some((report, system)) = reports.recv() => {
                attached.screen.system = system;
                attached.screen.reported(report);
            }
            Some(servers) = checks.recv() => attached.screen.servers = Some(servers),
            Some(done) = finished.recv() => attached.finish(done),
            Some(face) = next(&mut found) => {
                let screen = &mut attached.screen;
                let error = screen.faces.as_mut().and_then(|faces| faces.found(face));
                if let Some(error) = error {
                    screen.note(None, "error", &error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tracker::Kind;

    pub fn player(id: u8, name: Option<&str>) -> Player {
        Player {
            id: id.into(),
            ip: Ipv4Addr::new(192, 0, 2, id),
            port: 1,
            kind: name.map_or(Kind::Bedrock, |_| Kind::Java),
            name: name.map(Into::into),
            route: "mc.example.com".into(),
            secs: 90,
        }
    }
    pub fn event(kind: &str, text: &str) -> Event {
        Event {
            seq: 1,
            time: 3661,
            kind: kind.into(),
            ip: Some(Ipv4Addr::new(192, 0, 2, 9)),
            text: text.into(),
        }
    }
    fn press(s: &mut Screen, code: KeyCode) -> Option<String> {
        s.key(KeyEvent::new(code, KeyModifiers::NONE))
    }
    fn report(players: Vec<Player>, events: Vec<Event>) -> Result<Report> {
        Ok(Report {
            stats: Stats::default(),
            players,
            events,
        })
    }
    /// The request that Enter would send.
    fn sent(line: &str, s: &Screen) -> Option<Request> {
        match command::parse(line, &s.meant.players, s.meant.run) {
            Ok(Command::Send(request, _)) => Some(request),
            _ => None,
        }
    }
    #[test]
    fn the_same_player_stays_selected() {
        let mut s = Screen::default();
        s.reported(report((1..4).map(|i| player(i, None)).collect(), vec![]));
        press(&mut s, KeyCode::Down);
        s.reported(report(vec![player(2, None), player(3, None)], vec![]));
        assert_eq!(s.selected().map(|p| p.id), Some(2));
        for _ in 0..5 {
            press(&mut s, KeyCode::Down);
        }
        assert_eq!(s.selected().map(|p| p.id), Some(3));
        s.reported(report(vec![], vec![]));
        assert!(s.selected().is_none());
        press(&mut s, KeyCode::Up);
    }
    #[test]
    fn nobody_can_be_named_while_the_proxy_is_away() {
        let mut s = Screen::default();
        let players = vec![player(1, Some("Steve")), player(2, Some("Alex"))];
        s.reported(report(players, vec![]));
        press(&mut s, KeyCode::Down);
        s.insert("kick ");
        press(&mut s, KeyCode::Tab);
        s.reported(Err(anyhow!("gone")));
        assert!(s.players.is_empty() && s.tab.is_none());
        assert!(command::parse("kick #1", &s.players, 0).is_err());
        s.reported(report(vec![player(1, Some("Stan"))], vec![]));
        assert_eq!(s.selected, 0);
    }
    #[test]
    fn a_line_belongs_to_the_run_in_which_it_was_begun() {
        let seen = |s: &mut Screen, run| {
            let report = report(vec![player(1, None)], vec![]);
            s.reported(report.map(|mut report| {
                report.stats.run = run;
                report
            }));
        };
        // With and without a failed poll in between, and by Tab as well.
        for (failed, tab) in [(false, false), (true, false), (false, true), (true, true)] {
            let mut s = Screen::default();
            seen(&mut s, 7);
            s.insert("k");
            s.insert("ick ");
            if tab {
                press(&mut s, KeyCode::Tab);
            } else {
                s.insert("#1");
            }
            if failed {
                s.reported(Err(anyhow!("gone")));
            }
            seen(&mut s, 8);
            assert!(s.tab.is_none());
            // Further edits do not make it a line of the new run.
            press(&mut s, KeyCode::Backspace);
            press(&mut s, KeyCode::Tab);
            let line = press(&mut s, KeyCode::Enter).unwrap_or_default();
            assert_eq!(sent(line.trim(), &s), Some(Request::Kick { run: 7, id: 1 }));
            // The next one is.
            s.insert("kick #1");
            assert_eq!(sent(&s.input, &s), Some(Request::Kick { run: 8, id: 1 }));
        }
    }
    #[test]
    fn a_line_from_before_the_first_report_names_nobody() {
        let mut s = Screen::default();
        s.insert("kick #1");
        s.reported(report(vec![player(1, None)], vec![]));
        assert_eq!(sent("kick #1", &s), None);
    }
    #[test]
    fn a_target_stays_who_it_was_when_typed() {
        let list = |players: &[(u8, &str)]| {
            let players = players.iter().map(|(id, name)| player(*id, Some(name)));
            report(players.collect(), vec![])
        };
        let kick = |id| Some(Request::Kick { run: 0, id });
        // By Tab, by hand, pasted, and with the command put in front of the name.
        for how in 0..4 {
            let mut s = Screen::default();
            s.reported(list(&[(1, "Steve"), (3, "Alex")]));
            match how {
                0 => {
                    s.insert("kick ");
                    press(&mut s, KeyCode::Tab);
                }
                1 => "kick Steve".chars().for_each(|c| {
                    press(&mut s, KeyCode::Char(c));
                }),
                2 => s.insert("kick Steve"),
                _ => s.insert("Steve"),
            }
            // Somebody else takes the name, and another one is selected.
            s.reported(list(&[(1, "Steve"), (2, "steve"), (3, "Alex")]));
            assert_eq!(sent("kick Steve", &s), kick(1));
            s.reported(list(&[(2, "Steve"), (3, "Alex")]));
            press(&mut s, KeyCode::Down);
            if how == 3 {
                press(&mut s, KeyCode::Home);
                s.insert("kick ");
            }
            assert_eq!(s.input, "kick Steve");
            assert_eq!(sent(&s.input, &s), kick(1));
            // More typing does not change it, and neither does a ban.
            press(&mut s, KeyCode::End);
            s.insert(" ");
            press(&mut s, KeyCode::Backspace);
            assert_eq!(sent(&s.input, &s), kick(1));
            let ban = sent("ban Steve", &s);
            assert!(matches!(ban, Some(Request::BanPlayer { id: 1, .. })));
            // Nor does typing the name again, as long as something of the line is left.
            (0..9).for_each(|_| drop(press(&mut s, KeyCode::Backspace)));
            s.insert("ick Steve");
            assert_eq!(sent(&s.input, &s), kick(1));
            // A new line means who is listed now.
            (0..10).for_each(|_| drop(press(&mut s, KeyCode::Backspace)));
            s.insert("kick Steve");
            assert_eq!(sent(&s.input, &s), kick(2));
            press(&mut s, KeyCode::Enter);
            s.reported(list(&[(4, "Steve")]));
            s.insert("kick Steve");
            assert_eq!(sent(&s.input, &s), kick(4));
        }
    }
    #[test]
    fn a_player_named_like_a_command_is_a_player() {
        for name in ["ban", "kick"] {
            let mut s = Screen::default();
            s.reported(report(vec![player(1, Some(name))], vec![]));
            s.insert(&format!("kick {name}"));
            s.reported(report(vec![player(2, Some(name))], vec![]));
            // Turn it into a ban, so that only the name is left for a moment.
            press(&mut s, KeyCode::Home);
            (0..5).for_each(|_| drop(press(&mut s, KeyCode::Delete)));
            assert_eq!(s.input, name);
            press(&mut s, KeyCode::End);
            s.insert(" 1h");
            press(&mut s, KeyCode::Home);
            s.insert("ban ");
            let request = sent(&s.input, &s);
            assert!(matches!(request, Some(Request::BanPlayer { id: 1, .. })));
        }
    }
    #[test]
    fn tab_offers_who_was_listed_when_the_line_was_begun() {
        let mut s = Screen::default();
        let first = || vec![player(1, Some("Steve")), player(2, Some("Stan"))];
        s.reported(report(first(), vec![]));
        press(&mut s, KeyCode::Down);
        s.insert("kick ");
        let mut more = first();
        more.push(player(3, Some("Alex")));
        s.reported(report(more, vec![]));
        // The selected one first.
        for name in ["Stan", "Steve", "Stan"] {
            press(&mut s, KeyCode::Tab);
            assert_eq!(s.input, format!("kick {name}"));
        }
        // Somebody newer needs a new line, also if they are selected.
        press(&mut s, KeyCode::Down);
        s.key(KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL));
        press(&mut s, KeyCode::Tab);
        assert_eq!(s.input, "kick Steve");
        s.key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        s.insert("kick ");
        press(&mut s, KeyCode::Tab);
        assert_eq!(s.input, "kick Alex");
    }
    #[tokio::test]
    async fn a_restart_begins_the_events_again() -> Result<()> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("s");
        let listener = tokio::net::UnixListener::bind(&path)?;
        // One round before a restart, one during it, and one after it.
        let runs = [1, 1, 1, 1, 2, 2, 2, 2];
        let server = tokio::spawn(async move {
            let mut asked = Vec::new();
            for run in runs {
                let (mut stream, _) = listener.accept().await?;
                let mut line = String::new();
                BufReader::new(&mut stream).read_line(&mut line).await?;
                let data = serde_json::json!({
                    "run": run, "uptime_secs": 1, "bans": 0, "java": 0, "bedrock": 0,
                    "dry_run": false, "players": [], "events": [event("x", "y")]
                });
                let reply = serde_json::json!({ "ok": true, "data": data });
                stream.write_all(format!("{reply}\n").as_bytes()).await?;
                asked.push(line);
            }
            anyhow::Ok(asked)
        });
        let mut seen = Seen::default();
        assert_eq!(super::report(&path, &mut seen).await?.events.len(), 1);
        assert!(super::report(&path, &mut seen).await.is_err());
        assert_eq!((seen.run, seen.event), (1, 1));
        super::report(&path, &mut seen).await?;
        assert_eq!(seen.run, 2);
        let asked = server.await??;
        assert!(asked[7].contains("\"after\":0"), "{}", asked[7]);
        Ok(())
    }
    #[test]
    fn nothing_unprintable_gets_in() {
        let mut s = Screen::default();
        let mut evil = player(1, Some("\x1b]0;x\x07"));
        evil.route = "\u{9b}2J".into();
        s.reported(report(vec![evil], vec![event("\x1b[", "\x1b[2J")]));
        let p = s.selected().cloned().unwrap_or_else(|| player(9, None));
        let log = s.log.iter().map(|e| format!("{}{}", e.kind, e.text));
        let all = format!("{:?}{}{}", p.name, p.route, log.collect::<String>());
        assert!(all.bytes().all(|b| matches!(b, b' '..=b'~')), "{all:?}");
        s.insert("ban x\r\nquit\x1b\u{e9}");
        assert_eq!(s.input, "ban x  quit");
        s.insert(&"y".repeat(1000));
        assert_eq!(s.input.len(), MAX_INPUT);
    }
    #[test]
    fn tab_goes_through_the_offers() {
        let mut s = Screen::default();
        s.reported(report(
            vec![player(1, Some("Steve")), player(2, Some("Stan"))],
            vec![event("ban", "x")],
        ));
        s.insert("k");
        press(&mut s, KeyCode::Tab);
        assert_eq!(s.input, "kick ");
        for name in ["Steve", "Stan", "Steve"] {
            press(&mut s, KeyCode::Tab);
            assert_eq!(s.input, format!("kick {name}"));
        }
        assert_eq!(press(&mut s, KeyCode::Enter).as_deref(), Some("kick Steve"));
        s.insert("unban ");
        press(&mut s, KeyCode::Tab);
        assert_eq!(s.input, "unban 192.0.2.9 ");
    }
    #[test]
    fn the_log_is_bounded() {
        let mut s = Screen::default();
        (0..MAX_LOG + 5).for_each(|_| s.note(None, "", "x"));
        assert_eq!(s.log.len(), MAX_LOG);
    }
}
