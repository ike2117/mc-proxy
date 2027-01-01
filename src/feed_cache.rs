//! What is known about each downloaded blocklist: the copy in use, a newer one that is not in use
//! yet, and the last attempt. One file keeps all of it, so that a restart neither loses a list nor
//! downloads it again.
use crate::feeds::{Loaded, Purpose, MAX_ENTRIES, MAX_SOURCES};
use anyhow::{ensure, Context, Result};
use ipnet::Ipv4Net;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{ErrorKind, Read as _, Write as _},
    ops::Add,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{timeout, Instant};

pub(crate) const MAX_BYTES: usize = 10 * 1024 * 1024;
/// More than `State::trim` and `State::record` ever let the file grow to.
const MAX_FILE: usize = 32 * 1024 * 1024;
const MAGIC: &str = "mc-proxy-feeds-1";
/// The longest wait for the disk, or for another load to finish.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(5);
const DAY: Duration = Duration::from_secs(86400);
/// Failed updates are retried after one minute, then two, four and so on up to four hours.
const RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(4 * 3600);
/// Timers are not exact. A source that is due within this time is due.
const SLACK: Duration = Duration::from_secs(1);

/// The delay after `failures` failed attempts in a row.
pub(crate) fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(8);
    (RETRY * (1 << doublings)).min(MAX_RETRY)
}
/// How long a download stays current. Spamhaus asks for at most one a day, so a shorter
/// interval, for example for a local file, does not apply to its lists.
pub(crate) fn max_age(source: &str, interval: Duration) -> Duration {
    let url = reqwest::Url::parse(source).ok();
    let spamhaus = url.as_ref().and_then(|u| u.host_str()).is_some_and(|h| {
        let h = h.trim_end_matches('.');
        h == "spamhaus.org" || h.ends_with(".spamhaus.org")
    });
    if spamhaus {
        interval.max(DAY)
    } else {
        interval
    }
}
fn sha256(data: &[u8]) -> String {
    let hash = digest::digest(&digest::SHA256, data);
    hash.as_ref().iter().map(|b| format!("{b:02x}")).collect()
}
/// Names a source without the credentials that its URL may hold.
pub(crate) fn key(source: &str) -> String {
    sha256(source.as_bytes())
}

/// A moment in the past. Its age follows the monotonic clock, so changes to the system clock do
/// not matter while the proxy runs. On disk it is a Unix time. One that is in the future after a
/// restart counts as just now, which delays the next attempt by no more than one full wait.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(from = "u64", into = "u64")]
pub(crate) struct Moment {
    before: Duration,
    seen: Instant,
}
impl Moment {
    pub fn now() -> Self {
        Self {
            before: Duration::ZERO,
            seen: Instant::now(),
        }
    }
    fn age(&self) -> Duration {
        self.before + self.seen.elapsed()
    }
}
fn unix_time() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs()
}
impl From<u64> for Moment {
    fn from(at: u64) -> Self {
        Self {
            before: Duration::from_secs(unix_time().saturating_sub(at)),
            seen: Instant::now(),
        }
    }
}
impl From<Moment> for u64 {
    fn from(moment: Moment) -> u64 {
        unix_time().saturating_sub(moment.age().as_secs())
    }
}

/// The networks of one source, and the size of the text that they came from.
#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct List {
    pub nets: Vec<Ipv4Net>,
    pub bytes: usize,
}
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Size {
    entries: usize,
    bytes: usize,
}
impl Size {
    pub fn of<'a>(lists: impl IntoIterator<Item = &'a Arc<List>>) -> Self {
        lists.into_iter().fold(Self::default(), |sum, list| {
            let (entries, bytes) = (list.nets.len(), list.bytes);
            sum + Self { entries, bytes }
        })
    }
    pub fn fits(&self, max_entries: usize) -> bool {
        self.entries <= max_entries && self.bytes <= MAX_BYTES
    }
    pub fn bytes_left(&self) -> usize {
        MAX_BYTES.saturating_sub(self.bytes)
    }
}
impl Add for Size {
    type Output = Self;
    fn add(self, other: Self) -> Self {
        Self {
            entries: self.entries + other.entries,
            bytes: self.bytes + other.bytes,
        }
    }
}

/// One downloaded source.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// The last attempt.
    tried: Option<Moment>,
    /// Failed attempts since the last download.
    failures: u32,
    /// The copy in use.
    pub current: Option<Arc<List>>,
    /// A newer download. It replaces `current` once a configuration that includes it is in use.
    pub staged: Option<Arc<List>>,
}
impl Entry {
    pub fn newest(&self) -> Option<&Arc<List>> {
        self.staged.as_ref().or(self.current.as_ref())
    }
    pub fn has_failed(&self) -> bool {
        self.failures > 0
    }
    fn fail(&mut self) {
        self.tried = Some(Moment::now());
        self.failures = self.failures.saturating_add(1);
    }
    /// Time until the next attempt.
    pub fn wait(&self, max_age: Duration) -> Duration {
        let Some(tried) = self.tried else {
            return Duration::ZERO;
        };
        let full = if self.has_failed() {
            backoff(self.failures).min(max_age)
        } else {
            max_age
        };
        full.saturating_sub(tried.age())
    }
    /// A reload is a request to try again, so it skips all but the first minute of a backoff.
    /// It does not replace a copy that is recent enough.
    pub fn is_due(&self, max_age: Duration, purpose: Purpose) -> bool {
        let asked = purpose == Purpose::Reload
            && self.has_failed()
            && self.tried.is_none_or(|at| at.age() >= RETRY);
        asked || self.wait(max_age) < SLACK
    }
}

type Entries = HashMap<String, Entry>;
#[derive(Default)]
pub(crate) struct State {
    /// By `key`.
    pub entries: Entries,
    /// The keys that the running configuration uses.
    live: Vec<String>,
    /// The last good content of the local files in use, and how often reading them has failed.
    pub local: HashMap<String, Arc<List>>,
    pub local_failures: u32,
    restored: bool,
    /// There is something that the file does not have.
    dirty: bool,
}
impl State {
    pub fn entry(&self, key: &str) -> Entry {
        self.entries.get(key).cloned().unwrap_or_default()
    }
    /// Notes the result of an attempt. A new list is only staged. `wanted` are the sources of the
    /// configuration that is being loaded, whose staged lists together obey the overall limits.
    pub fn record(&mut self, key: &str, result: Result<List>, wanted: &[String]) -> Result<()> {
        self.dirty = true;
        let list = match result {
            Ok(list) => Arc::new(list),
            Err(e) => {
                self.entries.entry(key.to_owned()).or_default().fail();
                return Err(e);
            }
        };
        let others = wanted.iter().filter(|k| *k != key);
        let others = others.filter_map(|k| self.entries.get(k)?.staged.as_ref());
        let fits = Size::of(others.chain([&list])).fits(MAX_ENTRIES);
        let entry = self.entries.entry(key.to_owned()).or_default();
        // This was a download, even if the list is of no use. The next one can wait.
        entry.tried = Some(Moment::now());
        entry.failures = 0;
        entry.staged = fits.then_some(list);
        ensure!(fits, "the new lists together exceed the feed limits");
        Ok(())
    }
    /// Forgets sources that no configuration uses. For a day, some are kept in case they come
    /// back, because a list must not be downloaded again so soon.
    pub fn trim(&mut self, wanted: &[String]) {
        let (live, mut count, mut size) = (&self.live, 0, Size::default());
        self.entries.retain(|key, entry| {
            if wanted.contains(key) || live.contains(key) {
                return true;
            }
            let next = size + Size::of(entry.current.iter().chain(&entry.staged));
            let keep = entry.tried.is_some_and(|at| at.age() < DAY)
                && count < MAX_SOURCES
                && next.fits(MAX_ENTRIES);
            if keep {
                (count, size) = (count + 1, next);
            }
            keep
        });
        debug_assert!(count <= MAX_SOURCES);
    }
}

pub struct Cache {
    pub(crate) client: reqwest::Client,
    /// For each download, from the connection to the last byte.
    pub(crate) timeout: Duration,
    pub(crate) state: parking_lot::Mutex<State>,
    /// Held during a load, so that there is only one at a time.
    pub(crate) loading: tokio::sync::Mutex<()>,
    /// Held by a write until it has ended, even if nobody waits for it any more.
    writing: Arc<tokio::sync::Mutex<()>>,
}
impl Cache {
    pub fn new() -> Result<Self> {
        Ok(Self {
            client: reqwest::Client::builder().https_only(true).build()?,
            timeout: Duration::from_secs(20),
            state: Default::default(),
            loading: Default::default(),
            writing: Default::default(),
        })
    }
    /// Call this once the configuration that `loaded` belongs to is in use.
    pub(crate) fn publish(&self, loaded: Loaded) {
        let mut state = self.state.lock();
        for (key, list) in loaded.accepted {
            let entry = state.entries.entry(key).or_default();
            if entry.staged.as_ref().is_some_and(|s| Arc::ptr_eq(s, &list)) {
                entry.staged = None;
            }
            entry.current = Some(list);
        }
        state.live = loaded.remote;
        state.local = loaded.local;
        state.local_failures = loaded.local_failures;
        state.trim(&[]);
    }
    /// Reads what an earlier run left behind, unless that is done. A missing or damaged file
    /// counts as empty. If the disk fails at startup, a later load tries again.
    pub(crate) async fn restore(&self, file: &Path, purpose: Purpose) -> Result<()> {
        if self.state.lock().restored {
            return Ok(());
        }
        let path = file.to_owned();
        let work = tokio::task::spawn_blocking(move || read_state(&path));
        let done = timeout(IO_TIMEOUT, work).await.context("timed out");
        let done = done.and_then(|r| r?);
        let mut state = self.state.lock();
        state.restored = done.is_ok() || purpose != Purpose::Startup;
        // Times from before a change of the clock are only right once they are written again.
        state.dirty = true;
        state.entries = match done {
            Ok(entries) => entries,
            Err(e) => {
                state.entries.clear();
                return Err(e.context(format!("cannot read {}", file.display())));
            }
        };
        Ok(())
    }
    /// Before downloads, notes them on disk as failed. If the proxy stops before it can store
    /// the result, the next start then waits like after any other failure.
    pub(crate) async fn save_attempts(&self, file: &Path, due: &[&str]) -> Result<()> {
        let mut entries = self.state.lock().entries.clone();
        for key in due {
            entries.entry((*key).to_owned()).or_default().fail();
        }
        self.write(file, entries).await
    }
    pub(crate) async fn save(&self, file: &Path) -> Result<()> {
        let entries = {
            let state = self.state.lock();
            if !state.dirty {
                return Ok(());
            }
            state.entries.clone()
        };
        self.write(file, entries).await?;
        self.state.lock().dirty = false;
        Ok(())
    }
    async fn write(&self, file: &Path, entries: Entries) -> Result<()> {
        let path = file.to_owned();
        let work = async {
            let writing = self.writing.clone().lock_owned().await;
            let write = move || {
                let _writing = writing;
                write_state(&path, &entries)
            };
            tokio::task::spawn_blocking(write).await?
        };
        let done = timeout(IO_TIMEOUT, work).await.context("timed out");
        done.and_then(|r| r)
            .with_context(|| format!("cannot write {}", file.display()))
    }
}

fn header(body: &[u8]) -> String {
    format!("{MAGIC} {}\n", sha256(body))
}
fn encode(entries: &Entries) -> Result<Vec<u8>> {
    let body = serde_json::to_vec(entries)?;
    let mut out = header(&body).into_bytes();
    out.extend_from_slice(&body);
    ensure!(out.len() <= MAX_FILE, "too much data");
    Ok(out)
}
fn decode(raw: &[u8]) -> Result<Entries> {
    let length = header(b"").len();
    let (head, body) = raw.split_at_checked(length).context("incomplete")?;
    ensure!(head == header(body).as_bytes(), "incomplete or damaged");
    Ok(serde_json::from_slice(body)?)
}
fn read_state(file: &Path) -> Result<Entries> {
    let raw = match read(file, MAX_FILE) {
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            return Ok(Entries::default());
        }
        result => result?,
    };
    Ok(decode(&raw).unwrap_or_else(|e| {
        tracing::error!(error = %format!("{e:#}"), ?file, "stored blocklists are unusable");
        Entries::default()
    }))
}
/// Reads a regular file of at most `max` bytes.
pub(crate) fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    ensure!(fs::metadata(path)?.is_file(), "not a regular file");
    let mut out = vec![];
    let file = fs::File::open(path)?;
    file.take(max as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= max, "feed too large");
    Ok(out)
}
/// Never leaves a partial file under the final name, even after a power loss.
fn write_state(file: &Path, entries: &Entries) -> Result<()> {
    let data = encode(entries)?;
    if let Some(parent) = file.parent() {
        let mut dir = fs::DirBuilder::new();
        dir.recursive(true).mode(0o700).create(parent)?;
    }
    let mut new = file.to_owned().into_os_string();
    new.push(".new");
    let new = PathBuf::from(new);
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    out.write_all(&data)?;
    out.sync_all()?;
    fs::rename(&new, file)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const WEEK: Duration = Duration::from_secs(7 * 86400);

    fn list(net: &str) -> Result<List> {
        Ok(List {
            nets: vec![net.parse()?],
            bytes: net.len() + 1,
        })
    }
    fn ago(age: Duration) -> Option<Moment> {
        let mut moment = Moment::now();
        moment.before = age;
        Some(moment)
    }

    #[test]
    fn retry_schedule() {
        let day = DAY;
        let near = |a: Duration, secs: u64| a.abs_diff(Duration::from_secs(secs)) < SLACK;
        let mut entry = Entry::default();
        assert!(entry.is_due(day, Purpose::Startup));
        for secs in [60, 120, 240, 480, 960, 1920, 3840, 7680, 14400, 14400] {
            entry.fail();
            assert!(near(entry.wait(day), secs), "{secs}");
            assert!(!entry.is_due(day, Purpose::Refresh));
        }
        // Never longer than the interval, and a reload may ask again after a minute.
        assert!(near(entry.wait(Duration::from_secs(5)), 5));
        assert!(!entry.is_due(day, Purpose::Reload));
        entry.tried = ago(RETRY);
        assert!(entry.is_due(day, Purpose::Reload));
        assert!(!entry.is_due(day, Purpose::Startup));
        // A current copy is not replaced, not even on reload.
        entry.failures = 0;
        entry.tried = ago(day / 2);
        assert!(near(entry.wait(day), 43200));
        assert!(!entry.is_due(day, Purpose::Reload));
        entry.tried = ago(day);
        assert!(entry.is_due(day, Purpose::Refresh));
    }

    #[test]
    fn spamhaus_is_limited_to_one_download_a_day() {
        let hour = Duration::from_secs(3600);
        for (source, want) in [
            ("https://www.spamhaus.org/drop/drop_v4.json", DAY),
            ("https://SPAMHAUS.org/drop/drop_v4.json", DAY),
            ("https://notspamhaus.org/list", hour),
            ("/etc/spamhaus.org", hour),
        ] {
            assert_eq!(max_age(source, hour), want, "{source}");
        }
        assert_eq!(max_age("https://www.spamhaus.org/", DAY * 2), DAY * 2);
    }

    /// Times that were stored before the clock was set back are in the future.
    #[tokio::test(start_paused = true)]
    async fn clock_changes_delay_an_attempt_by_one_wait_at_most() -> Result<()> {
        for (failures, full) in [(1, RETRY), (0, DAY)] {
            for ahead in [1, 3600 * 5, 86400 * 30] {
                let tried = Some(Moment::from(unix_time() + ahead));
                let entry = Entry {
                    tried,
                    failures,
                    ..Default::default()
                };
                assert!(entry.wait(DAY) <= full);
                assert!(!entry.is_due(DAY, Purpose::Startup));
                // The system clock does not advance here, but the monotonic one does.
                tokio::time::advance(full).await;
                assert!(entry.is_due(DAY, Purpose::Refresh));
            }
        }
        // And a stored time is relative to the clock at the time of writing.
        assert!(unix_time() - u64::from(Moment::from(unix_time() - 500)) >= 500);
        assert!(u64::from(Moment::from(unix_time() + 500)) <= unix_time());
        Ok(())
    }

    #[tokio::test]
    async fn state_survives_a_restart() -> Result<()> {
        let root = tempfile::tempdir()?;
        let file = root.path().join("run/feeds");
        let cache = Cache::new()?;
        cache.restore(&file, Purpose::Startup).await?;
        let wanted = [key("a"), key("b")];
        {
            let mut state = cache.state.lock();
            for net in ["192.0.2.0/24", "198.51.100.0/24"] {
                state.record(&wanted[0], list(net), &wanted)?;
                let staged = state.entries.get_mut(&wanted[0]).context("no entry")?;
                staged.current = staged.current.take().or_else(|| staged.staged.take());
            }
            let down = Err(anyhow::anyhow!("down"));
            assert!(state.record(&wanted[1], down, &wanted).is_err());
        }
        cache.save(&file).await?;
        let next = Cache::new()?;
        next.restore(&file, Purpose::Startup).await?;
        let (a, b) = {
            let state = next.state.lock();
            (state.entry(&wanted[0]), state.entry(&wanted[1]))
        };
        let nets = |list: Option<Arc<List>>| list.map(|l| l.nets.clone());
        assert_eq!(nets(a.current.clone()), Some(list("192.0.2.0/24")?.nets));
        assert_eq!(nets(a.staged.clone()), Some(list("198.51.100.0/24")?.nets));
        assert!(!a.is_due(DAY, Purpose::Startup) && !a.has_failed());
        assert!(!b.is_due(DAY, Purpose::Startup) && b.failures == 1);
        // Nothing temporary is left.
        assert_eq!(fs::read_dir(root.path().join("run"))?.count(), 1);
        Ok(())
    }

    #[tokio::test]
    async fn damaged_files_are_not_used() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let mut state = State::default();
        state.record("a", list("192.0.2.0/24"), &[])?;
        let good = encode(&state.entries)?;
        assert_eq!(decode(&good)?.len(), 1);
        for cut in [0, 10, good.len() / 2, good.len() - 1] {
            assert!(decode(&good[..cut]).is_err(), "{cut}");
        }
        let mut flipped = good.clone();
        let at = good.len() - 30;
        flipped[at] ^= 1;
        assert!(decode(&flipped).is_err());
        // This is not an error of the disk, so the list is downloaded again.
        fs::write(&file, &good[..good.len() / 2])?;
        let cache = Cache::new()?;
        cache.restore(&file, Purpose::Startup).await?;
        assert!(cache.state.lock().entries.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn unreadable_file_is_tried_again_after_startup() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        fs::create_dir(&file)?;
        let cache = Cache::new()?;
        assert!(cache.restore(&file, Purpose::Startup).await.is_err());
        fs::remove_dir(&file)?;
        let mut state = State::default();
        state.record("a", list("192.0.2.0/24"), &[])?;
        fs::write(&file, encode(&state.entries)?)?;
        cache.restore(&file, Purpose::Refresh).await?;
        assert_eq!(cache.state.lock().entries.len(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_delays_nobody_and_shares_nothing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let cache = Cache::new()?;
        cache.state.lock().dirty = true;
        let stalled = cache.writing.clone().lock_owned().await;
        let start = Instant::now();
        assert!(cache.save(&file).await.is_err());
        assert!(start.elapsed() <= IO_TIMEOUT + SLACK);
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        // What could not be written is written later.
        drop(stalled);
        cache.save(&file).await?;
        assert!(file.exists());
        Ok(())
    }

    #[test]
    fn unused_sources_are_kept_for_a_day_within_the_limits() -> Result<()> {
        let mut state = State::default();
        for i in 0..MAX_SOURCES + 10 {
            state.record(&i.to_string(), list("192.0.2.0/24"), &[])?;
        }
        state.live = vec!["0".into()];
        state.trim(&["1".into()]);
        assert_eq!(state.entries.len(), MAX_SOURCES + 2);
        assert!(state.entries.contains_key("0") && state.entries.contains_key("1"));
        for entry in state.entries.values_mut() {
            entry.tried = ago(WEEK);
        }
        state.trim(&["1".into()]);
        assert_eq!(state.entries.len(), 2);
        Ok(())
    }

    #[test]
    fn staged_lists_share_the_limits() -> Result<()> {
        let mut state = State::default();
        let wanted = ["a".to_owned(), "b".to_owned()];
        let half = || List {
            nets: vec![],
            bytes: MAX_BYTES / 2 + 1,
        };
        state.record("a", Ok(half()), &wanted)?;
        assert!(state.record("b", Ok(half()), &wanted).is_err());
        let b = state.entry("b");
        // It counts as a download, so there is no retry before the next regular one.
        assert!(b.staged.is_none() && !b.has_failed() && !b.is_due(DAY, Purpose::Reload));
        Ok(())
    }
}
