//! What is known about each downloaded blocklist: the copy in use, a newer one that is not in use
//! yet, and the last attempt. One file keeps all of it, so that a restart neither loses a list nor
//! downloads it again.
use crate::feeds::{Loaded, Purpose, Remote, MAX_ENTRIES, MAX_SOURCES};
use anyhow::{ensure, Context, Result};
use ipnet::Ipv4Net;
use ring::digest;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    io::{ErrorKind, Read as _, Write as _},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{timeout, Instant};

pub(crate) const MAX_BYTES: usize = 10 * 1024 * 1024;
/// More than three times `MAX_ENTRIES`, for the lists in use and both groups in `State::trim`, at
/// up to 21 bytes for each entry.
const MAX_FILE: usize = 64 * 1024 * 1024;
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
    /// The number of networks in a list that is too long to keep. It then has no `nets`.
    #[serde(default)]
    pub omitted: usize,
    pub bytes: usize,
}
impl List {
    pub fn entries(&self) -> usize {
        self.nets.len() + self.omitted
    }
    /// Only the size, so that it is still known that the list does not fit.
    pub fn without_nets(&self) -> Self {
        Self {
            nets: vec![],
            omitted: self.entries(),
            bytes: self.bytes,
        }
    }
}
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct Size {
    pub entries: usize,
    pub bytes: usize,
    omitted: usize,
}
impl Size {
    pub fn of<'a>(lists: impl IntoIterator<Item = &'a Arc<List>>) -> Self {
        lists.into_iter().fold(Self::default(), |sum, list| Self {
            entries: sum.entries + list.entries(),
            bytes: sum.bytes + list.bytes,
            omitted: sum.omitted + list.omitted,
        })
    }
    /// Whether the lists can be used together.
    pub fn fits(&self, max_entries: usize) -> bool {
        self.entries <= max_entries && self.bytes <= MAX_BYTES && self.omitted == 0
    }
}

/// One downloaded source.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub(crate) struct Entry {
    /// The last attempt.
    tried: Option<Moment>,
    /// Failed attempts since the last download.
    failures: u32,
    /// The copy in use. Only `Cache::publish` changes it, so these always fit together.
    pub current: Option<Arc<List>>,
    /// A newer download, or the last copy of a source that is no longer in use.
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
    /// The content of the local files in use, and how often in a row updating them has failed.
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
    /// Notes the result of an attempt. A new list is only staged.
    pub fn record(&mut self, key: &str, result: Result<List>) -> Result<()> {
        self.dirty = true;
        let entry = self.entries.entry(key.to_owned()).or_default();
        let list = result.inspect_err(|_| entry.fail())?;
        entry.tried = Some(Moment::now());
        entry.failures = 0;
        entry.staged = Some(Arc::new(list));
        Ok(())
    }
    /// Forgets sources that no configuration uses. For a day, some are kept in case they come
    /// back, because a list must not be downloaded again so soon.
    pub fn trim(&mut self, wanted: &[String]) {
        let (live, mut unused) = (&self.live, 0);
        self.entries.retain(|key, entry| {
            if wanted.contains(key) || live.contains(key) {
                return true;
            }
            let recent = entry.tried.is_some_and(|at| at.age() < DAY);
            unused += usize::from(recent);
            recent && unused <= MAX_SOURCES
        });
        // Separately, so that an unused list takes no room from the others.
        let (mut used, mut rest) = (vec![], vec![]);
        for (key, entry) in &mut self.entries {
            let group = if wanted.contains(key) {
                &mut used
            } else {
                &mut rest
            };
            group.extend(&mut entry.staged);
        }
        keep_shortest(used);
        keep_shortest(rest);
    }
}
/// Keeps only the size of the longest lists if all of them have more than `MAX_ENTRIES`. They
/// cannot be used together anyway.
fn keep_shortest(mut lists: Vec<&mut Arc<List>>) {
    lists.sort_unstable_by_key(|list| list.nets.len());
    let mut held = 0;
    for list in lists {
        held += list.nets.len();
        if held > MAX_ENTRIES {
            *list = Arc::new(list.without_nets());
        }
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
    /// Call this once the configuration that `loaded` belongs to is in use, and then `store`.
    pub(crate) fn publish(&self, mut loaded: Loaded) {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        for (key, entry) in &mut state.entries {
            let list = loaded.accepted.remove(key);
            let in_use =
                |other: Option<&_>| list.as_ref().map(Arc::as_ptr) == other.map(Arc::as_ptr);
            if in_use(entry.current.as_ref()) {
                continue;
            }
            entry.staged = entry.newest().filter(|l| !in_use(Some(l))).cloned();
            entry.current = list;
            state.dirty = true;
        }
        state.live.clear();
        state.trim(&loaded.remote);
        state.live = loaded.remote;
        state.local = loaded.local;
        state.local_failures = loaded.local_failures;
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
        // The configuration that runs, if any, does without the lists in the file.
        state.live.clear();
        state.entries = match done {
            Ok(entries) => entries,
            Err(e) => {
                state.entries.clear();
                return Err(e.context(format!("cannot read {}", file.display())));
            }
        };
        Ok(())
    }
    /// Stores everything, but never replaces a file that is still to be read. The downloads that are still `open` are noted as failed. If the proxy
    /// stops before it can store their result, the next start then waits like after any other
    /// failure.
    pub(crate) async fn save(&self, file: &Path, open: &[&Remote<'_>]) -> Result<()> {
        let mut entries = {
            let state = self.state.lock();
            if !state.restored || (!state.dirty && open.is_empty()) {
                return Ok(());
            }
            state.entries.clone()
        };
        for source in open {
            entries.entry(source.key.clone()).or_default().fail();
        }
        self.write(file, entries).await?;
        self.state.lock().dirty = !open.is_empty();
        Ok(())
    }
    /// Stores what has changed. Without the file, the proxy still runs.
    pub(crate) async fn store(&self, file: &Path) {
        if let Err(e) = self.save(file, &[]).await {
            tracing::warn!(error = %format!("{e:#}"),
                "cannot store blocklists; a restart may download them again or use older ones");
        }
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
/// Never leaves a partial file under the final name. What is written survives a power loss.
fn write_state(file: &Path, entries: &Entries) -> Result<()> {
    let data = encode(entries)?;
    let parent = file.parent().filter(|p| !p.as_os_str().is_empty());
    let parent = parent.unwrap_or(Path::new("."));
    let mut dir = fs::DirBuilder::new();
    dir.recursive(true).mode(0o700).create(parent)?;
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
    // The new name is only on disk once the directory is.
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    const WEEK: Duration = Duration::from_secs(7 * 86400);

    fn list(net: &str) -> Result<List> {
        Ok(List {
            nets: vec![net.parse()?],
            omitted: 0,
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
                state.record(&wanted[0], list(net))?;
                let staged = state.entries.get_mut(&wanted[0]).context("no entry")?;
                staged.current = staged.current.take().or_else(|| staged.staged.take());
            }
            let down = Err(anyhow::anyhow!("down"));
            assert!(state.record(&wanted[1], down).is_err());
        }
        cache.save(&file, &[]).await?;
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
        state.record("a", list("192.0.2.0/24"))?;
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
        state.record("a", list("192.0.2.0/24"))?;
        fs::write(&file, encode(&state.entries)?)?;
        // What is noted until then does not replace it.
        let postponed = Err(anyhow::anyhow!("not downloading"));
        assert!(cache.state.lock().record("b", postponed).is_err());
        cache.store(&file).await;
        cache.restore(&file, Purpose::Refresh).await?;
        assert!(cache.state.lock().entry("a").newest().is_some());
        assert_eq!(cache.state.lock().entries.len(), 1);
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn a_stalled_write_delays_nobody_and_shares_nothing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let cache = Cache::new()?;
        cache.restore(&file, Purpose::Startup).await?;
        let stalled = cache.writing.clone().lock_owned().await;
        let start = Instant::now();
        assert!(cache.save(&file, &[]).await.is_err());
        assert!(start.elapsed() <= IO_TIMEOUT + SLACK);
        assert_eq!(fs::read_dir(dir.path())?.count(), 0);
        // What could not be written is written later.
        drop(stalled);
        cache.save(&file, &[]).await?;
        assert!(file.exists());
        Ok(())
    }

    #[test]
    fn unused_sources_are_kept_for_a_day_within_the_limits() -> Result<()> {
        let mut state = State::default();
        for i in 0..MAX_SOURCES + 10 {
            state.record(&i.to_string(), list("192.0.2.0/24"))?;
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
    fn the_longest_lists_are_given_up_but_not_forgotten() -> Result<()> {
        let mut state = State::default();
        let wanted = ["a", "b", "c"].map(str::to_owned);
        let (half, net) = (MAX_ENTRIES / 2, "192.0.2.0/24".parse()?);
        for (key, count) in [("a", half + 2), ("b", half), ("c", 1), ("unused", half)] {
            let mut long = list("192.0.2.0/24")?;
            long.nets = vec![net; count];
            state.record(key, Ok(long))?;
        }
        state.trim(&wanted);
        let state = State {
            entries: decode(&encode(&state.entries)?)?,
            ..Default::default()
        };
        let held = ["a", "b", "c", "unused"].map(|key| {
            let list = state.entry(key).staged;
            list.map(|l| (l.nets.len(), l.entries()))
        });
        let want = [(0, half + 2), (half, half), (1, 1), (half, half)];
        assert_eq!(held, want.map(Some));
        // It counts as a download, so there is no retry before the next regular one.
        let a = state.entry("a");
        assert!(!a.has_failed() && !a.is_due(DAY, Purpose::Reload));
        // It is never used, even where its size would fit.
        assert!(!Size::of(&a.staged).fits(MAX_ENTRIES));
        Ok(())
    }

    /// Whether the directory is synced shows only when that is not possible.
    #[test]
    fn a_rename_that_cannot_be_synced_is_an_error() -> Result<()> {
        use std::os::unix::fs::PermissionsExt as _;
        let root = tempfile::tempdir()?;
        let dir = root.path().join("run");
        write_state(&dir.join("feeds"), &Entries::default())?;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o300))?;
        // Root may read it nevertheless.
        if fs::File::open(&dir).is_err() {
            assert!(write_state(&dir.join("feeds"), &Entries::default()).is_err());
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
        Ok(())
    }
}
