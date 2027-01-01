//! The last good copy of each blocklist source. Downloads are also kept on disk, so that a
//! restart neither loses a list nor downloads it again.
use crate::feeds::Purpose;
use anyhow::{ensure, Context, Result};
use ipnet::Ipv4Net;
use ring::digest;
use std::{
    collections::HashMap,
    fmt::Write as _,
    fs,
    io::{ErrorKind, Write as _},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{Duration, SystemTime},
};
use tokio::{fs::File, io::AsyncReadExt};

pub(crate) const MAX_BYTES: usize = 10 * 1024 * 1024;
const DAY: Duration = Duration::from_secs(86400);
/// Failed updates are retried after one minute, then two, four and so on up to four hours.
const RETRY: Duration = Duration::from_secs(60);
const MAX_RETRY: Duration = Duration::from_secs(4 * 3600);
/// Timers are not exact. A source that is due within this time is due.
const SLACK: Duration = Duration::from_secs(1);

pub struct Cache {
    pub(crate) client: reqwest::Client,
    pub(crate) known: tokio::sync::Mutex<HashMap<String, Entry>>,
}
impl Cache {
    pub fn new() -> Result<Self> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(20))
            .build()?;
        Ok(Self {
            client,
            known: Default::default(),
        })
    }
}
/// What is known about one source.
#[derive(Default, Debug)]
pub(crate) struct Entry {
    pub nets: Vec<Ipv4Net>,
    pub bytes: usize,
    updated: Option<SystemTime>,
    /// Time of the last attempt and the number of failures since the last success.
    failed: Option<(SystemTime, u32)>,
}
impl Entry {
    pub fn accept(&mut self, nets: Vec<Ipv4Net>, bytes: usize, at: SystemTime) {
        debug_assert!(bytes <= MAX_BYTES);
        *self = Self {
            nets,
            bytes,
            updated: Some(at),
            failed: None,
        };
    }
    /// Returns the number of failures in a row.
    pub fn fail(&mut self) -> u32 {
        let count = self.failed.map_or(0, |(_, n)| n).saturating_add(1);
        self.failed = Some((SystemTime::now(), count));
        count
    }
    pub fn has_failed(&self) -> bool {
        self.failed.is_some()
    }
    /// Time until the next attempt.
    pub fn wait(&self, max_age: Duration) -> Duration {
        match (self.failed, self.updated) {
            (Some((at, count)), _) => backoff(count).min(max_age).saturating_sub(age(at)),
            (None, Some(at)) => max_age.saturating_sub(age(at)),
            (None, None) => Duration::ZERO,
        }
    }
    /// A reload is a request to try again, so it skips all but the first minute of a backoff.
    /// It does not replace a copy that is recent enough.
    pub fn is_due(&self, max_age: Duration, purpose: Purpose) -> bool {
        let asked =
            purpose == Purpose::Reload && self.failed.is_some_and(|(at, _)| age(at) >= RETRY);
        asked || self.wait(max_age) < SLACK
    }
}
/// The delay after `failures` failed attempts in a row.
pub(crate) fn backoff(failures: u32) -> Duration {
    let doublings = failures.saturating_sub(1).min(8);
    (RETRY * (1 << doublings)).min(MAX_RETRY)
}
/// A time slightly in the future means that the clock was set back. Anything else in the
/// future is not a usable time.
fn age(at: SystemTime) -> Duration {
    match at.elapsed() {
        Ok(age) => age,
        Err(e) if e.duration() < DAY => Duration::ZERO,
        Err(_) => Duration::MAX,
    }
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
fn file(dir: &Path, source: &str) -> Result<PathBuf> {
    let hash = digest::digest(&digest::SHA256, source.as_bytes());
    let mut name = String::with_capacity(64);
    for byte in hash.as_ref() {
        write!(name, "{byte:02x}")?;
    }
    debug_assert_eq!(name.len(), 64);
    Ok(dir.join(name))
}
pub(crate) async fn read(path: &Path) -> Result<(Vec<u8>, SystemTime)> {
    let meta = tokio::fs::metadata(path).await?;
    ensure!(meta.is_file(), "not a regular file");
    let mut out = vec![];
    File::open(path)
        .await?
        .take(MAX_BYTES as u64 + 1)
        .read_to_end(&mut out)
        .await?;
    ensure!(out.len() <= MAX_BYTES, "feed too large");
    Ok((out, meta.modified()?))
}
/// The state that an earlier run left behind. Anything unusable counts as absent.
pub(crate) async fn restore(dir: &Path, source: &str) -> Entry {
    let mut entry = Entry::default();
    let stored = async {
        let path = file(dir, source)?;
        if let Some((raw, at)) = present(read(&path).await)? {
            entry.accept(crate::feeds::parse(&raw, true)?, raw.len(), at);
        }
        if let Some((raw, at)) = present(read(&path.with_extension("failed")).await)? {
            entry.failed = Some((at, std::str::from_utf8(&raw)?.trim().parse()?));
        }
        Ok::<_, anyhow::Error>(())
    };
    if let Err(e) = stored.await {
        tracing::warn!(error = %format!("{e:#}"), ?dir, "stored blocklist is unusable");
    }
    entry
}
fn present<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        result => result.map(Some),
    }
}
pub(crate) enum Outcome {
    Downloaded(Vec<u8>),
    Failed(u32),
}
/// Records an attempt on disk. Without a writable directory, only restarts are affected.
pub(crate) async fn store(dir: &Path, source: &str, outcome: Outcome) {
    let (path, parent) = (file(dir, source), dir.to_owned());
    let work = tokio::task::spawn_blocking(move || -> Result<()> {
        let path = path?;
        create(&parent)?;
        let failed = path.with_extension("failed");
        match outcome {
            Outcome::Failed(count) => replace(&failed, count.to_string().as_bytes()),
            Outcome::Downloaded(raw) => {
                replace(&path, &raw)?;
                match fs::remove_file(&failed) {
                    Err(e) if e.kind() != ErrorKind::NotFound => Err(e.into()),
                    _ => Ok(()),
                }
            }
        }
    });
    // A stalled disk must not hold up the proxy.
    let done = tokio::time::timeout(Duration::from_secs(5), work).await;
    let done = done.context("timed out").and_then(|r| r?);
    if let Err(e) = done {
        tracing::warn!(error = %format!("{e:#}"), ?dir,
            "cannot store blocklist state; a restart will download it again");
    }
}
/// Fails if a download could not be kept in `dir`.
pub(crate) async fn check(dir: &Path) -> Result<()> {
    let dir = dir.to_owned();
    tokio::task::spawn_blocking(move || -> Result<()> {
        create(&dir)?;
        let probe = dir.join("probe");
        replace(&probe, b"")?;
        fs::remove_file(probe)?;
        Ok(())
    })
    .await?
}
fn create(dir: &Path) -> std::io::Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}
/// Never leaves a partial file under the final name, even after a power loss.
fn replace(path: &Path, data: &[u8]) -> Result<()> {
    let new = path.with_extension("new");
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&new)?;
    out.write_all(data)?;
    out.sync_all()?;
    fs::rename(&new, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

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
        entry.failed = Some((SystemTime::now() - RETRY, 9));
        assert!(entry.is_due(day, Purpose::Reload));
        assert!(!entry.is_due(day, Purpose::Startup));
        // A current copy is not replaced, not even on reload.
        entry.accept(vec![], 0, SystemTime::now() - day / 2);
        assert!(near(entry.wait(day), 43200));
        assert!(!entry.is_due(day, Purpose::Reload));
        entry.accept(vec![], 0, SystemTime::now() - day);
        assert!(entry.is_due(day, Purpose::Refresh));
        // Clock changes: a little ahead is current, far ahead is not.
        entry.accept(vec![], 0, SystemTime::now() + day / 2);
        assert!(!entry.is_due(day, Purpose::Refresh));
        entry.accept(vec![], 0, SystemTime::now() + day * 3);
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

    #[tokio::test]
    async fn state_survives_a_restart() -> Result<()> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("feeds");
        let source = "https://example.com/list";
        assert!(restore(&dir, source).await.updated.is_none());
        store(&dir, source, Outcome::Failed(3)).await;
        let entry = restore(&dir, source).await;
        assert!(entry.nets.is_empty() && entry.failed.is_some_and(|f| f.1 == 3));
        assert!(!entry.is_due(DAY, Purpose::Startup));
        store(
            &dir,
            source,
            Outcome::Downloaded(b"192.0.2.0/24\n".to_vec()),
        )
        .await;
        let entry = restore(&dir, source).await;
        assert_eq!(entry.nets, ["192.0.2.0/24".parse()?]);
        assert!(entry.failed.is_none() && !entry.is_due(DAY, Purpose::Startup));
        // One file: nothing temporary is left.
        check(&dir).await?;
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
        fs::write(file(&dir, source)?, "<html>")?;
        assert!(restore(&dir, source).await.is_due(DAY, Purpose::Startup));
        Ok(())
    }
}
