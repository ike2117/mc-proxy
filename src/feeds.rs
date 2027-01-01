use crate::{
    blocklist::Ipv4Range,
    feed_cache::{self, Cache, Entry, Outcome, MAX_BYTES},
};
use anyhow::{anyhow, ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::{
    net::Ipv4Addr,
    path::Path,
    time::{Duration, SystemTime},
};
use tokio::time::{timeout_at, Instant};

pub const MAX_ENTRIES: usize = 250_000;
const MAX_SOURCES: usize = 64;
/// Why the sources are loaded.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Purpose {
    Startup,
    Reload,
    Refresh,
}
pub struct Loaded {
    pub ranges: Vec<Ipv4Range>,
    /// When to load again. `None` while the section is off.
    pub due: Option<Instant>,
}
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Feeds {
    pub enabled: bool,
    pub sources: Vec<String>,
    pub refresh_interval_secs: u64,
    pub max_entries: usize,
}
impl Default for Feeds {
    fn default() -> Self {
        Self {
            enabled: false,
            sources: vec![],
            refresh_interval_secs: 86400,
            max_entries: MAX_ENTRIES,
        }
    }
}
impl Feeds {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_ENTRIES).contains(&self.max_entries)
                && (1..=31536000).contains(&self.refresh_interval_secs),
            "invalid feed limits"
        );
        ensure!(
            self.sources.len() <= MAX_SOURCES && (!self.enabled || !self.sources.is_empty()),
            "invalid source count"
        );
        ensure!(
            self.sources
                .iter()
                .all(|s| !s.is_empty() && (!s.contains("://") || s.starts_with("https://"))),
            "only HTTPS or local files allowed"
        );
        Ok(())
    }
    /// Loads every source. A failed download never fails the whole: the last good copy of that
    /// source stays in use, if there is one. A local file that cannot be used is an error,
    /// except in a scheduled refresh. `dir` keeps downloads across restarts.
    pub async fn load(&self, cache: &Cache, dir: &Path, purpose: Purpose) -> Result<Loaded> {
        // Config::read validated the sources, and the client refuses plain HTTP by itself.
        if !self.enabled {
            return Ok(Loaded {
                ranges: vec![],
                due: None,
            });
        }
        self.fetch(cache, dir, purpose).await
    }
    async fn fetch(&self, cache: &Cache, dir: &Path, purpose: Purpose) -> Result<Loaded> {
        let deadline = Instant::now() + Duration::from_secs(40);
        let mut known = timeout_at(deadline, cache.known.lock())
            .await
            .context("another blocklist update is still running")?;
        if known.len() + self.sources.len() > 2 * MAX_SOURCES {
            known.retain(|source, _| self.sources.contains(source));
        }
        let interval = Duration::from_secs(self.refresh_interval_secs);
        let (mut nets, mut bytes, mut wait) = (vec![], 0, interval);
        // Local files first, so that slow downloads cannot use up their time.
        let (remote, local): (Vec<_>, Vec<_>) = self.sources.iter().partition(|s| is_remote(s));
        for source in local.into_iter().chain(remote) {
            if !known.contains_key(source) && is_remote(source) {
                known.insert(source.clone(), feed_cache::restore(dir, source).await);
            }
            let entry = known.entry(source.clone()).or_default();
            let max_age = feed_cache::max_age(source, interval);
            if is_remote(source) {
                let job = refresh(cache, dir, source, entry, max_age, purpose);
                let result = timeout_at(deadline, job).await;
                let result = result.unwrap_or_else(|e| Err(e.into()));
                record(dir, source, entry, max_age, result).await;
            } else {
                let result = timeout_at(deadline, read_local(source, entry)).await;
                let result = result.unwrap_or_else(|e| Err(e.into()));
                keep_local(source, entry, purpose, result)?;
            }
            wait = wait.min(entry.wait(max_age));
            if nets.len() + entry.nets.len() > self.max_entries || bytes + entry.bytes > MAX_BYTES {
                let e = anyhow!("blocklist {}: feed limit exceeded", name(source));
                ensure!(purpose == Purpose::Startup && is_remote(source), e);
                tracing::error!(error = %e, "starting without this blocklist");
                continue;
            }
            bytes += entry.bytes;
            nets.extend_from_slice(&entry.nets);
        }
        Ok(Loaded {
            ranges: merge(&nets),
            due: Some(Instant::now() + wait),
        })
    }
}
fn is_remote(source: &str) -> bool {
    source.contains("://")
}
/// The source as shown in logs, without credentials that a URL may hold.
fn name(source: &str) -> String {
    match reqwest::Url::parse(source) {
        Ok(url) if is_remote(source) => {
            let host = url.host_str().unwrap_or_default();
            format!("{}://{host}{}", url.scheme(), url.path())
        }
        _ => source.to_owned(),
    }
}
async fn read_local(source: &str, entry: &mut Entry) -> Result<()> {
    let (raw, _) = feed_cache::read(Path::new(source)).await?;
    entry.accept(parse(&raw, false)?, raw.len(), SystemTime::now());
    Ok(())
}
fn keep_local(source: &str, entry: &mut Entry, purpose: Purpose, result: Result<()>) -> Result<()> {
    if let Err(e) = result.with_context(|| format!("blocklist {source}")) {
        ensure!(purpose == Purpose::Refresh, e);
        entry.fail();
        tracing::error!(error = %format!("{e:#}"), kept = entry.nets.len(),
            "blocklist update failed");
    }
    Ok(())
}
/// Downloads the source if it is due, and returns what was downloaded.
async fn refresh(
    cache: &Cache,
    dir: &Path,
    source: &str,
    entry: &mut Entry,
    max_age: Duration,
    purpose: Purpose,
) -> Result<Option<Vec<u8>>> {
    if !entry.is_due(max_age, purpose) {
        if entry.has_failed() && purpose != Purpose::Refresh {
            tracing::warn!(
                source = name(source),
                entries = entry.nets.len(),
                retry_secs = entry.wait(max_age).as_secs(),
                "blocklist download failed recently and is postponed"
            );
        }
        return Ok(None);
    }
    // The admin socket needs the same directory. If it is not writable, the proxy may be about
    // to fail and restart over and over, and would download the list each time. A proxy that
    // does stay up downloads at the first retry.
    if purpose == Purpose::Startup {
        let checked = feed_cache::check(dir).await;
        checked.with_context(|| format!("not downloading: cannot write to {}", dir.display()))?;
    }
    let get = async {
        let response = cache.client.get(source).send().await?.error_for_status()?;
        download(response, MAX_BYTES).await
    };
    // The URL in these errors may hold credentials.
    let raw = get
        .await
        .map_err(|e| match e.downcast::<reqwest::Error>() {
            Ok(e) => e.without_url().into(),
            Err(e) => e,
        })?;
    entry.accept(parse(&raw, true)?, raw.len(), SystemTime::now());
    Ok(Some(raw))
}
async fn record(
    dir: &Path,
    source: &str,
    entry: &mut Entry,
    max_age: Duration,
    result: Result<Option<Vec<u8>>>,
) {
    let source_name = name(source);
    match result {
        Ok(None) => {}
        Ok(Some(raw)) => {
            tracing::info!(
                source = source_name,
                entries = entry.nets.len(),
                "blocklist downloaded"
            );
            feed_cache::store(dir, source, Outcome::Downloaded(raw)).await;
        }
        Err(e) => {
            let count = entry.fail();
            tracing::error!(source = source_name, error = %format!("{e:#}"), failures = count,
                kept = entry.nets.len(), retry_secs = entry.wait(max_age).as_secs(),
                "blocklist download failed");
            feed_cache::store(dir, source, Outcome::Failed(count)).await;
        }
    }
}
/// The networks in a list. A list with text but no network is probably an error page. A local
/// file may be empty or hold only comments, but a download may not.
pub(crate) fn parse(raw: &[u8], remote: bool) -> Result<Vec<Ipv4Net>> {
    ensure!(raw.len() <= MAX_BYTES, "feed too large");
    let (mut nets, mut invalid) = (vec![], 0);
    for entry in std::str::from_utf8(raw)?.lines().filter_map(entry) {
        if let Some(net) = entry {
            ensure!(nets.len() < MAX_ENTRIES, "feed entry limit exceeded");
            nets.push(net);
        } else {
            invalid += 1;
        }
    }
    ensure!(
        !nets.is_empty() || invalid == 0,
        "no valid entry in {invalid} lines"
    );
    ensure!(!nets.is_empty() || !remote, "the list is empty");
    if invalid > 0 {
        tracing::warn!(invalid, "skipped invalid feed lines")
    }
    Ok(nets)
}
/// The network on a feed line, which is plain text with `#` or `;` comments, or Spamhaus DROP
/// JSON. `None` means that the line holds no entry, and `Some(None)` that it is not understood.
fn entry(line: &str) -> Option<Option<Ipv4Net>> {
    let line = line.trim();
    if line.starts_with('{') {
        let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
            return Some(None);
        };
        // The list ends with a line that describes it.
        return (value["type"] != "metadata").then(|| value["cidr"].as_str().and_then(network));
    }
    let text = line
        .find(['#', ';'])
        .map_or(line, |end| &line[..end])
        .trim();
    (!text.is_empty()).then(|| network(text))
}
fn network(s: &str) -> Option<Ipv4Net> {
    s.parse::<Ipv4Net>()
        .or_else(|_| s.parse::<Ipv4Addr>().map(Ipv4Net::from))
        .ok()
}
async fn download(mut response: reqwest::Response, left: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    if let Some(len) = response.content_length() {
        ensure!(len <= left as u64, "feed too large")
    }
    for _ in 0..=MAX_BYTES {
        let Some(chunk) = response.chunk().await? else {
            return Ok(out);
        };
        ensure!(chunk.len() <= left - out.len(), "feed too large");
        out.extend_from_slice(&chunk);
    }
    anyhow::bail!("too many chunks")
}

pub fn merge(nets: &[Ipv4Net]) -> Vec<Ipv4Range> {
    let mut sorted: Vec<_> = nets
        .iter()
        .map(|n| (u32::from(n.network()), u32::from(n.broadcast())))
        .collect();
    sorted.sort_unstable();
    let mut ranges: Vec<Ipv4Range> = vec![];
    for (start, end) in sorted {
        debug_assert!(start <= end);
        if let Some(last) = ranges.last_mut() {
            if start <= u32::from(last.end).saturating_add(1) {
                last.end = last.end.max(end.into());
                continue;
            }
        }
        ranges.push(Ipv4Range {
            start: start.into(),
            end: end.into(),
        });
    }
    debug_assert!(ranges.len() <= nets.len());
    ranges
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    #[tokio::test]
    async fn chunked_feed_obeys_remaining_budget() -> Result<()> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = format!("http://{}/", listener.local_addr()?);
        let client = reqwest::Client::builder().no_proxy().build()?;
        for limit in [7, 8] {
            let send = async {
                let (mut stream, _) = listener.accept().await?;
                let mut request = [0; 512];
                ensure!(stream.read(&mut request).await? > 0);
                stream.write_all(b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n1.2.\r\n4\r\n3.4\n\r\n0\r\n\r\n").await?;
                Ok::<_, anyhow::Error>(())
            };
            let (sent, response) = tokio::join!(send, client.get(&url).send());
            sent?;
            let result = download(response?, limit).await;
            if limit == 7 {
                assert!(result.is_err())
            } else {
                assert_eq!(result?, b"1.2.3.4\n")
            }
        }
        Ok(())
    }

    #[test]
    fn feed_lines() {
        let net = |s: &str| Some(s.parse::<Ipv4Net>().ok());
        for (line, want) in [
            ("192.0.2.0/24", net("192.0.2.0/24")),
            ("192.0.2.1 # note", net("192.0.2.1/32")),
            ("192.0.2.0/24 ; SBL1", net("192.0.2.0/24")),
            ("; Spamhaus DROP", None),
            ("", None),
            (
                r#"{"cidr":"1.10.16.0/20","sblid":"SBL256894"}"#,
                net("1.10.16.0/20"),
            ),
            (r#"{"type":"metadata","records":1}"#, None),
            (r#"{"cidr":"2001:db8::/32"}"#, Some(None)),
            ("{broken", Some(None)),
            ("nonsense", Some(None)),
        ] {
            assert_eq!(entry(line), want, "{line}");
        }
    }

    #[test]
    fn lists_without_a_network() {
        let html = b"<!DOCTYPE html>\n<html>Service unavailable</html>\n";
        let metadata = br#"{"type":"metadata","records":0}"#;
        for (raw, local_ok) in [
            (&b""[..], true),
            (b"# nothing yet\n\n; still nothing\n", true),
            (metadata, true),
            (html, false),
            (b"2001:db8::/32\n", false),
            (b"\xff\xfe", false),
        ] {
            assert_eq!(parse(raw, false).is_ok(), local_ok, "{raw:?}");
            assert!(parse(raw, true).is_err(), "{raw:?}");
        }
        // One valid entry is enough, for a download too.
        assert!(parse(b"junk\n192.0.2.1\n", true).is_ok_and(|n| n.len() == 1));
    }

    #[test]
    fn logged_names_hide_credentials() {
        for (source, want) in [
            (
                "https://user:key@example.com/a/list?token=x#y",
                "https://example.com/a/list",
            ),
            ("/etc/feeds/a?b", "/etc/feeds/a?b"),
        ] {
            assert_eq!(name(source), want);
        }
    }

    /// Answers each connection with the next body. An empty status line closes it at once.
    async fn serve(listener: TcpListener, answers: Vec<(&str, &str)>) -> Result<()> {
        for (status, body) in answers {
            let (mut stream, _) = listener.accept().await?;
            ensure!(stream.read(&mut [0; 1024]).await? > 0);
            if !status.is_empty() {
                let length = body.len();
                let head = format!(
                    "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n"
                );
                stream.write_all((head + body).as_bytes()).await?;
            }
        }
        // Any further request would hang here, and fail the test.
        drop(listener);
        Ok(())
    }
    fn plain_cache() -> Result<Cache> {
        let mut cache = Cache::new()?;
        cache.client = reqwest::Client::builder().no_proxy().build()?;
        Ok(cache)
    }
    async fn http_feeds(interval: u64) -> Result<(TcpListener, Feeds)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let feeds = Feeds {
            enabled: true,
            sources: vec![format!("http://{}/list?key=secret", listener.local_addr()?)],
            refresh_interval_secs: interval,
            ..Default::default()
        };
        Ok((listener, feeds))
    }

    #[tokio::test]
    async fn one_download_serves_reloads_and_restarts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (listener, feeds) = http_feeds(86400).await?;
        let server = tokio::spawn(serve(listener, vec![("200 OK", "192.0.2.0/24\n")]));
        let cache = plain_cache()?;
        let first = feeds.fetch(&cache, dir.path(), Purpose::Startup).await?;
        assert_eq!(first.ranges.len(), 1);
        server.await??;
        // The server is gone. Nothing asks for it, neither now nor after a restart.
        for (cache, purpose) in [
            (&cache, Purpose::Reload),
            (&cache, Purpose::Refresh),
            (&plain_cache()?, Purpose::Startup),
        ] {
            let again = feeds.fetch(cache, dir.path(), purpose).await?;
            assert_eq!(again.ranges, first.ranges);
            let wait = again.due.map(|d| d.duration_since(Instant::now()));
            assert!(wait.is_some_and(|w| w > Duration::from_secs(86000)));
        }
        assert!(!cache.known.lock().await.values().any(Entry::has_failed));
        Ok(())
    }

    #[tokio::test]
    async fn failed_downloads_keep_the_copy_and_retry_soon() -> Result<()> {
        let dir = tempfile::tempdir()?;
        // Due on every refresh.
        let (listener, mut feeds) = http_feeds(1).await?;
        let answers = vec![
            ("503 Unavailable", "192.0.2.0/24\n"),
            ("200 OK", "192.0.2.0/24\n"),
            ("200 OK", "<html>\nbusy\n</html>\n"),
            ("200 OK", ""),
            ("200 OK", "# moved\n"),
            ("", ""),
            ("200 OK", "198.51.100.0/24\n"),
        ];
        let server = tokio::spawn(serve(listener, answers));
        let cache = plain_cache()?;
        // Starts without the list, and with the data of the local file.
        let local = dir.path().join("local");
        std::fs::write(&local, "203.0.113.1\n")?;
        feeds.sources.insert(0, local.display().to_string());
        let start = feeds.fetch(&cache, dir.path(), Purpose::Startup).await?;
        assert_eq!(start.ranges, merge(&["203.0.113.1/32".parse()?]));
        let listed = merge(&["192.0.2.0/24".parse()?, "203.0.113.1/32".parse()?]);
        for _ in 0..5 {
            let next = feeds.fetch(&cache, dir.path(), Purpose::Refresh).await?;
            assert_eq!(next.ranges, listed);
        }
        let last = feeds.fetch(&cache, dir.path(), Purpose::Refresh).await?;
        assert!(last.ranges[0].start == "198.51.100.0".parse::<Ipv4Addr>()?);
        server.await??;
        // Down for good: with a daily interval, the next try is a minute away, even if the
        // proxy restarts in between.
        feeds.fetch(&cache, dir.path(), Purpose::Refresh).await?;
        feeds.refresh_interval_secs = 86400;
        for cache in [&cache, &plain_cache()?] {
            let next = feeds.fetch(cache, dir.path(), Purpose::Startup).await?;
            assert_eq!(next.ranges, last.ranges);
            let wait = next.due.map(|d| d.duration_since(Instant::now()));
            assert!(wait.is_some_and(|w| w > Duration::from_secs(50) && w.as_secs() <= 60));
        }
        Ok(())
    }

    #[tokio::test]
    async fn no_download_at_startup_that_a_restart_would_repeat() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blocked = dir.path().join("file/feeds");
        std::fs::write(dir.path().join("file"), "")?;
        let (listener, mut feeds) = http_feeds(86400).await?;
        let cache = plain_cache()?;
        let start = feeds.fetch(&cache, &blocked, Purpose::Startup).await?;
        assert!(start.ranges.is_empty());
        let asked = tokio::time::timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(asked.is_err());
        // A proxy that stays up gets the list at the next attempt.
        feeds.refresh_interval_secs = 1;
        let server = tokio::spawn(serve(listener, vec![("200 OK", "192.0.2.0/24\n")]));
        let next = feeds.fetch(&cache, &blocked, Purpose::Refresh).await?;
        assert_eq!(next.ranges.len(), 1);
        server.await?
    }

    #[tokio::test]
    async fn local_file_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("local.txt");
        let feeds = Feeds {
            enabled: true,
            sources: vec![file.display().to_string()],
            ..Default::default()
        };
        let cache = Cache::new()?;
        for purpose in [Purpose::Startup, Purpose::Reload] {
            let e = feeds.load(&cache, dir.path(), purpose).await.err();
            let e = e.map(|e| format!("{e:#}")).unwrap_or_default();
            assert!(e.contains("local.txt: No such file"), "{e}");
        }
        std::fs::write(&file, "192.0.2.1\n")?;
        let first = feeds.load(&cache, dir.path(), Purpose::Startup).await?;
        std::fs::write(&file, "<html>\n")?;
        assert!(feeds
            .load(&cache, dir.path(), Purpose::Reload)
            .await
            .is_err());
        let kept = feeds.load(&cache, dir.path(), Purpose::Refresh).await?;
        assert_eq!(kept.ranges, first.ranges);
        let wait = kept.due.map(|d| d.duration_since(Instant::now()));
        assert!(wait.is_some_and(|w| w <= Duration::from_secs(60)));
        // Emptied on purpose.
        std::fs::write(&file, "# none\n")?;
        let empty = feeds.load(&cache, dir.path(), Purpose::Reload).await?;
        assert!(empty.ranges.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn entry_limit_never_stops_a_start() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (listener, mut feeds) = http_feeds(86400).await?;
        feeds.max_entries = 1;
        let body = "192.0.2.0/24\n198.51.100.0/24\n";
        let server = tokio::spawn(serve(listener, vec![("200 OK", body)]));
        let cache = plain_cache()?;
        let start = feeds.fetch(&cache, dir.path(), Purpose::Startup).await?;
        assert!(start.ranges.is_empty());
        server.await??;
        // Later the previous set stays, and raising the limit needs no second download.
        for purpose in [Purpose::Reload, Purpose::Refresh] {
            assert!(feeds.fetch(&cache, dir.path(), purpose).await.is_err());
        }
        feeds.max_entries = 2;
        let next = feeds.fetch(&cache, dir.path(), Purpose::Reload).await?;
        assert_eq!(next.ranges.len(), 2);
        Ok(())
    }
}
