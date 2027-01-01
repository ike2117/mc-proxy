use crate::{
    blocklist::Ipv4Range,
    feed_cache::{self, backoff, Cache, Entry, List, Size, IO_TIMEOUT, MAX_BYTES},
};
use anyhow::{anyhow, bail, ensure, Context, Result};
use ipnet::Ipv4Net;
use reqwest::{header::TRANSFER_ENCODING, StatusCode, Url};
use serde::Deserialize;
use std::{
    borrow::Cow,
    collections::HashMap,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tokio::{
    task::JoinSet,
    time::{timeout, timeout_at, Instant},
};

pub const MAX_ENTRIES: usize = 250_000;
pub(crate) const MAX_SOURCES: usize = 64;
/// Free to use: https://www.spamhaus.org/drop/terms/ (c) The Spamhaus Project.
pub const DEFAULT_SOURCE: &str = "https://www.spamhaus.org/drop/drop_v4.json";
/// Why the sources are loaded.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Purpose {
    Startup,
    Reload,
    Refresh,
}
/// The result of a load. `Cache::publish` takes it once its configuration is in use.
#[derive(Default)]
pub struct Loaded {
    pub ranges: Vec<Ipv4Range>,
    /// When to load again. `None` while the section is off.
    pub due: Option<Instant>,
    /// The keys of the downloaded sources, and their lists in `ranges`.
    pub(crate) remote: Vec<String>,
    pub(crate) accepted: HashMap<String, Arc<List>>,
    pub(crate) local: HashMap<String, Arc<List>>,
    pub(crate) local_failures: u32,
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
            sources: vec![DEFAULT_SOURCE.into()],
            refresh_interval_secs: 86400,
            max_entries: MAX_ENTRIES,
        }
    }
}
/// A source to download.
pub(crate) struct Remote<'a> {
    url: &'a str,
    pub key: String,
    max_age: Duration,
}
/// The sources of one load, each once.
struct Sources<'a> {
    files: Vec<&'a String>,
    remote: Vec<Remote<'a>>,
    keys: Vec<String>,
    max_entries: usize,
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
        for (i, source) in self.sources.iter().enumerate() {
            // The URL itself may hold credentials, so the error does not show it.
            check(source).with_context(|| format!("blocklist source {}", i + 1))?;
        }
        Ok(())
    }
    /// Reads the local files as a start would.
    pub(crate) async fn check_files(&self) -> Result<()> {
        if self.enabled {
            let sources = self.split(Duration::from_secs(self.refresh_interval_secs));
            sources.read_files(&Cache::new()?, Purpose::Startup).await?;
        }
        Ok(())
    }
    /// Loads every source. A failed download never fails the whole: the last good copy of that
    /// source stays in use, if there is one. A local file that cannot be used is an error,
    /// except in a scheduled refresh. If the newest lists do not fit together, a reload fails,
    /// and otherwise all sources stay as they are. `file` keeps downloads across restarts.
    pub async fn load(&self, cache: &Cache, file: &Path, purpose: Purpose) -> Result<Loaded> {
        // Config::read validated the sources, and the client refuses plain HTTP by itself.
        if !self.enabled {
            return Ok(Loaded::default());
        }
        self.fetch(cache, file, purpose).await
    }
    /// Every step has its own time limit, so that none can use up the time of another one. They
    /// add up to 45 seconds.
    async fn fetch(&self, cache: &Cache, file: &Path, purpose: Purpose) -> Result<Loaded> {
        let _loading = timeout(IO_TIMEOUT, cache.loading.lock())
            .await
            .context("another blocklist update is still running")?;
        let interval = Duration::from_secs(self.refresh_interval_secs);
        let sources = self.split(interval);
        let (mut entries, unread) = sources.read_files(cache, purpose).await?;
        sources.update(cache, file, purpose).await;
        let failures = {
            let state = cache.state.lock();
            entries.extend(sources.keys.iter().map(|key| state.entry(key)));
            state.local_failures
        };
        let (lists, complete) = sources.choose(&entries, purpose)?;
        let (mut wait, mut local_failures) = (interval, 0);
        if unread || !(complete || sources.files.is_empty()) {
            local_failures = failures.saturating_add(1);
            wait = wait.min(backoff(local_failures));
        }
        let (local, downloads) = lists
            .split_at_checked(sources.files.len())
            .context("no lists")?;
        for (source, entry) in sources.remote.iter().zip(entries.iter().skip(local.len())) {
            wait = wait.min(entry.wait(source.max_age));
        }
        let nets = lists.iter().flatten().flat_map(|list| &list.nets);
        let nets: Vec<_> = nets.copied().collect();
        let local = sources.files.iter().map(|f| f.to_string()).zip(local);
        let accepted = sources.keys.iter().cloned().zip(downloads);
        let present = |(source, list): (_, &Option<_>)| Some((source, list.clone()?));
        Ok(Loaded {
            ranges: merge(&nets),
            due: Some(Instant::now() + wait),
            local: local.filter_map(present).collect(),
            accepted: accepted.filter_map(present).collect(),
            remote: sources.keys,
            local_failures,
        })
    }
    fn split(&self, interval: Duration) -> Sources<'_> {
        let (mut remote, mut files) = (vec![], vec![]);
        for (i, source) in self.sources.iter().enumerate() {
            if self.sources[..i].contains(source) {
                continue;
            }
            if is_remote(source) {
                remote.push(Remote {
                    url: source,
                    key: feed_cache::key(source),
                    max_age: feed_cache::max_age(source, interval),
                });
            } else {
                files.push(source);
            }
        }
        Sources {
            files,
            keys: remote.iter().map(|r| r.key.clone()).collect(),
            remote,
            max_entries: self.max_entries,
        }
    }
}
impl Sources<'_> {
    /// The content of the local files, and whether one could not be read. A refresh treats a
    /// changed file like a new download. Otherwise the files have to be used as they are.
    async fn read_files(&self, cache: &Cache, purpose: Purpose) -> Result<(Vec<Entry>, bool)> {
        let (mut entries, mut unread, mut room) = (vec![], false, self.max_entries);
        let deadline = Instant::now() + IO_TIMEOUT;
        for file in &self.files {
            let path = PathBuf::from(file);
            let work = tokio::task::spawn_blocking(move || read_file(&path, room));
            let result = timeout_at(deadline, work).await;
            let result = result.context("timed out").and_then(|r| r?);
            let result = result.with_context(|| format!("blocklist {file}"));
            let mut entry = Entry::default();
            if purpose == Purpose::Refresh {
                entry.current = cache.state.lock().local.get(*file).cloned();
                match result {
                    Ok(list) => entry.staged = Some(Arc::new(list)),
                    Err(e) => {
                        unread = true;
                        tracing::error!(error = %format!("{e:#}"),
                            kept = entry.current.as_ref().map_or(0, |l| l.nets.len()),
                            "blocklist update failed");
                    }
                }
            } else {
                entry.current = Some(Arc::new(result?));
            }
            let held = entry.newest().map_or(0, |l| l.nets.len());
            room = room.saturating_sub(held);
            entries.push(entry);
            let size = Size::of(entries.iter().filter_map(Entry::newest));
            ensure!(
                purpose == Purpose::Refresh || size.fits(self.max_entries),
                "blocklist {file}: feed limit exceeded"
            );
        }
        Ok((entries, unread))
    }
    /// Downloads what is due. Errors are logged.
    async fn update(&self, cache: &Cache, file: &Path, purpose: Purpose) {
        if self.remote.is_empty() {
            return;
        }
        let restored = cache.restore(file, purpose).await;
        let due = due(cache, &self.remote, purpose);
        if !due.is_empty() {
            let ready = match restored {
                Ok(()) => cache.save(file, &due).await,
                failed => failed,
            };
            if let Err(e) = &ready {
                // The proxy may be about to fail and restart over and over, and would download
                // the list each time. One that does stay up downloads at the first retry.
                if purpose == Purpose::Startup {
                    for source in due {
                        record(cache, source, Err(anyhow!("not downloading: {e:#}")));
                    }
                    return;
                }
                tracing::warn!(error = %format!("{e:#}"), "cannot store blocklists");
            }
            download_all(cache, file, &self.keys, &due, ready.is_ok()).await;
        }
        cache.store(file).await;
    }
    /// The newest list of each source, or if they do not fit together, every copy in use. The
    /// flag tells which. Nothing in between, so that no source can push out another one.
    fn choose(
        &self,
        entries: &[Entry],
        purpose: Purpose,
    ) -> Result<(Vec<Option<Arc<List>>>, bool)> {
        let fits = |lists: &[Option<_>]| Size::of(lists.iter().flatten()).fits(self.max_entries);
        let newest: Vec<_> = entries.iter().map(|e| e.newest().cloned()).collect();
        if fits(&newest) {
            return Ok((newest, true));
        }
        let error = self.describe(&newest);
        let current: Vec<_> = entries.iter().map(|e| e.current.clone()).collect();
        ensure!(purpose != Purpose::Reload && fits(&current), "{error}");
        let kept = Size::of(current.iter().flatten()).entries;
        tracing::error!(error, kept, "blocklists stay as they are");
        Ok((current, false))
    }
    /// What does not fit, with the longest list first.
    fn describe(&self, newest: &[Option<Arc<List>>]) -> String {
        let size = Size::of(newest.iter().flatten());
        let (max, max_bytes) = (self.max_entries, MAX_BYTES);
        let problem = if size.entries <= max && size.bytes <= max_bytes {
            "a blocklist was too long to keep and waits for its next download"
        } else {
            "blocklists do not fit together"
        };
        let urls = self.remote.iter().map(|r| r.url);
        let sources = self.files.iter().map(|f| f.as_str()).chain(urls);
        let mut lists: Vec<_> = sources
            .zip(newest)
            .filter_map(|(source, list)| Some((name(source), list.as_ref()?)))
            .collect();
        lists.sort_by_key(|(_, list)| std::cmp::Reverse(list.entries()));
        let lists = lists.iter().map(|(source, list)| {
            let kept = if list.omitted > 0 { ", not kept" } else { "" };
            format!(
                "{source} ({} entries, {} bytes{kept})",
                list.entries(),
                list.bytes
            )
        });
        format!(
            "{problem}, {} of {max} entries, {} of {max_bytes} bytes: {}",
            size.entries,
            size.bytes,
            lists.collect::<Vec<_>>().join(", ")
        )
    }
}
fn is_remote(source: &str) -> bool {
    // Url::parse also takes one or no slash after the colon.
    let source = source.trim_start().to_ascii_lowercase();
    source.contains("://") || source.starts_with("http:") || source.starts_with("https:")
}
fn check(source: &str) -> Result<()> {
    ensure!(!source.is_empty(), "only HTTPS or local files allowed");
    if is_remote(source) {
        let url = Url::parse(source).context("invalid URL")?;
        ensure!(
            url.scheme() == "https" && url.has_host(),
            "only HTTPS or local files allowed"
        );
    }
    Ok(())
}
/// The source as shown in logs, without credentials that a URL may hold.
fn name(source: &str) -> String {
    if !is_remote(source) {
        return source.to_owned();
    }
    match Url::parse(source) {
        Ok(url) => {
            let host = url.host_str().unwrap_or_default();
            format!("{}://{host}{}", url.scheme(), url.path())
        }
        Err(_) => "invalid URL".into(),
    }
}
fn read_file(path: &Path, room: usize) -> Result<List> {
    parse(&feed_cache::read(path, MAX_BYTES)?, false, room)
}
fn due<'a>(cache: &Cache, remote: &'a [Remote<'a>], purpose: Purpose) -> Vec<&'a Remote<'a>> {
    let state = cache.state.lock();
    let is_due = |source: &&Remote| {
        let entry = state.entry(&source.key);
        let due = entry.is_due(source.max_age, purpose);
        if !due && entry.has_failed() && purpose != Purpose::Refresh {
            tracing::warn!(
                source = name(source.url),
                entries = entry.newest().map_or(0, |l| l.entries()),
                retry_secs = entry.wait(source.max_age).as_secs(),
                "blocklist download failed recently and is postponed"
            );
        }
        due
    };
    remote.iter().filter(is_due).collect()
}
/// Downloads all sources at the same time, so that a stalled one does not hold up the others.
/// With `store`, each list is on disk as soon as it is complete, so that a stop during the other
/// downloads does not lose it. `keys` are those of all sources.
async fn download_all(
    cache: &Cache,
    file: &Path,
    keys: &[String],
    due: &[&Remote<'_>],
    mut store: bool,
) {
    debug_assert!((1..=MAX_SOURCES).contains(&due.len()));
    let room = Arc::new(Room {
        share: MAX_BYTES / due.len().max(1),
        common: parking_lot::Mutex::new(MAX_BYTES),
    });
    let mut jobs = JoinSet::new();
    let deadline = Instant::now() + cache.timeout;
    for (i, source) in due.iter().enumerate() {
        let (client, url, room) = (cache.client.clone(), source.url.to_owned(), room.clone());
        jobs.spawn(async move {
            let result = timeout_at(deadline, download(&client, &url, &room)).await;
            (i, result.context("timed out").and_then(|r| r))
        });
    }
    let mut open = due.to_vec();
    // Dropping the set ends the downloads. Until then, each result is kept at once.
    while let Some(done) = jobs.join_next().await {
        let (i, raw) = match done {
            Ok(done) => done,
            Err(e) => {
                tracing::error!(%e, "blocklist download task failed");
                continue;
            }
        };
        open.retain(|source| source.key != due[i].key);
        store &= !open.is_empty();
        // One after another, so that `trim` has counted all lists but one.
        let result = raw.and_then(|raw| parse(&raw, true, MAX_ENTRIES));
        let good = result.is_ok();
        record(cache, due[i], result);
        cache.state.lock().trim(keys);
        if store && good {
            // This takes no time of its own. If it fails, the one after the downloads reports it.
            let stored = timeout_at(deadline, cache.save(file, &open)).await;
            store = matches!(stored, Ok(Ok(())));
        }
    }
    // Every attempt leaves a result, or the next one would follow at once.
    for source in open {
        record(cache, source, Err(anyhow!("the download task failed")));
    }
}
fn record(cache: &Cache, source: &Remote, result: Result<List>) {
    let mut state = cache.state.lock();
    let result = state.record(&source.key, result);
    let entry = state.entry(&source.key);
    drop(state);
    let (source_name, entries) = (name(source.url), entry.newest().map_or(0, |l| l.entries()));
    let retry_secs = entry.wait(source.max_age).as_secs();
    match result {
        Ok(()) => tracing::info!(source = source_name, entries, "blocklist downloaded"),
        Err(e) => tracing::error!(source = source_name, error = %format!("{e:#}"),
            kept = entries, retry_secs, "blocklist download failed"),
    }
}
/// Limits what the downloads of one load hold in memory together to twice `MAX_BYTES`. Each has
/// a share for itself, so that an endless response cannot use up the room of a normal one.
struct Room {
    share: usize,
    common: parking_lot::Mutex<usize>,
}
impl Room {
    /// Makes room for `more` bytes of a download that holds `held`.
    fn take(&self, held: usize, more: usize) -> Result<()> {
        let total = held.saturating_add(more);
        ensure!(total <= MAX_BYTES, "feed too large");
        let extra = total.saturating_sub(self.share.max(held));
        let mut left = self.common.lock();
        ensure!(extra <= *left, "the downloads together are too large");
        *left -= extra;
        Ok(())
    }
}
async fn download(client: &reqwest::Client, url: &str, room: &Room) -> Result<Vec<u8>> {
    let raw = match client.get(url).send().await {
        Ok(response) => body(response, room).await,
        Err(e) => Err(e.into()),
    };
    // The URL in these errors may hold credentials.
    raw.map_err(|e| match e.downcast::<reqwest::Error>() {
        Ok(e) => e.without_url().into(),
        Err(e) => e,
    })
}
/// A complete response. Anything else could silently shorten a list.
async fn body(response: reqwest::Response, room: &Room) -> Result<Vec<u8>> {
    let mut response = response.error_for_status()?;
    let status = response.status();
    ensure!(status == StatusCode::OK, "unexpected status {status}");
    // Otherwise the end of the connection ends the body, wherever that happens. The client
    // itself reports a body that is shorter than announced.
    let coding = response.headers().get(TRANSFER_ENCODING);
    let chunked = coding.is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"chunked"));
    let length = response.content_length();
    ensure!(chunked || length.is_some(), "response of unknown length");
    ensure!(
        length.is_none_or(|n| n <= MAX_BYTES as u64),
        "feed too large"
    );
    let mut out = Vec::new();
    for _ in 0..=MAX_BYTES {
        let Some(chunk) = response.chunk().await? else {
            return Ok(out);
        };
        room.take(out.len(), chunk.len())?;
        out.extend_from_slice(&chunk);
    }
    bail!("too many chunks")
}
/// The networks in a list. A list with text but no network is probably an error page. A local
/// file may be empty or hold only comments, but a download may not. A downloaded JSON list must
/// have all the records that its last line announces. With more than `max` networks, only the
/// size is returned.
pub(crate) fn parse(raw: &[u8], remote: bool, max: usize) -> Result<List> {
    ensure!(raw.len() <= MAX_BYTES, "feed too large");
    let (mut nets, mut omitted) = (vec![], 0);
    let (mut invalid, mut json, mut announced) = (0, 0, None);
    for line in std::str::from_utf8(raw)?.lines().map(str::trim) {
        json += u64::from(line.starts_with('{'));
        match entry(line) {
            Line::Network(net) if nets.len() < max => nets.push(net),
            Line::Network(_) => omitted += 1,
            Line::End(records) => announced = Some(records),
            Line::Invalid => invalid += 1,
            Line::Blank => {}
        }
    }
    let bytes = raw.len();
    let list = List {
        nets,
        omitted,
        bytes,
    };
    ensure!(
        list.entries() > 0 || invalid == 0,
        "no valid entry in {invalid} lines"
    );
    if remote {
        ensure!(list.entries() > 0, "the list is empty");
        ensure!(
            json == 0 || announced == Some(Some(json - 1)),
            "the list is incomplete"
        );
    }
    if invalid > 0 {
        tracing::warn!(invalid, "skipped invalid feed lines")
    }
    Ok(if omitted > 0 {
        list.without_nets()
    } else {
        list
    })
}
#[derive(Debug, PartialEq)]
enum Line {
    Network(Ipv4Net),
    /// The last line of Spamhaus DROP JSON, with the number of records before it.
    End(Option<u64>),
    Blank,
    Invalid,
}
#[derive(Deserialize)]
struct Record<'a> {
    #[serde(borrow, rename = "type")]
    kind: Option<Cow<'a, str>>,
    #[serde(borrow)]
    cidr: Option<Cow<'a, str>>,
    records: Option<u64>,
}
/// Parses a line of plain text with `#` or `;` comments, or of Spamhaus DROP JSON.
fn entry(line: &str) -> Line {
    let line = line.trim();
    if line.starts_with('{') {
        return match serde_json::from_str::<Record>(line) {
            Ok(r) if r.kind.as_deref() == Some("metadata") => Line::End(r.records),
            Ok(Record { cidr: Some(s), .. }) => network(&s),
            _ => Line::Invalid,
        };
    }
    let text = line.split(['#', ';']).next().unwrap_or_default().trim();
    if text.is_empty() {
        return Line::Blank;
    }
    network(text)
}
fn network(s: &str) -> Line {
    let net = s
        .parse::<Ipv4Net>()
        .or_else(|_| s.parse::<Ipv4Addr>().map(Ipv4Net::from));
    net.map_or(Line::Invalid, Line::Network)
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

    fn nets(list: &[&str]) -> Result<Vec<Ipv4Range>> {
        let parsed: Result<Vec<Ipv4Net>, _> = list.iter().map(|s| s.parse()).collect();
        Ok(merge(&parsed?))
    }
    fn client() -> Result<reqwest::Client> {
        Ok(reqwest::Client::builder().no_proxy().build()?)
    }
    /// A cache that may use plain HTTP.
    fn plain_cache() -> Result<Cache> {
        let mut cache = Cache::new()?;
        cache.client = client()?;
        Ok(cache)
    }
    fn url(listener: &TcpListener) -> Result<String> {
        Ok(format!("http://{}/list?key=secret", listener.local_addr()?))
    }
    fn complete(status: &str, body: &str) -> String {
        let length = body.len();
        format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {length}\r\n\r\n{body}")
    }
    /// Gives each connection the next answer and closes it.
    async fn serve(listener: TcpListener, answers: Vec<String>) -> Result<()> {
        for answer in answers {
            let (mut stream, _) = listener.accept().await?;
            ensure!(stream.read(&mut [0; 1024]).await? > 0);
            stream.write_all(answer.as_bytes()).await?;
        }
        // Any further request is refused.
        Ok(())
    }
    /// A server with these answers, and a config that uses it.
    async fn http_feeds(
        interval: u64,
        answers: Vec<String>,
    ) -> Result<(tokio::task::JoinHandle<Result<()>>, Feeds)> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let feeds = Feeds {
            enabled: true,
            sources: vec![url(&listener)?],
            refresh_interval_secs: interval,
            ..Default::default()
        };
        Ok((tokio::spawn(serve(listener, answers)), feeds))
    }
    /// Loads like an accepted configuration. Returns the ranges and the wait.
    async fn load(
        feeds: &Feeds,
        cache: &Cache,
        file: &Path,
        purpose: Purpose,
    ) -> Result<(Vec<Ipv4Range>, Duration)> {
        let loaded = feeds.fetch(cache, file, purpose).await?;
        let ranges = loaded.ranges.clone();
        let wait = loaded.due.context("nothing scheduled")? - Instant::now();
        cache.publish(loaded);
        cache.store(file).await;
        Ok((ranges, wait))
    }

    #[test]
    fn downloads_share_a_bounded_room() -> Result<()> {
        let room = Room {
            share: 10,
            common: parking_lot::Mutex::new(5),
        };
        // One takes its share and all of the common part. The others keep their own.
        room.take(0, 10)?;
        room.take(10, 5)?;
        assert!(room.take(15, 1).is_err());
        room.take(0, 9)?;
        room.take(9, 1)?;
        assert!(room.take(10, 1).is_err());
        let room = Room {
            share: MAX_BYTES,
            common: parking_lot::Mutex::new(MAX_BYTES),
        };
        room.take(0, MAX_BYTES)?;
        assert!(room.take(MAX_BYTES, 1).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn only_complete_responses_count() -> Result<()> {
        let chunked = "HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n";
        let list = "192.0.2.0/24\n";
        let json = "{\"cidr\":\"192.0.2.0/24\"}\n";
        let end = |n| format!("{{\"type\":\"metadata\",\"records\":{n}}}\n");
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let url = url(&listener)?;
        let cases = [
            (complete("200 OK", list), true),
            (format!("{chunked}d\r\n{list}\r\n0\r\n\r\n"), true),
            (complete("200 OK", &format!("{json}{}", end(1))), true),
            (complete("200 OK", &format!("{json}{}", end(2))), false),
            (complete("200 OK", json), false),
            (complete("206 Partial Content", list), false),
            (complete("203 Non-Authoritative", list), false),
            (complete("503 Unavailable", list), false),
            (format!("{chunked}d\r\n{list}\r\n"), false),
            (
                format!("HTTP/1.1 200 OK\r\nContent-Length: 99\r\n\r\n{list}"),
                false,
            ),
            (
                format!("HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{list}"),
                false,
            ),
            (String::new(), false),
        ];
        let answers = cases.iter().map(|(answer, _)| answer.clone()).collect();
        let server = tokio::spawn(serve(listener, answers));
        for (answer, good) in &cases {
            let room = Room {
                share: MAX_BYTES,
                common: parking_lot::Mutex::new(0),
            };
            let raw = download(&client()?, &url, &room).await;
            let result = raw.and_then(|raw| parse(&raw, true, 1));
            assert_eq!(result.is_ok(), *good, "{answer:?}");
            let error = result.err().map(|e| format!("{e:#}")).unwrap_or_default();
            assert!(!error.contains("secret"), "{error}");
        }
        server.await?
    }

    #[test]
    fn feed_lines() {
        let net = |s: &str| s.parse().map_or(Line::Invalid, Line::Network);
        for (line, want) in [
            ("192.0.2.0/24", net("192.0.2.0/24")),
            ("192.0.2.1 # note", net("192.0.2.1/32")),
            ("192.0.2.0/24 ; SBL1", net("192.0.2.0/24")),
            ("; Spamhaus DROP", Line::Blank),
            ("", Line::Blank),
            (
                r#"{"cidr":"1.10.16.0/20","sblid":"SBL256894","rir":{"a":[1]}}"#,
                net("1.10.16.0/20"),
            ),
            (r#"{"cidr":"1.10.16.0\/20"}"#, net("1.10.16.0/20")),
            (r#"{"type":"metadata","records":1}"#, Line::End(Some(1))),
            (r#"{"type":"metadata"}"#, Line::End(None)),
            (r#"{"cidr":"2001:db8::/32"}"#, Line::Invalid),
            (r#"{"cidr":7}"#, Line::Invalid),
            (r#"{"cidr":"1.10.16.0/20""#, Line::Invalid),
            ("{broken", Line::Invalid),
            ("nonsense", Line::Invalid),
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
            assert_eq!(parse(raw, false, 1).is_ok(), local_ok, "{raw:?}");
            assert!(parse(raw, true, 1).is_err(), "{raw:?}");
        }
        // One valid entry is enough, for a download too.
        let held = |raw, max| parse(raw, true, max).map(|l| (l.nets.len(), l.omitted));
        assert!(held(b"junk\n192.0.2.1\n", 1).is_ok_and(|held| held == (1, 0)));
        // Of a list that is too long, only the size is left.
        assert!(held(b"192.0.2.1\n192.0.2.3\n", 1).is_ok_and(|held| held == (0, 2)));
    }

    #[test]
    fn urls_are_checked_and_logged_without_credentials() {
        for (source, good, want) in [
            (
                "https://user:key@example.com/a/list?token=x#y",
                true,
                "https://example.com/a/list",
            ),
            ("/etc/feeds/a?b", true, "/etc/feeds/a?b"),
            ("relative/list:1", true, "relative/list:1"),
            (
                "https://user:key@example.com:99999/l?token=x",
                false,
                "invalid URL",
            ),
            ("https://user:key@[::1/l?token=x", false, "invalid URL"),
            (
                "https:/user:key@example.com/l?token=x",
                true,
                "https://example.com/l",
            ),
            (
                "http://user:key@example.com/l",
                false,
                "http://example.com/l",
            ),
            (
                " http:user:key@example.com/l",
                false,
                "http://example.com/l",
            ),
            ("ftp://user:key@example.com/l", false, "ftp://example.com/l"),
            ("https://", false, "invalid URL"),
            ("", false, ""),
        ] {
            let feeds = Feeds {
                sources: vec![source.into()],
                ..Default::default()
            };
            let result = feeds.validate();
            assert_eq!(result.is_ok(), good, "{source}");
            let error = result.err().map(|e| format!("{e:?}")).unwrap_or_default();
            assert!(
                !error.contains("key") && !error.contains("token"),
                "{error}"
            );
            assert_eq!(name(source), want, "{source}");
        }
    }

    #[tokio::test]
    async fn one_download_serves_reloads_and_restarts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let (server, feeds) = http_feeds(86400, vec![complete("200 OK", "192.0.2.0/24\n")]).await?;
        let cache = plain_cache()?;
        let (first, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(first, nets(&["192.0.2.0/24"])?);
        server.await??;
        // The server is gone. Nothing asks for it, neither now nor after a restart.
        for (cache, purpose) in [
            (&cache, Purpose::Reload),
            (&cache, Purpose::Refresh),
            (&plain_cache()?, Purpose::Startup),
        ] {
            let (again, wait) = load(&feeds, cache, &file, purpose).await?;
            assert_eq!(again, first);
            assert!(wait > Duration::from_secs(86000));
            let state = cache.state.lock();
            assert!(!state.entries.values().any(Entry::has_failed));
        }
        // Not even if the section was off in between, or the new configuration was refused.
        cache.publish(Loaded::default());
        drop(feeds.fetch(&cache, &file, Purpose::Reload).await?);
        let (again, _) = load(&feeds, &cache, &file, Purpose::Reload).await?;
        assert_eq!(again, first);
        // The stored URL may hold credentials.
        assert!(!String::from_utf8(std::fs::read(&file)?)?.contains("http"));
        Ok(())
    }

    #[tokio::test]
    async fn failed_downloads_keep_the_copy_and_retry_soon() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let answers = vec![
            complete("503 Unavailable", "192.0.2.0/24\n"),
            complete("200 OK", "192.0.2.0/24\n"),
            complete("200 OK", "<html>\nbusy\n</html>\n"),
            complete("200 OK", ""),
            complete("200 OK", "# moved\n"),
            complete("206 Partial Content", "203.0.113.7\n"),
            String::new(),
            complete("200 OK", "198.51.100.0/24\n"),
        ];
        // Due on every refresh.
        let (server, mut feeds) = http_feeds(1, answers).await?;
        let cache = plain_cache()?;
        // Starts without the list, and with the data of the local file.
        let local = dir.path().join("local");
        std::fs::write(&local, "203.0.113.1\n")?;
        feeds.sources.insert(0, local.display().to_string());
        let (start, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(start, nets(&["203.0.113.1/32"])?);
        for _ in 0..6 {
            let (next, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
            assert_eq!(next, nets(&["192.0.2.0/24", "203.0.113.1/32"])?);
        }
        let (last, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
        assert_eq!(last, nets(&["198.51.100.0/24", "203.0.113.1/32"])?);
        server.await??;
        // Down for good: with a daily interval, the next try is a minute away, even if the
        // proxy restarts in between.
        load(&feeds, &cache, &file, Purpose::Refresh).await?;
        feeds.refresh_interval_secs = 86400;
        for cache in [&cache, &plain_cache()?] {
            let (next, wait) = load(&feeds, cache, &file, Purpose::Startup).await?;
            assert_eq!(next, last);
            assert!(wait > Duration::from_secs(50) && wait.as_secs() <= 60);
        }
        Ok(())
    }

    #[tokio::test]
    async fn no_download_at_startup_that_a_restart_would_repeat() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let blocked = dir.path().join("file/feeds");
        std::fs::write(dir.path().join("file"), "")?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let mut feeds = Feeds {
            sources: vec![url(&listener)?],
            ..Default::default()
        };
        let cache = plain_cache()?;
        let (start, wait) = load(&feeds, &cache, &blocked, Purpose::Startup).await?;
        assert!(start.is_empty() && wait.as_secs() <= 60);
        let asked = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(asked.is_err());
        // A proxy that stays up gets the list at the next attempt.
        feeds.refresh_interval_secs = 1;
        let answers = vec![complete("200 OK", "192.0.2.0/24\n")];
        let server = tokio::spawn(serve(listener, answers));
        let (next, _) = load(&feeds, &cache, &blocked, Purpose::Refresh).await?;
        assert_eq!(next.len(), 1);
        server.await?
    }

    #[tokio::test]
    async fn a_stop_during_a_download_counts_as_an_attempt() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let feeds = Feeds {
            sources: vec![url(&listener)?],
            ..Default::default()
        };
        let cache = plain_cache()?;
        tokio::select! {
            _ = feeds.fetch(&cache, &file, Purpose::Startup) => bail!("no answer expected"),
            asked = listener.accept() => drop(asked?),
        }
        // A reload in the same process takes over, but a new process waits.
        assert_eq!(cache.state.lock().entries.len(), 0);
        load(&feeds, &plain_cache()?, &file, Purpose::Startup).await?;
        let asked = timeout(Duration::from_millis(50), listener.accept()).await;
        assert!(asked.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn stalled_sources_do_not_hold_up_a_healthy_one() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let answers = vec![complete("200 OK", "192.0.2.0/24\n")];
        let (server, mut feeds) = http_feeds(86400, answers).await?;
        let mut stalled = vec![];
        for _ in 0..3 {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            feeds.sources.insert(0, url(&listener)?);
            stalled.push(listener);
        }
        let mut cache = plain_cache()?;
        cache.timeout = Duration::from_millis(500);
        let start = Instant::now();
        let (ranges, wait) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(ranges, nets(&["192.0.2.0/24"])?);
        // All of them time out together.
        assert!(start.elapsed() < cache.timeout * 2);
        assert!(wait.as_secs() <= 60);
        let failed = |e: &&Entry| e.has_failed();
        assert_eq!(
            cache.state.lock().entries.values().filter(failed).count(),
            3
        );
        server.await?
    }

    #[tokio::test]
    async fn local_file_failures() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let (file, state) = (dir.path().join("local.txt"), dir.path().join("feeds"));
        let feeds = Feeds {
            sources: vec![file.display().to_string()],
            ..Default::default()
        };
        let cache = Cache::new()?;
        for purpose in [Purpose::Startup, Purpose::Reload] {
            let e = load(&feeds, &cache, &state, purpose).await.err();
            let e = e.map(|e| format!("{e:#}")).unwrap_or_default();
            assert!(e.contains("local.txt: No such file"), "{e}");
        }
        std::fs::write(&file, "192.0.2.1\n")?;
        let (first, _) = load(&feeds, &cache, &state, Purpose::Startup).await?;
        std::fs::write(&file, "<html>\n")?;
        assert!(load(&feeds, &cache, &state, Purpose::Reload).await.is_err());
        for minutes in [1, 2, 4] {
            let (kept, wait) = load(&feeds, &cache, &state, Purpose::Refresh).await?;
            assert_eq!(kept, first);
            assert!(wait <= Duration::from_secs(minutes * 60));
            assert!(wait > Duration::from_secs(minutes * 60 - 10));
        }
        // Emptied on purpose.
        std::fs::write(&file, "# none\n")?;
        let (empty, wait) = load(&feeds, &cache, &state, Purpose::Reload).await?;
        assert!(empty.is_empty() && wait.as_secs() > 86000);
        // Nothing was downloaded, so there is nothing to store.
        assert!(!state.exists());
        Ok(())
    }

    #[tokio::test]
    async fn entry_limit_never_stops_a_start() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let body = "192.0.2.0/24\n198.51.100.0/24\n";
        let (server, mut feeds) = http_feeds(86400, vec![complete("200 OK", body)]).await?;
        feeds.max_entries = 1;
        let cache = plain_cache()?;
        // The same after a restart.
        for cache in [&cache, &plain_cache()?] {
            let (start, _) = load(&feeds, cache, &file, Purpose::Startup).await?;
            assert!(start.is_empty());
        }
        server.await??;
        // A reload fails, and a refresh changes nothing. Raising the limit needs no download.
        assert!(load(&feeds, &cache, &file, Purpose::Reload).await.is_err());
        let (none, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
        assert!(none.is_empty());
        feeds.max_entries = 2;
        let (next, _) = load(&feeds, &cache, &file, Purpose::Reload).await?;
        assert_eq!(next.len(), 2);
        Ok(())
    }

    #[tokio::test]
    async fn a_list_that_outgrows_the_limit_replaces_nothing() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let answers = [
            "192.0.2.0/24\n",
            "192.0.2.0/24\n192.0.4.0/24\n192.0.6.0/24\n",
        ];
        let answers = answers.map(|body| complete("200 OK", body)).to_vec();
        let (server, mut feeds) = http_feeds(1, answers).await?;
        let second = TcpListener::bind("127.0.0.1:0").await?;
        feeds.sources.push(url(&second)?);
        let answers = ["198.51.100.0/24\n", "203.0.113.0/24\n"];
        let answers = answers.map(|body| complete("200 OK", body)).to_vec();
        let second = tokio::spawn(serve(second, answers));
        feeds.max_entries = 3;
        let cache = plain_cache()?;
        let (first, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(first, nets(&["192.0.2.0/24", "198.51.100.0/24"])?);
        // The first source now has too many, so the update of the second one waits too.
        let (next, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
        assert_eq!(next, first);
        server.await??;
        second.await??;
        // It stays that way, also after a restart.
        feeds.refresh_interval_secs = 86400;
        for (cache, purpose) in [
            (&cache, Purpose::Refresh),
            (&plain_cache()?, Purpose::Startup),
        ] {
            let (next, _) = load(&feeds, cache, &file, purpose).await?;
            assert_eq!(next, first);
        }
        let error = load(&feeds, &cache, &file, Purpose::Reload).await.err();
        let error = error.map(|e| e.to_string()).unwrap_or_default();
        assert!(error.contains("4 of 3 entries") && error.contains("/list (3 entries"));
        assert!(!error.contains("secret"), "{error}");
        feeds.max_entries = 4;
        let (next, _) = load(&feeds, &cache, &file, Purpose::Reload).await?;
        assert_eq!(next.len(), 4);
        // A limit below the lists in use is an error of the operator, even at startup.
        feeds.max_entries = 1;
        let cache = plain_cache()?;
        assert!(load(&feeds, &cache, &file, Purpose::Startup).await.is_err());
        Ok(())
    }

    /// A server that answers each connection with the next body.
    async fn source(bodies: &[&str]) -> Result<(tokio::task::JoinHandle<Result<()>>, String)> {
        let answers = bodies.iter().map(|body| complete("200 OK", body)).collect();
        let (server, mut feeds) = http_feeds(1, answers).await?;
        Ok((server, feeds.sources.remove(0)))
    }
    const SMALL: [&str; 2] = ["192.0.2.0/24\n", "198.51.100.0/24\n"];
    const LARGE: &str = "10.0.0.0/24\n10.0.2.0/24\n10.0.4.0/24\n";

    #[tokio::test]
    async fn the_copy_in_use_survives_a_longer_list_after_a_restart() -> Result<()> {
        // The stored file can be read at the restart, or only once the proxy runs.
        for readable in [true, false] {
            let dir = tempfile::tempdir()?;
            let (file, aside) = (dir.path().join("feeds"), dir.path().join("aside"));
            let (first, a) = source(&[SMALL[0], LARGE]).await?;
            let (second, b) = source(&[SMALL[1]]).await?;
            let feeds = Feeds {
                sources: vec![a, b],
                refresh_interval_secs: 1,
                max_entries: 3,
                ..Default::default()
            };
            let want = nets(&SMALL.map(str::trim))?;
            let (start, _) = load(&feeds, &plain_cache()?, &file, Purpose::Startup).await?;
            assert_eq!(start, want);
            second.await??;
            let cache = plain_cache()?;
            let mut purpose = Purpose::Startup;
            if !readable {
                std::fs::rename(&file, &aside)?;
                std::fs::create_dir(&file)?;
                let (none, _) = load(&feeds, &cache, &file, purpose).await?;
                assert!(none.is_empty());
                std::fs::remove_dir(&file)?;
                std::fs::rename(&aside, &file)?;
                purpose = Purpose::Refresh;
            }
            // Only the first source answers, with a list that is too long now.
            let (next, _) = load(&feeds, &cache, &file, purpose).await?;
            assert_eq!(next, want, "{readable}");
            first.await??;
            // And once more, from what that run stored.
            let (last, _) = load(&feeds, &plain_cache()?, &file, Purpose::Startup).await?;
            assert_eq!(last, want, "{readable}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_local_list_that_outgrows_the_limit_stops_no_download() -> Result<()> {
        // Too long by itself, and only together with the download.
        for max_entries in [2, 3] {
            let dir = tempfile::tempdir()?;
            let (file, local) = (dir.path().join("feeds"), dir.path().join("local"));
            std::fs::write(&local, "203.0.113.1\n")?;
            let (server, url) = source(&SMALL).await?;
            let mut feeds = Feeds {
                sources: vec![local.display().to_string(), url],
                refresh_interval_secs: 1,
                max_entries,
                ..Default::default()
            };
            let cache = plain_cache()?;
            load(&feeds, &cache, &file, Purpose::Startup).await?;
            std::fs::write(&local, LARGE)?;
            let want = nets(&["192.0.2.0/24", "203.0.113.1/32"])?;
            let (next, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
            assert_eq!(next, want);
            server.await??;
            // It counts as a failure of the file, and is an error if somebody asks for it.
            assert_eq!(cache.state.lock().local_failures, 1);
            assert!(load(&feeds, &cache, &file, Purpose::Reload).await.is_err());
            feeds.max_entries = 4;
            let (all, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
            assert_eq!(all.len(), 4);
            assert_eq!(cache.state.lock().local_failures, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_stop_during_one_download_keeps_the_others() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let (server, done) = source(&[SMALL[0]]).await?;
        let stalled = TcpListener::bind("127.0.0.1:0").await?;
        let feeds = Feeds {
            sources: vec![url(&stalled)?, done.clone()],
            ..Default::default()
        };
        let cache = plain_cache()?;
        let stored = async {
            let _held = stalled.accept().await?;
            server.await??;
            for _ in 0..500 {
                let other = Cache::new()?;
                other.restore(&file, Purpose::Startup).await?;
                let entry = other.state.lock().entry(&feed_cache::key(&done));
                if entry.newest().is_some() {
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            bail!("not stored")
        };
        tokio::select! {
            _ = feeds.fetch(&cache, &file, Purpose::Startup) => bail!("still downloading"),
            result = stored => result?,
        }
        // Nobody answers any more. The other source waits like after a failure.
        let cache = plain_cache()?;
        let (next, wait) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(next, nets(&["192.0.2.0/24"])?);
        assert!(wait.as_secs() <= 60);
        let state = cache.state.lock();
        assert!(!state.entry(&feed_cache::key(&done)).has_failed());
        assert!(state
            .entry(&feed_cache::key(&feeds.sources[0]))
            .has_failed());
        Ok(())
    }

    fn lines(net: u32, count: u32) -> String {
        let line = |i| format!("{}\n", Ipv4Addr::from((net << 24) + 2 * i));
        (0..count).map(line).collect()
    }

    /// A source that is refused next to the ones in use must not take their place after a restart.
    #[tokio::test]
    async fn lists_in_use_survive_a_refused_source_and_a_restart() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let (a_server, a) = source(&["10.1.0.0/24\n10.1.2.0/24\n"]).await?;
        let (b_server, b) = source(&[SMALL[0], LARGE]).await?;
        let (c_server, c) = source(&["10.3.0.0/24\n10.3.2.0/24\n"]).await?;
        let feeds = |sources: &[&String], refresh_interval_secs| Feeds {
            sources: sources.iter().map(|s| s.to_string()).collect(),
            refresh_interval_secs,
            max_entries: 5,
            ..Default::default()
        };
        let all = [&a, &b, &c];
        let cache = plain_cache()?;
        let day = 86400;
        let (start, _) = load(&feeds(&all, day), &cache, &file, Purpose::Startup).await?;
        assert_eq!(start.len(), 5);
        a_server.await??;
        c_server.await??;
        // Without the first one, there is room for the second one to grow.
        load(&feeds(&all[1..], day), &cache, &file, Purpose::Reload).await?;
        let (want, _) = load(&feeds(&all[1..], 1), &cache, &file, Purpose::Refresh).await?;
        assert_eq!(want.len(), 5);
        b_server.await??;
        let all = feeds(&all, day);
        // Started at once with the other configuration, or after it was refused.
        let copy = dir.path().join("copy");
        std::fs::copy(&file, &copy)?;
        let (next, _) = load(&all, &plain_cache()?, &copy, Purpose::Startup).await?;
        assert_eq!(next, want);
        for _ in 0..3 {
            assert!(load(&all, &cache, &file, Purpose::Reload).await.is_err());
        }
        for _ in 0..2 {
            let (next, _) = load(&all, &plain_cache()?, &file, Purpose::Startup).await?;
            assert_eq!(next, want);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_refused_reload_is_refused_again() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let (_, a) = source(&[&lines(10, 100_000)]).await?;
        let (_, b) = source(&[SMALL[0], &lines(11, 200_000)]).await?;
        let (_, c) = source(&[&lines(12, 190_000)]).await?;
        let mut feeds = Feeds {
            sources: vec![a, b],
            refresh_interval_secs: 1,
            ..Default::default()
        };
        let cache = plain_cache()?;
        let (want, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        let (kept, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
        assert!(want.len() == 100_001 && kept == want);
        // The new lists are too long together, even for the cache.
        feeds.refresh_interval_secs = 86400;
        feeds.sources.push(c);
        for _ in 0..3 {
            assert!(load(&feeds, &cache, &file, Purpose::Reload).await.is_err());
        }
        // The same after a restart, which itself succeeds.
        let cache = plain_cache()?;
        let (next, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert_eq!(next, want);
        assert!(load(&feeds, &cache, &file, Purpose::Reload).await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn without_the_longest_list_the_others_need_no_download() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let file = dir.path().join("feeds");
        let size = MAX_ENTRIES as u32 / 2;
        let (small, a) = source(&[&lines(10, size)]).await?;
        let (large, b) = source(&[&lines(11, size + 1)]).await?;
        let mut feeds = Feeds {
            sources: vec![a, b],
            ..Default::default()
        };
        let cache = plain_cache()?;
        let (none, _) = load(&feeds, &cache, &file, Purpose::Startup).await?;
        assert!(none.is_empty());
        small.await??;
        large.await??;
        feeds.sources.pop();
        let (next, _) = load(&feeds, &cache, &file, Purpose::Reload).await?;
        assert_eq!(next.len(), size as usize);
        Ok(())
    }

    #[tokio::test]
    async fn local_files_share_the_limit_while_they_are_read() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let paths = ["a", "b", "c"].map(|name| dir.path().join(name));
        for path in &paths {
            std::fs::write(path, lines(10, 300))?;
        }
        let feeds = Feeds {
            sources: paths.iter().map(|p| p.display().to_string()).collect(),
            max_entries: 500,
            ..Default::default()
        };
        let sources = feeds.split(Duration::from_secs(1));
        let (lists, _) = sources.read_files(&Cache::new()?, Purpose::Refresh).await?;
        let held = lists.iter().filter_map(Entry::newest).map(|l| l.nets.len());
        assert!(held.sum::<usize>() <= 500);
        Ok(())
    }
}
