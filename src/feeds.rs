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
    time::{timeout, Instant},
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
    /// The keys of the downloaded sources, and those of their new lists that are in `ranges`.
    pub(crate) remote: Vec<String>,
    pub(crate) accepted: Vec<(String, Arc<List>)>,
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
struct Remote<'a> {
    url: &'a str,
    key: String,
    max_age: Duration,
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
    /// Loads every source. A failed download never fails the whole: the last good copy of that
    /// source stays in use, if there is one. A local file that cannot be used is an error,
    /// except in a scheduled refresh. `file` keeps downloads across restarts.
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
        let (remote, local) = self.split(interval);
        let (local, local_failures) = self.read_local(cache, &local, purpose).await?;
        let keys: Vec<_> = remote.iter().map(|r| r.key.clone()).collect();
        update(cache, file, &remote, &keys, purpose).await;
        let entries: Vec<_> = {
            let state = cache.state.lock();
            keys.iter().map(|key| state.entry(key)).collect()
        };
        let chosen = self.choose(Size::of(local.values()), &entries);
        report(&remote, &entries, &chosen, purpose)?;
        let staged = |(key, list): (&String, &Option<&Arc<List>>)| {
            list.map(|list| (key.clone(), list.clone()))
        };
        let accepted = keys.iter().zip(&chosen).filter_map(staged).collect();
        let lists = local.values().chain(chosen.iter().copied().flatten());
        let nets: Vec<_> = lists.flat_map(|list| list.nets.iter().copied()).collect();
        let mut wait = interval;
        if local_failures > 0 {
            wait = wait.min(backoff(local_failures));
        }
        for (source, entry) in remote.iter().zip(&entries) {
            wait = wait.min(entry.wait(source.max_age));
        }
        Ok(Loaded {
            ranges: merge(&nets),
            due: Some(Instant::now() + wait),
            remote: keys,
            accepted,
            local,
            local_failures,
        })
    }
    /// The downloads and the local files, each once.
    fn split(&self, interval: Duration) -> (Vec<Remote<'_>>, Vec<&String>) {
        let (mut remote, mut local) = (vec![], vec![]);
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
                local.push(source);
            }
        }
        (remote, local)
    }
    /// The content of the local files, and how often in a row they could not all be read.
    async fn read_local(
        &self,
        cache: &Cache,
        sources: &[&String],
        purpose: Purpose,
    ) -> Result<(HashMap<String, Arc<List>>, u32)> {
        let (mut lists, mut failed) = (HashMap::new(), false);
        let deadline = Instant::now() + IO_TIMEOUT;
        for source in sources {
            let left = Size::of(lists.values()).bytes_left();
            let path = PathBuf::from(source);
            let work = tokio::task::spawn_blocking(move || read_file(&path, left));
            let result = tokio::time::timeout_at(deadline, work).await;
            let result = result.context("timed out").and_then(|r| r?);
            let list = match result.with_context(|| format!("blocklist {source}")) {
                Ok(list) => Some(Arc::new(list)),
                Err(e) => {
                    ensure!(purpose == Purpose::Refresh, e);
                    failed = true;
                    let kept = cache.state.lock().local.get(*source).cloned();
                    tracing::error!(error = %format!("{e:#}"),
                        kept = kept.as_ref().map_or(0, |l| l.nets.len()), "blocklist update failed");
                    kept
                }
            };
            lists.extend(list.map(|list| ((*source).clone(), list)));
            ensure!(
                Size::of(lists.values()).fits(self.max_entries),
                "blocklist {source}: feed limit exceeded"
            );
        }
        let failures = cache.state.lock().local_failures;
        Ok((
            lists,
            if failed {
                failures.saturating_add(1)
            } else {
                0
            },
        ))
    }
    /// The newest copy of each source if they fit together. Otherwise the copies in use come
    /// first, so that a longer new list cannot push out another source.
    fn choose<'a>(&self, local: Size, entries: &'a [Entry]) -> Vec<Option<&'a Arc<List>>> {
        let fits = |lists: &[Option<&Arc<List>>]| {
            (local + Size::of(lists.iter().copied().flatten())).fits(self.max_entries)
        };
        let mut chosen: Vec<_> = entries.iter().map(Entry::newest).collect();
        if fits(&chosen) {
            return chosen;
        }
        chosen.fill(None);
        let current = entries.iter().map(|e| e.current.as_ref()).enumerate();
        let staged = entries.iter().map(|e| e.staged.as_ref()).enumerate();
        for (i, list) in current.chain(staged) {
            if list.is_some() {
                let before = std::mem::replace(&mut chosen[i], list);
                if !fits(&chosen) {
                    chosen[i] = before;
                }
            }
        }
        debug_assert!(fits(&chosen) || chosen.iter().all(Option::is_none));
        chosen
    }
}
/// Reports the new lists that do not fit. It is an error if a source is left without any list,
/// unless the proxy is only starting or has not used that source so far.
fn report(
    remote: &[Remote],
    entries: &[Entry],
    chosen: &[Option<&Arc<List>>],
    purpose: Purpose,
) -> Result<()> {
    debug_assert!(remote.len() == entries.len() && remote.len() == chosen.len());
    for ((source, entry), list) in remote.iter().zip(entries).zip(chosen) {
        let newest = entry.newest();
        if newest.map(Arc::as_ptr) == list.map(Arc::as_ptr) {
            continue;
        }
        let source = name(source.url);
        let optional = match purpose {
            Purpose::Startup => true,
            Purpose::Reload => false,
            Purpose::Refresh => entry.current.is_none(),
        };
        ensure!(
            list.is_some() || optional,
            "blocklist {source}: feed limit exceeded"
        );
        tracing::error!(
            source,
            entries = newest.map_or(0, |l| l.nets.len()),
            kept = list.map_or(0, |l| l.nets.len()),
            "feed limit exceeded, the new blocklist is not used"
        );
    }
    Ok(())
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
fn read_file(path: &Path, max: usize) -> Result<List> {
    let raw = feed_cache::read(path, max)?;
    let nets = parse(&raw, false)?;
    let bytes = raw.len();
    Ok(List { nets, bytes })
}
/// Downloads the sources that are due, and stages the results. Errors are logged.
async fn update(
    cache: &Cache,
    file: &Path,
    remote: &[Remote<'_>],
    keys: &[String],
    purpose: Purpose,
) {
    if remote.is_empty() {
        return;
    }
    let restored = cache.restore(file, purpose).await;
    let due = due(cache, remote, purpose);
    if !due.is_empty() {
        let attempts: Vec<_> = due.iter().map(|r| r.key.as_str()).collect();
        let ready = match restored {
            Ok(()) => cache.save_attempts(file, &attempts).await,
            failed => failed,
        };
        if let Err(e) = ready {
            // The proxy may be about to fail and restart over and over, and would download the
            // list each time. One that does stay up downloads at the first retry.
            if purpose == Purpose::Startup {
                for source in due {
                    record(cache, source, keys, Err(anyhow!("not downloading: {e:#}")));
                }
                return;
            }
            tracing::warn!(error = %format!("{e:#}"), "cannot store blocklists");
        }
        download_all(cache, &due, keys).await;
    }
    cache.state.lock().trim(keys);
    if let Err(e) = cache.save(file).await {
        tracing::warn!(error = %format!("{e:#}"),
            "cannot store blocklists; a restart will download them again");
    }
}
fn due<'a>(cache: &Cache, remote: &'a [Remote<'a>], purpose: Purpose) -> Vec<&'a Remote<'a>> {
    let state = cache.state.lock();
    let is_due = |source: &&Remote| {
        let entry = state.entry(&source.key);
        let due = entry.is_due(source.max_age, purpose);
        if !due && entry.has_failed() && purpose != Purpose::Refresh {
            tracing::warn!(
                source = name(source.url),
                entries = entry.newest().map_or(0, |l| l.nets.len()),
                retry_secs = entry.wait(source.max_age).as_secs(),
                "blocklist download failed recently and is postponed"
            );
        }
        due
    };
    remote.iter().filter(is_due).collect()
}
/// Downloads all sources at the same time, so that a stalled one does not hold up the others.
async fn download_all(cache: &Cache, due: &[&Remote<'_>], keys: &[String]) {
    debug_assert!((1..=MAX_SOURCES).contains(&due.len()));
    let room = Arc::new(Room {
        share: MAX_BYTES / due.len().max(1),
        common: parking_lot::Mutex::new(MAX_BYTES),
    });
    let mut jobs = JoinSet::new();
    for (i, source) in due.iter().enumerate() {
        let (client, url, room) = (cache.client.clone(), source.url.to_owned(), room.clone());
        let limit = cache.timeout;
        jobs.spawn(async move {
            let result = timeout(limit, download(&client, &url, &room)).await;
            (i, result.context("timed out").and_then(|r| r))
        });
    }
    let mut open = due.to_vec();
    // Dropping the set ends the downloads. Until then, each result is kept at once.
    while let Some(done) = jobs.join_next().await {
        match done {
            Ok((i, result)) => {
                open.retain(|source| source.key != due[i].key);
                record(cache, due[i], keys, result);
            }
            Err(e) => tracing::error!(%e, "blocklist download task failed"),
        }
    }
    // Every attempt leaves a result, or the next one would follow at once.
    for source in open {
        record(
            cache,
            source,
            keys,
            Err(anyhow!("the download task failed")),
        );
    }
}
fn record(cache: &Cache, source: &Remote, keys: &[String], result: Result<List>) {
    let mut state = cache.state.lock();
    let result = state.record(&source.key, result, keys);
    let entry = state.entry(&source.key);
    drop(state);
    let (source_name, entries) = (name(source.url), entry.newest().map_or(0, |l| l.nets.len()));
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
async fn download(client: &reqwest::Client, url: &str, room: &Room) -> Result<List> {
    let raw = match client.get(url).send().await {
        Ok(response) => body(response, room).await,
        Err(e) => Err(e.into()),
    };
    // The URL in these errors may hold credentials.
    let raw = raw.map_err(|e| match e.downcast::<reqwest::Error>() {
        Ok(e) => e.without_url().into(),
        Err(e) => e,
    })?;
    let (nets, bytes) = (parse(&raw, true)?, raw.len());
    Ok(List { nets, bytes })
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
/// have all the records that its last line announces.
pub(crate) fn parse(raw: &[u8], remote: bool) -> Result<Vec<Ipv4Net>> {
    ensure!(raw.len() <= MAX_BYTES, "feed too large");
    let (mut nets, mut invalid, mut json, mut announced) = (vec![], 0, 0, None);
    for line in std::str::from_utf8(raw)?.lines().map(str::trim) {
        json += u64::from(line.starts_with('{'));
        match entry(line) {
            Line::Network(net) => {
                ensure!(nets.len() < MAX_ENTRIES, "feed entry limit exceeded");
                nets.push(net);
            }
            Line::End(records) => announced = Some(records),
            Line::Invalid => invalid += 1,
            Line::Blank => {}
        }
    }
    ensure!(
        !nets.is_empty() || invalid == 0,
        "no valid entry in {invalid} lines"
    );
    if remote {
        ensure!(!nets.is_empty(), "the list is empty");
        ensure!(
            json == 0 || announced == Some(Some(json - 1)),
            "the list is incomplete"
        );
    }
    if invalid > 0 {
        tracing::warn!(invalid, "skipped invalid feed lines")
    }
    Ok(nets)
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
            let result = download(&client()?, &url, &room).await;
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
            assert_eq!(parse(raw, false).is_ok(), local_ok, "{raw:?}");
            assert!(parse(raw, true).is_err(), "{raw:?}");
        }
        // One valid entry is enough, for a download too.
        assert!(parse(b"junk\n192.0.2.1\n", true).is_ok_and(|n| n.len() == 1));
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
        // The first source now has too many. The update of the second one is used.
        let want = nets(&["192.0.2.0/24", "203.0.113.0/24"])?;
        let (next, _) = load(&feeds, &cache, &file, Purpose::Refresh).await?;
        assert_eq!(next, want);
        server.await??;
        second.await??;
        // It stays that way, also after a restart.
        feeds.refresh_interval_secs = 86400;
        for (cache, purpose) in [
            (&cache, Purpose::Refresh),
            (&plain_cache()?, Purpose::Startup),
        ] {
            let (next, _) = load(&feeds, cache, &file, purpose).await?;
            assert_eq!(next, want);
        }
        feeds.max_entries = 4;
        let (next, _) = load(&feeds, &cache, &file, Purpose::Reload).await?;
        assert_eq!(next.len(), 4);
        // If not even the lists in use fit any more, the previous set stays as a whole.
        feeds.max_entries = 1;
        assert!(load(&feeds, &cache, &file, Purpose::Refresh).await.is_err());
        Ok(())
    }
}
