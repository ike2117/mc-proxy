use crate::blocklist::Ipv4Range;
use anyhow::{ensure, Result};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::{net::Ipv4Addr, time::Duration};
use tokio::{fs::File, io::AsyncReadExt};

const MAX_BYTES: usize = 10 * 1024 * 1024;
pub const MAX_ENTRIES: usize = 250_000;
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
            refresh_interval_secs: 3600,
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
            self.sources.len() <= 64 && (!self.enabled || !self.sources.is_empty()),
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
    pub async fn load(&self) -> Result<Vec<Ipv4Range>> {
        self.validate()?;
        if !self.enabled {
            return Ok(vec![]);
        }
        tokio::time::timeout(Duration::from_secs(40), self.fetch()).await?
    }
    async fn fetch(&self) -> Result<Vec<Ipv4Range>> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .timeout(Duration::from_secs(20))
            .build()?;
        let mut nets = vec![];
        let mut left = MAX_BYTES;
        for source in &self.sources {
            let bytes = read(&client, source, left).await?;
            left -= bytes.len();
            let mut invalid = 0;
            for line in std::str::from_utf8(&bytes)?.lines() {
                let s = line.split_once('#').map_or(line, |v| v.0).trim();
                if s.is_empty() {
                    continue;
                }
                let net = s
                    .parse::<Ipv4Net>()
                    .or_else(|_| s.parse::<Ipv4Addr>().map(Ipv4Net::from));
                if let Ok(net) = net {
                    ensure!(nets.len() < self.max_entries, "feed entry limit exceeded");
                    nets.push(net);
                } else {
                    invalid += 1;
                }
            }
            if invalid > 0 {
                tracing::warn!(invalid, "skipped invalid feed lines")
            }
        }
        Ok(merge(&nets))
    }
}
async fn read(client: &reqwest::Client, source: &str, left: usize) -> Result<Vec<u8>> {
    let mut out = vec![];
    if source.starts_with("https://") {
        let response = client.get(source).send().await?.error_for_status()?;
        return download(response, left).await;
    }
    ensure!(
        tokio::fs::metadata(source).await?.is_file(),
        "feed must be a regular file"
    );
    File::open(source)
        .await?
        .take(left as u64 + 1)
        .read_to_end(&mut out)
        .await?;
    ensure!(out.len() <= left, "feed too large");
    Ok(out)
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
    use tokio::{io::AsyncWriteExt, net::TcpListener};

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
}
