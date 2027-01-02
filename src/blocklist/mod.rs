pub mod memory;
pub mod nftables;
use crate::config::Config;
use anyhow::Result;
use async_trait::async_trait;
use std::{net::Ipv4Addr, time::Duration};
use tokio::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Range {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
}
pub fn contains(ranges: &[Ipv4Range], ip: Ipv4Addr) -> bool {
    let i = ranges.partition_point(|r| r.end < ip);
    ranges.get(i).is_some_and(|r| r.start <= ip)
}

/// No slot was free. Expired bans release theirs shortly after leaving listings,
/// so callers may retry after `RECLAIM` without holding any lock.
#[derive(Debug)]
pub struct Full;
impl std::fmt::Display for Full {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("ban set is full")
    }
}
impl std::error::Error for Full {}
pub const RECLAIM: Duration = Duration::from_millis(250);
/// The kernel collects garbage every 100 milliseconds at best. Every transaction voids a pass
/// that it overlaps, even one that fails, and an idle CPU may put a pass off. In testing, a
/// slot was free up to 0.9 seconds after the expiry. There is no upper bound.
pub const RETRIES: usize = 6;

#[async_trait]
pub trait Blocklist: Send + Sync {
    // The kernel enforces this before accept/recv. The test implementation emulates it here.
    fn blocked_in_userspace(&self, _ip: Ipv4Addr) -> bool {
        false
    }
    async fn check_access(&self) -> Result<()> {
        Ok(())
    }
    async fn init(&self) -> Result<()>;
    async fn sync_allowlist_ranges(&self, ranges: &[Ipv4Range]) -> Result<()>;
    async fn sync_external_ranges(&self, ranges: &[Ipv4Range]) -> Result<()>;
    // Commit both sets and throttle rules together, retaining bans on reload.
    async fn apply(
        &self,
        config: &Config,
        allow: &[Ipv4Range],
        external: &[Ipv4Range],
        initial: bool,
    ) -> Result<()>;
    /// Fails with `Full` when no slot is free.
    async fn ban_ipv4(&self, ip: Ipv4Addr, ttl: Duration, reason: &str) -> Result<()>;
    /// Commits entries in order, starting at index zero. Returns for each one when its
    /// transaction began, which is at most moments before its time runs.
    /// A short list means no slot was free for the next entry.
    async fn ban_batch(&self, entries: &[(Ipv4Addr, Duration)]) -> Result<Vec<Instant>> {
        anyhow::ensure!(entries.len() <= crate::bans::BATCH);
        let mut begun = Vec::with_capacity(entries.len());
        for &(ip, ttl) in entries {
            begun.push(Instant::now());
            self.ban_ipv4(ip, ttl, "automatic").await?;
        }
        Ok(begun)
    }
    async fn unban_ipv4(&self, ip: Ipv4Addr) -> Result<()>;
    async fn active_ban_count(&self) -> Result<usize>;
    async fn cleanup(&self) -> Result<()>;
}
