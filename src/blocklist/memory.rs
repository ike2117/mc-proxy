use super::*;
use crate::feeds::MAX_ENTRIES;
use parking_lot::Mutex;
use std::{collections::HashMap, time::Instant};
#[derive(Default)]
struct State {
    allow: Vec<Ipv4Range>,
    external: Vec<Ipv4Range>,
    bans: HashMap<Ipv4Addr, Instant>,
}
#[derive(Default)]
pub struct MemoryBlocklist(Mutex<State>);
impl MemoryBlocklist {
    pub fn blocked(&self, ip: Ipv4Addr) -> bool {
        let s = self.0.lock();
        !contains(&s.allow, ip)
            && (contains(&s.external, ip) || s.bans.get(&ip).is_some_and(|t| *t > Instant::now()))
    }
    pub fn external(&self) -> Vec<Ipv4Range> {
        self.0.lock().external.clone()
    }
}
#[async_trait]
impl Blocklist for MemoryBlocklist {
    fn blocked_in_userspace(&self, ip: Ipv4Addr) -> bool {
        self.blocked(ip)
    }
    async fn init(&self) -> Result<()> {
        self.cleanup().await
    }
    async fn apply(
        &self,
        _: &Config,
        allow: &[Ipv4Range],
        external: &[Ipv4Range],
        initial: bool,
    ) -> Result<()> {
        anyhow::ensure!(allow.len() <= MAX_ENTRIES && external.len() <= MAX_ENTRIES);
        let mut s = self.0.lock();
        if initial {
            s.bans.clear()
        }
        s.allow = allow.to_vec();
        s.external = external.to_vec();
        Ok(())
    }
    async fn sync_allowlist_ranges(&self, r: &[Ipv4Range]) -> Result<()> {
        anyhow::ensure!(r.len() <= MAX_ENTRIES);
        self.0.lock().allow = r.to_vec();
        Ok(())
    }
    async fn sync_external_ranges(&self, r: &[Ipv4Range]) -> Result<()> {
        anyhow::ensure!(r.len() <= MAX_ENTRIES);
        self.0.lock().external = r.to_vec();
        Ok(())
    }
    async fn ban_ipv4(&self, ip: Ipv4Addr, ttl: Duration, _: &str) -> Result<()> {
        anyhow::ensure!((1..=31536000).contains(&ttl.as_secs()));
        let mut s = self.0.lock();
        let now = Instant::now();
        if s.bans.len() >= 65536 {
            s.bans.retain(|_, v| *v > now)
        }
        anyhow::ensure!(s.bans.len() < 65536 || s.bans.contains_key(&ip));
        let expires = now
            .checked_add(ttl)
            .ok_or_else(|| anyhow::anyhow!("bad ttl"))?;
        if s.bans.insert(ip, expires).is_some() {
            tracing::debug!(%ip,"ban renewed");
        }
        Ok(())
    }
    async fn unban_ipv4(&self, ip: Ipv4Addr) -> Result<()> {
        if self.0.lock().bans.remove(&ip).is_none() {
            tracing::debug!(%ip,"already unbanned");
        }
        Ok(())
    }
    async fn active_ban_count(&self) -> Result<usize> {
        let mut s = self.0.lock();
        let now = Instant::now();
        s.bans.retain(|_, t| *t > now);
        Ok(s.bans.len())
    }
    async fn cleanup(&self) -> Result<()> {
        *self.0.lock() = State::default();
        Ok(())
    }
}
