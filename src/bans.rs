//! Hold each rejected TCP socket until the batch containing its IP commits.
use crate::{
    blocklist::{Full, RECLAIM, RETRIES},
    tracker::span,
    App,
};
use anyhow::{ensure, Result};
use std::{collections::BTreeMap, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    sync::{mpsc, oneshot},
    time::{sleep, timeout},
};

// Leave room for arrivals at the default 150/s during a six-second kernel commit.
const QUEUE: usize = 1024;
pub(crate) const BATCH: usize = 128;
struct Request {
    ip: Ipv4Addr,
    ttl: Duration,
    reason: &'static str,
    reply: oneshot::Sender<bool>,
}
pub(crate) struct Bans {
    tx: mpsc::Sender<Request>,
    rx: parking_lot::Mutex<Option<mpsc::Receiver<Request>>>,
}
impl Default for Bans {
    fn default() -> Self {
        let (tx, rx) = mpsc::channel(QUEUE);
        Self {
            tx,
            rx: parking_lot::Mutex::new(Some(rx)),
        }
    }
}
impl Bans {
    pub async fn submit(&self, ip: Ipv4Addr, secs: u64, reason: &'static str) -> Result<()> {
        ensure!((1..=31536000).contains(&secs), "invalid ban TTL");
        let (reply, rx) = oneshot::channel();
        self.tx
            .try_send(Request {
                ip,
                ttl: Duration::from_secs(secs),
                reason,
                reply,
            })
            .map_err(|_| anyhow::anyhow!("ban queue unavailable"))?;
        ensure!(
            timeout(Duration::from_secs(8), rx).await??,
            "ban batch failed"
        );
        Ok(())
    }
    pub async fn run(app: Arc<App>) -> Result<()> {
        let mut rx = app
            .bans
            .rx
            .lock()
            .take()
            .ok_or_else(|| anyhow::anyhow!("ban worker already running"))?;
        let mut requests = Vec::with_capacity(BATCH);
        loop {
            tokio::select! {
                _ = app.stop.cancelled() => return Ok(()),
                first = rx.recv() => match first {
                    Some(req) => requests.push(req),
                    None => return Ok(()),
                }
            }
            sleep(Duration::from_millis(5)).await;
            for _ in 1..BATCH {
                let Ok(req) = rx.try_recv() else { break };
                requests.push(req);
            }
            let result = settle(&app, &mut requests).await;
            if let Err(e) = &result {
                tracing::error!(%e,"automatic ban batch failed")
            }
            if let Ok(failed) = &result {
                if !failed.is_empty() {
                    tracing::error!(e = %Full, count = failed.len(), "automatic bans rejected");
                }
            }
            for request in requests.drain(..) {
                let accepted = result
                    .as_ref()
                    .is_ok_and(|failed| !failed.contains(&request.ip));
                reply(&app, request, accepted);
            }
        }
    }
}
/// Commits the requests, and answers and removes those that are in the kernel before others.
/// Returns the addresses that found no free slot.
async fn settle(app: &App, requests: &mut Vec<Request>) -> Result<Vec<Ipv4Addr>> {
    for _ in 0..RETRIES {
        let failed = commit(app, requests).await?;
        if failed.is_empty() {
            return Ok(failed);
        }
        // Expired bans may be about to release their slots. Wait without
        // holding the lock and retry only what did not fit.
        let (retry, done): (Vec<_>, _) = requests.drain(..).partition(|r| failed.contains(&r.ip));
        for request in done {
            reply(app, request, true);
        }
        *requests = retry;
        sleep(RECLAIM).await;
    }
    commit(app, requests).await
}
fn reply(app: &App, request: Request, accepted: bool) {
    if request.reply.send(accepted).is_err() {
        app.metrics.drop_one("ban_wait_expired");
    }
}
/// Returns the addresses that found no free slot.
async fn commit(app: &App, requests: &[Request]) -> Result<Vec<Ipv4Addr>> {
    debug_assert!(!requests.is_empty() && requests.len() <= BATCH);
    let _guard = app.changes.lock().await;
    let state = app.state.load_full();
    if app.stop.is_cancelled() || state.config.dry_run {
        return Ok(vec![]);
    }
    let mut unique = BTreeMap::<Ipv4Addr, Duration>::new();
    for req in requests {
        if app.immune(req.ip) {
            continue;
        }
        unique
            .entry(req.ip)
            .and_modify(|ttl| *ttl = (*ttl).max(req.ttl))
            .or_insert(req.ttl);
    }
    if unique.is_empty() {
        return Ok(vec![]);
    }
    let entries: Vec<_> = unique.into_iter().collect();
    let begun = state.firewall.ban_batch(&entries).await?;
    let committed = begun.len();
    ensure!(committed <= entries.len());
    if committed > 0 {
        tracing::info!(count = committed, "automatic bans committed");
    }
    for (&(ip, ttl), begun) in entries.iter().zip(begun) {
        let request = requests.iter().find(|r| r.ip == ip && r.ttl == ttl);
        let reason = request.map_or("", |r| r.reason);
        app.tracker.banned(ip, begun + ttl, reason);
        let text = format!("{reason} for {}", span(ttl.as_secs()));
        app.tracker.caused("ban", ip, &text);
    }
    let mut ips: Vec<_> = entries.iter().map(|e| e.0).collect();
    let failed = ips.split_off(committed);
    // Still under the lock, so that nobody who is unbanned and rejoins is cut off.
    if !ips.is_empty() {
        app.tracker.disconnect(&ips);
    }
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocklist::{memory::MemoryBlocklist, Blocklist};

    #[tokio::test(start_paused = true)]
    async fn queue_pressure_and_timeout() -> Result<()> {
        let queue = Bans::default();
        for i in 0..QUEUE {
            let (reply, _rx) = oneshot::channel();
            queue.tx.try_send(Request {
                ip: Ipv4Addr::from(i as u32),
                ttl: Duration::from_secs(1),
                reason: "test",
                reply,
            })?;
        }
        assert!(queue.submit(Ipv4Addr::LOCALHOST, 1, "test").await.is_err());
        let idle = Bans::default();
        let before = tokio::time::Instant::now();
        assert!(idle.submit(Ipv4Addr::LOCALHOST, 1, "test").await.is_err());
        assert!(before.elapsed() >= Duration::from_secs(8));
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn worker_drains_multiple_batches() -> Result<()> {
        let fw = Arc::new(MemoryBlocklist::default());
        let app = App::start("config/config.example.toml".into(), fw.clone()).await?;
        let mut replies = Vec::new();
        for i in 0..BATCH * 2 + 1 {
            let (reply, rx) = oneshot::channel();
            app.bans.tx.try_send(Request {
                ip: Ipv4Addr::from(0xc0000200 + i as u32),
                ttl: Duration::from_secs(60),
                reason: "test",
                reply,
            })?;
            replies.push(rx);
        }
        let worker = tokio::spawn(Bans::run(app.clone()));
        for reply in replies {
            assert!(reply.await?)
        }
        assert_eq!(fw.active_ban_count().await?, BATCH * 2 + 1);
        app.stop.cancel();
        worker.await??;
        Ok(())
    }
}
