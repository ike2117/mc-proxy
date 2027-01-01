use crate::App;
use anyhow::Result;
use std::{collections::BTreeMap, fmt::Write, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
#[derive(Default)]
pub struct Metrics(parking_lot::Mutex<BTreeMap<&'static str, u64>>);
impl Metrics {
    pub(crate) fn drop_one(&self, reason: &'static str) {
        let mut map = self.0.lock();
        let value = map.entry(reason).or_default();
        *value = value.saturating_add(1);
    }
}
// Bounds each exchange with the client. Listing bans has its own longer limit.
const IO_LIMIT: Duration = Duration::from_secs(4);

/// Returns whether to send metrics. Answers any other request itself.
async fn accept(s: &mut TcpStream) -> Result<bool> {
    let mut header = [0; 4096];
    let mut used = 0;
    for _ in 0..header.len() {
        let n = s.read(&mut header[used..]).await?;
        if n == 0 {
            return Ok(false);
        }
        let start = used.saturating_sub(3);
        used += n;
        if header[start..used].windows(4).any(|v| v == b"\r\n\r\n") {
            break;
        }
        if used == header.len() {
            s.write_all(b"HTTP/1.0 431 Request Header Fields Too Large\r\n\r\n")
                .await?;
            s.shutdown().await?;
            return Ok(false);
        }
    }
    if !header[..used].starts_with(b"GET /metrics HTTP/") {
        s.write_all(b"HTTP/1.0 404 Not Found\r\n\r\n").await?;
        s.shutdown().await?;
        return Ok(false);
    }
    Ok(true)
}
async fn handle(app: &App, mut s: TcpStream) -> Result<()> {
    if !timeout(IO_LIMIT, accept(&mut s)).await?? {
        return Ok(());
    }
    let (state, bans) = app.report().await?;
    let mut body = String::new();
    writeln!(body, "mc_proxy_active_tcp {}", app.active.total())?;
    writeln!(body, "mc_proxy_active_udp {}", app.udp.total())?;
    writeln!(body, "mc_proxy_active_signaling {}", app.signaling.total())?;
    writeln!(body, "mc_proxy_signaling_grants {}", app.grants.total())?;
    writeln!(body, "mc_proxy_active_bans {bans}")?;
    writeln!(body, "mc_proxy_external_ranges {}", state.external.len())?;
    for (k, v) in app.metrics.0.lock().iter() {
        writeln!(body, "mc_proxy_drops_total{{reason=\"{k}\"}} {v}")?
    }
    let response = format!("HTTP/1.0 200 OK\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    timeout(IO_LIMIT, async {
        s.write_all(response.as_bytes()).await?;
        s.shutdown().await
    })
    .await??;
    Ok(())
}
pub async fn listen(app: Arc<App>, listener: TcpListener) -> Result<()> {
    let mut jobs = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            _ = app.stop.cancelled() => return Ok(()),
            Some(job) = jobs.join_next() => {
                if let Err(e) = job {
                    tracing::warn!(%e, "metrics task failed");
                }
            }
            result = listener.accept(), if jobs.len() < 8 => {
                let (s, _) = match result {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(%e, "metrics accept failed");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let app = app.clone();
                jobs.spawn(async move {
                    if let Err(e) = handle(&app, s).await {
                        tracing::debug!(%e, "metrics request failed");
                    }
                });
            }
        }
    }
}
