//! How many peers of the WireGuard tunnel are connected, for the live screen. Nothing here runs
//! unless someone asks, and the program that does the asking never prints a private key.
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    process::Stdio,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{io::AsyncReadExt, process::Command, sync::Mutex, time::timeout, time::Instant};

/// The name that the deployment guide uses.
const DEFAULT: &str = "mc-proxy";
/// However often someone asks, `wg` runs at most this often.
const FRESH: Duration = Duration::from_secs(10);
const LIMIT: Duration = Duration::from_secs(2);
/// WireGuard drops a session of this age. A peer in use makes a new handshake every 2 minutes.
const SESSION: u64 = 180;
/// Enough for thousands of peers.
const MAX_OUTPUT: u64 = 1 << 20;

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Tunnel {
    Peers {
        connected: usize,
        configured: usize,
    },
    /// The interface does not exist, although it should.
    Down,
    /// The interface exists, but its peers could not be read.
    Unknown,
}
#[derive(Default)]
struct Last {
    name: String,
    at: Option<Instant>,
    tunnel: Option<Tunnel>,
    // Whether the interface has existed since the proxy started.
    seen: bool,
    // Whether a failure has been logged since the last success.
    warned: bool,
}
#[derive(Default)]
pub(crate) struct Wireguard(Mutex<Last>);

/// Whether this can name one interface. `wg show` would take the first two for commands.
pub(crate) fn valid_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_=+.-".contains(&b);
    !matches!(name, "all" | "interfaces" | "." | "..")
        && (1..=15).contains(&name.len())
        && !name.starts_with('-')
        && name.bytes().all(plain)
}
async fn exists(name: &str) -> bool {
    debug_assert!(valid_name(name));
    let about = tokio::fs::read_to_string(format!("/sys/class/net/{name}/uevent")).await;
    about.is_ok_and(|about| about.lines().any(|line| line == "DEVTYPE=wireguard"))
}
/// Reads lines of a public key and the time of the latest handshake, which is 0 for none.
fn count(output: &str, now: u64) -> Result<Tunnel> {
    let (mut connected, mut configured) = (0, 0);
    for line in output.lines() {
        let (_, time) = line.split_once('\t').context("unexpected line")?;
        let time: u64 = time.parse().context("unexpected time")?;
        configured += 1;
        connected += usize::from(time > 0 && now.saturating_sub(time) < SESSION);
    }
    Ok(Tunnel::Peers {
        connected,
        configured,
    })
}
async fn peers(name: &str) -> Result<Tunnel> {
    let mut child = Command::new("/usr/bin/wg")
        .args(["show", name, "latest-handshakes"])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("wg")?;
    let stdout = child.stdout.take().context("wg stdout")?;
    let mut output = String::new();
    let n = stdout.take(MAX_OUTPUT).read_to_string(&mut output).await?;
    ensure!((n as u64) < MAX_OUTPUT, "too many peers");
    let status = child.wait().await?;
    ensure!(status.success(), "wg failed, which needs NET_ADMIN");
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    count(&output, now.as_secs())
}
impl Wireguard {
    /// Returns None if there is no tunnel and nothing says that there should be one.
    pub async fn tunnel(&self, configured: Option<&str>) -> Option<Tunnel> {
        let name = configured.unwrap_or(DEFAULT);
        let mut last = self.0.lock().await;
        if last.name != name {
            *last = Last {
                name: name.into(),
                ..Default::default()
            };
        }
        if last.at.is_none_or(|at| at.elapsed() >= FRESH) {
            last.tunnel = last.look(configured.is_some()).await;
            last.at = Some(Instant::now());
        }
        last.tunnel
    }
}
impl Last {
    async fn look(&mut self, expected: bool) -> Option<Tunnel> {
        if !exists(&self.name).await {
            return (expected || self.seen).then_some(Tunnel::Down);
        }
        self.seen = true;
        let result = timeout(LIMIT, peers(&self.name)).await;
        let error = match result.context("wg does not answer").and_then(|r| r) {
            Ok(tunnel) => {
                self.warned = false;
                return Some(tunnel);
            }
            Err(e) => format!("{e:#}"),
        };
        if !self.warned {
            tracing::warn!(interface = self.name, error, "WireGuard status unavailable");
        }
        self.warned = true;
        Some(Tunnel::Unknown)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_handshakes_count_as_connected() -> Result<()> {
        // Never, too old, just recent enough, and from before the clock was set back.
        let output = "a=\t0\nb=\t820\nc=\t821\nd=\t1005\n";
        let (connected, configured) = (2, 4);
        let expected = Tunnel::Peers {
            connected,
            configured,
        };
        assert_eq!(count(output, 1000)?, expected);
        let none = Tunnel::Peers {
            connected: 0,
            configured: 0,
        };
        assert_eq!(count("", 1000)?, none);
        assert!(count("a=", 1000).is_err() && count("a=\tx", 1000).is_err());
        Ok(())
    }
    #[test]
    fn a_name_is_one_interface() {
        assert!(["mc-proxy", "wg0", "a.b"].into_iter().all(valid_name));
        for bad in [
            "",
            "all",
            "interfaces",
            "..",
            "a/b",
            "-h",
            "a b",
            "1234567890123456",
        ] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
    #[tokio::test]
    async fn a_missing_interface_matters_only_if_it_is_expected() {
        let wireguard = Wireguard::default();
        // The loopback interface exists, but is no tunnel.
        for name in ["lo", "missing-0"] {
            assert!(!exists(name).await);
            assert_eq!(wireguard.tunnel(Some(name)).await, Some(Tunnel::Down));
        }
        let mut last = Last {
            name: "missing-0".into(),
            ..Default::default()
        };
        assert_eq!(last.look(false).await, None);
        last.seen = true;
        assert_eq!(last.look(false).await, Some(Tunnel::Down));
    }
}
