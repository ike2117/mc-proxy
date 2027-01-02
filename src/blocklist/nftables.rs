use super::*;
use anyhow::{ensure, Context};
use serde::{
    de::{IgnoredAny, SeqAccess, Visitor},
    Deserialize, Deserializer,
};
use std::{fmt::Write, future::Future, net::SocketAddrV4, ops::Range, process::Stdio};
use tokio::{io::AsyncWriteExt, process::Command, time::timeout};

const TABLE: &str = "inet mc_stealth_proxy";
const INIT: &str = "add table inet mc_stealth_proxy
delete table inet mc_stealth_proxy
table inet mc_stealth_proxy {
 set allowlist_v4 { type ipv4_addr; flags interval; }
 set external_block_v4 { type ipv4_addr; flags interval; }
 set banned_v4 { type ipv4_addr; flags timeout; gc-interval 100ms; size 65536; }
 chain input { type filter hook input priority filter; policy accept; }
 chain output { type filter hook output priority filter; policy accept; }
}
";
#[derive(Default)]
pub struct NftablesBlocklist {
    // The allowlist known to be in the kernel. None after a failed or cancelled
    // transaction, whose outcome is unknown.
    allow: parking_lot::Mutex<Option<Vec<Ipv4Range>>>,
}
// Listing 65,536 bans took 6.6 seconds on an emulated ARM64 host.
const LIST_LIMIT: Duration = Duration::from_secs(30);
const EDIT_LIMIT: Duration = Duration::from_secs(6);
const FLUSH_LIMIT: Duration = Duration::from_secs(60);

async fn run(script: &str) -> Result<Vec<u8>> {
    let limit = if script.contains("flush set ") {
        FLUSH_LIMIT
    } else {
        EDIT_LIMIT
    };
    nft(&[], script, limit).await
}
async fn nft(options: &[&str], script: &str, limit: Duration) -> Result<Vec<u8>> {
    timeout(limit, async {
        let mut child = Command::new("/usr/sbin/nft")
            .env("LC_ALL", "C")
            .args(options)
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        let mut stdin = child.stdin.take().context("nft stdin")?;
        let (sent, result) = tokio::join!(
            async move {
                stdin.write_all(script.as_bytes()).await?;
                stdin.shutdown().await
            },
            child.wait_with_output()
        );
        let output = result?;
        ensure!(
            output.status.success(),
            "nft: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        sent?;
        Ok(output.stdout)
    })
    .await
    .with_context(|| format!("nft exceeded {} seconds", limit.as_secs()))?
}
fn ranges(script: &mut String, set: &str, values: &[Ipv4Range]) -> Result<()> {
    ensure!(values.len() <= crate::feeds::MAX_ENTRIES);
    writeln!(script, "flush set {TABLE} {set}")?;
    for chunk in values.chunks(512) {
        write!(script, "add element {TABLE} {set} {{ ")?;
        for (i, r) in chunk.iter().enumerate() {
            ensure!(r.start <= r.end);
            if i > 0 {
                script.push(',')
            }
            write!(script, "{}", r.start)?;
            if r.end != r.start {
                write!(script, "-{}", r.end)?
            }
        }
        script.push_str(" }\n");
    }
    Ok(())
}
fn selector(addr: SocketAddrV4, protocol: &str, outbound: bool) -> String {
    let dir = if outbound { "s" } else { "d" };
    let port = addr.port();
    let ip = addr.ip();
    let scope = if ip.is_unspecified() {
        String::new()
    } else {
        format!("ip {dir}addr {ip} ")
    };
    format!("{scope}{protocol} {dir}port {port}")
}

fn rules(s: &mut String, c: &Config) -> Result<()> {
    let tcp: Vec<_> = c
        .tcp_listeners()
        .map(|a| selector(a, "tcp", false))
        .collect();
    let udp: Vec<_> = c
        .udp_routes
        .iter()
        .map(|u| selector(u.listen_addr, "udp", false))
        .collect();
    for (set, action) in [
        ("allowlist_v4", "accept"),
        ("external_block_v4", "drop"),
        ("banned_v4", "drop"),
    ] {
        for port in tcp.iter().chain(&udp) {
            writeln!(s, "add rule {TABLE} input ip saddr @{set} {port} {action}")?;
        }
    }
    let l = &c.limits;
    for (ports, name, rate, burst, state) in [
        (
            tcp.as_slice(),
            "syn_flood_v4",
            format!("{}/minute", l.syn_per_3s * 20),
            l.syn_burst,
            "ct state new tcp flags & syn == syn",
        ),
        (
            udp.as_slice(),
            "udp_flood_v4",
            format!("{}/second", l.udp_packets_per_sec),
            l.udp_burst,
            "",
        ),
    ] {
        if ports.is_empty() {
            continue;
        }
        writeln!(s,"add set {TABLE} {name} {{ type ipv4_addr; flags dynamic,timeout; timeout 60s; size 65536; }}")?;
        for port in ports {
            writeln!(s,"add rule {TABLE} input {port} {state} update @{name} {{ ip saddr limit rate over {rate} burst {burst} packets }} drop")?;
        }
    }
    silence(s, c)
}
// Hide the FIN or RST of a closing socket from banned addresses.
fn silence(s: &mut String, c: &Config) -> Result<()> {
    for addr in c.tcp_listeners() {
        let port = selector(addr, "tcp", true);
        writeln!(
            s,
            "add rule {TABLE} output ip daddr @allowlist_v4 {port} accept"
        )?;
        writeln!(
            s,
            "add rule {TABLE} output ip daddr @banned_v4 {port} tcp flags & (fin | rst) != 0 drop"
        )?;
    }
    Ok(())
}

// Skip each element as it is parsed. Never materialize the ban set as a JSON tree.
#[derive(Deserialize)]
struct Listing {
    nftables: Vec<Object>,
}
#[derive(Deserialize)]
struct Object {
    set: Option<Set>,
}
#[derive(Deserialize)]
struct Set {
    #[serde(default, deserialize_with = "count")]
    elem: usize,
}
fn count<'de, D: Deserializer<'de>>(d: D) -> Result<usize, D::Error> {
    struct Counter;
    impl<'de> Visitor<'de> for Counter {
        type Value = usize;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("nft set elements")
        }
        fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<usize, S::Error> {
            for n in 0..=65536 {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok(n);
                }
            }
            Err(serde::de::Error::custom("ban set exceeds capacity"))
        }
    }
    d.deserialize_seq(Counter)
}

// Linux 6.1 has no destroy-element operation. Within one transaction, add
// ensures the key exists, delete clears its old TTL, then add installs the new TTL.
fn remove(s: &mut String, ip: Ipv4Addr) -> Result<()> {
    writeln!(s, "add element {TABLE} banned_v4 {{ {ip} timeout 1s }}")?;
    writeln!(s, "delete element {TABLE} banned_v4 {{ {ip} }}")?;
    Ok(())
}
// nft 1.1.x otherwise caches *all* interval elements when evaluating edits
// to a named set, including the entire external feed. Ending the transaction
// with a specific chain query requests a terse cache without named set data.
// The output chain always exists and its listing contains only two rules per TCP listener.
async fn commit_bans(mut script: String) -> Result<()> {
    writeln!(script, "list chain {TABLE} output")?;
    run(&script).await?;
    Ok(())
}

// Expired elements vanish from listings at once but occupy capacity until the
// kernel's garbage collection, so a listing overstates the free slots.
fn at_capacity(e: &anyhow::Error) -> bool {
    e.to_string().contains("Too many open files in system")
}
// Commit the longest prefix that fits. nft rolls back a whole transaction at
// capacity, so search by halving. At most eight attempts cover a full batch.
// Returns when the transaction of each entry began.
async fn install_prefix<F>(
    total: usize,
    mut install: impl FnMut(Range<usize>) -> F,
) -> Result<Vec<Instant>>
where
    F: Future<Output = Result<()>>,
{
    let (mut begun, mut size) = (Vec::with_capacity(total), total);
    while begun.len() < total && size > 0 {
        let (done, now) = (begun.len(), Instant::now());
        let end = total.min(done + size);
        match install(done..end).await {
            Ok(()) => begun.resize(end, now),
            Err(e) if e.is::<Full>() => {}
            // Entries before this one are in the kernel and must be reported.
            Err(e) if done > 0 => {
                tracing::error!(%e, "ban batch partially committed");
                break;
            }
            Err(e) => return Err(e),
        }
        // A failure at `size` leaves fewer than `size` free slots.
        size = size.div_ceil(2).min(size - 1);
    }
    Ok(begun)
}

#[async_trait]
impl Blocklist for NftablesBlocklist {
    async fn check_access(&self) -> Result<()> {
        run("list tables\n").await?;
        Ok(())
    }
    async fn init(&self) -> Result<()> {
        self.allow.lock().take();
        run(INIT).await?;
        Ok(())
    }
    async fn apply(
        &self,
        c: &Config,
        a: &[Ipv4Range],
        e: &[Ipv4Range],
        initial: bool,
    ) -> Result<()> {
        // Leave the state unknown unless this transaction succeeds.
        let known = self.allow.lock().take();
        let mut s = String::new();
        if initial {
            s.push_str(INIT)
        } else {
            writeln!(s, "flush chain {TABLE} input\nflush chain {TABLE} output")?;
            writeln!(s, "delete set {TABLE} syn_flood_v4")?;
            if !c.udp_routes.is_empty() {
                writeln!(s, "delete set {TABLE} udp_flood_v4")?
            }
        }
        // Linux 6.12 can match other addresses against a changed interval set
        // until the whole transaction is processed. Following the large feed
        // with the allowlist keeps that window short. Even an identical
        // replacement opens it, so leave an unchanged allowlist alone.
        ranges(&mut s, "external_block_v4", e)?;
        if initial || known.as_deref() != Some(a) {
            ranges(&mut s, "allowlist_v4", a)?;
        }
        rules(&mut s, c)?;
        run(&s).await?;
        *self.allow.lock() = Some(a.to_vec());
        Ok(())
    }
    async fn sync_allowlist_ranges(&self, r: &[Ipv4Range]) -> Result<()> {
        self.allow.lock().take();
        let mut s = String::new();
        ranges(&mut s, "allowlist_v4", r)?;
        run(&s).await?;
        *self.allow.lock() = Some(r.to_vec());
        Ok(())
    }
    async fn sync_external_ranges(&self, r: &[Ipv4Range]) -> Result<()> {
        let mut s = String::new();
        ranges(&mut s, "external_block_v4", r)?;
        run(&s).await?;
        Ok(())
    }
    async fn ban_ipv4(&self, ip: Ipv4Addr, ttl: Duration, _: &str) -> Result<()> {
        install(&[(ip, ttl)]).await
    }
    async fn ban_batch(&self, entries: &[(Ipv4Addr, Duration)]) -> Result<Vec<Instant>> {
        install_prefix(entries.len(), |r| install(&entries[r])).await
    }
    async fn unban_ipv4(&self, ip: Ipv4Addr) -> Result<()> {
        let cmd = format!("delete element {TABLE} banned_v4 {{ {ip} }}\n");
        match commit_bans(cmd).await {
            Err(e) if e.to_string().contains("No such file or directory") => {
                // Verify the table/set itself still exists before accepting a missing IP.
                // The caller blocks other bans, so omit the elements (-t).
                nft(
                    &["-t"],
                    &format!("list set {TABLE} banned_v4\n"),
                    EDIT_LIMIT,
                )
                .await?;
                Ok(())
            }
            other => other,
        }
    }
    async fn active_ban_count(&self) -> Result<usize> {
        let out = nft(
            &["-j"],
            &format!("list set {TABLE} banned_v4\n"),
            LIST_LIMIT,
        )
        .await?;
        let v: Listing = serde_json::from_slice(&out)?;
        v.nftables
            .into_iter()
            .find_map(|o| o.set)
            .map(|set| set.elem)
            .context("missing ban set")
    }
    async fn cleanup(&self) -> Result<()> {
        self.allow.lock().take();
        run(&format!("add table {TABLE}\ndelete table {TABLE}\n")).await?;
        Ok(())
    }
}

async fn install(entries: &[(Ipv4Addr, Duration)]) -> Result<()> {
    ensure!(!entries.is_empty() && entries.len() <= crate::bans::BATCH);
    let mut s = String::new();
    for &(ip, ttl) in entries {
        ensure!((1..=31536000).contains(&ttl.as_secs()));
        remove(&mut s, ip)?;
        writeln!(
            s,
            "add element {TABLE} banned_v4 {{ {ip} timeout {}s }}",
            ttl.as_secs()
        )?;
    }
    commit_bans(s)
        .await
        .map_err(|e| if at_capacity(&e) { Full.into() } else { e })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn a_batch_fills_every_free_slot_in_few_transactions() -> Result<()> {
        for total in 1..=crate::bans::BATCH {
            for free in 0..=total + 1 {
                let (mut used, mut calls) = (0, 0);
                let done = install_prefix(total, |r| {
                    assert_eq!(r.start, used);
                    calls += 1;
                    let fits = r.end <= free;
                    if fits {
                        used = r.end
                    }
                    async move {
                        if fits {
                            Ok(())
                        } else {
                            Err(Full.into())
                        }
                    }
                })
                .await?;
                assert_eq!((done.len(), used), (total.min(free), total.min(free)));
                assert!(calls <= 9, "{calls} calls for {total} entries, {free} free");
            }
        }
        Ok(())
    }
    #[tokio::test]
    async fn other_errors_keep_the_committed_prefix() -> Result<()> {
        let fail = |at: usize| {
            move |r: Range<usize>| async move {
                ensure!(r.start != at, "broken");
                if r.len() > 2 {
                    return Err(Full.into());
                }
                Ok(())
            }
        };
        assert!(install_prefix(4, fail(0)).await.is_err());
        assert_eq!(install_prefix(4, fail(2)).await?.len(), 2);
        Ok(())
    }
    #[tokio::test(start_paused = true)]
    async fn each_entry_has_the_start_of_its_own_transaction() -> Result<()> {
        let start = Instant::now();
        let slow = |r: Range<usize>| async move {
            tokio::time::sleep(Duration::from_secs(4)).await;
            if r.len() > 2 {
                return Err(Full.into());
            }
            Ok(())
        };
        let begun = install_prefix(4, slow).await?;
        let begun: Vec<_> = begun.iter().map(|t| (*t - start).as_secs()).collect();
        // All four do not fit. Two do, and then one.
        assert_eq!(begun, [4, 4, 8]);
        Ok(())
    }
}
