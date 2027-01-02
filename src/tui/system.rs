//! The load of the whole host, from /proc. Read by this program, so the proxy does nothing for it.
use nix::sys::statvfs::statvfs;
use std::{
    fs::File,
    io::Read,
    path::Path,
    time::{Duration, Instant},
};

/// More than these files have on any sensible host.
const MAX_FILE: u64 = 1 << 20;
/// A shorter time than this says little about a rate.
const LEAST: Duration = Duration::from_millis(900);
/// How long dropped datagrams stay in sight.
const RECENT: Duration = Duration::from_secs(60);
/// A disk with less than this share free, in percent, is a problem.
const LOW: u64 = 10;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct System {
    pub cpu_percent: Option<u64>,
    /// In use and in total, in bytes.
    pub memory: Option<(u64, u64)>,
    /// Received and sent bits per second.
    pub network: Option<(u64, u64)>,
    /// UDP datagrams that did not fit into a receive buffer, as long as there are any.
    pub dropped: u64,
    /// How full the disk is, in percent, if it is nearly full.
    pub disk_full: Option<u64>,
}
struct Sample {
    at: Instant,
    cpu: Option<(u64, u64)>,
    network: Option<(String, u64, u64)>,
    drops: Option<u64>,
}
#[derive(Default)]
pub struct Sampler {
    last: Option<Sample>,
    now: System,
    dropped_at: Option<Instant>,
}

fn read(path: &str) -> Option<String> {
    let mut text = String::new();
    let file = File::open(path).ok()?;
    file.take(MAX_FILE).read_to_string(&mut text).ok()?;
    Some(text)
}
/// Busy and total time of all processors. What the hypervisor takes away counts as busy.
fn cpu(stat: &str) -> Option<(u64, u64)> {
    let times = stat.lines().next()?.strip_prefix("cpu ")?;
    // Guests, which come last, are part of the first ones.
    let times: Vec<u64> = times
        .split_whitespace()
        .take(8)
        .map_while(|t| t.parse().ok())
        .collect();
    let total = times.iter().sum::<u64>();
    let idle = times.get(3)? + times.get(4)?;
    Some((total - idle, total))
}
fn memory(meminfo: &str) -> Option<(u64, u64)> {
    let field = |name: &str| {
        let value = meminfo.lines().find_map(|line| line.strip_prefix(name))?;
        let kib = value.trim().strip_suffix(" kB")?.parse::<u64>().ok()?;
        kib.checked_mul(1024)
    };
    let total = field("MemTotal:")?;
    Some((total.saturating_sub(field("MemAvailable:")?), total))
}
/// The interface that leads to the Internet. What goes through the tunnel passes it as well, in
/// encrypted form, so the tunnel is not added.
fn public(routes: &str) -> Option<&str> {
    let default = routes.lines().skip(1).filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let up = u16::from_str_radix(fields.get(3)?, 16).ok()? & 1 == 1;
        let any = fields.get(1)? == &"00000000" && fields.get(7)? == &"00000000";
        let metric = fields.get(6)?.parse::<u32>().ok()?;
        (up && any).then_some((metric, fields[0]))
    });
    default
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, name)| name)
}
/// Received and sent bytes of an interface.
fn traffic(dev: &str, name: &str) -> Option<(u64, u64)> {
    let counts = dev.lines().find_map(|line| {
        let (interface, counts) = line.split_once(':')?;
        (interface.trim() == name).then_some(counts)
    })?;
    let mut counts = counts.split_whitespace();
    // Eight counts for each direction, and the bytes come first.
    let received = counts.next()?.parse().ok()?;
    Some((received, counts.nth(7)?.parse().ok()?))
}
fn drops(snmp: &str) -> Option<u64> {
    let mut lines = snmp.lines().filter_map(|line| line.strip_prefix("Udp: "));
    let (names, values) = (lines.next()?, lines.next()?);
    let mut pairs = names.split_whitespace().zip(values.split_whitespace());
    let (_, value) = pairs.find(|(name, _)| *name == "RcvbufErrors")?;
    value.parse().ok()
}
/// How full a file system is for programs without special rights, if it is nearly full.
fn full(blocks: u64, free: u64, available: u64) -> Option<u64> {
    let used = blocks.saturating_sub(free);
    let usable = used + available;
    let percent = (used * 100).div_ceil(usable.max(1));
    (usable > 0 && percent > 100 - LOW).then_some(percent)
}
fn disk(path: &Path) -> Option<u64> {
    let s = statvfs(path).ok()?;
    full(s.blocks(), s.blocks_free(), s.blocks_available())
}
impl Sample {
    fn take() -> Self {
        let route = read("/proc/self/net/route");
        let name = route.as_deref().and_then(public);
        let network = name.and_then(|name| {
            let (received, sent) = traffic(&read("/proc/self/net/dev")?, name)?;
            Some((name.to_owned(), received, sent))
        });
        Self {
            at: Instant::now(),
            cpu: read("/proc/stat").as_deref().and_then(cpu),
            network,
            drops: read("/proc/self/net/snmp").as_deref().and_then(drops),
        }
    }
}
impl Sampler {
    /// The current load, with rates since the last call. The disks are those of the given paths.
    pub fn sample(&mut self, disks: &[&Path]) -> System {
        if self.last.as_ref().is_some_and(|l| l.at.elapsed() < LEAST) {
            return self.now.clone();
        }
        self.update(Sample::take());
        self.now.memory = read("/proc/meminfo").as_deref().and_then(memory);
        self.now.disk_full = disks.iter().filter_map(|path| disk(path)).max();
        self.now.clone()
    }
    fn update(&mut self, next: Sample) {
        let Some(last) = self.last.as_ref() else {
            self.last = Some(next);
            return;
        };
        let millis = next.at.duration_since(last.at).as_millis().max(1) as u64;
        self.now.cpu_percent = last.cpu.zip(next.cpu).and_then(|(old, new)| {
            let total = new.1.checked_sub(old.1).filter(|total| *total > 0)?;
            Some((new.0.saturating_sub(old.0) * 100 / total).min(100))
        });
        let rate = |old: u64, new: u64| new.saturating_sub(old).saturating_mul(8000) / millis;
        let networks = last.network.as_ref().zip(next.network.as_ref());
        let same = networks.filter(|(old, new)| old.0 == new.0);
        self.now.network = same.map(|(old, new)| (rate(old.1, new.1), rate(old.2, new.2)));
        let old = self.dropped_at.is_none_or(|at| next.at - at >= RECENT);
        if old {
            self.now.dropped = 0;
        }
        let more = last.drops.zip(next.drops);
        let more = more.map_or(0, |(old, new)| new.saturating_sub(old));
        if more > 0 {
            self.now.dropped += more;
            self.dropped_at = Some(next.at);
        }
        self.last = Some(next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTES: &str = "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT
mc-proxy 00000A0A 00000000 0001 0 0 0 00FFFFFF 0 0 0
eth1 00000000 0100000A 0003 0 0 200 00000000 0 0 0
eth0 00000000 0100000A 0003 0 0 100 00000000 0 0 0
eth2 00000000 0100000A 0002 0 0 1 00000000 0 0 0
";
    const DEV: &str = "Inter-|   Receive        |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs
    lo: 7 1 0 0 0 0 0 0 7 1 0 0 0 0 0 0
  eth0:1000 2 0 0 0 0 0 0 3000 4 0 0 0 0 0 0
";
    #[test]
    fn files_are_understood() {
        assert_eq!(cpu("cpu  10 0 20 60 5 1 2 2 7 7\ncpu0 1"), Some((35, 100)));
        let info = "MemTotal:  1000 kB\nMemFree: 1 kB\nMemAvailable:   400 kB\n";
        assert_eq!(memory(info), Some((600 * 1024, 1000 * 1024)));
        assert_eq!(public(ROUTES), Some("eth0"));
        assert_eq!(traffic(DEV, "eth0"), Some((1000, 3000)));
        let snmp = "Tcp: A\nTcp: 1\nUdp: InDatagrams RcvbufErrors X\nUdp: 5 42 7\nUdpLite: 1\n";
        assert_eq!(drops(snmp), Some(42));
    }
    #[test]
    fn other_contents_are_no_numbers() {
        for text in ["", "x", "cpu ", "cpu a b c d e", "Udp: a", "MemTotal: x kB"] {
            assert_eq!((cpu(text), memory(text), drops(text)), (None, None, None));
            assert_eq!((public(text), traffic(text, "eth0")), (None, None));
        }
    }
    #[test]
    fn only_a_nearly_full_disk_is_told() {
        assert_eq!(full(1000, 500, 450), None);
        assert_eq!(full(1000, 100, 100), None);
        assert_eq!(full(1000, 100, 50), Some(95));
        assert_eq!(full(1000, 0, 0), Some(100));
        assert_eq!(full(0, 0, 0), None);
    }
    #[test]
    fn rates_need_two_samples_of_one_interface() {
        let start = Instant::now();
        let sample = |secs, busy, name: &str, bytes, drops| Sample {
            at: start + Duration::from_secs(secs),
            cpu: Some((busy, secs * 100)),
            network: Some((name.into(), bytes, 2 * bytes)),
            drops: Some(drops),
        };
        let mut s = Sampler::default();
        s.update(sample(0, 0, "eth0", 0, 500));
        assert_eq!(s.now, System::default());
        s.update(sample(2, 50, "eth0", 250_000, 500));
        assert_eq!(s.now.cpu_percent, Some(25));
        assert_eq!(s.now.network, Some((1_000_000, 2_000_000)));
        // What was dropped before is no news.
        assert_eq!(s.now.dropped, 0);
        s.update(sample(3, 50, "eth1", 9, 503));
        assert_eq!((s.now.network, s.now.dropped), (None, 3));
        s.update(sample(62, 50, "eth1", 9, 505));
        assert_eq!(s.now.dropped, 5);
        s.update(sample(122, 50, "eth1", 9, 505));
        assert_eq!(s.now.dropped, 0);
    }
    #[test]
    fn this_host_can_be_read() {
        let mut s = Sampler::default();
        let first = s.sample(&[Path::new("/")]);
        assert!(first.memory.is_some_and(|(used, total)| used <= total));
        assert_eq!(s.sample(&[]), first);
    }
}
