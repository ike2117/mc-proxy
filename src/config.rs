use crate::{feeds::Feeds, geoip::Policy, mc_protocol::normalize};
use anyhow::{ensure, Context, Result};
use ipnet::Ipv4Net;
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::SocketAddrV4,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen_addr: SocketAddrV4,
    #[serde(default = "socket")]
    pub admin_socket: PathBuf,
    pub metrics_addr: Option<SocketAddrV4>,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default = "yes")]
    pub strict_hostname: bool,
    #[serde(default = "yes")]
    pub drop_legacy_ping: bool,
    #[serde(default)]
    pub allowlist_cidrs: Vec<Ipv4Net>,
    /// The tunnel whose peers the live screen counts.
    pub wireguard_interface: Option<String>,
    #[serde(default)]
    pub routes: HashMap<String, Backend>,
    pub default_backend: Option<Backend>,
    #[serde(default)]
    pub udp_routes: Vec<Udp>,
    #[serde(default)]
    pub signaling_routes: Vec<Signaling>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub geoip: Policy,
    #[serde(default)]
    pub external_blocklists: Feeds,
}
/// A TOML error without the text that it is about, which may be a URL with credentials.
fn syntax(raw: &str, e: &toml::de::Error) -> anyhow::Error {
    let mut message = e.message().replace('\n', ", ");
    if let (Some(from), Some(to)) = (message.find('"'), message.rfind('"')) {
        if from < to {
            message.replace_range(from + 1..to, "...");
        }
    }
    if message.contains("://") {
        message = "invalid entry".into();
    }
    let before = e.span().and_then(|span| raw.get(..span.start));
    let line = before.unwrap_or_default().matches('\n').count() + 1;
    anyhow::anyhow!("line {line}: {message}")
}
pub fn socket() -> PathBuf {
    "/run/mc-proxy/mc-proxy.sock".into()
}
fn yes() -> bool {
    true
}
/// Whether the kernel refuses to open both. A wildcard covers every address.
fn overlap(a: SocketAddrV4, b: SocketAddrV4) -> bool {
    let wildcard = a.ip().is_unspecified() || b.ip().is_unspecified();
    a.port() == b.port() && (wildcard || a.ip() == b.ip())
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Backend {
    pub target: SocketAddrV4,
    #[serde(default)]
    pub proxy_protocol: bool,
    pub allowed_protocol_range: Option<[i32; 2]>,
}
#[derive(Deserialize, PartialEq, Clone)]
#[serde(deny_unknown_fields)]
pub struct Udp {
    pub name: String,
    pub listen_addr: SocketAddrV4,
    pub target: SocketAddrV4,
    #[serde(default)]
    pub proxy_protocol: bool,
    #[serde(default)]
    pub proxy_protocol_per_packet: bool,
    pub require_active_tcp: bool,
    #[serde(default)]
    pub validate_raknet_magic: bool,
    #[serde(default)]
    pub validate_stun: bool,
    /// Name of the signaling route that must have seen the join behind a new session.
    pub require_signaling: Option<String>,
    /// Its index. Part of the route, so that a reload that gives the name to another listener
    /// changes the route.
    #[serde(skip)]
    pub(crate) signaling: Option<usize>,
}
/// NetherNet HTTP signaling over TCP.
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Signaling {
    pub name: String,
    pub listen_addr: SocketAddrV4,
    pub target: SocketAddrV4,
    #[serde(default)]
    pub proxy_protocol: bool,
}
impl Config {
    pub fn read(path: &Path) -> Result<Self> {
        let parsed = std::fs::read_to_string(path)
            .map_err(anyhow::Error::from)
            .and_then(|raw| Self::parse(&raw));
        parsed.with_context(|| format!("config {}", path.display()))
    }
    fn parse(raw: &str) -> Result<Self> {
        let mut c: Self = toml::from_str(raw).map_err(|e| syntax(raw, &e))?;
        c.limits.validate()?;
        c.geoip.validate()?;
        c.external_blocklists.validate()?;
        ensure!(
            c.listen_addr.port() > 0 && !c.admin_socket.as_os_str().is_empty(),
            "invalid listener"
        );
        // Neither the proxy nor its commands could open it.
        std::os::unix::net::SocketAddr::from_pathname(&c.admin_socket)
            .context("admin_socket must be a path of at most 107 bytes")?;
        ensure!(
            c.metrics_addr
                .is_none_or(|a| a.ip().is_loopback() && a.port() != 0),
            "metrics must be local"
        );
        ensure!(
            c.wireguard_interface
                .as_deref()
                .is_none_or(crate::wireguard::valid_name),
            "wireguard_interface must name one interface"
        );
        ensure!(
            c.allowlist_cidrs.len() <= 65536 && c.udp_routes.len() <= 64,
            "too many entries"
        );
        ensure!(
            !c.routes.is_empty() || (!c.strict_hostname && c.default_backend.is_some()),
            "missing TCP route"
        );
        for (key, b) in std::mem::take(&mut c.routes) {
            let host = normalize(&key);
            ensure!(
                !host.is_empty() && !key.contains('\0') && c.routes.insert(host, b).is_none(),
                "invalid or duplicate host"
            );
        }
        for b in c.routes.values().chain(&c.default_backend) {
            ensure!(
                b.target.port() != 0 && b.allowed_protocol_range.is_none_or(|[lo, hi]| lo <= hi),
                "invalid backend"
            );
        }
        c.validate_tcp()?;
        c.validate_udp()?;
        c.resolve_signaling();
        Ok(c)
    }
    fn resolve_signaling(&mut self) {
        for u in &mut self.udp_routes {
            let named = |r: &Signaling| Some(&r.name) == u.require_signaling.as_ref();
            u.signaling = self.signaling_routes.iter().position(named);
            debug_assert!(u.signaling.is_some() == u.require_signaling.is_some());
        }
    }
    /// Where downloaded blocklists are kept: next to the admin socket, in the one directory
    /// that the proxy can write to.
    pub(crate) fn feed_file(&self) -> PathBuf {
        let mut path = self.admin_socket.clone().into_os_string();
        path.push(".feeds");
        path.into()
    }
    /// Every TCP address that players connect to.
    pub fn tcp_listeners(&self) -> impl Iterator<Item = SocketAddrV4> + '_ {
        std::iter::once(self.listen_addr).chain(self.signaling_routes.iter().map(|r| r.listen_addr))
    }
    fn validate_tcp(&self) -> Result<()> {
        ensure!(self.signaling_routes.len() <= 64, "too many entries");
        for r in &self.signaling_routes {
            ensure!(
                r.target.port() != 0 && r.listen_addr.port() != 0,
                "invalid signaling route"
            );
        }
        let listeners = self.tcp_listeners().chain(self.metrics_addr);
        for (i, addr) in listeners.enumerate() {
            ensure!(
                !self.tcp_listeners().take(i).any(|a| overlap(a, addr)),
                "duplicate TCP bind {addr}"
            );
        }
        Ok(())
    }
    fn validate_udp(&self) -> Result<()> {
        for (i, u) in self.udp_routes.iter().enumerate() {
            ensure!(
                u.target.port() != 0
                    && u.listen_addr.port() != 0
                    && (!u.proxy_protocol_per_packet || u.proxy_protocol)
                    && !(u.validate_raknet_magic && u.validate_stun),
                "invalid UDP route"
            );
            if let Some(name) = &u.require_signaling {
                let matches = self.signaling_routes.iter().filter(|r| r.name == *name);
                ensure!(
                    u.validate_stun && !u.require_active_tcp && matches.count() == 1,
                    "require_signaling needs validate_stun and the name of one signaling route"
                );
            }
            ensure!(
                !self.udp_routes[..i]
                    .iter()
                    .any(|v| overlap(v.listen_addr, u.listen_addr)),
                "duplicate UDP bind {}",
                u.listen_addr
            );
        }
        Ok(())
    }
    pub fn same_listeners(&self, b: &Self) -> bool {
        self.tcp_listeners().eq(b.tcp_listeners())
            && self.admin_socket == b.admin_socket
            && self.metrics_addr == b.metrics_addr
            && self
                .udp_routes
                .iter()
                .map(|u| u.listen_addr)
                .eq(b.udp_routes.iter().map(|u| u.listen_addr))
    }
}
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub syn_per_3s: usize,
    pub syn_burst: usize,
    pub udp_packets_per_sec: usize,
    pub udp_burst: usize,
    pub handshake_timeout_ms: usize,
    pub post_handshake_timeout_ms: usize,
    pub backend_connect_timeout_ms: usize,
    pub max_handshake_bytes: usize,
    pub max_login_start_bytes: usize,
    pub global_conn_per_sec: usize,
    pub max_concurrent_handshakes_per_ip: usize,
    pub max_ratelimit_entries: usize,
    pub max_udp_sessions: usize,
    pub max_udp_sessions_per_ip: usize,
    pub udp_session_timeout_secs: usize,
    pub status_per_10s: usize,
    pub status_burst: usize,
    pub login_per_60s: usize,
    pub login_burst: usize,
    pub username_login_per_60s: usize,
    pub username_login_burst: usize,
    pub signaling_timeout_ms: usize,
    pub signaling_per_10s: usize,
    pub signaling_burst: usize,
    pub max_signaling_connections: usize,
    pub max_signaling_per_ip: usize,
    pub signaling_grant_ttl_secs: usize,
    pub max_signaling_grants: usize,
    pub max_signaling_grants_per_ip: usize,
    pub signaling_resume_secs: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            syn_per_3s: 10,
            syn_burst: 15,
            udp_packets_per_sec: 1000,
            udp_burst: 2000,
            handshake_timeout_ms: 2500,
            post_handshake_timeout_ms: 2000,
            backend_connect_timeout_ms: 2000,
            max_handshake_bytes: 512,
            max_login_start_bytes: 256,
            global_conn_per_sec: 150,
            max_concurrent_handshakes_per_ip: 4,
            max_ratelimit_entries: 65536,
            max_udp_sessions: 4096,
            max_udp_sessions_per_ip: 16,
            udp_session_timeout_secs: 30,
            status_per_10s: 5,
            status_burst: 8,
            login_per_60s: 3,
            login_burst: 5,
            username_login_per_60s: 5,
            username_login_burst: 8,
            signaling_timeout_ms: 3000,
            signaling_per_10s: 20,
            signaling_burst: 30,
            max_signaling_connections: 1024,
            max_signaling_per_ip: 8,
            signaling_grant_ttl_secs: 60,
            max_signaling_grants: 4096,
            max_signaling_grants_per_ip: 16,
            signaling_resume_secs: 30,
        }
    }
}
impl Limits {
    fn validate(&self) -> Result<()> {
        ensure!(
            [
                self.syn_per_3s,
                self.syn_burst,
                self.udp_packets_per_sec,
                self.udp_burst,
                self.handshake_timeout_ms,
                self.post_handshake_timeout_ms,
                self.backend_connect_timeout_ms,
                self.max_handshake_bytes,
                self.max_login_start_bytes,
                self.global_conn_per_sec,
                self.max_concurrent_handshakes_per_ip,
                self.max_ratelimit_entries,
                self.max_udp_sessions,
                self.max_udp_sessions_per_ip,
                self.udp_session_timeout_secs,
                self.status_per_10s,
                self.status_burst,
                self.login_per_60s,
                self.login_burst,
                self.username_login_per_60s,
                self.username_login_burst,
                self.signaling_timeout_ms,
                self.signaling_per_10s,
                self.signaling_burst,
                self.max_signaling_connections,
                self.max_signaling_per_ip,
                self.signaling_grant_ttl_secs,
                self.max_signaling_grants,
                self.max_signaling_grants_per_ip,
            ]
            .into_iter()
            .all(|v| (1..=86400000).contains(&v)),
            "invalid limit"
        );
        ensure!(
            self.max_handshake_bytes <= 512
                && self.max_login_start_bytes <= 256
                && self.max_ratelimit_entries <= 65536
                && self.max_udp_sessions <= 65536
                && self.max_signaling_connections <= 65536
                && self.max_signaling_grants <= 65536
                && self.signaling_resume_secs <= 300,
            "limit exceeds fixed capacity"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BASE: &str = "listen_addr='127.0.0.1:1'\n[routes.test]\ntarget='127.0.0.1:2'\n";

    #[test]
    fn errors_do_not_show_credentials() -> Result<()> {
        let bad = "https://user:hunter2@example.com:99999/list?token=hunter2";
        for (lists, want) in [
            (
                format!("sources=['{bad}']"),
                "blocklist source 1: invalid URL",
            ),
            (format!("sources='{bad}'"), "line 6: invalid type: string"),
            (format!("sources=['{bad}'"), "line "),
            (format!("sources={bad}"), "line 6: "),
            (format!("'{bad}'=true"), "line 6: "),
            ("enabled='hunter2'".into(), "line 6: invalid type: string"),
            ("enable=true".into(), "line 6: unknown field `enable`"),
        ] {
            let raw = format!("{BASE}[external_blocklists]\nrefresh_interval_secs=1\n{lists}");
            let e = Config::parse(&raw).err().context("accepted")?;
            let e = format!("{e:#} {e:?}");
            assert!(!e.contains("hunter2") && !e.contains("user"), "{e}");
            assert!(e.contains(want), "{e:?} lacks {want:?}");
        }
        Ok(())
    }

    #[test]
    fn overlapping_listeners_are_refused() -> Result<()> {
        let java =
            |ip: &str| format!("listen_addr='{ip}:1'\n[routes.test]\ntarget='127.0.0.1:2'\n");
        let route = |kind: &str, addr: &str| {
            let gate = if kind == "udp" {
                "require_active_tcp=true\n"
            } else {
                ""
            };
            format!(
                "[[{kind}_routes]]\nname='a'\nlisten_addr='{addr}'\ntarget='127.0.0.1:2'\n{gate}"
            )
        };
        let metrics = format!("metrics_addr='127.0.0.1:1'\n{}", java("0.0.0.0"));
        for (raw, want) in [
            (metrics, "duplicate TCP bind 127.0.0.1:1"),
            (
                java("0.0.0.0") + &route("signaling", "127.0.0.1:1"),
                "duplicate TCP bind",
            ),
            (
                java("127.0.0.1") + &route("signaling", "0.0.0.0:1"),
                "duplicate TCP bind",
            ),
            (
                java("127.0.0.1") + &route("udp", "0.0.0.0:3") + &route("udp", "127.0.0.1:3"),
                "duplicate UDP bind 127.0.0.1:3",
            ),
        ] {
            let e = Config::parse(&raw).err().context("accepted")?.to_string();
            assert!(e.contains(want), "{e}");
        }
        // Different addresses or protocols can share a port.
        let good = java("127.0.0.1")
            + &route("signaling", "127.0.0.2:1")
            + &route("udp", "0.0.0.0:1")
            + &route("udp", "127.0.0.1:3")
            + &route("udp", "127.0.0.2:3");
        Config::parse(&good)?;
        // The kernel agrees.
        let wildcard = std::net::TcpListener::bind("0.0.0.0:0")?;
        let port = wildcard.local_addr()?.port();
        assert!(std::net::TcpListener::bind(("127.0.0.1", port)).is_err());
        Ok(())
    }

    #[test]
    fn admin_socket_must_fit_a_unix_address() -> Result<()> {
        let parse = |path: &str| Config::parse(&format!("admin_socket=\"{path}\"\n{BASE}"));
        let dir = tempfile::tempdir()?;
        let path = |n: usize| format!("{:x<n$}", format!("{}/", dir.path().display()));
        for bad in [&path(108), "/run/a\\u0000b"] {
            let e = parse(bad).err().context("accepted")?.to_string();
            assert!(e.contains("admin_socket"), "{e}");
        }
        // The kernel agrees about the longest one.
        let longest = parse(&path(107))?.admin_socket;
        assert_eq!(longest.as_os_str().len(), 107);
        std::os::unix::net::UnixListener::bind(&longest)?;
        assert!(std::os::unix::net::UnixListener::bind(path(108)).is_err());
        Ok(())
    }

    #[test]
    fn built_in_defaults() -> Result<()> {
        let raw = "[external_blocklists]\nenabled=true\n[geoip]\ncountry_mode='allowlist'\n";
        let c = Config::parse(&format!("{BASE}{raw}"))?;
        assert!(c.external_blocklists.enabled);
        assert_eq!(
            c.external_blocklists.sources,
            [crate::feeds::DEFAULT_SOURCE]
        );
        // The sample config shows the same paths.
        let sample = Config::read(Path::new("config/config.example.toml"))?;
        assert_eq!(c.geoip.country_db_path, sample.geoip.country_db_path);
        assert_eq!(c.geoip.asn_db_path, sample.geoip.asn_db_path);
        // Countries have no default. It would change who a policy without any lets in.
        assert!(c.geoip.countries.is_empty());
        let none = "[external_blocklists]\nenabled=true\nsources=[]";
        assert!(Config::parse(&format!("{BASE}{none}")).is_err());
        Ok(())
    }

    #[test]
    fn wireguard_interface_is_optional() -> Result<()> {
        assert_eq!(Config::parse(BASE)?.wireguard_interface, None);
        let parse = |name: &str| Config::parse(&format!("wireguard_interface='{name}'\n{BASE}"));
        assert_eq!(parse("wg0")?.wireguard_interface.as_deref(), Some("wg0"));
        assert!(parse("all").is_err() && parse("../wg0").is_err());
        Ok(())
    }
    #[test]
    fn samples_agree() -> Result<()> {
        let doc = std::fs::read_to_string("docs/HANDOFF.md")?;
        let start = doc.find("```toml\nlisten_addr").context("no sample")? + 8;
        let end = start + doc[start..].find("```").context("no end")?;
        let sample = std::fs::read_to_string("config/config.example.toml")?;
        // The same settings, whatever the comments say.
        let table = |raw: &str| toml::from_str::<toml::Table>(raw);
        assert_eq!(table(&doc[start..end])?, table(&sample)?);
        let c = Config::parse(&sample)?;
        assert!(!c.external_blocklists.enabled);
        Ok(())
    }
}
