use anyhow::{ensure, Context, Result};
use maxminddb::{geoip2, Reader};
use serde::Deserialize;
use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
};

#[derive(Deserialize, Default, PartialEq, Clone)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Disabled,
    Allowlist,
    Blocklist,
}
#[derive(Deserialize, Clone)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub country_db_path: PathBuf,
    pub asn_db_path: PathBuf,
    pub country_mode: Mode,
    pub asn_mode: Mode,
    pub countries: Vec<String>,
    pub asns: Vec<u32>,
    pub ban_ttl_secs: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            country_db_path: "/etc/mc-proxy/geoip/GeoLite2-Country.mmdb".into(),
            asn_db_path: "/etc/mc-proxy/geoip/GeoLite2-ASN.mmdb".into(),
            country_mode: Mode::Disabled,
            asn_mode: Mode::Disabled,
            // No default: a policy without countries would begin to ban or admit some.
            countries: vec![],
            asns: vec![],
            ban_ttl_secs: 3600,
        }
    }
}
impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=31536000).contains(&self.ban_ttl_secs),
            "invalid geo ttl"
        );
        ensure!(
            self.countries
                .iter()
                .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase())),
            "invalid country"
        );
        Ok(())
    }
    pub fn blocked(&self, ip: Ipv4Addr, db: &dyn Lookup) -> bool {
        if self.country_mode == Mode::Disabled && self.asn_mode == Mode::Disabled {
            return false;
        }
        let (country, asn) = db.lookup(ip);
        self.country_mode
            .denies(country.is_some_and(|s| self.countries.iter().any(|c| c == s)))
            || self
                .asn_mode
                .denies(asn.is_some_and(|a| self.asns.contains(&a)))
    }
}
impl Mode {
    fn denies(&self, found: bool) -> bool {
        match self {
            Self::Disabled => false,
            Self::Allowlist => !found,
            Self::Blocklist => found,
        }
    }
}
pub trait Lookup: Send + Sync {
    fn lookup(&self, ip: Ipv4Addr) -> (Option<&str>, Option<u32>);
}
pub struct Databases {
    country: Option<Reader<Vec<u8>>>,
    asn: Option<Reader<Vec<u8>>>,
}
impl Databases {
    pub fn open(p: &Policy) -> Result<Self> {
        Ok(Self {
            country: open(&p.country_mode, &p.country_db_path, "Country")?,
            asn: open(&p.asn_mode, &p.asn_db_path, "ASN")?,
        })
    }
}
/// A path may be set ahead of time. Its file is only needed once the filter is on.
fn open(mode: &Mode, path: &Path, kind: &str) -> Result<Option<Reader<Vec<u8>>>> {
    if *mode == Mode::Disabled {
        return Ok(None);
    }
    let named = || format!("{kind} database {}", path.display());
    let db = Reader::open_readfile(path).with_context(named)?;
    let found = &db.metadata.database_type;
    ensure!(
        found.ends_with(&format!("-{kind}")),
        "{}: unexpected type {found}",
        named()
    );
    Ok(Some(db))
}
impl Lookup for Databases {
    fn lookup(&self, ip: Ipv4Addr) -> (Option<&str>, Option<u32>) {
        let country = self.country.as_ref().and_then(|db| {
            db.lookup::<geoip2::Country>(ip.into())
                .ok()?
                .country?
                .iso_code
        });
        let asn = self.asn.as_ref().and_then(|db| {
            db.lookup::<geoip2::Asn>(ip.into())
                .ok()?
                .autonomous_system_number
        });
        (country, asn)
    }
}
