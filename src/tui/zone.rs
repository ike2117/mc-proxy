//! The timezone that the log shows. The clock of a container does not tell where the user is.
use crate::tracker::clean;
use anyhow::{ensure, Context, Result};
use std::{fs::File, io::Read, path::Path};
use tz::TimeZone;

const DATABASE: &str = "/usr/share/zoneinfo";
/// The largest file has less than 4 KiB.
const MAX_FILE: u64 = 64 * 1024;

pub struct Zone {
    pub name: String,
    /// None for UTC.
    rules: Option<TimeZone>,
}
impl Default for Zone {
    fn default() -> Self {
        let (name, rules) = ("UTC".into(), None);
        Self { name, rules }
    }
}
/// Names like America/Argentina/Ushuaia or Etc/GMT+3, which cannot leave the directory.
fn valid_name(name: &str) -> bool {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"_+-".contains(&b);
    let part = |part: &str| !part.is_empty() && part.bytes().all(plain);
    name.len() <= 64 && name.split('/').all(part)
}
fn read(database: &Path, name: &str) -> Result<TimeZone> {
    ensure!(valid_name(name), "not a name");
    let mut data = Vec::new();
    let file = File::open(database.join(name))?;
    file.take(MAX_FILE).read_to_end(&mut data)?;
    TimeZone::from_tz_data(&data).context("not a timezone")
}
impl Zone {
    /// Loads a zone by its IANA name. Without one that is known, it is UTC, and the second value
    /// says what is wrong.
    pub fn load(name: Option<&str>) -> (Self, Option<String>) {
        Self::find(Path::new(DATABASE), name)
    }
    fn find(database: &Path, name: Option<&str>) -> (Self, Option<String>) {
        // TZ may start with a colon.
        let name = name.map(|name| name.strip_prefix(':').unwrap_or(name));
        let Some(name) = name.filter(|name| !matches!(*name, "" | "UTC")) else {
            return Default::default();
        };
        match read(database, name) {
            Ok(rules) => {
                let (name, rules) = (name.into(), Some(rules));
                (Self { name, rules }, None)
            }
            Err(_) => {
                let name = clean(name, 64);
                let why =
                    format!("unknown timezone {name}, showing UTC. Use one like Europe/Berlin");
                (Self::default(), Some(why))
            }
        }
    }
    /// The time of day, from seconds since 1970.
    pub fn clock(&self, time: u64) -> String {
        let time = i64::try_from(time).unwrap_or(0);
        let local = self.rules.as_ref();
        let local = local.and_then(|rules| rules.find_local_time_type(time).ok());
        let offset = local.map_or(0, |local| i64::from(local.ut_offset()));
        let day = time.saturating_add(offset).rem_euclid(86400);
        let (h, m, s) = (day / 3600, day / 60 % 60, day % 60);
        format!("{h:02}:{m:02}:{s:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A file without past changes, as RFC 9636 lays it out. The rule at its end counts.
    fn file(rule: &str) -> Vec<u8> {
        let mut out = Vec::new();
        for _ in 0..2 {
            out.extend(b"TZif2");
            out.extend([0; 15]);
            // Of six counts, there are one type and four letters for its name.
            for count in [0u32, 0, 0, 0, 1, 4] {
                out.extend(count.to_be_bytes());
            }
            out.extend((-18000i32).to_be_bytes());
            out.extend([0, 0]);
            out.extend(b"EST\0");
        }
        out.extend(format!("\n{rule}\n").bytes());
        out
    }
    #[test]
    fn clocks_follow_daylight_saving() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::create_dir(dir.path().join("Here"))?;
        let path = dir.path().join("Here/There");
        std::fs::write(path, file("EST5EDT,M3.2.0,M11.1.0"))?;
        for name in ["Here/There", ":Here/There"] {
            let (zone, error) = Zone::find(dir.path(), Some(name));
            assert_eq!((zone.name.as_str(), error), ("Here/There", None));
            // The seconds around both changes of 2027, on 14 March and 7 November.
            for (time, expected) in [
                (1805007599, "01:59:59"),
                (1805007600, "03:00:00"),
                (1825567199, "01:59:59"),
                (1825567200, "01:00:00"),
                // The day before in UTC terms.
                (0, "19:00:00"),
            ] {
                assert_eq!(zone.clock(time), expected, "{time}");
            }
        }
        Ok(())
    }
    #[test]
    fn anything_else_is_utc() -> Result<()> {
        let dir = tempfile::tempdir()?;
        std::fs::write(dir.path().join("Broken"), "TZif")?;
        for (name, fine) in [
            (None, true),
            (Some(""), true),
            (Some("UTC"), true),
            (Some("Broken"), false),
            (Some("Mars/Olympus"), false),
            (Some("../../etc/passwd"), false),
            (Some("/etc/localtime"), false),
            (Some("\x1b[2J"), false),
        ] {
            let (zone, error) = Zone::find(dir.path(), name);
            assert_eq!((zone.name.as_str(), error.is_none()), ("UTC", fine));
            assert_eq!(zone.clock(90061), "01:01:01");
            let error = error.unwrap_or_default();
            assert!(error.bytes().all(|b| matches!(b, b' '..=b'~')));
        }
        Ok(())
    }
}
