//! What the admin commands print with `--human`, in place of the JSON that programs read.
//! Everything here runs in the process of the command, never in the proxy.
use crate::{
    admin::{client, Request, Server},
    tracker::{clean, span, Ban, Event, Kind, Player, PAGE},
    tui::zone::Zone,
    wireguard::Tunnel,
};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::Value;
use std::path::Path;

#[derive(Deserialize)]
struct Status {
    active_bans: usize,
    active_signaling: usize,
    active_tcp: usize,
    active_udp: usize,
    dry_run: bool,
    external_ranges: usize,
}
#[derive(Deserialize)]
struct Stats {
    run: u32,
    uptime_secs: u64,
    bans: usize,
    java: usize,
    bedrock: usize,
    dry_run: bool,
    wireguard: Option<Tunnel>,
}
#[derive(Deserialize)]
struct Bans {
    total: usize,
    bans: Vec<Ban>,
}
#[derive(Deserialize)]
struct Players {
    run: u32,
    total: usize,
    players: Vec<Player>,
}
#[derive(Deserialize)]
struct Events {
    run: u32,
    events: Vec<Event>,
}
#[derive(Deserialize)]
struct Servers {
    total: usize,
    tcp: usize,
    servers: Vec<Server>,
}

/// Sends a command and returns what to print, without the last line break.
pub async fn run(path: &Path, cmd: Request, zone: Option<&str>) -> Result<String> {
    let data = ask(path, cmd.clone()).await?;
    let (zone, unknown) = match cmd {
        Request::Events { .. } => Zone::load(zone),
        _ => Default::default(),
    };
    if let Some(unknown) = unknown {
        eprintln!("{unknown}");
    }
    let mut text = show(&cmd, data, &zone)?;
    if matches!(cmd, Request::Ban { .. } | Request::BanPlayer { .. }) {
        // The ban is done, so a failure to ask must not look like one of the ban.
        let stats = ask(path, Request::Stats).await;
        if stats.is_ok_and(|stats| stats["dry_run"] == true) {
            text += "\nDry run is on, so the ban is only recorded and nobody is blocked.";
        }
    }
    Ok(text)
}
async fn ask(path: &Path, cmd: Request) -> Result<Value> {
    let mut reply = client(path, cmd).await?;
    if reply["ok"] == true {
        return Ok(reply["data"].take());
    }
    let error = reply["error"].as_str().unwrap_or("the command failed");
    Err(anyhow!("{}", clean(error, 200)))
}
fn show(cmd: &Request, data: Value, zone: &Zone) -> Result<String> {
    Ok(match cmd {
        Request::Status => status(&serde_json::from_value(data)?),
        Request::Stats => stats(&serde_json::from_value(data)?),
        Request::Reload => "Config reloaded.".into(),
        Request::Ban {
            ip,
            ttl_secs,
            reason,
            force,
        } => {
            let text = banned(&ip.to_string(), *ttl_secs, reason);
            match force {
                // Whether it is on the allowlist, only the proxy knows.
                true => {
                    text + "\nIf the address is on the allowlist, its traffic still gets through."
                }
                false => text,
            }
        }
        Request::BanPlayer {
            run,
            id,
            ttl_secs,
            reason,
        } => banned(&format!("player (run {run}, ID {id})"), *ttl_secs, reason),
        Request::Unban { ip } => format!("Unbanned {ip}."),
        Request::Kick { run, id } => format!("Kicked player (run {run}, ID {id})."),
        Request::Bans { offset } => bans(&serde_json::from_value(data)?, *offset),
        Request::Players { .. } => players(&serde_json::from_value(data)?),
        Request::Events { .. } => events(&serde_json::from_value(data)?, zone),
        Request::Servers { offset } => servers(&serde_json::from_value(data)?, *offset),
    })
}
fn mode(dry_run: bool) -> &'static str {
    if dry_run {
        "dry run (nobody is banned)"
    } else {
        "enforcing"
    }
}
fn banned(who: &str, secs: u64, reason: &str) -> String {
    let reason = clean(reason, 64);
    format!("Banned {who} for {} (reason: {reason}).", span(secs))
}
fn status(s: &Status) -> String {
    format!(
        "Mode: {}\nActive connections: {} TCP, {} UDP, {} signaling\nActive bans: {}\nBlocklist ranges: {}",
        mode(s.dry_run),
        s.active_tcp,
        s.active_udp,
        s.active_signaling,
        s.active_bans,
        s.external_ranges
    )
}
fn stats(s: &Stats) -> String {
    let wireguard = match s.wireguard {
        None => String::new(),
        Some(Tunnel::Down) => "\nWireGuard: down".into(),
        Some(Tunnel::Unknown) => "\nWireGuard: unknown".into(),
        Some(Tunnel::Peers {
            connected,
            configured,
        }) => format!("\nWireGuard: {connected}/{configured} peers connected"),
    };
    format!(
        "Mode: {}, up {}, run {}\nPlayers: {} Java, {} Bedrock\nBans: {}{wireguard}",
        mode(s.dry_run),
        span(s.uptime_secs),
        s.run,
        s.java,
        s.bedrock,
        s.bans
    )
}
/// Indented lines with aligned columns.
fn table<const N: usize>(rows: &[[String; N]]) -> String {
    let mut widths = [0; N];
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = cell.len().max(*width);
        }
    }
    let line = |row: &[String; N]| {
        let cells = row.iter().zip(widths);
        let cells = cells.map(|(cell, width)| format!("  {cell:<width$}"));
        format!("\n{}", cells.collect::<String>().trim_end())
    };
    rows.iter().map(line).collect()
}
/// A line that tells how to see the next page, if there is one.
fn more(what: &str, list: &str, next: usize, total: usize) -> String {
    if next >= total {
        return String::new();
    }
    format!("\nMore {what}: run 'mc-proxy {list} {next}'.")
}
fn bans(list: &Bans, offset: usize) -> String {
    let total = list.total;
    if list.bans.is_empty() {
        // Those that somebody has added with nft are only in the count of `status`.
        return match total {
            0 => "No bans by this proxy.".into(),
            _ => format!("No more bans ({total} total)."),
        };
    }
    let rows = list.bans.iter().map(|ban| {
        let left = format!("{} left", span(ban.remaining_secs));
        [ban.ip.to_string(), left, clean(&ban.reason, 64)]
    });
    let rows = rows.collect::<Vec<_>>();
    let last = offset.saturating_add(rows.len());
    let first = offset.saturating_add(1);
    let more = more("bans", "bans", last, total);
    format!(
        "Bans ({total} total, showing {first}-{last}):{}{more}",
        table(&rows)
    )
}
fn players(list: &Players) -> String {
    let (run, total) = (list.run, list.total);
    let Some(last) = list.players.last().map(|p| p.id) else {
        return match total {
            0 => format!("No players connected (run {run})."),
            _ => format!("No more players ({total} total, run {run})."),
        };
    };
    let rows = list.players.iter().map(|p| {
        let doubt = if p.kind.proven() { "" } else { "?" };
        let name = p.name.as_deref().map_or("-".into(), |name| clean(name, 16));
        [
            format!("ID {}", p.id),
            name,
            p.kind.name().into(),
            format!("{}:{}{doubt}", p.ip, p.port),
            clean(&p.route, 64),
            span(p.secs),
        ]
    });
    let rows = rows.collect::<Vec<_>>();
    let mut text = format!("Players ({total} total, run {run}):{}", table(&rows));
    if list.players.iter().any(|p| !p.kind.proven()) {
        text += "\n? This address can be forged, so it may be somebody else's.";
    }
    text += &format!("\nKick: mc-proxy kick {run} ID");
    if list.players.iter().any(|p| p.kind == Kind::Java) {
        text += &format!("\nBan a Java player's IP: mc-proxy ban-player {run} ID SECONDS");
    }
    if rows.len() >= PAGE && total > rows.len() {
        text += &format!("\nMore players: run 'mc-proxy players {last}'.");
    }
    text
}
fn events(list: &Events, zone: &Zone) -> String {
    let run = list.run;
    let Some(last) = list.events.last().map(|e| e.seq) else {
        return format!("No new events (run {run}).");
    };
    let rows = list.events.iter().map(|e| {
        [
            format!("#{}", e.seq),
            zone.clock(e.time),
            clean(&e.kind, 8),
            e.ip.map_or("-".into(), |ip| ip.to_string()),
            clean(&e.text, 120),
        ]
    });
    let rows = rows.collect::<Vec<_>>();
    let which = if rows.len() >= PAGE { "More" } else { "Later" };
    format!(
        "Events (run {run}, times in {}):{}\n{which} events: run 'mc-proxy events {last}'.",
        zone.name,
        table(&rows)
    )
}
fn servers(list: &Servers, offset: usize) -> String {
    let (total, tcp) = (list.total, list.tcp);
    if list.servers.is_empty() {
        return match total {
            0 => "No servers configured.".into(),
            _ => format!("No more servers ({total} total)."),
        };
    }
    let rows = list.servers.iter().map(|s| {
        let mut names = clean(&s.names.join(", "), 320);
        if s.more > 0 {
            names += &format!(" (+{} more)", s.more);
        }
        names += match s.own {
            Some(false) => "",
            Some(true) => "  [warning: points back to this proxy]",
            None => "  [could not tell whether this is the proxy itself]",
        };
        let protocol = if s.udp { "UDP" } else { "TCP" };
        [s.target.to_string(), protocol.into(), names]
    });
    let rows = rows.collect::<Vec<_>>();
    let more = more(
        "servers",
        "servers",
        offset.saturating_add(rows.len()),
        total,
    );
    let udp = total.saturating_sub(tcp);
    let text = table(&rows);
    format!("Servers ({total} total: {tcp} TCP, {udp} UDP):{text}{more}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::net::Ipv4Addr;

    fn shown(cmd: &Request, data: Value) -> Result<String> {
        show(cmd, data, &Zone::default())
    }
    const PLAYERS: Request = Request::Players { after: 0 };
    const EVENTS: Request = Request::Events { after: 0 };

    #[test]
    fn counters() -> Result<()> {
        let mut data = json!({
            "active_bans": 2, "active_signaling": 0, "active_tcp": 3, "active_udp": 1,
            "dry_run": false, "external_ranges": 14200
        });
        let text = "Mode: enforcing\nActive connections: 3 TCP, 1 UDP, 0 signaling\nActive bans: 2\nBlocklist ranges: 14200";
        assert_eq!(shown(&Request::Status, data.clone())?, text);
        data["dry_run"] = true.into();
        let text = shown(&Request::Status, data)?;
        assert!(text.starts_with("Mode: dry run (nobody is banned)\n"));
        for (wireguard, line) in [
            (json!(null), ""),
            (json!("down"), "\nWireGuard: down"),
            (json!("unknown"), "\nWireGuard: unknown"),
            (
                json!({ "peers": { "connected": 1, "configured": 2 } }),
                "\nWireGuard: 1/2 peers connected",
            ),
        ] {
            let data = json!({
                "run": 4, "uptime_secs": 3725, "bans": 2, "java": 2, "bedrock": 1,
                "dry_run": false, "wireguard": wireguard
            });
            let text = "Mode: enforcing, up 1h 2m, run 4\nPlayers: 2 Java, 1 Bedrock\nBans: 2";
            assert_eq!(shown(&Request::Stats, data)?, format!("{text}{line}"));
        }
        Ok(())
    }
    #[test]
    fn what_was_done() -> Result<()> {
        let ip = Ipv4Addr::new(198, 51, 100, 7);
        let (run, id, reason) = (4, 12, String::from("rude\x1b[2J"));
        let ban = Request::Ban {
            ip,
            ttl_secs: 3600,
            reason: "manual".into(),
            force: false,
        };
        let forced = Request::Ban {
            ip,
            ttl_secs: 60,
            reason: "x".into(),
            force: true,
        };
        let player = Request::BanPlayer {
            run,
            id,
            ttl_secs: 600,
            reason,
        };
        for (cmd, text) in [
            (Request::Reload, "Config reloaded."),
            (ban, "Banned 198.51.100.7 for 1h (reason: manual)."),
            (
                player,
                "Banned player (run 4, ID 12) for 10m (reason: rude?[2J).",
            ),
            (
                forced,
                "Banned 198.51.100.7 for 1m (reason: x).\nIf the address is on the allowlist, its traffic still gets through.",
            ),
            (Request::Unban { ip }, "Unbanned 198.51.100.7."),
            (Request::Kick { run, id }, "Kicked player (run 4, ID 12)."),
        ] {
            assert_eq!(shown(&cmd, json!({}))?, text);
        }
        Ok(())
    }
    #[test]
    fn lists_of_bans() -> Result<()> {
        let bans = |offset, total: usize, data: Value| {
            let data = json!({ "total": total, "bans": data });
            shown(&Request::Bans { offset }, data)
        };
        assert_eq!(bans(0, 0, json!([]))?, "No bans by this proxy.");
        assert_eq!(bans(200, 2, json!([]))?, "No more bans (2 total).");
        let two = json!([
            { "ip": "198.51.100.7", "remaining_secs": 3552, "reason": "manual" },
            { "ip": "203.0.113.4", "remaining_secs": 243, "reason": "" }
        ]);
        let lines = "  198.51.100.7  59m 12s left  manual\n  203.0.113.4   4m 3s left";
        let text = format!("Bans (2 total, showing 1-2):\n{lines}");
        assert_eq!(bans(0, 2, two.clone())?, text);
        let text = format!(
            "Bans (103 total, showing 101-102):\n{lines}\nMore bans: run 'mc-proxy bans 102'."
        );
        assert_eq!(bans(100, 103, two)?, text);
        Ok(())
    }
    fn player(id: u64, kind: &str, name: Option<&str>) -> Value {
        json!({
            "id": id, "ip": "198.51.100.7", "port": 5, "kind": kind, "name": name,
            "route": "x", "secs": 842
        })
    }
    #[test]
    fn lists_of_players() -> Result<()> {
        let players = |total: usize, data: Value| {
            shown(
                &PLAYERS,
                json!({ "run": 4, "total": total, "players": data }),
            )
        };
        assert_eq!(players(0, json!([]))?, "No players connected (run 4).");
        assert_eq!(players(3, json!([]))?, "No more players (3 total, run 4).");
        let both = json!([
            player(9, "java", Some("Steve")),
            player(15, "bedrock", None)
        ]);
        let text = "Players (2 total, run 4):
  ID 9   Steve  java     198.51.100.7:5   x  14m 2s
  ID 15  -      bedrock  198.51.100.7:5?  x  14m 2s
? This address can be forged, so it may be somebody else's.
Kick: mc-proxy kick 4 ID
Ban a Java player's IP: mc-proxy ban-player 4 ID SECONDS";
        assert_eq!(players(2, both)?, text);
        // Nobody here can be banned by ID.
        let text = players(1, json!([player(15, "bedrock", None)]))?;
        assert!(!text.contains("ban-player"));
        let page: Vec<_> = (1..=PAGE as u64)
            .map(|id| player(id, "java", None))
            .collect();
        assert!(!players(PAGE, json!(page))?.contains("More"));
        let text = players(PAGE + 1, json!(page))?;
        assert!(text.ends_with("\nMore players: run 'mc-proxy players 100'."));
        Ok(())
    }
    #[test]
    fn lists_of_events_and_servers() -> Result<()> {
        let none = json!({ "run": 4, "events": [] });
        assert_eq!(shown(&EVENTS, none)?, "No new events (run 4).");
        let two = json!({ "run": 4, "events": [
            { "seq": 9, "time": 43451, "kind": "login", "ip": "198.51.100.7", "text": "Steve" },
            { "seq": 10, "time": 43452, "kind": "reload", "ip": null, "text": "done" }
        ]});
        let text = "Events (run 4, times in UTC):
  #9   12:04:11  login   198.51.100.7  Steve
  #10  12:04:12  reload  -             done
Later events: run 'mc-proxy events 10'.";
        assert_eq!(shown(&EVENTS, two)?, text);
        let cmd = Request::Servers { offset: 0 };
        let none = json!({ "total": 0, "tcp": 0, "servers": [] });
        assert_eq!(shown(&cmd, none)?, "No servers configured.");
        let server = |names: Value, more: usize, udp: bool, own: Option<bool>| json!({ "names": names, "more": more, "target": "10.0.0.2:5", "udp": udp, "own": own });
        let list = json!({ "total": 5, "tcp": 3, "servers": [
            server(json!(["a", "b"]), 1, false, Some(false)),
            server(json!(["c"]), 0, false, Some(true)),
            server(json!(["d"]), 0, false, None),
            server(json!(["v"]), 0, true, Some(false))
        ]});
        let text = "Servers (5 total: 3 TCP, 2 UDP):
  10.0.0.2:5  TCP  a, b (+1 more)
  10.0.0.2:5  TCP  c  [warning: points back to this proxy]
  10.0.0.2:5  TCP  d  [could not tell whether this is the proxy itself]
  10.0.0.2:5  UDP  v
More servers: run 'mc-proxy servers 4'.";
        assert_eq!(shown(&cmd, list)?, text);
        Ok(())
    }
    #[test]
    fn nothing_from_outside_controls_the_terminal() -> Result<()> {
        let evil = "\x1b]0;x\x07\n\u{9b}2J\u{202e}";
        let mut one = player(1, "java", Some(evil));
        one["route"] = evil.into();
        let event = json!({ "seq": 1, "time": 1, "kind": evil, "ip": null, "text": evil });
        let ban = json!({ "ip": "192.0.2.1", "remaining_secs": 1, "reason": evil });
        let server = json!({
            "names": [evil], "more": 0, "target": "192.0.2.1:1", "udp": false, "own": false
        });
        for (cmd, data) in [
            (PLAYERS, json!({ "run": 1, "total": 1, "players": [one] })),
            (EVENTS, json!({ "run": 1, "events": [event] })),
            (
                Request::Bans { offset: 0 },
                json!({ "total": 1, "bans": [ban] }),
            ),
            (
                Request::Servers { offset: 0 },
                json!({ "total": 1, "tcp": 1, "servers": [server] }),
            ),
        ] {
            let text = shown(&cmd, data)?;
            assert!(text.contains("?]0;x??"), "{text:?}");
            assert!(text.bytes().all(|b| matches!(b, b' '..=b'~' | b'\n')));
        }
        Ok(())
    }
}
