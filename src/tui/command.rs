//! What can be typed at the prompt, and what Tab offers.
use crate::{
    admin::Request,
    tracker::{span, Player},
};
use std::net::Ipv4Addr;

const COMMANDS: [&str; 9] = [
    "ban", "bans", "clear", "help", "kick", "quit", "reload", "servers", "unban",
];
const DEFAULT_BAN: u64 = 3600;
const MAX_BAN: u64 = 31536000;
pub const HELP: [&str; 11] = [
    "ban PLAYER|IP [TIME] [REASON]  for 30m, 12h or 7d. Default 1h",
    "unban IP",
    "kick PLAYER   disconnect once, they may rejoin",
    "bans [PAGE]   list bans",
    "servers       list the servers behind the proxy",
    "reload        apply changes to config.toml",
    "clear         empty this log",
    "quit          or Ctrl-C. The proxy keeps running",
    "PLAYER is a name or #ID. Tab completes it, the selected player first",
    "Up/Down select a player, PgUp/PgDn scroll this log",
    "Names are what clients claim. The proxy cannot verify them",
];

#[derive(Debug, PartialEq)]
pub enum Command {
    Help,
    Quit,
    Clear,
    Servers,
    /// A page of bans, from 0.
    Bans(usize),
    /// A request and what to show when it is done.
    Send(Request, String),
}

fn seconds(text: &str) -> Option<u64> {
    let digits = text.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit = match &text[digits.len()..] {
        "" | "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return None,
    };
    let secs = digits.parse::<u64>().ok()?.checked_mul(unit)?;
    (1..=MAX_BAN).contains(&secs).then_some(secs)
}
/// The name of a player if nobody else claims it, and the ID otherwise.
fn handle(player: &Player, players: &[Player]) -> String {
    match &player.name {
        Some(name) if named(name, players).count() == 1 => name.clone(),
        _ => format!("#{}", player.id),
    }
}
fn named<'a>(name: &'a str, players: &'a [Player]) -> impl Iterator<Item = &'a Player> {
    let same = move |p: &&Player| {
        let claimed = p.name.as_deref();
        claimed.is_some_and(|n| n.eq_ignore_ascii_case(name))
    };
    players.iter().filter(same)
}
fn find<'a>(word: &str, players: &'a [Player]) -> Result<&'a Player, String> {
    if let Some(id) = word.strip_prefix('#') {
        let player = players.iter().find(|p| id.parse() == Ok(p.id));
        return player.ok_or_else(|| format!("no player {word}"));
    }
    let same: Vec<_> = players
        .iter()
        .filter(|p| named(word, std::slice::from_ref(p)).next().is_some())
        .collect();
    match same[..] {
        [] => Err(format!("no player {word}")),
        [player] => Ok(player),
        _ => {
            let list = same.iter().take(5).map(|p| format!("#{} {}", p.id, p.ip));
            let list = list.collect::<Vec<_>>().join(", ");
            Err(format!("{} players claim that name: {list}", same.len()))
        }
    }
}
fn ban(target: &str, rest: &[&str], players: &[Player]) -> Result<Command, String> {
    let ip = match target.parse::<Ipv4Addr>() {
        Ok(ip) => ip,
        Err(_) => find(target, players)?.ip,
    };
    let timed = rest
        .first()
        .filter(|word| word.starts_with(|c: char| c.is_ascii_digit()));
    let ttl_secs = match timed {
        Some(word) => seconds(word).ok_or("the time must be like 30m, 12h or 7d, up to 365d")?,
        None => DEFAULT_BAN,
    };
    let reason = rest[usize::from(timed.is_some())..].join(" ");
    let request = Request::Ban {
        ip,
        ttl_secs,
        reason: if reason.is_empty() {
            "manual".into()
        } else {
            reason
        },
        force: false,
    };
    let done = format!("banned {ip} for {}", span(ttl_secs));
    Ok(Command::Send(request, done))
}
/// Reads a line. An error says what is wrong with it.
pub fn parse(line: &str, players: &[Player]) -> Result<Command, String> {
    let words: Vec<_> = line.split_ascii_whitespace().collect();
    Ok(match words[..] {
        ["help"] => Command::Help,
        ["quit" | "exit"] => Command::Quit,
        ["clear"] => Command::Clear,
        ["servers"] => Command::Servers,
        ["bans"] => Command::Bans(0),
        ["bans", page] => match page.parse::<usize>() {
            Ok(page @ 1..=9999) => Command::Bans(page - 1),
            _ => return Err("usage: bans [PAGE]".into()),
        },
        ["reload"] => Command::Send(Request::Reload, "reloaded".into()),
        ["kick", target] => {
            let player = find(target, players)?;
            let done = format!("kicked {}", handle(player, players));
            Command::Send(Request::Kick { id: player.id }, done)
        }
        ["unban", ip] => {
            let ip = ip.parse().map_err(|_| "usage: unban IP")?;
            Command::Send(Request::Unban { ip }, format!("unbanned {ip}"))
        }
        ["ban", target, ref rest @ ..] => return ban(target, rest, players),
        ["ban"] => return Err("usage: ban PLAYER|IP [TIME] [REASON]".into()),
        ["kick", ..] => return Err("usage: kick PLAYER".into()),
        ["unban", ..] => return Err("usage: unban IP".into()),
        _ => return Err("unknown command, try help".into()),
    })
}
/// What the last word of the line may become.
pub fn complete(
    line: &str,
    players: &[Player],
    selected: Option<&Player>,
    banned: &[Ipv4Addr],
) -> Vec<String> {
    let start = line.rfind(' ').map_or(0, |i| i + 1);
    let (before, word) = line.split_at(start);
    let words: Vec<_> = before.split_ascii_whitespace().collect();
    let all: Vec<String> = match words[..] {
        [] => COMMANDS.map(String::from).into(),
        ["kick" | "ban"] => {
            let order = selected.into_iter().chain(players);
            let mut all: Vec<_> = order.map(|p| handle(p, players)).collect();
            if words[0] == "ban" {
                all.extend(players.iter().map(|p| p.ip.to_string()));
            }
            all
        }
        ["unban"] => banned.iter().map(Ipv4Addr::to_string).collect(),
        ["ban", _] => ["10m", "1h", "1d", "7d", "30d"].map(String::from).into(),
        _ => vec![],
    };
    let mut seen = std::collections::HashSet::new();
    all.into_iter()
        .filter(|c| {
            let head = c.get(..word.len());
            head.is_some_and(|head| head.eq_ignore_ascii_case(word)) && seen.insert(c.clone())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{super::tests::player, *};

    fn sent(line: &str, players: &[Player]) -> Result<Request, String> {
        match parse(line, players)? {
            Command::Send(request, _) => Ok(request),
            other => Err(format!("{other:?}")),
        }
    }
    #[test]
    fn bans_take_a_player_or_address_time_and_reason() {
        let players = [player(1, Some("Steve")), player(2, None)];
        let expect = |ip, ttl_secs, reason: &str| {
            let (reason, force) = (reason.into(), false);
            Ok(Request::Ban {
                ip,
                ttl_secs,
                reason,
                force,
            })
        };
        let (one, two) = (players[0].ip, players[1].ip);
        assert_eq!(sent("ban steve", &players), expect(one, 3600, "manual"));
        assert_eq!(sent("ban #2 7d", &players), expect(two, 604800, "manual"));
        let line = format!("ban {two} 90 very  rude");
        assert_eq!(sent(&line, &players), expect(two, 90, "very rude"));
        assert_eq!(sent("ban Steve rude", &players), expect(one, 3600, "rude"));
        for bad in ["ban", "ban Alex", "ban #3", "ban Steve 0", "ban Steve 1y"] {
            assert!(sent(bad, &players).is_err(), "{bad}");
        }
        assert!(sent("ban Steve 366d", &players).is_err());
        assert!(sent("ban Steve 99999999999999999999d", &players).is_err());
    }
    #[test]
    fn a_name_that_two_claim_names_nobody() {
        let players = [player(1, Some("Steve")), player(2, Some("STEVE"))];
        let error = sent("kick Steve", &players).err().unwrap_or_default();
        assert!(error.contains("#1") && error.contains("#2"), "{error}");
        assert!(sent("ban steve", &players).is_err());
        assert_eq!(sent("kick #2", &players), Ok(Request::Kick { id: 2 }));
        let offered = complete("kick ", &players, Some(&players[1]), &[]);
        assert_eq!(offered, ["#2", "#1"]);
    }
    #[test]
    fn other_commands() {
        assert_eq!(parse(" help ", &[]), Ok(Command::Help));
        assert_eq!(parse("bans 2", &[]), Ok(Command::Bans(1)));
        for bad in ["bans 0", "kick", "unban x", "reload now", "stop", ""] {
            assert!(parse(bad, &[]).is_err(), "{bad}");
        }
    }
    #[test]
    fn tab_offers_what_fits() {
        let players = [player(1, Some("Steve")), player(2, Some("Alex"))];
        let offer = |line| complete(line, &players, Some(&players[1]), &[players[0].ip]);
        assert_eq!(offer("b"), ["ban", "bans"]);
        assert_eq!(offer("kick "), ["Alex", "Steve"]);
        assert_eq!(offer("kick st"), ["Steve"]);
        assert_eq!(offer("ban 192"), ["192.0.2.1", "192.0.2.2"]);
        assert_eq!(offer("ban Steve 1"), ["10m", "1h", "1d"]);
        assert_eq!(offer("unban "), ["192.0.2.1"]);
        assert!(offer("reload ").is_empty());
    }
}
