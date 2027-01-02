//! Draws the screen.
use super::{
    faces::Face,
    servers::{millis, summary, Checks, Summary},
    zone::Zone,
    Entry, Screen,
};
use crate::{
    tracker::{span, Kind, Player},
    wireguard::Tunnel,
};
use ratatui::{
    layout::{Constraint, Layout, Position, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, List, ListItem, ListState, Paragraph},
    Frame,
};

const SIDE: u16 = 34;
/// Time, kind and the spaces after them.
const INDENT: usize = 18;
/// Shades of a face that is nobody's.
const BLANK: [&[u8; 8]; 8] = [
    b"33333333",
    b"33333333",
    b"36666663",
    b"66666666",
    b"69166196",
    b"66655666",
    b"66444466",
    b"66666666",
];

fn color(kind: &str) -> Color {
    match kind {
        "ban" | "error" | "kick" | "DOWN" => Color::Red,
        "denied" => Color::Yellow,
        "login" | "ok" | "unban" => Color::Green,
        "reload" => Color::Cyan,
        _ => Color::DarkGray,
    }
}
/// A part of a status line, and how important it is.
type Part = (u8, Span<'static>);
fn wide(parts: &[Part]) -> usize {
    parts.iter().map(|(_, span)| span.width()).sum()
}
/// Takes out the least important part.
fn drop_least(parts: &mut Vec<Part>) {
    let least = parts.iter().enumerate().min_by_key(|(_, (rank, _))| *rank);
    if let Some((index, _)) = least {
        parts.remove(index);
    }
}
/// Connected and configured peers.
fn tunnel(tunnel: Tunnel) -> Span<'static> {
    let (connected, configured) = match tunnel {
        Tunnel::Down => return "  WG down".red(),
        Tunnel::Unknown => return "  WG ?".yellow(),
        Tunnel::Peers {
            connected,
            configured,
        } => (connected, configured),
    };
    let text = format!("  WG {connected}/{configured}");
    let color = match connected {
        0 => Color::Red,
        n if n < configured => Color::Yellow,
        _ => Color::Green,
    };
    Span::styled(text, color)
}
fn header(s: &Screen, width: u16) -> Line<'static> {
    let Some(stats) = s.stats.filter(|_| s.lost.is_none()) else {
        let why = s.lost.as_deref().unwrap_or("connecting");
        return Line::from(format!(" mc-proxy  NOT CONNECTED  {why}"))
            .black()
            .on_red();
    };
    let mode = match (stats.dry_run, width) {
        (true, 80..) => " DRY RUN, nobody is banned ".black().on_yellow(),
        (true, _) => " DRY RUN ".black().on_yellow(),
        (false, _) => " ENFORCING ".black().on_green(),
    };
    let mut parts = vec![
        (2, " mc-proxy ".bold()),
        (9, mode),
        (6, format!("  Java {}", stats.java).into()),
        (5, format!("  Bedrock {}", stats.bedrock).into()),
        (4, format!("  Bans {}", stats.bans).into()),
    ];
    parts.extend(stats.wireguard.map(|t| (7, tunnel(t))));
    let width = usize::from(width);
    while parts.len() > 1 && wide(&parts) > width {
        drop_least(&mut parts);
    }
    // The uptime goes to the right edge, if there is room.
    let up = format!("up {}", span(stats.uptime_secs));
    let gap = width.saturating_sub(wide(&parts) + up.len());
    let mut spans: Vec<_> = parts.into_iter().map(|(_, span)| span).collect();
    if gap >= 2 {
        spans.push(" ".repeat(gap).into());
        spans.push(up.dark_gray());
    }
    Line::from(spans)
}
fn bits(rate: u64) -> String {
    let (unit, name) = match rate {
        0..1_000_000 => return format!("{} kb/s", rate / 1000),
        1_000_000..1_000_000_000 => (1_000_000, "Mb/s"),
        _ => (1_000_000_000, "Gb/s"),
    };
    format!("{}.{} {name}", rate / unit, rate % unit * 10 / unit)
}
fn memory((used, total): (u64, u64)) -> String {
    const MIB: u64 = 1 << 20;
    if total < 10_000 * MIB {
        return format!("  RAM {}/{} MB", used / MIB, total / MIB);
    }
    let tenths = |bytes: u64| (bytes / MIB * 10 + 512) / 1024;
    let (used, total) = (tenths(used), tenths(total));
    let (a, b, c, d) = (used / 10, used % 10, total / 10, total % 10);
    format!("  RAM {a}.{b}/{c}.{d} GB")
}
/// Whether the servers can be reached, in at most that many columns if it is a problem.
fn reachable(checks: &Checks, width: usize) -> Option<Span<'static>> {
    let Summary {
        up,
        all,
        skipped,
        slowest,
        down,
    } = summary(checks);
    let more = match (all, skipped) {
        (0, 0) => return None,
        (0, n) => return Some(format!("servers {n} skipped").yellow()),
        (_, 0) => String::new(),
        (_, n) => format!(", {n} skipped"),
    };
    let Some(name) = down else {
        let time = millis(slowest);
        return Some(format!("servers {up}/{all} ok {time}{more}").green());
    };
    // A second one that is down is in the count, and in the list that the command shows.
    let before = format!("servers {up}/{all} DOWN ");
    let room = width.saturating_sub(before.len() + more.len());
    let name = if name.len() > room {
        format!("{name:.*}..", room.saturating_sub(2))
    } else {
        name
    };
    Some(format!("{before}{name}{more}").red())
}
/// What there is to say about the host.
fn host(s: &Screen) -> Vec<Part> {
    let load = &s.system;
    let mut parts: Vec<Part> = Vec::new();
    let cpu = load.cpu_percent.map(|n| format!("  CPU {n}%"));
    parts.extend(cpu.map(|text| (4, text.into())));
    parts.extend(load.memory.map(|m| (3, memory(m).into())));
    let network = load.network;
    let network = network.map(|(down, up)| format!("  in {}  out {}", bits(down), bits(up)));
    parts.extend(network.map(|text| (2, text.into())));
    if load.dropped > 0 {
        parts.push((7, format!("  UDP drops {}", load.dropped).red()));
    }
    let disk = load.disk_full.map(|n| format!("  disk {n}% full"));
    parts.extend(disk.map(|text| (6, text.red())));
    parts
}
/// The load of the host, and whether its servers can be reached, which matters most.
fn status(s: &Screen, width: u16) -> Line<'static> {
    const LABEL: &str = " host:";
    const BETWEEN: &str = " │ ";
    let width = usize::from(width);
    let servers = s.servers.as_ref();
    let servers = servers.and_then(|checks| reachable(checks, width.saturating_sub(1)));
    let taken = servers.as_ref().map_or(0, |s| s.width() + 3);
    let mut parts = host(s);
    // Each part starts with two spaces, and one of the first is not shown.
    while !parts.is_empty() && LABEL.len() + wide(&parts) - 1 + taken > width {
        drop_least(&mut parts);
    }
    let mut spans = Vec::new();
    if let Some((_, first)) = parts.first_mut() {
        first.content = first.content[1..].to_owned().into();
        spans.push(LABEL.dark_gray());
    }
    spans.extend(parts.into_iter().map(|(_, span)| span));
    if let Some(servers) = servers {
        let before = if spans.is_empty() { " " } else { BETWEEN };
        spans.push(before.dark_gray());
        spans.push(servers);
    }
    Line::from(spans)
}
/// The lines that an entry takes at this width.
fn lines(entry: &Entry, zone: &Zone, width: usize) -> Vec<Line<'static>> {
    let time = entry.time.map(|time| zone.clock(time)).unwrap_or_default();
    let indent = if entry.kind.is_empty() && entry.time.is_none() {
        2
    } else {
        INDENT
    };
    let room = width.saturating_sub(indent).max(1);
    // Printable ASCII, so bytes are columns.
    let mut parts = entry.text.as_bytes().chunks(room);
    let text = |part: Option<&[u8]>| String::from_utf8_lossy(part.unwrap_or_default()).into_owned();
    let first = if indent == 2 {
        vec![Span::raw("  "), text(parts.next()).into()]
    } else {
        vec![
            format!("{time:<8} ").dark_gray(),
            Span::styled(format!("{:<8} ", entry.kind), color(&entry.kind)),
            text(parts.next()).into(),
        ]
    };
    let mut lines = vec![Line::from(first)];
    let rest = parts.map(|part| Line::from(format!("{:indent$}{}", "", text(Some(part)))));
    lines.extend(rest);
    lines
}
fn log(f: &mut Frame, area: Rect, s: &mut Screen) {
    let scrolled = if s.scroll > 0 { ", scrolled up" } else { "" };
    let title = format!(" Events ({}){scrolled} ", s.zone.name);
    let block = Block::bordered().title(title);
    let inner = block.inner(area);
    f.render_widget(block, area);
    let (width, height) = (inner.width.into(), usize::from(inner.height));
    // From the newest up, until enough are there.
    let mut shown: Vec<Line> = Vec::new();
    for entry in s.log.iter().rev() {
        if shown.len() >= height + s.scroll {
            break;
        }
        shown.extend(lines(entry, &s.zone, width).into_iter().rev());
    }
    s.scroll = s.scroll.min(shown.len().saturating_sub(height));
    let mut shown: Vec<_> = shown.into_iter().skip(s.scroll).take(height).collect();
    shown.reverse();
    f.render_widget(Paragraph::new(shown), inner);
}
/// The name or the address, with a question mark if that may be forged.
fn title(p: &Player) -> String {
    let doubt = if p.kind.proven() { "" } else { "?" };
    let ip = || format!("{}{doubt}", p.ip);
    p.name.clone().unwrap_or_else(ip)
}
fn players(f: &mut Frame, area: Rect, s: &Screen) {
    let row = |p: &Player| {
        let (sign, color) = match p.kind {
            Kind::Java => ("J", Color::Green),
            Kind::Bedrock => ("B", Color::Blue),
            Kind::Voice | Kind::Udp => ("U", Color::DarkGray),
        };
        ListItem::new(Line::from(vec![
            Span::styled(format!("{sign} "), color),
            format!("{:<18}", title(p)).into(),
            format!("{:>10}", span(p.secs)).dark_gray(),
        ]))
    };
    // One color for the whole row. Otherwise each part keeps its own, as a darker block.
    let highlight = Style::new().fg(Color::Reset).bg(Color::Reset).reversed();
    let list = List::new(s.players.iter().map(row))
        .block(Block::bordered().title(format!(" Players ({}) ", s.players.len())))
        .highlight_style(highlight);
    let index = (!s.players.is_empty()).then_some(s.selected);
    let mut state = ListState::default().with_selected(index);
    f.render_stateful_widget(list, area, &mut state);
}
/// Two pixels in each character, the upper one in the foreground.
fn picture(face: &Face) -> Vec<Line<'static>> {
    let rgb = |[r, g, b]: [u8; 3]| Color::Rgb(r, g, b);
    let row = |pair: &[[[u8; 3]; 8]]| {
        let cells = pair[0].iter().zip(&pair[1]);
        let cells = cells.map(|(top, bottom)| "▀".fg(rgb(*top)).bg(rgb(*bottom)));
        Line::from(cells.collect::<Vec<_>>())
    };
    face.chunks_exact(2).map(row).collect()
}
fn blank() -> Face {
    BLANK.map(|row| row.map(|shade| [(shade - b'0') * 25; 3]))
}
fn card(f: &mut Frame, area: Rect, s: &Screen) {
    let mut block = Block::bordered();
    if s.selected().is_some_and(|p| !p.kind.proven()) {
        block = block.title(" Address not verified ".yellow());
    }
    let inner = block.inner(area);
    f.render_widget(block, area);
    let Some(player) = s.selected() else {
        f.render_widget(Paragraph::new("Nobody is online".dark_gray()), inner);
        return;
    };
    let [left, right] =
        Layout::horizontal([Constraint::Length(9), Constraint::Min(0)]).areas(inner);
    let name = player.name.as_deref();
    let known = name.zip(s.faces.as_ref()).and_then(|(n, f)| f.known(n));
    let face = known.map_or_else(|| picture(&blank()), picture);
    f.render_widget(Paragraph::new(face), left);
    let name = name.map_or_else(
        || format!("{} #{}", player.kind.name(), player.id),
        Into::into,
    );
    let info = vec![
        Line::from(name).bold(),
        Line::from(format!("online {}", span(player.secs))),
        Line::from(player.ip.to_string()),
        Line::from(player.route.clone()).dark_gray(),
    ];
    f.render_widget(Paragraph::new(info), right);
}
/// The keys, in as many words as fit.
fn hint(busy: bool, width: u16) -> &'static str {
    const HINTS: [&str; 4] = [
        " Keys: Tab complete, Up/Down player, PgUp/PgDn log. Type help for commands.",
        " Keys: Tab complete, Up/Down, PgUp/PgDn, type help",
        " Keys: Tab, type help",
        " Type help",
    ];
    let hints = if busy { &[" Working..."][..] } else { &HINTS };
    let mut fitting = hints.iter().filter(|h| h.len() <= width.into());
    fitting.next().copied().unwrap_or_default()
}
fn prompt(f: &mut Frame, area: Rect, s: &Screen) {
    let [above, inner] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);
    f.render_widget(Paragraph::new(hint(s.busy, area.width).dark_gray()), above);
    // Keep the cursor in sight.
    let room = usize::from(inner.width.saturating_sub(3));
    let skip = s.cursor.saturating_sub(room);
    let line = Line::from(vec!["> ".bold(), s.input[skip..].to_owned().into()]);
    f.render_widget(Paragraph::new(line), inner);
    let column = (s.cursor - skip) as u16 + 2;
    if inner.height > 0 && column < inner.width {
        f.set_cursor_position(Position::new(inner.x + column, inner.y));
    }
}
pub fn draw(f: &mut Frame, s: &mut Screen) {
    let (width, height) = (f.area().width, f.area().height);
    let rows = [
        Constraint::Length(1),
        Constraint::Length(u16::from(height >= 8)),
        Constraint::Min(0),
        Constraint::Length(2),
    ];
    let [top, second, middle, bottom] = Layout::vertical(rows).areas(f.area());
    f.render_widget(header(s, width), top);
    f.render_widget(status(s, width), second);
    // On a narrow terminal, the log matters more.
    let side = if middle.width >= 2 * SIDE { SIDE } else { 0 };
    let [left, right] =
        Layout::horizontal([Constraint::Min(0), Constraint::Length(side)]).areas(middle);
    log(f, left, s);
    if side > 0 {
        let parts = [Constraint::Min(3), Constraint::Length(6)];
        let [list, below] = Layout::vertical(parts).areas(right);
        players(f, list, s);
        card(f, below, s);
    }
    prompt(f, bottom, s);
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            servers::tests::checked,
            system::System,
            tests::{event, player},
            Report, Stats,
        },
        *,
    };
    use ratatui::{backend::TestBackend, style::Modifier, Terminal};

    fn screen() -> Screen {
        let mut s = Screen::default();
        let stats = Stats {
            bans: 12,
            java: 1,
            bedrock: 1,
            ..Default::default()
        };
        s.reported(Ok(Report {
            stats,
            players: vec![player(1, Some("Steve")), player(2, None)],
            events: vec![event("denied", "hostname"), event("login", "Steve")],
        }));
        s
    }
    fn rows(s: &mut Screen, width: u16, height: u16) -> anyhow::Result<Vec<String>> {
        let mut terminal = Terminal::new(TestBackend::new(width, height))?;
        terminal.draw(|f| draw(f, s))?;
        let cells = terminal.backend().buffer().content();
        let rows = cells.chunks(width.into());
        Ok(rows
            .map(|row| row.iter().map(|c| c.symbol()).collect())
            .collect())
    }
    #[test]
    fn everything_has_its_place() -> anyhow::Result<()> {
        let mut s = screen();
        s.insert("kick");
        let rows = rows(&mut s, 80, 24)?;
        assert!(rows[0].contains("ENFORCING   Java 1  Bedrock 1  Bans 12"));
        let all = rows.join("\n");
        for text in [
            " Events (UTC) ",
            "01:01:01 denied   192.0.2.9 hostname",
            "01:01:01 login    Steve (192.0.2.9)",
            "Players (2)",
            "J Steve ",
            "B 192.0.2.2? ",
            "▀▀▀▀▀▀▀▀ online 1m 30s",
        ] {
            assert!(all.contains(text), "{text}\n{all}");
        }
        assert!(rows[23].starts_with("> kick "));
        Ok(())
    }
    #[test]
    fn the_header_shows_the_tunnel() -> anyhow::Result<()> {
        let peers = |connected, configured| Tunnel::Peers {
            connected,
            configured,
        };
        for (tunnel, text) in [
            (None, "Bans 12   "),
            (Some(peers(1, 1)), "Bans 12  WG 1/1   "),
            (Some(peers(0, 1)), "Bans 12  WG 0/1   "),
            (Some(Tunnel::Down), "Bans 12  WG down   "),
            (Some(Tunnel::Unknown), "Bans 12  WG ?   "),
        ] {
            let mut s = screen();
            s.stats = s.stats.map(|stats| Stats {
                wireguard: tunnel,
                ..stats
            });
            let header = rows(&mut s, 80, 24)?.swap_remove(0);
            assert!(header.contains(text), "{header}");
            assert!(header.ends_with("  up 0s"), "{header}");
        }
        Ok(())
    }
    #[test]
    fn the_tunnel_has_a_color_for_each_state() {
        let peers = |connected, configured| Tunnel::Peers {
            connected,
            configured,
        };
        for (state, color) in [
            (peers(2, 2), Color::Green),
            (peers(1, 2), Color::Yellow),
            (Tunnel::Unknown, Color::Yellow),
            (peers(0, 2), Color::Red),
            (Tunnel::Down, Color::Red),
        ] {
            assert_eq!(tunnel(state).style.fg, Some(color), "{state:?}");
        }
    }
    fn loaded() -> Screen {
        let mut s = screen();
        s.system = System {
            cpu_percent: Some(4),
            memory: Some((212 << 20, 961 << 20)),
            network: Some((1_800_000, 6_400_000)),
            ..Default::default()
        };
        s.servers = Some(checked(Some(3), Some(24)));
        s
    }
    #[test]
    fn the_second_line_shows_the_host_and_its_servers() -> anyhow::Result<()> {
        let mut s = loaded();
        let line = |s: &mut Screen, width| anyhow::Ok(rows(s, width, 24)?.swap_remove(1));
        let text = " host: CPU 4%  RAM 212/961 MB  in 1.8 Mb/s  out 6.4 Mb/s │ servers 2/2 ok 24ms";
        assert_eq!(line(&mut s, 80)?.trim_end(), text);
        // To the last column, and then traffic goes first.
        assert_eq!(line(&mut s, 78)?, text);
        let text = " host: CPU 4%  RAM 212/961 MB │ servers 2/2 ok 24ms";
        assert_eq!(line(&mut s, 77)?.trim_end(), text);
        let shown = s.servers.take();
        let text = " host: CPU 4%  RAM 212/961 MB";
        assert_eq!(line(&mut s, 40)?.trim_end(), text);
        s.servers = shown;
        // A problem stays.
        s.system.dropped = 12;
        s.system.disk_full = Some(95);
        s.servers = Some(checked(Some(3), None));
        for (width, text) in [
            (
                76,
                " host: CPU 4%  UDP drops 12  disk 95% full │ servers 1/2 DOWN c.example.com",
            ),
            (60, " host: UDP drops 12 │ servers 1/2 DOWN c.example.com"),
            (51, " servers 1/2 DOWN c.example.com"),
            (31, " servers 1/2 DOWN c.example.com"),
            (30, " servers 1/2 DOWN c.example..."),
        ] {
            assert_eq!(line(&mut s, width)?.trim_end(), text, "{width}");
        }
        s.system = System::default();
        let text = " servers 1/2 DOWN c.example.com";
        assert_eq!(line(&mut s, 80)?.trim_end(), text);
        Ok(())
    }
    #[test]
    fn what_was_not_checked_is_counted() {
        let skipped = |list, unlisted| {
            let part = reachable(&Checks { list, unlisted }, 80);
            part.map(|span| span.content.into_owned())
        };
        let list = checked(Some(3), Some(24)).list;
        let text = "servers 2/2 ok 24ms, 200 skipped";
        assert_eq!(skipped(list, 200).as_deref(), Some(text));
        assert_eq!(skipped(vec![], 1).as_deref(), Some("servers 1 skipped"));
        assert_eq!(skipped(vec![], 0), None);
    }
    #[test]
    fn the_hint_gets_shorter() -> anyhow::Result<()> {
        let mut s = screen();
        for (width, text) in [
            (
                80,
                " Keys: Tab complete, Up/Down player, PgUp/PgDn log. Type help for commands.",
            ),
            (74, " Keys: Tab complete, Up/Down, PgUp/PgDn, type help"),
            (49, " Keys: Tab, type help"),
            (20, " Type help"),
            (9, ""),
        ] {
            let rows = rows(&mut s, width, 24)?;
            assert_eq!(rows[22].trim_end(), text);
            assert!(rows[23].starts_with("> "));
        }
        s.busy = true;
        assert_eq!(rows(&mut s, 80, 24)?[22].trim_end(), " Working...");
        Ok(())
    }
    #[test]
    fn the_selected_row_has_one_color() -> anyhow::Result<()> {
        let mut s = screen();
        let mut terminal = Terminal::new(TestBackend::new(80, 24))?;
        for (selected, doubtful) in [(0, false), (1, true)] {
            s.selected = selected;
            terminal.draw(|f| draw(f, &mut s))?;
            let buffer = terminal.backend().buffer();
            let row = |y: usize| (47..79).map(move |x| buffer[(x, 3 + y as u16)].style());
            let first = row(selected).next().unwrap_or_default();
            assert!(first.add_modifier.contains(Modifier::REVERSED));
            assert!(row(selected).all(|style| style == first));
            assert!(!row(1 - selected).all(|style| style == first));
            let all: String = buffer.content().iter().map(|c| c.symbol()).collect();
            assert_eq!(all.contains(" Address not verified "), doubtful);
        }
        Ok(())
    }
    #[test]
    fn a_narrow_header_keeps_what_matters() -> anyhow::Result<()> {
        let mut s = screen();
        let wireguard = Some(Tunnel::Down);
        s.stats = s.stats.map(|stats| Stats {
            wireguard,
            dry_run: true,
            ..stats
        });
        assert_eq!(
            rows(&mut s, 30, 24)?[0].trim_end(),
            " DRY RUN   Java 1  WG down"
        );
        Ok(())
    }
    #[test]
    fn numbers_are_short() {
        let rates = [0, 999_999, 1_000_000, 123_456_789, 2_500_000_000].map(bits);
        assert_eq!(
            rates,
            ["0 kb/s", "999 kb/s", "1.0 Mb/s", "123.4 Mb/s", "2.5 Gb/s"]
        );
        assert_eq!(memory((3 << 30, 16 << 30)), "  RAM 3.0/16.0 GB");
    }
    #[test]
    fn servers_are_listed_by_name() -> anyhow::Result<()> {
        let mut s = loaded();
        s.list_servers();
        let all = rows(&mut s, 120, 24)?.join("\n");
        for text in [
            "ok       a.example.com, b.example.com 10.10.0.2:1 3ms",
            "ok       c.example.com 10.10.0.2:2 24ms",
            "-        voice 10.10.0.2:1 UDP, not checked",
        ] {
            assert!(all.contains(text), "{text}\n{all}");
        }
        Ok(())
    }
    #[test]
    fn any_size_can_be_drawn() -> anyhow::Result<()> {
        let mut s = loaded();
        s.insert(&"x".repeat(150));
        for width in [1, 2, 5, 20, 67, 68, 200] {
            for height in [1, 2, 3, 4, 8, 50] {
                s.scroll = 1000;
                rows(&mut s, width, height)?;
            }
        }
        Ok(())
    }
    #[test]
    fn long_lines_wrap_and_the_log_scrolls() -> anyhow::Result<()> {
        let mut s = screen();
        s.note(None, "error", &"abcdefgh".repeat(10));
        let wide = rows(&mut s, 60, 10)?.join("");
        assert_eq!(wide.matches("abcdefgh").count(), 10);
        (0..50).for_each(|i| s.note(None, "", &format!("line {i}.")));
        assert!(rows(&mut s, 60, 10)?.join("").contains("line 49."));
        s.scroll = 1000;
        assert!(rows(&mut s, 60, 10)?.join("").contains("hostname"));
        Ok(())
    }
}
