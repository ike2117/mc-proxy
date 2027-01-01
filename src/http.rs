//! HTTP/1.1 message framing for the signaling relay. Refuses everything that two parsers
//! could read differently, so that messages begin and end here where the backend sees them.

/// Geyser caps both the head and the body of a request at this size.
pub(crate) const HEAD: usize = 8192;

/// The peer sent something that the relay does not forward.
#[derive(Debug)]
pub(crate) struct Malformed(pub &'static str);
impl std::fmt::Display for Malformed {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "malformed HTTP {}", self.0)
    }
}
impl std::error::Error for Malformed {}

#[derive(Debug, PartialEq, Clone, Copy)]
pub(crate) enum Body {
    Length(usize),
    Chunked,
    UntilClose,
}
/// Returns the end of the first head. The caller has already searched the bytes before `from`.
pub(crate) fn head_end(data: &[u8], from: usize) -> Option<usize> {
    let at = data
        .get(from..)?
        .windows(4)
        .position(|w| w == b"\r\n\r\n")?;
    Some(from + at + 4)
}
pub(crate) fn request_body(head: &[u8]) -> Result<Body, Malformed> {
    let (line, declared) = parse(head)?;
    let version = request_line(line).ok_or(Malformed("request line"))?;
    match body(version, declared)?.unwrap_or(Body::Length(0)) {
        Body::Length(n) if n > HEAD => Err(Malformed("body size")),
        body => Ok(body),
    }
}
/// Returns the status of a response and how its body ends.
pub(crate) fn response(head: &[u8]) -> Result<(u16, Body), Malformed> {
    let (line, declared) = parse(head)?;
    let (version, rest) = line.split_at_checked(9).ok_or(Malformed("status"))?;
    let version = version.strip_suffix(b" ").and_then(minor);
    let version = version.ok_or(Malformed("status"))?;
    // The reason phrase is optional, and some servers leave out the space before it.
    let status = match rest {
        [a, b, c] | [a, b, c, b' ', ..] => number(&[*a, *b, *c]),
        _ => None,
    };
    let status = status
        .and_then(|n| u16::try_from(n).ok())
        .filter(|n| (100..=599).contains(n))
        .ok_or(Malformed("status"))?;
    let body = body(version, declared)?;
    // These never carry a body, whatever the headers say.
    if matches!(status, 100..=199 | 204 | 304) {
        return Ok((status, Body::Length(0)));
    }
    Ok((status, body.unwrap_or(Body::UntilClose)))
}
/// Returns the minor version of HTTP/1.
fn minor(version: &[u8]) -> Option<u8> {
    match version {
        b"HTTP/1.0" => Some(0),
        b"HTTP/1.1" => Some(1),
        _ => None,
    }
}
/// HTTP/1.0 has no chunks. A backend that ignores the header would end the body elsewhere.
fn body(minor: u8, declared: Option<Body>) -> Result<Option<Body>, Malformed> {
    debug_assert!(minor <= 1);
    if minor == 0 && declared == Some(Body::Chunked) {
        return Err(Malformed("encoding"));
    }
    Ok(declared)
}
/// Accepts the two requests of NetherNet signaling and returns the minor version.
fn request_line(line: &[u8]) -> Option<u8> {
    let mut parts = line.split(|b| *b == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() {
        return None;
    }
    let mut target = target.splitn(2, |b| *b == b'?');
    let (path, query) = (target.next()?, target.next().unwrap_or(&[]));
    let known = match method {
        b"GET" => path == b"/v1/join",
        b"POST" => path.strip_prefix(b"/v1/join/").is_some_and(join_id),
        _ => false,
    };
    // Clients may send other bytes than ASCII in the query. Geyser accepts them.
    let clean = query.iter().all(|b| *b > b' ' && !matches!(b, b'#' | 0x7f));
    (known && clean).then(|| minor(version)).flatten()
}
/// One path segment that means the same before and after decoding. Clients send a number.
fn join_id(id: &[u8]) -> bool {
    !matches!(id, b"" | b"." | b"..")
        && id
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@".contains(b))
}
/// Returns the first line and the body framing from the headers. Lines must end in CRLF.
/// Folded lines, spaces around a name and more than one framing header are errors.
fn parse(head: &[u8]) -> Result<(&[u8], Option<Body>), Malformed> {
    let lines = head.strip_suffix(b"\r\n\r\n").ok_or(Malformed("head"))?;
    if !strict_lines(lines) {
        return Err(Malformed("line"));
    }
    let mut lines = lines.split(|b| *b == b'\n').map(|l| trim(l, b"\r"));
    let first = lines.next().ok_or(Malformed("head"))?;
    let mut body = None;
    for line in lines {
        let at = line.iter().position(|b| *b == b':');
        let (name, value) = line.split_at(at.ok_or(Malformed("header"))?);
        if name.is_empty() || !name.iter().all(token) {
            return Err(Malformed("header"));
        }
        let value = trim(&value[1..], b" \t");
        let next = if name.eq_ignore_ascii_case(b"content-length") {
            Body::Length(number(value).ok_or(Malformed("length"))?)
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            if !value.eq_ignore_ascii_case(b"chunked") {
                return Err(Malformed("encoding"));
            }
            Body::Chunked
        } else {
            // Netty refuses any other expectation and then reads the body as a new request.
            if name.eq_ignore_ascii_case(b"expect") && !value.eq_ignore_ascii_case(b"100-continue")
            {
                return Err(Malformed("expectation"));
            }
            continue;
        };
        if body.replace(next).is_some() {
            return Err(Malformed("length"));
        }
    }
    Ok((first, body))
}
/// RFC 9110 `tchar`.
fn token(b: &u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(b)
}
/// Removes only the given bytes from both ends. `trim_ascii` would also remove form feeds.
fn trim<'a>(data: &'a [u8], unwanted: &[u8]) -> &'a [u8] {
    let keep = |b: &u8| !unwanted.contains(b);
    let start = data.iter().position(keep).unwrap_or(data.len());
    let end = data.iter().rposition(keep).map_or(start, |i| i + 1);
    debug_assert!(start <= end);
    &data[start..end]
}
/// CR and LF appear only as a pair, and tab is the only other control character.
fn strict_lines(data: &[u8]) -> bool {
    let next = data.iter().skip(1).map(Some).chain([None]);
    data.first() != Some(&b'\n')
        && data.iter().zip(next).all(|(b, next)| {
            (!b.is_ascii_control() || matches!(b, b'\t' | b'\r' | b'\n'))
                && (*b == b'\r') == (next == Some(&b'\n'))
        })
}
fn number(digits: &[u8]) -> Option<usize> {
    if digits.is_empty() || digits.len() > 7 {
        return None;
    }
    digits.iter().try_fold(0, |n, b| {
        b.is_ascii_digit().then(|| n * 10 + usize::from(b - b'0'))
    })
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum State {
    Length(usize),
    UntilClose,
    // Hexadecimal digits read and their value.
    Size(usize, usize),
    SizeLf(usize),
    Chunk(usize),
    ChunkCr,
    ChunkLf,
    LastCr,
    LastLf,
    Done,
}
/// Follows a body across reads and collects its content.
pub(crate) struct Decoder {
    state: State,
    limit: usize,
    pub(crate) content: Vec<u8>,
}
impl Decoder {
    pub(crate) fn new(body: Body, limit: usize) -> Self {
        Self {
            state: match body {
                Body::Length(0) => State::Done,
                Body::Length(n) => State::Length(n),
                Body::Chunked => State::Size(0, 0),
                Body::UntilClose => State::UntilClose,
            },
            limit,
            content: Vec::new(),
        }
    }
    pub(crate) fn done(&self) -> bool {
        self.state == State::Done
    }
    pub(crate) fn may_close(&self) -> bool {
        matches!(self.state, State::Done | State::UntilClose)
    }
    /// Takes the bytes that belong to this body and returns how many.
    pub(crate) fn push(&mut self, data: &[u8]) -> Result<usize, Malformed> {
        let mut used = 0;
        // Every round uses at least one byte.
        while let Some((first, rest)) = data[used..].split_first() {
            let available = rest.len() + 1;
            let size = match self.state {
                State::Done => break,
                State::Length(n) | State::Chunk(n) => n.min(available),
                State::UntilClose => available,
                _ => {
                    self.state = control(self.state, *first).ok_or(Malformed("chunk"))?;
                    used += 1;
                    continue;
                }
            };
            debug_assert!(size > 0);
            if self.content.len() + size > self.limit {
                return Err(Malformed("body size"));
            }
            self.content.extend_from_slice(&data[used..used + size]);
            used += size;
            self.state = match self.state {
                State::Length(n) if n == size => State::Done,
                State::Length(n) => State::Length(n - size),
                State::Chunk(n) if n == size => State::ChunkCr,
                State::Chunk(n) => State::Chunk(n - size),
                other => other,
            };
        }
        debug_assert!(used <= data.len());
        Ok(used)
    }
}
/// Advances through chunk sizes and line ends. Refuses chunk extensions and trailers.
fn control(state: State, byte: u8) -> Option<State> {
    Some(match (state, byte) {
        (State::Size(1.., n), b'\r') => State::SizeLf(n),
        (State::Size(digits @ 0..=5, n), _) => {
            let digit = char::from(byte).to_digit(16)?;
            State::Size(digits + 1, n * 16 + usize::try_from(digit).ok()?)
        }
        (State::SizeLf(0), b'\n') => State::LastCr,
        (State::SizeLf(n), b'\n') => State::Chunk(n),
        (State::ChunkCr, b'\r') => State::ChunkLf,
        (State::ChunkLf, b'\n') => State::Size(0, 0),
        (State::LastCr, b'\r') => State::LastLf,
        (State::LastLf, b'\n') => State::Done,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn body(headers: &str) -> Option<Body> {
        request_body(format!("POST /v1/join/1 HTTP/1.1\r\n{headers}\r\n").as_bytes()).ok()
    }
    #[test]
    fn framing_headers() {
        for (headers, expected) in [
            ("", Some(Body::Length(0))),
            ("Host: a\r\n", Some(Body::Length(0))),
            ("content-LENGTH:  8192 \r\n", Some(Body::Length(HEAD))),
            ("Content-Length: 8193\r\n", None),
            ("Transfer-Encoding: Chunked\r\n", Some(Body::Chunked)),
            // Ambiguous framing is how one parser hides a message from another.
            ("Content-Length: 1\r\nContent-Length: 1\r\n", None),
            ("Content-Length: 1\r\nTransfer-Encoding: chunked\r\n", None),
            ("Transfer-Encoding: gzip, chunked\r\n", None),
            ("Content-Length: +1\r\n", None),
            ("Content-Length: 1, 1\r\n", None),
            ("Content-Length: 99999999\r\n", None),
            ("Content-Length:\r\n", None),
            ("Content-Length : 1\r\n", None),
            ("X: a\r\n Content-Length: 1\r\n", None),
            ("X: a\nContent-Length: 1\r\n", None),
            ("X: a\rContent-Length: 1\r\n", None),
            ("X: a\0\r\n", None),
            ("X: a\u{1}b\r\n", None),
            ("X: a\u{7f}\r\n", None),
            ("X: a\tb \u{e9}\r\n", Some(Body::Length(0))),
            // Only spaces and tabs surround a value.
            ("Content-Length:\t1\t \r\n", Some(Body::Length(1))),
            ("Content-Length: \u{c}1\r\n", None),
            ("Content-Length: 1\u{b}\r\n", None),
            ("Transfer-Encoding: chunked\u{c}\r\n", None),
            ("Transfer-Encoding: \u{a0}chunked\r\n", None),
            ("X(Y): a\r\n", None),
            ("X\u{c}: a\r\n", None),
            ("Expect: 100-Continue\r\n", Some(Body::Length(0))),
            ("Expect: other\r\nContent-Length: 1\r\n", None),
            ("X\r\n", None),
            (": a\r\n", None),
        ] {
            assert_eq!(body(headers), expected, "{headers:?}");
        }
        assert!(request_body(b"GET /v1/join HTTP/1.1\nX: a\r\n\r\n").is_err());
        assert!(request_body(b"GET /v1/join HTTP/1.1\r\n").is_err());
    }
    #[test]
    fn request_lines() {
        for good in [
            "GET /v1/join HTTP/1.1",
            "GET /v1/join HTTP/1.0",
            "GET /v1/join? HTTP/1.1",
            "GET /v1/join?name=J\u{f6}rg&v=1.2%20/? HTTP/1.1",
            "POST /v1/join/12345678901234567890 HTTP/1.1",
            "POST /v1/join/0f8fad5b-d9cb-469f-a165-70867728950e?a=b HTTP/1.1",
        ] {
            assert!(request_line(good.as_bytes()).is_some(), "{good}");
        }
        for bad in [
            "",
            "GET /v1/join",
            "GET /v1/join garbage",
            "GET /v1/join HTTP/1.1 x",
            "GET /v1/join HTTP/1.2",
            "GET /v1/join HTTP/2.0",
            "GET /v1/join http/1.1",
            "GET  /v1/join HTTP/1.1",
            "GET /v1/join\tHTTP/1.1",
            "GET /v1/join\u{c}HTTP/1.1",
            "GET /v1/join/1 HTTP/1.1",
            "GET /v1/join#a HTTP/1.1",
            "GET /v1/join?a#b HTTP/1.1",
            "GET /v1/join?a\tb HTTP/1.1",
            "POST /v1/join HTTP/1.1",
            "POST /v1/join/ HTTP/1.1",
            "POST /v1/join/?a HTTP/1.1",
            "POST /v1/join/.. HTTP/1.1",
            "POST /v1/join/../../x HTTP/1.1",
            "POST /v1/join/%2e%2e%2fx HTTP/1.1",
            "PUT /v1/join/1 HTTP/1.1",
        ] {
            assert!(request_line(bad.as_bytes()).is_none(), "{bad}");
        }
        let old = |headers: &str| {
            request_body(format!("POST /v1/join/1 HTTP/1.0\r\n{headers}\r\n\r\n").as_bytes()).ok()
        };
        assert_eq!(old("Content-Length: 1"), Some(Body::Length(1)));
        assert_eq!(old("Transfer-Encoding: chunked"), None);
    }
    #[test]
    fn responses() {
        let parse = |head: &str| response(head.as_bytes()).ok();
        assert_eq!(
            parse("HTTP/1.1 200 OK\r\ncontent-length: 5\r\n\r\n"),
            Some((200, Body::Length(5)))
        );
        assert_eq!(
            parse("HTTP/1.1 100 Continue\r\n\r\n"),
            Some((100, Body::Length(0)))
        );
        assert_eq!(
            parse("HTTP/1.0 200 OK\r\n\r\n"),
            Some((200, Body::UntilClose))
        );
        assert_eq!(parse("HTTP/1.1 200\r\n\r\n"), Some((200, Body::UntilClose)));
        for bad in [
            "HTTP/1.1 2000 OK\r\n\r\n",
            "HTTP/1.1 200OK\r\n\r\n",
            "HTTP/1.1 20 OK\r\n\r\n",
            "HTTP/1.1 099 No\r\n\r\n",
            "HTTP/1.1 600 No\r\n\r\n",
            "HTTP/1.1  200 OK\r\n\r\n",
            "HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/2 200 OK\r\n\r\n",
            "HTTP/1.1 2x0 OK\r\n\r\n",
            "\r\n\r\n",
        ] {
            assert_eq!(parse(bad), None, "{bad:?}");
        }
        assert_eq!(head_end(b"a\r\n\r\nb", 0), Some(5));
        assert_eq!(head_end(b"a\r\n\r\nb", 2), None);
    }
    #[test]
    fn bodies_end_at_the_same_byte_however_they_are_split() {
        for (kind, raw, content) in [
            (Body::Length(3), &b"abcGET"[..], &b"abc"[..]),
            (Body::Chunked, b"2\r\nab\r\n01\r\nc\r\n0\r\n\r\nGET", b"abc"),
        ] {
            for step in 1..=raw.len() {
                let mut d = Decoder::new(kind, 3);
                let mut used = 0;
                for part in raw.chunks(step) {
                    used += d.push(part).unwrap_or(99);
                }
                assert_eq!((used, d.done()), (raw.len() - 3, true));
                assert_eq!(d.content, content);
            }
            let mut small = Decoder::new(kind, 2);
            assert!(small.push(raw).is_err());
        }
        for bad in [
            &b"\r\n"[..],
            b"1;x=y\r\n",
            b"1 \r\n",
            b"-1\r\n",
            b"0000001\r\n",
            b"1\nab",
            b"1\r\nab\r\n",
            b"0\r\nX: a\r\n\r\n",
        ] {
            assert!(Decoder::new(Body::Chunked, 99).push(bad).is_err());
        }
        assert!(Decoder::new(Body::UntilClose, 9).may_close());
        assert!(!Decoder::new(Body::Length(1), 9).may_close());
    }
}
