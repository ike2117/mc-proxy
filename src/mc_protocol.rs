use crate::config::{Backend, Config};
use crate::proxy::Violation;
use tokio::io::{AsyncRead, AsyncReadExt};

pub const BAD: Violation = Violation("malformed", 1800);
const LARGE: Violation = Violation("oversize", 900);
type Parsed<T> = Result<T, Violation>;

pub fn normalize(host: &str) -> String {
    host.split_once('\0')
        .map_or(host, |v| v.0)
        .trim_end_matches('.')
        .to_ascii_lowercase()
}
fn part(b: u8, i: usize) -> Parsed<u32> {
    if i >= 5 || (i == 4 && b > 15) {
        return Err(BAD);
    }
    Ok(u32::from(b & 127) << (7 * i))
}
fn varint(input: &mut &[u8]) -> Parsed<i32> {
    let mut n = 0;
    for i in 0..5 {
        let (b, rest) = input.split_first().ok_or(BAD)?;
        *input = rest;
        n |= part(*b, i)?;
        if b & 128 == 0 {
            return Ok(n as i32);
        }
    }
    Err(BAD)
}
fn string<'a>(input: &mut &'a [u8]) -> Parsed<&'a str> {
    let size = varint(input)? as usize;
    let (s, rest) = input.split_at_checked(size).ok_or(BAD)?;
    *input = rest;
    std::str::from_utf8(s).map_err(|_| BAD)
}
pub struct Frame<const N: usize> {
    bytes: [u8; N],
    start: usize,
    end: usize,
}
impl<const N: usize> Frame<N> {
    pub async fn read(r: &mut (impl AsyncRead + Unpin), max: usize) -> Parsed<Self> {
        let mut bytes = [0; N];
        let mut len = 0;
        for i in 0..5 {
            let b = r.read_u8().await.map_err(|_| BAD)?;
            *bytes.get_mut(i).ok_or(LARGE)? = b;
            len |= part(b, i)? as usize;
            if b < 128 {
                if len == 0 {
                    return Err(BAD);
                }
                if len > max {
                    return Err(LARGE);
                }
                let start = i + 1;
                let end = start + len;
                r.read_exact(bytes.get_mut(start..end).ok_or(LARGE)?)
                    .await
                    .map_err(|_| BAD)?;
                return Ok(Self { bytes, start, end });
            }
        }
        Err(BAD)
    }
    pub fn raw(&self) -> &[u8] {
        debug_assert!(self.start < self.end && self.end <= N);
        &self.bytes[..self.end]
    }
    fn payload(&self) -> Parsed<&[u8]> {
        let mut data = &self.bytes[self.start..self.end];
        if varint(&mut data)? != 0 {
            return Err(BAD);
        }
        Ok(data)
    }
}
impl Frame<517> {
    // Only FE, FE 01 and FE 01 FA indicate legacy pings. Replay other
    // prefixes through the normal frame decoder under the same deadline.
    pub async fn handshake(
        r: &mut (impl AsyncRead + Unpin),
        max: usize,
        ban: bool,
        wait: std::time::Duration,
    ) -> Parsed<Self> {
        let deadline = tokio::time::Instant::now() + wait;
        let stalled = Violation("handshake_timeout", 300);
        let mut prefix = [0; 3];
        prefix[0] = tokio::time::timeout_at(deadline, r.read_u8())
            .await
            .map_err(|_| stalled)?
            .map_err(|_| BAD)?;
        let mut used = 1;
        if prefix[0] == 0xfe {
            let legacy = Violation("legacy", if ban { 1800 } else { 0 });
            for expected in [0x01, 0xfa] {
                let byte = match tokio::time::timeout_at(deadline, r.read_u8()).await {
                    Err(_) => return Err(legacy),
                    Ok(Err(e)) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                        return Err(legacy)
                    }
                    Ok(Err(_)) => return Err(BAD),
                    Ok(Ok(byte)) => byte,
                };
                prefix[used] = byte;
                used += 1;
                if byte != expected {
                    break;
                }
                if used == prefix.len() {
                    return Err(legacy);
                }
            }
        }
        let mut stream = prefix[..used].chain(r);
        tokio::time::timeout_at(deadline, Self::read(&mut stream, max))
            .await
            .map_err(|_| Violation("handshake_timeout", 300))?
    }

    pub fn route<'a>(&self, c: &'a Config) -> Parsed<(&'a Backend, bool)> {
        let mut data = self.payload()?;
        let protocol = varint(&mut data)?;
        let host = normalize(string(&mut data)?);
        data = data.get(2..).ok_or(BAD)?;
        let state = varint(&mut data)?;
        if !data.is_empty() || !(1..=3).contains(&state) {
            return Err(BAD);
        }
        let fallback = if c.strict_hostname {
            None
        } else {
            c.default_backend.as_ref()
        };
        let backend = c
            .routes
            .get(&host)
            .or(fallback)
            .ok_or(Violation("hostname", 1800))?;
        if backend
            .allowed_protocol_range
            .is_some_and(|[min, max]| !(min..=max).contains(&protocol))
        {
            return Err(Violation("version", 1800));
        }
        Ok((backend, state == 1))
    }
}
impl Frame<261> {
    pub fn validate(&self, status: bool) -> Parsed<Option<&str>> {
        let mut data = self.payload()?;
        if status {
            return if data.is_empty() { Ok(None) } else { Err(BAD) };
        }
        let name = string(&mut data)?;
        if !(3..=16).contains(&name.len())
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Err(Violation("username", 1800));
        }
        Ok(Some(name))
    }
}
