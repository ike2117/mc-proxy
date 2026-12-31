//! First-packet check for NetherNet media. ICE always opens a path with an authenticated
//! STUN Binding Request (RFC 8489), so nothing else may create a UDP session.

const HEADER: usize = 20;
const BINDING_REQUEST: [u8; 2] = [0, 1];
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
// ICE requests carry about eight attributes.
const MAX_ATTRIBUTES: usize = 32;

/// Checks the form only. The proxy does not hold the ICE password, so a forged
/// request passes here and fails at the backend.
pub fn valid_binding_request(data: &[u8]) -> bool {
    let Some((header, mut rest)) = data.split_at_checked(HEADER) else {
        return false;
    };
    let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[..2] != BINDING_REQUEST || header[4..8] != COOKIE || size != rest.len() {
        return false;
    }
    let (mut username, mut integrity) = (false, false);
    for _ in 0..MAX_ATTRIBUTES {
        if rest.is_empty() {
            return username && integrity;
        }
        let Some((kind, value, next)) = attribute(rest) else {
            return false;
        };
        debug_assert!(next.len() < rest.len());
        match kind {
            // ICE joins the server and client fragments with a colon.
            USERNAME => username = value.contains(&b':'),
            MESSAGE_INTEGRITY => integrity = value.len() == 20,
            _ => {}
        }
        rest = next;
    }
    false
}
/// Splits off one attribute with its padding to a four-byte boundary.
fn attribute(data: &[u8]) -> Option<(u16, &[u8], &[u8])> {
    let (head, body) = data.split_at_checked(4)?;
    let size = usize::from(u16::from_be_bytes([head[2], head[3]]));
    let (padded, next) = body.split_at_checked(size.next_multiple_of(4))?;
    debug_assert!(padded.len() >= size);
    Some((
        u16::from_be_bytes([head[0], head[1]]),
        padded.get(..size)?,
        next,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(attributes: &[(u16, &[u8])]) -> Vec<u8> {
        let mut v = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        v.extend([7; 12]);
        for (kind, value) in attributes {
            v.extend(kind.to_be_bytes());
            v.extend((value.len() as u16).to_be_bytes());
            v.extend(*value);
            v.resize(v.len().next_multiple_of(4), 0);
        }
        let size = (v.len() - HEADER) as u16;
        v[2..4].copy_from_slice(&size.to_be_bytes());
        v
    }
    #[test]
    fn accepts_only_authenticated_binding_requests() {
        let mac = [1; 20];
        // USERNAME, PRIORITY, ICE-CONTROLLING, MESSAGE-INTEGRITY, FINGERPRINT
        let good = request(&[
            (6, b"wxyz1:abcd"),
            (0x24, &[1; 4]),
            (0x802a, &[2; 8]),
            (8, &mac),
            (0x8028, &[3; 4]),
        ]);
        assert!(valid_binding_request(&good));
        for n in 0..good.len() {
            assert!(!valid_binding_request(&good[..n]), "accepted {n} bytes");
        }
        // Success response, wrong cookie, wrong length.
        for (at, value) in [(0, 1), (4, 0x20), (3, 0)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert!(!valid_binding_request(&bad), "accepted byte {at}");
        }
        let user = &b"wxyz:abcd"[..];
        for attributes in [
            vec![],
            vec![(6, user)],
            vec![(8, &mac[..])],
            vec![(6, &user[..4]), (8, &mac)],
            vec![(6, user), (8, &mac[..19])],
        ] {
            assert!(!valid_binding_request(&request(&attributes)));
        }
        let mut overrun = good.clone();
        overrun[22..24].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!valid_binding_request(&overrun));
        // RakNet and DTLS never open a session.
        assert!(!valid_binding_request(&[5; 64]) && !valid_binding_request(&[22; 64]));
    }
    #[test]
    fn attribute_walk_is_bounded() {
        let mut many = vec![(0x24u16, &[][..]); MAX_ATTRIBUTES];
        many.extend([(6, &b"a:b"[..]), (8, &[1; 20])]);
        assert!(!valid_binding_request(&request(&many)));
        assert!(valid_binding_request(&request(&many[8..])));
    }
}
