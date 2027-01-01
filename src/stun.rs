//! First-packet check for NetherNet media. ICE always opens a path with an authenticated
//! STUN Binding Request (RFC 8489), so nothing else may create a UDP session.

use ring::hmac;

const HEADER: usize = 20;
const BINDING_REQUEST: [u8; 2] = [0, 1];
const BINDING_SUCCESS: [u8; 2] = [1, 1];
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
const USERNAME: u16 = 0x0006;
const MESSAGE_INTEGRITY: u16 = 0x0008;
// ICE requests carry about eight attributes.
const MAX_ATTRIBUTES: usize = 32;
// Two ICE fragments of at most 256 characters each, and the colon between them.
const MAX_USERNAME: usize = 513;

/// The HMAC-SHA1 of MESSAGE-INTEGRITY, and the attribute header before it.
const MAC: usize = 20;
const ATTRIBUTE: usize = 4;

/// The random number that ties a response to its request.
pub type Transaction = [u8; 12];

/// Returns the username of a well-formed request. Checks the form only. The client signs
/// requests with the password of the server, which the proxy does not keep, so a forged one
/// passes here and fails at the backend.
pub fn binding_request(data: &[u8]) -> Option<&[u8]> {
    let (header, mut rest) = data.split_at_checked(HEADER)?;
    let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[..2] != BINDING_REQUEST || header[4..8] != COOKIE || size != rest.len() {
        return None;
    }
    let (mut username, mut integrity) = (None, false);
    for _ in 0..MAX_ATTRIBUTES {
        if rest.is_empty() {
            // ICE joins the server and client fragments with a colon.
            return username.filter(|v: &&[u8]| integrity && v.contains(&b':'));
        }
        let (kind, value, next) = attribute(rest)?;
        debug_assert!(next.len() < rest.len());
        match kind {
            // Parsers disagree on which of two counts.
            USERNAME if username.is_some() || value.len() > MAX_USERNAME => return None,
            USERNAME => username = Some(value),
            MESSAGE_INTEGRITY => integrity = value.len() == MAC,
            _ => {}
        }
        rest = next;
    }
    None
}
/// The part of a username that the backend chose. It names one join at that backend.
pub(crate) fn server_name(username: &[u8]) -> &[u8] {
    username.split(|b| *b == b':').next().unwrap_or(username)
}
/// Tells STUN from the other protocols on an ICE path by the first byte (RFC 7983).
pub(crate) fn is_stun(data: &[u8]) -> bool {
    matches!(data.first(), Some(0..=3))
}
fn transaction(data: &[u8], kind: [u8; 2]) -> Option<Transaction> {
    let (header, rest) = data.split_first_chunk::<HEADER>()?;
    let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[..2] != kind || header[4..8] != COOKIE || size != rest.len() {
        return None;
    }
    header.last_chunk().copied()
}
pub(crate) fn requested(data: &[u8]) -> Option<Transaction> {
    transaction(data, BINDING_REQUEST)
}
/// Returns the transaction that a success response answers. A backend sends one only for a
/// request whose password it could verify.
pub(crate) fn confirmed(data: &[u8]) -> Option<Transaction> {
    transaction(data, BINDING_SUCCESS)
}
/// Whether the message carries a signature with the password.
pub(crate) fn signed(data: &[u8], password: &[u8]) -> bool {
    let Some((header, mut rest)) = data.split_first_chunk::<HEADER>() else {
        return false;
    };
    for _ in 0..MAX_ATTRIBUTES {
        let before = data.len() - rest.len();
        let Some((kind, value, next)) = attribute(rest) else {
            return false;
        };
        if kind == MESSAGE_INTEGRITY {
            // The signature covers what comes before it, and a length as if nothing followed.
            let Ok(size) = u16::try_from(before - HEADER + ATTRIBUTE + MAC) else {
                return false;
            };
            let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
            let mut context = hmac::Context::with_key(&key);
            context.update(&header[..2]);
            context.update(&size.to_be_bytes());
            context.update(&header[4..]);
            context.update(&data[HEADER..before]);
            // ring compares in constant time only within verify(), which needs the message in
            // one piece. So let it compare signatures of the two values instead.
            let expected = hmac::sign(&key, context.sign().as_ref());
            return hmac::verify(&key, value, expected.as_ref()).is_ok();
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
    fn valid_binding_request(data: &[u8]) -> bool {
        binding_request(data).is_some()
    }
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
        assert_eq!(binding_request(&good), Some(&b"wxyz1:abcd"[..]));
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
            vec![(6, user), (6, user), (8, &mac)],
        ] {
            assert!(!valid_binding_request(&request(&attributes)));
        }
        let mut overrun = good.clone();
        overrun[22..24].copy_from_slice(&u16::MAX.to_be_bytes());
        assert!(!valid_binding_request(&overrun));
        let name = |n: usize| [&[b'a'; 256][..], b":", &vec![b'b'; n]].concat();
        for (size, expected) in [(256, true), (257, false), (1500, false)] {
            let long = request(&[(6, &name(size)), (8, &mac)]);
            assert_eq!(valid_binding_request(&long), expected);
        }
        // RakNet and DTLS never open a session.
        assert!(!valid_binding_request(&[5; 64]) && !valid_binding_request(&[22; 64]));
    }
    #[test]
    fn responses_name_their_request() {
        let mut data = request(&[(8, &[1; 20])]);
        assert_eq!((requested(&data), confirmed(&data)), (Some([7; 12]), None));
        data[..2].copy_from_slice(&BINDING_SUCCESS);
        assert_eq!((requested(&data), confirmed(&data)), (None, Some([7; 12])));
        assert_eq!(server_name(b"serv:clie"), b"serv");
        // An error response, which needs no password, confirms nothing.
        data[1] = 0x11;
        assert_eq!(confirmed(&data), None);
        assert_eq!(confirmed(&data[..19]), None);
    }
    #[test]
    fn signatures() {
        // The IPv4 response of RFC 5769, with the FINGERPRINT that follows the signature.
        let hex = "0101003c2112a442b7e7a701bc34d686fa87dfae8022000b7465737420766563746f7220\
                   002000080001a147e112a643000800142b91f599fd9e90c38c7489f92af9ba53f06be7d7\
                   80280004c07d4c96";
        let byte = |i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap_or_default();
        let data: Vec<u8> = (0..hex.len()).step_by(2).map(byte).collect();
        let password = b"VOkJxbRl1RmTxUk/WvJxBt";
        assert!(signed(&data, password) && confirmed(&data).is_some());
        assert!(!signed(&data, b"VOkJxbRl1RmTxUk/WvJxBu") && !signed(&data, b""));
        // Everything up to the end of the signature counts, except the length.
        for i in (0..data.len() - 8).filter(|i| !(2..4).contains(i)) {
            let mut bad = data.clone();
            bad[i] ^= 1;
            assert!(!signed(&bad, password), "byte {i}");
        }
        for n in 0..data.len() - 8 {
            assert!(!signed(&data[..n], password), "{n} bytes");
        }
    }
    #[test]
    fn signatures_of_any_length() {
        let password = b"VOkJxbRl1RmTxUk/WvJxBt";
        let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, password);
        // As long as the proxy accepts, and longer than the length field can say.
        for (size, valid) in [(0, true), (1984, true), (65516, false)] {
            let filler = vec![1; size];
            let mut data = request(&[(0x8022, &filler), (8, &[0; 20])]);
            let at = data.len() - 24;
            let mac = hmac::sign(&key, &data[..at]);
            data[at + 4..].copy_from_slice(mac.as_ref());
            assert_eq!(signed(&data, password), valid, "{size} bytes");
            // Only a whole signature counts.
            data[at + 3] = 16;
            assert!(!signed(&data, password), "{size} bytes");
        }
    }
    #[test]
    fn attribute_walk_is_bounded() {
        let mut many = vec![(0x24u16, &[][..]); MAX_ATTRIBUTES];
        many.extend([(6, &b"a:b"[..]), (8, &[1; 20])]);
        assert!(!valid_binding_request(&request(&many)));
        assert!(valid_binding_request(&request(&many[8..])));
    }
}
