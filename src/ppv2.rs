use std::net::SocketAddrV4;
pub fn header(src: SocketAddrV4, dst: SocketAddrV4, udp: bool) -> [u8; 28] {
    let mut h = [0; 28];
    h[..12].copy_from_slice(b"\r\n\r\n\0\r\nQUIT\n");
    h[12] = 0x21;
    h[13] = if udp { 0x12 } else { 0x11 };
    h[15] = 12;
    h[16..20].copy_from_slice(&src.ip().octets());
    h[20..24].copy_from_slice(&dst.ip().octets());
    h[24..26].copy_from_slice(&src.port().to_be_bytes());
    h[26..].copy_from_slice(&dst.port().to_be_bytes());
    debug_assert_eq!(h.len(), 28);
    debug_assert_eq!(h[15] as usize, h.len() - 16);
    h
}
