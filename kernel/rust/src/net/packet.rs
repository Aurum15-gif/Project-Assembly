//! How Ethernet, ARP, IPv4, UDP and ICMP packets are laid out. IPv4 addresses
//! are numbers here, with the first part in the highest byte.

pub type Mac = [u8; 6];

pub const EVERYONE: Mac = [0xFF; 6];
/// The longest frame, without the checksum that the card adds.
pub const FRAME: usize = 1514;
pub const ETHERNET: usize = 14;
pub const IPV4: usize = 20;
pub const UDP: usize = 8;
/// Where the data of a datagram starts in a frame that is sent.
pub const DATA: usize = ETHERNET + IPV4 + UDP;
/// The most data in one datagram that is not split.
pub const MOST_DATA: usize = FRAME - DATA;

pub const KIND_IPV4: u16 = 0x0800;
pub const KIND_ARP: u16 = 0x0806;
pub const PROTOCOL_ICMP: u8 = 1;
pub const PROTOCOL_TCP: u8 = 6;
pub const PROTOCOL_UDP: u8 = 17;
/// How many computers may pass a packet on.
pub const LIFE: u8 = 64;

pub fn read16(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

pub fn read32(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// Store bytes that are known to fit.
pub fn put(buffer: &mut [u8], at: usize, bytes: &[u8]) {
    if let Some(place) = buffer.get_mut(at..at + bytes.len()) {
        place.copy_from_slice(bytes);
    }
}

/// Add bytes to a sum for the Internet checksum. Only the last part of a sum
/// may have an odd length.
pub fn add(sum: u32, bytes: &[u8]) -> u32 {
    let mut total = u64::from(sum);
    let (words, rest) = bytes.as_chunks::<4>();
    for word in words {
        total += u64::from(u32::from_be_bytes(*word));
    }
    let mut last = [0; 4];
    put(&mut last, 0, rest);
    total += u64::from(u32::from_be_bytes(last));
    while total >> 16 != 0 {
        total = (total & 0xFFFF) + (total >> 16);
    }
    total as u32
}

pub fn checksum(sum: u32) -> u16 {
    let folded = (sum & 0xFFFF) + (sum >> 16);
    !((folded & 0xFFFF) + (folded >> 16)) as u16
}

/// The checksum of a TCP segment. It is zero over a correct one.
pub fn segment_checksum(source: u32, target: u32, segment: &[u8]) -> u16 {
    checksum(add(sum_of_ends(source, target, PROTOCOL_TCP, segment.len()), segment))
}

/// The sum of what a UDP or TCP checksum covers besides the packet.
fn sum_of_ends(source: u32, target: u32, protocol: u8, length: usize) -> u32 {
    let sum = add(add(0, &source.to_be_bytes()), &target.to_be_bytes());
    add(sum, &(u32::from(protocol) << 16 | length as u32).to_be_bytes())
}

pub struct Ipv4<'a> {
    pub source: u32,
    pub target: u32,
    pub protocol: u8,
    /// The header, and what follows it.
    pub header: &'a [u8],
    pub data: &'a [u8],
}

/// Read an IPv4 packet that is correct and whole.
pub fn read_ipv4(packet: &[u8]) -> Option<Ipv4<'_>> {
    const MORE_AND_OFFSET: u16 = 0x3FFF;
    let first = *packet.first()?;
    let start = usize::from(first & 0xF) * 4;
    let end = usize::from(read16(packet, 2)?);
    if first >> 4 != 4 || start < IPV4 || read16(packet, 6)? & MORE_AND_OFFSET != 0 {
        return None;
    }
    let header = packet.get(..start)?;
    if checksum(add(0, header)) != 0 {
        return None;
    }
    Some(Ipv4 {
        source: read32(header, 12)?, target: read32(header, 16)?, protocol: *header.get(9)?,
        header, data: packet.get(start..end)?,
    })
}

pub struct Udp<'a> {
    pub source: u16,
    pub target: u16,
    pub data: &'a [u8],
}

pub fn read_udp<'a>(packet: &Ipv4<'a>) -> Option<Udp<'a>> {
    let length = usize::from(read16(packet.data, 4)?);
    let datagram = packet.data.get(..length)?;
    let sum = sum_of_ends(packet.source, packet.target, PROTOCOL_UDP, length);
    // Zero means that the sender made no checksum.
    if read16(datagram, 6)? != 0 && checksum(add(sum, datagram)) != 0 {
        return None;
    }
    Some(Udp { source: read16(datagram, 0)?, target: read16(datagram, 2)?, data: datagram.get(UDP..)? })
}

pub fn write_ethernet(frame: &mut [u8], to: Mac, from: Mac, kind: u16) {
    put(frame, 0, &to);
    put(frame, 6, &from);
    put(frame, 12, &kind.to_be_bytes());
}

/// Write the IPv4 header of a frame with `length` bytes after it.
pub fn write_ipv4(frame: &mut [u8], source: u32, target: u32, protocol: u8, length: usize) {
    const NOT_SPLIT: u16 = 0x4000;
    let mut header = [0u8; IPV4];
    put(&mut header, 0, &[0x45, 0]);
    put(&mut header, 2, &((IPV4 + length) as u16).to_be_bytes());
    // Packets that are never split need no number.
    put(&mut header, 6, &NOT_SPLIT.to_be_bytes());
    put(&mut header, 8, &[LIFE, protocol]);
    put(&mut header, 12, &source.to_be_bytes());
    put(&mut header, 16, &target.to_be_bytes());
    let sum = checksum(add(0, &header));
    put(&mut header, 10, &sum.to_be_bytes());
    put(frame, ETHERNET, &header);
}

/// Change how many computers may pass on the IPv4 packet of a frame.
pub fn set_life(frame: &mut [u8], life: u8) {
    put(frame, ETHERNET + 8, &[life]);
    put(frame, ETHERNET + 10, &[0, 0]);
    let sum = checksum(add(0, frame.get(ETHERNET..ETHERNET + IPV4).unwrap_or(&[])));
    put(frame, ETHERNET + 10, &sum.to_be_bytes());
}

/// An address and a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End {
    pub address: u32,
    pub port: u16,
}

/// Write the headers of a datagram whose `length` bytes of data are in place.
pub fn write_udp(frame: &mut [u8], from: End, to: End, length: usize) {
    let length = UDP + length;
    write_ipv4(frame, from.address, to.address, PROTOCOL_UDP, length);
    let start = ETHERNET + IPV4;
    put(frame, start, &from.port.to_be_bytes());
    put(frame, start + 2, &to.port.to_be_bytes());
    put(frame, start + 4, &(length as u16).to_be_bytes());
    put(frame, start + 6, &[0, 0]);
    let sum = sum_of_ends(from.address, to.address, PROTOCOL_UDP, length);
    let sum = checksum(add(sum, frame.get(start..start + length).unwrap_or(&[])));
    // Zero would say that there is no checksum.
    put(frame, start + 6, &(if sum == 0 { !0 } else { sum }).to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_checksum_of_a_known_header_is_right() {
        let header = [
            0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0xB8, 0x61, 0xC0, 0xA8, 0, 1, 0xC0, 0xA8, 0, 0xC7,
        ];
        assert_eq!(checksum(add(0, &header)), 0);
        let mut empty = header;
        put(&mut empty, 10, &[0, 0]);
        assert_eq!(checksum(add(0, &empty)), 0xB861);
        // An odd end counts as if a zero followed.
        assert_eq!(add(0, &[1, 2, 3]), add(0, &[1, 2, 3, 0]));
    }

    #[test]
    fn a_datagram_is_read_as_it_was_written() {
        let from = End { address: 0x0A00_020F, port: 1000 };
        let to = End { address: 0x0A00_0202, port: 53 };
        for text in [&b"question"[..], b"odd", b""] {
            let mut frame = [0xEEu8; 100];
            put(&mut frame, DATA, text);
            write_udp(&mut frame, from, to, text.len());
            // Short frames have padding at the end.
            let packet = read_ipv4(&frame[ETHERNET..]).unwrap();
            assert_eq!((packet.source, packet.target), (from.address, to.address));
            let datagram = read_udp(&packet).unwrap();
            assert_eq!((datagram.source, datagram.target, datagram.data), (1000, 53, text));
            for at in [ETHERNET + 12, ETHERNET + IPV4 + 1] {
                let mut broken = frame;
                broken[at] ^= 1;
                assert!(read_ipv4(&broken[ETHERNET..]).and_then(|packet| read_udp(&packet).map(|_| ())).is_none());
            }
            assert!(read_ipv4(&frame[ETHERNET..DATA + text.len() - 1]).is_none());
        }
    }
}
