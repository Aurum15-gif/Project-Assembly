//! Groups of receivers (IPv4 multicast), and what a computer tells its network about
//! those that it belongs to (IGMP version 2, RFC 2236).

use super::packet::*;

/// Every computer that knows groups belongs to this one, and does not tell.
pub const ALL_COMPUTERS: u32 = 0xE000_0001;
const ALL_ROUTERS: u32 = 0xE000_0002;
pub const PROTOCOL_GROUPS: u8 = 2;
/// The most groups at once.
pub const MOST: usize = 64;

const QUESTION: u8 = 0x11;
const MEMBER: u8 = 0x16;
const LEFT: u8 = 0x17;

/// With the option that makes routers look at the packet.
const HEADER: usize = IPV4 + 4;
const MESSAGE: usize = 8;

pub fn is_group(address: u32) -> bool {
    address >> 28 == 0xE
}

/// The hardware address of a group. Some groups share one.
pub fn mac_of(group: u32) -> Mac {
    let [_, a, b, c] = group.to_be_bytes();
    [1, 0, 0x5E, a & 0x7F, b, c]
}

/// The groups of this computer, without zeros between them.
pub struct Groups([u32; MOST]);

impl Groups {
    pub const NONE: Self = Self([0; MOST]);

    pub fn all(&self) -> impl Iterator<Item = u32> + '_ {
        self.0.iter().copied().take_while(|&group| group != 0)
    }

    pub fn has(&self, group: u32) -> bool {
        self.all().any(|other| other == group)
    }

    /// False if it was there already, or there are too many.
    pub fn add(&mut self, group: u32) -> bool {
        if self.has(group) {
            return false;
        }
        self.0.iter_mut().find(|place| **place == 0).map(|place| *place = group).is_some()
    }

    /// False if it was not there.
    pub fn remove(&mut self, group: u32) -> bool {
        let count = self.all().count();
        let last = self.all().last().unwrap_or(0);
        let Some(place) = self.0.iter_mut().find(|place| group != 0 && **place == group) else { return false };
        *place = last;
        if let Some(place) = self.0.get_mut(count.saturating_sub(1)) {
            *place = 0;
        }
        true
    }
}

/// Write a frame that tells whether this computer belongs to a group. `None` if nobody
/// has to know.
pub fn write_news(frame: &mut [u8], own_mac: Mac, own: u32, group: u32, is_member: bool) -> Option<usize> {
    const START: usize = ETHERNET + HEADER;
    if group == ALL_COMPUTERS {
        return None;
    }
    let (kind, target) = if is_member { (MEMBER, group) } else { (LEFT, ALL_ROUTERS) };
    frame.get(..START + MESSAGE)?;
    write_ethernet(frame, mac_of(target), own_mac, KIND_IPV4);
    let mut header = [0u8; HEADER];
    put(&mut header, 0, &[0x46, 0]);
    put(&mut header, 2, &((HEADER + MESSAGE) as u16).to_be_bytes());
    // It stays in this network.
    put(&mut header, 8, &[1, PROTOCOL_GROUPS]);
    put(&mut header, 12, &own.to_be_bytes());
    put(&mut header, 16, &target.to_be_bytes());
    put(&mut header, IPV4, &[0x94, 4, 0, 0]);
    let sum = checksum(add(0, &header));
    put(&mut header, 10, &sum.to_be_bytes());
    put(frame, ETHERNET, &header);
    let mut message = [kind, 0, 0, 0, 0, 0, 0, 0];
    put(&mut message, 4, &group.to_be_bytes());
    let sum = checksum(add(0, &message));
    put(&mut message, 2, &sum.to_be_bytes());
    put(frame, START, &message);
    Some(START + MESSAGE)
}

/// Read the question of a router: the group that it asks about, or zero for all.
pub fn read_question(message: &[u8]) -> Option<u32> {
    let is_right = message.first() == Some(&QUESTION) && checksum(add(0, message)) == 0;
    read32(message, 4).filter(|_| is_right)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GROUP: u32 = 0xEF81_8203;

    #[test]
    fn groups_are_kept_once() {
        let mut groups = Groups::NONE;
        assert!(!groups.remove(5) && !groups.remove(0) && groups.add(1) && groups.add(2) && !groups.add(1));
        assert!(groups.add(3) && groups.remove(1) && !groups.remove(1));
        assert_eq!(groups.all().collect::<std::vec::Vec<_>>(), [3, 2]);
        for group in 10..10 + MOST as u32 {
            assert_eq!(groups.add(group), group < 8 + MOST as u32);
        }
        assert!(groups.has(9 - 6) && groups.remove(3) && groups.add(99) && groups.has(99));
    }

    #[test]
    fn routers_can_read_the_news() {
        for (is_member, kind, target, mac) in [
            (true, 0x16, GROUP, [1, 0, 0x5E, 1, 0x82, 3]), (false, 0x17, ALL_ROUTERS, [1, 0, 0x5E, 0, 0, 2]),
        ] {
            let mut frame = [0xEE; 60];
            let length = write_news(&mut frame, [2; 6], 0x0A00_020F, GROUP, is_member).unwrap();
            assert_eq!((length, &frame[..6]), (46, &mac[..]));
            let packet = read_ipv4(&frame[ETHERNET..]).unwrap();
            assert_eq!((packet.source, packet.target, packet.protocol), (0x0A00_020F, target, 2));
            assert_eq!((packet.data[0], checksum(add(0, packet.data)), read32(packet.data, 4)), (kind, 0, Some(GROUP)));
            assert_eq!(read_question(packet.data), None);
        }
        assert_eq!(write_news(&mut [0; 60], [2; 6], 1, ALL_COMPUTERS, true), None);
        assert_eq!(write_news(&mut [0; 40], [2; 6], 1, GROUP, true), None);
    }
}
