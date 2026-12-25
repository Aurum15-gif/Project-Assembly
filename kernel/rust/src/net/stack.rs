//! What this computer says and answers on the network. A datagram goes straight
//! from the program into the memory of the card.

use super::dhcp::{self, Client, Lease};
use super::bytes::Bytes;
use super::groups::{self, is_group, mac_of, Groups};
use super::packet::*;
use super::tcp::Segment;

const SECOND: u64 = 1_000_000_000;
const NEIGHBORS: usize = 16;
/// Packets that wait for the hardware address of a neighbor.
const WAITING: usize = 4;
/// How often to ask for a hardware address, once a second.
const ASKS: u8 = 3;
/// How long a hardware address is used without another look.
const FRESH: u64 = 60 * SECOND;

pub const ENETUNREACH: i64 = -101;
const EMSGSIZE: i64 = -90;
const ENOBUFS: i64 = -105;

/// The network card.
pub trait Link {
    /// Room for the next frame. `None` if the card has too many to send.
    fn room(&mut self) -> Option<&mut [u8]>;
    /// Send the first bytes of that room.
    fn send(&mut self, length: usize);
    /// Whether frames for groups shall come in too.
    fn hear_groups(&mut self, wanted: bool);
}

/// What arrived for a program.
pub enum Arrival<'a> {
    Datagram(&'a [u8]),
    /// The header of a TCP segment, and its data. Nobody else answers it.
    Segment(Segment, &'a [u8]),
    /// Nobody there receives what this computer sent.
    Refused,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Neighbor {
    Free,
    Asked { address: u32, count: u8, next: u64 },
    Known { address: u32, mac: Mac, until: u64 },
}

#[derive(Clone, Copy)]
struct Waiting {
    /// The neighbor, or zero if this is free.
    neighbor: u32,
    length: usize,
    frame: [u8; FRAME],
}

pub struct Stack {
    mac: Mac,
    client: Client,
    neighbors: [Neighbor; NEIGHBORS],
    waiting: [Waiting; WAITING],
    /// The neighbor to forget next when there are too many.
    oldest: usize,
    /// When `poll` has something to do.
    next: u64,
    groups: Groups,
}

impl Stack {
    pub const fn new(mac: Mac) -> Self {
        Self {
            mac, client: Client::NEW, neighbors: [Neighbor::Free; NEIGHBORS],
            waiting: [Waiting { neighbor: 0, length: 0, frame: [0; FRAME] }; WAITING],
            oldest: 0, next: 0, groups: Groups::NONE,
        }
    }

    pub fn lease(&self) -> Option<&Lease> {
        self.client.lease()
    }

    pub fn mac(&self) -> Mac {
        self.mac
    }

    fn address(&self) -> u32 {
        self.lease().map_or(0, |lease| lease.address)
    }

    /// Whether everyone in this network gets what is sent to `address`.
    pub fn is_for_everyone(&self, address: u32) -> bool {
        address == !0 || self.lease().is_some_and(|lease| address == lease.address | !lease.mask)
    }

    /// Get what is sent to a group from now on, and tell the network.
    pub fn join(&mut self, link: &mut impl Link, group: u32) {
        if self.groups.add(group) {
            link.hear_groups(true);
            self.tell_about_group(link, group, true);
        }
    }

    pub fn leave(&mut self, link: &mut impl Link, group: u32) {
        if self.groups.remove(group) {
            self.tell_about_group(link, group, false);
            link.hear_groups(self.groups.all().next().is_some());
        }
    }

    fn tell_about_group(&self, link: &mut impl Link, group: u32, is_member: bool) {
        let own = self.address();
        let Some(frame) = link.room().filter(|_| own != 0) else { return };
        if let Some(length) = groups::write_news(frame, self.mac, own, group, is_member) {
            link.send(length);
        }
    }

    /// When `poll` has something to do.
    pub fn next(&self) -> u64 {
        self.next
    }

    /// Send what is due.
    pub fn poll(&mut self, link: &mut impl Link, now: u64, random: u32) {
        if now < self.next {
            return;
        }
        if now >= self.client.next() {
            if let Some(frame) = link.room() {
                let data = frame.get_mut(DATA..).unwrap_or(&mut []);
                if let Some(length) = self.client.poll(now, random, self.mac, data) {
                    let from = End { address: self.address(), port: dhcp::CLIENT_PORT };
                    write_udp(frame, from, End { address: !0, port: dhcp::SERVER_PORT }, length);
                    write_ethernet(frame, EVERYONE, self.mac, KIND_IPV4);
                    link.send(DATA + length);
                }
            }
        }
        for index in 0..NEIGHBORS {
            let Some(neighbor) = self.neighbors.get_mut(index) else { break };
            let Neighbor::Asked { address, count, next } = *neighbor else { continue };
            if now < next {
                continue;
            }
            if count >= ASKS {
                *neighbor = Neighbor::Free;
                for waiting in self.waiting.iter_mut().filter(|waiting| waiting.neighbor == address) {
                    waiting.neighbor = 0;
                }
                continue;
            }
            *neighbor = Neighbor::Asked { address, count: count + 1, next: now + SECOND };
            self.ask(link, address, EVERYONE);
        }
        self.plan();
        // The card may have had no room.
        self.next = self.next.max(now + SECOND / 1000);
    }

    fn plan(&mut self) {
        self.next = self.neighbors.iter().fold(self.client.next(), |first, neighbor| match neighbor {
            Neighbor::Asked { next, .. } => first.min(*next),
            _ => first,
        });
    }

    fn send_arp(&self, link: &mut impl Link, action: u16, target: u32, mac: Mac, to: Mac) {
        const LENGTH: usize = ETHERNET + 28;
        let Some(frame) = link.room() else { return };
        put(frame, ETHERNET, &[0, 1, 8, 0, 6, 4]);
        put(frame, ETHERNET + 6, &action.to_be_bytes());
        put(frame, ETHERNET + 8, &self.mac);
        put(frame, ETHERNET + 14, &self.address().to_be_bytes());
        put(frame, ETHERNET + 18, &mac);
        put(frame, ETHERNET + 24, &target.to_be_bytes());
        write_ethernet(frame, to, self.mac, KIND_ARP);
        link.send(LENGTH);
    }

    /// Ask who has an address.
    fn ask(&self, link: &mut impl Link, address: u32, to: Mac) {
        self.send_arp(link, 1, address, [0; 6], to);
    }

    /// The hardware address for a neighbor, if it is known. If not, ask for it.
    fn find(&mut self, link: &mut impl Link, now: u64, wanted: u32) -> Option<Mac> {
        for neighbor in &mut self.neighbors {
            match neighbor {
                Neighbor::Asked { address, .. } if *address == wanted => return None,
                Neighbor::Known { address, mac, until } if *address == wanted => {
                    let mac = *mac;
                    if now >= *until {
                        // It is still used until nobody has answered.
                        let to = if now >= *until + FRESH { EVERYONE } else { mac };
                        if to == EVERYONE {
                            *neighbor = Neighbor::Asked { address: wanted, count: 1, next: now + SECOND };
                        }
                        self.ask(link, wanted, to);
                        self.plan();
                        return (to == mac).then_some(mac);
                    }
                    return Some(mac);
                }
                _ => {}
            }
        }
        let index = self.neighbors.iter().position(|neighbor| *neighbor == Neighbor::Free).unwrap_or_else(|| {
            self.oldest = (self.oldest + 1) % NEIGHBORS;
            self.oldest
        });
        if let Some(neighbor) = self.neighbors.get_mut(index) {
            *neighbor = Neighbor::Asked { address: wanted, count: 1, next: now + SECOND };
        }
        self.ask(link, wanted, EVERYONE);
        self.plan();
        None
    }

    /// Remember a hardware address and send what waited for it. Those who were
    /// not asked for are only remembered if they are `new` and want something.
    fn learn(&mut self, link: &mut impl Link, now: u64, sender: u32, sender_mac: Mac, new: bool) {
        let place = self.neighbors.iter().position(|neighbor| match neighbor {
            Neighbor::Asked { address, .. } | Neighbor::Known { address, .. } => *address == sender,
            Neighbor::Free => false,
        });
        let free = || self.neighbors.iter().position(|neighbor| new && *neighbor == Neighbor::Free);
        let Some(neighbor) = place.or_else(free).and_then(|index| self.neighbors.get_mut(index)) else {
            return;
        };
        *neighbor = Neighbor::Known { address: sender, mac: sender_mac, until: now + FRESH };
        for waiting in self.waiting.iter_mut().filter(|waiting| waiting.neighbor == sender) {
            waiting.neighbor = 0;
            put(&mut waiting.frame, 0, &sender_mac);
            if let (Some(room), Some(frame)) = (link.room(), waiting.frame.get(..waiting.length)) {
                put(room, 0, frame);
                link.send(waiting.length);
            }
        }
        self.plan();
    }

    /// Finish the frame in the card's room, whose IPv4 packet is in place, and
    /// send it now or when the neighbor is known.
    fn send_packet(&mut self, link: &mut impl Link, now: u64, target: u32, length: usize) {
        let neighbor = match self.lease() {
            Some(lease) if (target ^ lease.address) & lease.mask != 0 => lease.router,
            _ => target,
        };
        if self.is_for_everyone(target) {
            return self.send_to(link, EVERYONE, length);
        }
        if is_group(target) {
            return self.send_to(link, mac_of(target), length);
        }
        // Asking uses the room, so look for the neighbor without it first.
        let known = self.neighbors.iter().find_map(|known| match known {
            Neighbor::Known { address, mac, until } if *address == neighbor && now < *until => Some(*mac),
            _ => None,
        });
        if let Some(mac) = known {
            return self.send_to(link, mac, length);
        }
        let place = self.waiting.iter().position(|waiting| waiting.neighbor == 0).unwrap_or(0);
        let Some(waiting) = self.waiting.get_mut(place) else { return };
        let Some(frame) = link.room().and_then(|room| room.get_mut(..length)) else { return };
        write_ethernet(frame, EVERYONE, self.mac, KIND_IPV4);
        put(&mut waiting.frame, 0, frame);
        (waiting.neighbor, waiting.length) = (neighbor, length);
        if let Some(mac) = self.find(link, now, neighbor) {
            let Some(waiting) = self.waiting.get_mut(place) else { return };
            waiting.neighbor = 0;
            let Some(room) = link.room() else { return };
            put(room, 0, waiting.frame.get(..length).unwrap_or(&[]));
            self.send_to(link, mac, length);
        }
    }

    fn send_to(&self, link: &mut impl Link, to: Mac, length: usize) {
        if let Some(frame) = link.room() {
            write_ethernet(frame, to, self.mac, KIND_IPV4);
            link.send(length);
        }
    }

    /// Send a datagram from a port of this computer, which `life` computers may pass on.
    /// `fill` writes its data.
    #[allow(clippy::too_many_arguments)]
    pub fn send_datagram(
        &mut self, link: &mut impl Link, now: u64, port: u16, to: End, life: u8, length: usize,
        fill: impl FnOnce(&mut [u8]),
    ) -> Result<(), i64> {
        let lease = self.lease().ok_or(ENETUNREACH)?;
        let from = End { address: lease.address, port };
        if (to.address ^ lease.address) & lease.mask != 0 && lease.router == 0 && to.address != !0
            && !is_group(to.address)
        {
            return Err(ENETUNREACH);
        }
        if length > MOST_DATA {
            return Err(EMSGSIZE);
        }
        let frame = link.room().ok_or(ENOBUFS)?;
        fill(frame.get_mut(DATA..DATA + length).ok_or(ENOBUFS)?);
        write_udp(frame, from, to, length);
        if life != LIFE {
            set_life(frame, life);
        }
        self.send_packet(link, now, to.address, DATA + length);
        Ok(())
    }

    /// Send a TCP segment with stored bytes. False if the card has no room.
    #[allow(clippy::too_many_arguments)]
    pub fn send_segment(
        &mut self, link: &mut impl Link, now: u64, from: End, to: End, segment: &Segment, bytes: &Bytes,
        offset: u32, length: u32,
    ) -> bool {
        const START: usize = ETHERNET + IPV4;
        if from.address != self.address() || from.address == 0 {
            return true; // The address is gone, so nobody could answer.
        }
        let data = segment.header_length();
        let whole = data + length as usize;
        let Some(frame) = link.room() else { return false };
        let Some(place) = frame.get_mut(START..START + whole) else { return true };
        write_segment(place, from, to, segment, bytes, offset, length);
        write_ipv4(frame, from.address, to.address, PROTOCOL_TCP, whole);
        self.send_packet(link, now, to.address, START + whole);
        true
    }

    /// Read a frame. `deliver` gets what is for a program: who sent it, and the
    /// end here that it is for. It returns whether a program wants it.
    pub fn receive<'a>(
        &mut self, link: &mut impl Link, now: u64, frame: &'a [u8],
        deliver: impl FnMut(End, End, Arrival<'a>) -> bool,
    ) {
        let Some((to, rest)) = frame.split_first_chunk::<6>() else { return };
        let is_for_group = || to[0] & 1 != 0 && self.groups.all().next().is_some();
        if *to != self.mac && *to != EVERYONE && !is_for_group() {
            return;
        }
        let Some(packet) = rest.get(ETHERNET - 6..) else { return };
        match read16(rest, 6) {
            Some(KIND_ARP) => {
                self.receive_arp(link, now, packet);
            }
            Some(KIND_IPV4) => {
                self.receive_ipv4(link, now, packet, deliver);
            }
            _ => {}
        }
    }

    fn receive_arp(&mut self, link: &mut impl Link, now: u64, packet: &[u8]) -> Option<()> {
        if packet.get(..6)? != [0, 1, 8, 0, 6, 4] {
            return None;
        }
        let action = read16(packet, 6)?;
        let mac: Mac = *packet.get(8..)?.first_chunk()?;
        let (sender, target) = (read32(packet, 14)?, read32(packet, 24)?);
        let own = self.address();
        if own == 0 || sender == 0 || sender == own || mac[0] & 1 != 0 {
            return None;
        }
        let asks = action == 1 && target == own;
        self.learn(link, now, sender, mac, asks);
        if asks {
            self.send_arp(link, 2, sender, mac, mac);
        }
        Some(())
    }

    fn receive_ipv4<'a>(
        &mut self, link: &mut impl Link, now: u64, packet: &'a [u8],
        mut deliver: impl FnMut(End, End, Arrival<'a>) -> bool,
    ) -> Option<()> {
        let packet = read_ipv4(packet)?;
        if packet.protocol == PROTOCOL_UDP {
            let datagram = read_udp(&packet)?;
            if (datagram.source, datagram.target) == (dhcp::SERVER_PORT, dhcp::CLIENT_PORT) {
                self.client.receive(now, self.mac, datagram.data)?;
                self.plan();
                return Some(());
            }
        }
        if packet.protocol == groups::PROTOCOL_GROUPS && is_group(packet.target) {
            return self.answer_router(link, packet.data);
        }
        // Nobody answers for a group either.
        let everyone = self.is_for_everyone(packet.target) || self.groups.has(packet.target);
        let own = self.address();
        if own == 0 || packet.target != own && !everyone || packet.source == own {
            return None;
        }
        match packet.protocol {
            PROTOCOL_UDP => {
                let datagram = read_udp(&packet)?;
                let from = End { address: packet.source, port: datagram.source };
                let to = End { address: packet.target, port: datagram.target };
                if !deliver(from, to, Arrival::Datagram(datagram.data)) && !everyone {
                    const NO_SUCH_PORT: [u8; 8] = [3, 3, 0, 0, 0, 0, 0, 0];
                    let start = packet.data.get(..UDP)?;
                    self.send_icmp(link, now, packet.source, &NO_SUCH_PORT, packet.header, start);
                }
            }
            PROTOCOL_TCP if !everyone && segment_checksum(packet.source, packet.target, packet.data) == 0 => {
                let (source, target, segment, data) = Segment::read(packet.data)?;
                let from = End { address: packet.source, port: source };
                let to = End { address: packet.target, port: target };
                deliver(from, to, Arrival::Segment(segment, data));
            }
            PROTOCOL_ICMP if !everyone && checksum(add(0, packet.data)) == 0 => {
                let (head, rest) = packet.data.split_at_checked(8)?;
                match head {
                    [8, 0, _, _, number @ ..] => {
                        let mut answer = [0; 8];
                        put(&mut answer, 4, number);
                        self.send_icmp(link, now, packet.source, &answer, rest, &[]);
                    }
                    // Nobody receives at a port. The start of the lost packet
                    // follows.
                    [3, 3, ..] => {
                        let header = usize::from(rest.first()? & 0xF) * 4;
                        let lost = rest.get(header..)?;
                        if *rest.get(9)? == PROTOCOL_UDP && read32(rest, 12)? == own {
                            let from = End { address: read32(rest, 16)?, port: read16(lost, 2)? };
                            let to = End { address: own, port: read16(lost, 0)? };
                            deliver(from, to, Arrival::Refused);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        Some(())
    }

    /// Tell a router that asks which groups this computer belongs to. Others wait a moment
    /// first, so that not all answer at once, but one computer has few groups.
    fn answer_router(&mut self, link: &mut impl Link, message: &[u8]) -> Option<()> {
        let asked = groups::read_question(message)?;
        for group in self.groups.all().filter(|&group| asked == 0 || asked == group) {
            self.tell_about_group(link, group, true);
        }
        Some(())
    }

    /// Send an ICMP message with this start, without its checksum, and two parts
    /// after it.
    fn send_icmp(&mut self, link: &mut impl Link, now: u64, to: u32, head: &[u8; 8], one: &[u8], two: &[u8]) {
        const START: usize = ETHERNET + IPV4;
        let length = head.len() + one.len() + two.len();
        let own = self.address();
        let Some(frame) = link.room().filter(|frame| START + length <= frame.len()) else { return };
        put(frame, START, head);
        put(frame, START + 8, one);
        put(frame, START + 8 + one.len(), two);
        let sum = checksum(add(0, frame.get(START..START + length).unwrap_or(&[])));
        put(frame, START + 2, &sum.to_be_bytes());
        write_ipv4(frame, own, to, PROTOCOL_ICMP, length);
        self.send_packet(link, now, to, START + length);
    }
}

/// Write a segment whose place is exactly as long as it.
pub fn write_segment(
    place: &mut [u8], from: End, to: End, segment: &Segment, bytes: &Bytes, offset: u32, length: u32,
) {
    segment.write(from.port, to.port, place);
    let start = segment.header_length();
    bytes.read(offset, length, |source, done, part| {
        if let Some(place) = place.get_mut(start + done..start + done + part) {
            // SAFETY: `read` gives a place with `part` bytes in a page of its own.
            unsafe { core::ptr::copy_nonoverlapping(source, place.as_mut_ptr(), part) };
        }
    });
    let sum = segment_checksum(from.address, to.address, place);
    put(place, 16, &sum.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    const MAC: Mac = [2, 0, 0, 0, 0, 1];
    const ROUTER_MAC: Mac = [2, 0, 0, 0, 0, 2];
    const OWN: u32 = 0x0A00_020F;
    const ROUTER: u32 = 0x0A00_0202;
    const FAR: End = End { address: 0x0808_0808, port: 53 };

    struct Fake {
        room: [u8; FRAME],
        sent: Vec<Vec<u8>>,
        full: bool,
        hears_groups: bool,
    }

    impl Link for Fake {
        fn room(&mut self) -> Option<&mut [u8]> {
            (!self.full).then_some(&mut self.room)
        }
        fn send(&mut self, length: usize) {
            self.sent.push(self.room[..length].to_vec());
            self.room.fill(0xEE);
        }
        fn hear_groups(&mut self, wanted: bool) {
            self.hears_groups = wanted;
        }
    }

    impl Fake {
        fn take(&mut self) -> Vec<u8> {
            assert_eq!(self.sent.len(), 1);
            self.sent.pop().unwrap()
        }
    }

    fn nobody(_: End, _: End, _: Arrival<'_>) -> bool {
        false
    }

    fn arp(action: u16, sender: u32, sender_mac: Mac, target: u32, to: Mac) -> Vec<u8> {
        let mut frame = vec![0; 60];
        write_ethernet(&mut frame, to, sender_mac, KIND_ARP);
        put(&mut frame, 14, &[0, 1, 8, 0, 6, 4]);
        put(&mut frame, 20, &action.to_be_bytes());
        put(&mut frame, 22, &sender_mac);
        put(&mut frame, 28, &sender.to_be_bytes());
        put(&mut frame, 38, &target.to_be_bytes());
        frame
    }

    fn datagram(from: End, to: End, data: &[u8]) -> Vec<u8> {
        let mut frame = vec![0; DATA + data.len()];
        put(&mut frame, DATA, data);
        write_udp(&mut frame, from, to, data.len());
        write_ethernet(&mut frame, MAC, ROUTER_MAC, KIND_IPV4);
        frame
    }

    /// A stack that has its address.
    fn ready() -> (Stack, Fake) {
        let mut link = Fake { room: [0xEE; FRAME], sent: Vec::new(), full: false, hears_groups: false };
        let mut stack = Stack::new(MAC);
        assert_eq!(stack.send_datagram(&mut link, 0, 9, FAR, LIFE, 0, |_| {}), Err(ENETUNREACH));
        for kind in [2, 5] {
            stack.poll(&mut link, 1, 7);
            let request = link.take();
            assert_eq!(request[..6], EVERYONE);
            let from = End { address: ROUTER, port: 67 };
            let answer = dhcp::answer(&request[DATA..], kind, OWN);
            stack.next = 0;
            stack.receive(&mut link, 1, &datagram(from, End { address: !0, port: 68 }, &answer), nobody);
        }
        assert_eq!(stack.address(), OWN);
        (stack, link)
    }

    fn send(stack: &mut Stack, link: &mut Fake, now: u64, to: End, text: &[u8]) -> Result<(), i64> {
        stack.send_datagram(link, now, 1000, to, LIFE, text.len(), |data| data.copy_from_slice(text))
    }

    fn text_of(frame: &[u8]) -> (Mac, End, Vec<u8>) {
        let packet = read_ipv4(&frame[ETHERNET..]).unwrap();
        let datagram = read_udp(&packet).unwrap();
        assert_eq!((packet.source, datagram.source), (OWN, 1000));
        (frame[..6].try_into().unwrap(), End { address: packet.target, port: datagram.target }, datagram.data.to_vec())
    }

    #[test]
    fn a_datagram_waits_only_until_the_router_is_known() {
        let (mut stack, mut link) = ready();
        send(&mut stack, &mut link, 10, FAR, b"one").unwrap();
        assert_eq!(link.take()[..42], arp(1, OWN, MAC, ROUTER, EVERYONE)[..42]);
        send(&mut stack, &mut link, 10, FAR, b"two").unwrap();
        assert!(link.sent.is_empty());
        stack.receive(&mut link, 11, &arp(2, ROUTER, ROUTER_MAC, OWN, MAC), nobody);
        let sent: Vec<_> = link.sent.drain(..).map(|frame| text_of(&frame)).collect();
        assert_eq!(sent, [(ROUTER_MAC, FAR, b"one".to_vec()), (ROUTER_MAC, FAR, b"two".to_vec())]);
        send(&mut stack, &mut link, 12, FAR, b"three").unwrap();
        assert_eq!(text_of(&link.take()).2, b"three");
        // Neighbors are reached without the router.
        send(&mut stack, &mut link, 12, End { address: OWN + 1, port: 5 }, b"x").unwrap();
        assert_eq!(link.take()[38..42], (OWN + 1).to_be_bytes());
        send(&mut stack, &mut link, 12, End { address: !0, port: 5 }, b"all").unwrap();
        assert_eq!(text_of(&link.take()).0, EVERYONE);
    }

    #[test]
    fn a_neighbor_that_does_not_answer_is_forgotten() {
        let (mut stack, mut link) = ready();
        send(&mut stack, &mut link, 0, FAR, b"lost").unwrap();
        for second in 1..3 {
            stack.poll(&mut link, second * SECOND - 1, 0);
            stack.poll(&mut link, second * SECOND, 0);
            assert_eq!(link.sent.len(), second as usize + 1);
        }
        stack.poll(&mut link, 3 * SECOND, 0);
        assert_eq!(link.sent.len(), 3);
        assert!(stack.waiting.iter().all(|waiting| waiting.neighbor == 0));
        assert!(stack.neighbors.iter().all(|neighbor| *neighbor == Neighbor::Free));
    }

    #[test]
    fn an_old_hardware_address_is_used_while_it_is_checked() {
        let (mut stack, mut link) = ready();
        stack.receive(&mut link, 0, &arp(1, ROUTER, ROUTER_MAC, OWN, EVERYONE), nobody);
        assert_eq!(link.take()[..42], arp(2, OWN, MAC, ROUTER, ROUTER_MAC)[..42].iter().enumerate()
            .map(|(at, byte)| if (32..38).contains(&at) { ROUTER_MAC[at - 32] } else { *byte }).collect::<Vec<_>>());
        send(&mut stack, &mut link, FRESH, FAR, b"now").unwrap();
        assert_eq!(link.sent.len(), 2);
        assert_eq!(link.sent[0][..6], ROUTER_MAC);
        assert_eq!(text_of(&link.sent[1]), (ROUTER_MAC, FAR, b"now".to_vec()));
        link.sent.clear();
        send(&mut stack, &mut link, 3 * FRESH, FAR, b"later").unwrap();
        assert_eq!(link.take()[..6], EVERYONE);
    }

    #[test]
    fn datagrams_reach_programs_and_others_are_refused() {
        let (mut stack, mut link) = ready();
        stack.receive(&mut link, 0, &arp(2, ROUTER, ROUTER_MAC, OWN, MAC), nobody);
        stack.receive(&mut link, 0, &arp(1, ROUTER, ROUTER_MAC, OWN, MAC), nobody);
        link.sent.clear();
        let to = End { address: OWN, port: 1000 };
        let frame = datagram(FAR, to, b"answer");
        let mut got = Vec::new();
        stack.receive(&mut link, 1, &frame, |from, to, arrival| {
            if let Arrival::Datagram(data) = arrival {
                got.push((from, to, data.to_vec()));
            }
            true
        });
        assert_eq!(got, [(FAR, to, b"answer".to_vec())]);
        assert!(link.sent.is_empty());
        stack.receive(&mut link, 1, &frame, nobody);
        let refusal = link.take();
        let packet = read_ipv4(&refusal[ETHERNET..]).unwrap();
        assert_eq!((packet.protocol, packet.target, packet.data[0], packet.data[1]), (1, FAR.address, 3, 3));
        assert_eq!(checksum(add(0, packet.data)), 0);
        assert_eq!(packet.data[8..], frame[ETHERNET..DATA]);
        // The same kind of message about a datagram of this computer.
        let mut lost = datagram(to, FAR, b"question");
        lost.truncate(DATA);
        let mut other = vec![0; ETHERNET + IPV4];
        other.extend([3, 3, 0, 0, 0, 0, 0, 0]);
        other.extend(&lost[ETHERNET..]);
        let sum = checksum(add(0, &other[ETHERNET + IPV4..]));
        put(&mut other, ETHERNET + IPV4 + 2, &sum.to_be_bytes());
        write_ethernet(&mut other, MAC, ROUTER_MAC, KIND_IPV4);
        write_ipv4(&mut other, ROUTER, OWN, 1, 36);
        let mut refused = None;
        stack.receive(&mut link, 1, &other, |from, to, arrival| {
            refused = matches!(arrival, Arrival::Refused).then_some((from, to));
            true
        });
        assert_eq!(refused, Some((FAR, to)));
    }

    #[test]
    fn segments_come_out_as_they_went_in() {
        let (mut stack, mut link) = ready();
        stack.receive(&mut link, 0, &arp(1, ROUTER, ROUTER_MAC, OWN, MAC), nobody);
        link.sent.clear();
        let mut bytes = Bytes::EMPTY;
        assert!(bytes.write(0, 9, |place, done, part| {
            // SAFETY: the place has room for `part` bytes.
            unsafe { core::ptr::copy_nonoverlapping(b"some data"[done..].as_ptr(), place, part) };
        }));
        let segment = Segment { sequence: 1, confirmed: 2, flags: 16, window: 3, most: None, scale: None };
        let own = End { address: OWN, port: 1000 };
        assert!(stack.send_segment(&mut link, 1, own, FAR, &segment, &bytes, 5, 4));
        let mut frame = link.take();
        let packet = read_ipv4(&frame[ETHERNET..]).unwrap();
        assert_eq!((packet.source, packet.target, packet.protocol), (OWN, FAR.address, 6));
        assert_eq!(segment_checksum(OWN, FAR.address, packet.data), 0);
        // Send it back with the ends exchanged, which keeps the checksum.
        write_ipv4(&mut frame, FAR.address, OWN, 6, 24);
        write_ethernet(&mut frame, MAC, ROUTER_MAC, KIND_IPV4);
        let mut got = None;
        stack.receive(&mut link, 1, &frame, |from, to, arrival| {
            if let Arrival::Segment(header, data) = arrival {
                got = Some((from.address, to.address, header, data));
            }
            true
        });
        assert_eq!(got, Some((FAR.address, OWN, segment, &b"data"[..])));
        frame[ETHERNET + IPV4 + 21] ^= 1;
        stack.receive(&mut link, 1, &frame, |_, _, _| panic!());
        bytes.free();
        link.full = true;
        assert!(!stack.send_segment(&mut link, 1, own, FAR, &segment, &bytes, 0, 0));
    }

    #[test]
    fn a_ping_is_answered() {
        let (mut stack, mut link) = ready();
        stack.receive(&mut link, 0, &arp(1, ROUTER, ROUTER_MAC, OWN, MAC), nobody);
        link.sent.clear();
        let mut ping = vec![0; ETHERNET + IPV4];
        ping.extend([8, 0, 0, 0, 1, 2, 3, 4, b'h', b'i', b'!']);
        let sum = checksum(add(0, &ping[34..]));
        put(&mut ping, 36, &sum.to_be_bytes());
        write_ethernet(&mut ping, MAC, ROUTER_MAC, KIND_IPV4);
        write_ipv4(&mut ping, ROUTER, OWN, 1, 11);
        stack.receive(&mut link, 1, &ping, nobody);
        let pong = link.take();
        let packet = read_ipv4(&pong[ETHERNET..]).unwrap();
        assert_eq!((packet.source, packet.target, packet.data[0]), (OWN, ROUTER, 0));
        assert_eq!(packet.data[4..], ping[38..]);
        assert_eq!(checksum(add(0, packet.data)), 0);
    }

    #[test]
    fn a_group_is_heard_until_it_is_left() {
        const GROUP: u32 = 0xE000_00FB;
        let (mut stack, mut link) = ready();
        let to = End { address: GROUP, port: 5353 };
        let mut frame = datagram(FAR, to, b"who?");
        put(&mut frame, 0, &mac_of(GROUP));
        let mut heard = |stack: &mut Stack, link: &mut Fake, frame: &[u8]| {
            let mut count = 0;
            stack.receive(link, 1, frame, |_, target, _| {
                assert_eq!(target, to);
                count += 1;
                false
            });
            count
        };
        assert_eq!(heard(&mut stack, &mut link, &frame), 0);
        // Joining twice is told once.
        for _ in 0..2 {
            stack.join(&mut link, GROUP);
        }
        let news = link.take();
        assert_eq!((news[..6].to_vec(), link.hears_groups), (mac_of(GROUP).to_vec(), true));
        // Nobody receives at the port, but the sender is not told.
        assert_eq!(heard(&mut stack, &mut link, &frame), 1);
        assert!(link.sent.is_empty());

        for (group, count) in [(0u32, 1), (GROUP, 1), (GROUP + 1, 0)] {
            let mut question = vec![0; ETHERNET + IPV4];
            question.extend([0x11, 100, 0, 0]);
            question.extend(group.to_be_bytes());
            let sum = checksum(add(0, &question[34..]));
            put(&mut question, 36, &sum.to_be_bytes());
            write_ethernet(&mut question, mac_of(groups::ALL_COMPUTERS), ROUTER_MAC, KIND_IPV4);
            write_ipv4(&mut question, ROUTER, groups::ALL_COMPUTERS, 2, 8);
            assert_eq!(heard(&mut stack, &mut link, &question), 0);
            assert_eq!(link.sent.len(), count, "{group:x}");
            assert!(link.sent.drain(..).all(|answer| answer == news));
        }

        stack.send_datagram(&mut link, 1, 1000, to, 1, 2, |data| data.copy_from_slice(b"me")).unwrap();
        let sent = link.take();
        assert_eq!((text_of(&sent), sent[ETHERNET + 8]), ((mac_of(GROUP), to, b"me".to_vec()), 1));

        stack.leave(&mut link, GROUP);
        stack.leave(&mut link, GROUP);
        assert_eq!((link.take()[38], link.hears_groups), (0x17, false));
        assert_eq!(heard(&mut stack, &mut link, &frame), 0);
    }

    #[test]
    fn broken_and_foreign_frames_do_nothing() {
        let (mut stack, mut link) = ready();
        let good = datagram(FAR, End { address: OWN, port: 1000 }, b"answer");
        for length in 0..good.len() {
            stack.receive(&mut link, 1, &good[..length], |_, _, _| panic!());
        }
        for (at, byte) in [(0, 4), (12, 9), (ETHERNET, 0x46), (ETHERNET + 6, 0x20), (ETHERNET + 19, 1), (DATA, 0)] {
            let mut frame = good.clone();
            frame[at] = byte;
            stack.receive(&mut link, 1, &frame, |_, _, _| panic!());
        }
        assert!(link.sent.is_empty());
        link.full = true;
        assert_eq!(send(&mut stack, &mut link, 1, FAR, b"x"), Err(ENOBUFS));
        assert_eq!(stack.send_datagram(&mut link, 1, 1, FAR, LIFE, MOST_DATA + 1, |_| {}), Err(EMSGSIZE));
    }
}
