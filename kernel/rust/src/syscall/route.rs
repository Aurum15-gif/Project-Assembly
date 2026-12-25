//! What programs can learn about the network card, its address and the way to other
//! networks: the messages of `NETLINK_ROUTE` sockets, and the older `ioctl` calls.
//!
//! There are at most two interfaces, `lo` and `eth0`. Programs cannot change them.

use crate::net::kernel as network;

const EPERM: i64 = -1;
const ENODEV: i64 = -19;
const EINVAL: i64 = -22;
const EOPNOTSUPP: i64 = -95;
const EADDRNOTAVAIL: i64 = -99;
const ENETUNREACH: i64 = -101;

/// The groups that news go to, as bits.
pub const LINK_NEWS: u32 = 1;
pub const ADDRESS_NEWS: u32 = 1 << 4;
pub const ROUTE_NEWS: u32 = 1 << 6;

const HEADER: usize = 16;
/// The longest answer, and the longest request. A list of everything takes 500 bytes.
pub const LONGEST: usize = 1024;

const ERROR: u16 = 2;
const DONE: u16 = 3;
const NEW_LINK: u16 = 16;
const GET_LINK: u16 = 18;
const NEW_ADDRESS: u16 = 20;
const GET_ADDRESS: u16 = 22;
const NEW_ROUTE: u16 = 24;
const GET_ROUTE: u16 = 26;
/// From the first message that adds something to the one that removes it.
const TO_DELETE: u16 = 1;

const MANY: u16 = 2;
const WANTS_CONFIRMATION: u16 = 4;
const CAPPED: u16 = 0x100;
const LIST: u16 = 0x300;

const AF_INET: u8 = 2;
const AF_PACKET: u8 = 17;
const LOOPBACK: u32 = 0x7F00_0001;
pub(super) const LOOPBACK_INDEX: u32 = 1;
pub(super) const CARD_INDEX: u32 = 2;

const UP: u32 = 1;
const BROADCAST: u32 = 2;
const IS_LOOPBACK: u32 = 8;
const RUNNING: u32 = 0x40;
const MULTICAST: u32 = 0x1000;
const CONNECTED: u32 = 0x1_0000;

/// The network card and what the network lets this computer use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Card {
    pub mac: [u8; 6],
    /// Zero without an address.
    pub address: u32,
    pub mask: u32,
    /// Zero if there is none.
    pub router: u32,
}

impl Card {
    fn broadcast(&self) -> u32 {
        self.address | !self.mask
    }
}

/// The card and its state now.
pub fn card() -> Option<Card> {
    let mac = network::mac()?;
    let lease = network::lease();
    let (address, mask, router) = lease.map_or((0, 0, 0), |lease| (lease.address, lease.mask, lease.router));
    Some(Card { mac, address, mask, router })
}

/// What the program's network has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Own {
    /// It leads nowhere, not even to itself.
    Alone,
    With(Option<Card>),
}

impl Own {
    fn interfaces(self) -> [Option<Interface>; 2] {
        let card = match self {
            Self::With(card) => card,
            Self::Alone => None,
        };
        let up = if self == Self::Alone { 0 } else { UP | RUNNING | CONNECTED };
        let loopback = Interface {
            index: LOOPBACK_INDEX, name: *b"lo\0\0\0", kind: 772, flags: IS_LOOPBACK | up, longest: 65536, mac: [0; 6],
            broadcast_mac: [0; 6], address: if up == 0 { 0 } else { LOOPBACK }, mask: 0xFF00_0000, broadcast: 0,
        };
        [Some(loopback), card.map(|card| Interface {
            index: CARD_INDEX, name: *b"eth0\0", kind: 1,
            // The kernel knows the state of the cable only by the address.
            flags: UP | BROADCAST | MULTICAST | if card.address != 0 { RUNNING | CONNECTED } else { 0 },
            longest: 1500, mac: card.mac, broadcast_mac: [0xFF; 6], address: card.address, mask: card.mask,
            broadcast: card.broadcast(),
        })]
    }
}

#[derive(Clone, Copy)]
struct Interface {
    index: u32,
    /// With at least one NUL at the end.
    name: [u8; 5],
    kind: u16,
    flags: u32,
    /// The longest packet.
    longest: u32,
    mac: [u8; 6],
    broadcast_mac: [u8; 6],
    address: u32,
    mask: u32,
    broadcast: u32,
}

/// The text before the first NUL.
fn word(text: &[u8]) -> &[u8] {
    text.split(|&byte| byte == 0).next().unwrap_or(&[])
}

impl Interface {
    fn has_name(&self, name: &[u8]) -> bool {
        word(&self.name) == word(name)
    }

    /// The name with one NUL.
    fn name(&self) -> &[u8] {
        self.name.get(..=word(&self.name).len()).unwrap_or(&[])
    }
}

/// What a message can be about.
enum Item {
    Link(Interface),
    Address(Interface),
    Route(Route),
}

/// Some messages, one after the other.
struct Messages {
    bytes: [u8; LONGEST],
    length: usize,
    /// Where the current one starts.
    start: usize,
}

impl Messages {
    const NONE: Self = Self { bytes: [0; LONGEST], length: 0, start: 0 };

    fn put(&mut self, part: &[u8]) {
        if let Some(place) = self.bytes.get_mut(self.length..self.length + part.len()) {
            place.copy_from_slice(part);
            self.length += part.len();
        }
    }

    /// Zeros up to the next multiple of four, which a new message has everywhere.
    fn pad(&mut self) {
        self.length = self.length.next_multiple_of(4).min(LONGEST);
    }

    fn begin(&mut self, kind: u16, flags: u16, sequence: u32, port: u32) {
        self.start = self.length;
        self.put(&[0; 4]);
        self.put(&kind.to_le_bytes());
        self.put(&flags.to_le_bytes());
        self.put(&sequence.to_le_bytes());
        self.put(&port.to_le_bytes());
    }

    fn attribute(&mut self, kind: u16, value: &[u8]) {
        self.put(&(value.len() as u16 + 4).to_le_bytes());
        self.put(&kind.to_le_bytes());
        self.put(value);
        self.pad();
    }

    /// An address in the order of the network.
    fn address(&mut self, kind: u16, address: u32) {
        self.attribute(kind, &address.to_be_bytes());
    }

    fn number(&mut self, kind: u16, number: u32) {
        self.attribute(kind, &number.to_le_bytes());
    }

    fn end(&mut self) {
        let length = (self.length - self.start) as u32;
        if let Some(place) = self.bytes.get_mut(self.start..self.start + 4) {
            place.copy_from_slice(&length.to_le_bytes());
        }
    }

    fn whole(&mut self, kind: u16, flags: u16, sequence: u32, port: u32, item: Item) {
        self.begin(kind, flags, sequence, port);
        match item {
            Item::Link(of) => self.link(&of),
            Item::Address(of) => self.own_address(&of),
            Item::Route(route) => self.route(&route),
        }
        self.end();
    }

    fn text(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    fn link(&mut self, of: &Interface) {
        const UNKNOWN: u8 = 0;
        const DOWN: u8 = 2;
        const WORKS: u8 = 6;
        self.put(&[0, 0]);
        self.put(&of.kind.to_le_bytes());
        for word in [of.index, of.flags, 0] {
            self.put(&word.to_le_bytes());
        }
        let connected = of.flags & CONNECTED != 0;
        self.attribute(3, of.name());
        self.number(4, of.longest);
        self.attribute(16, &[match (of.flags & IS_LOOPBACK != 0, connected) {
            (true, true) => UNKNOWN,
            (_, true) => WORKS,
            _ => DOWN,
        }]);
        self.attribute(33, &[u8::from(connected)]);
        self.attribute(1, &of.mac);
        self.attribute(2, &of.broadcast_mac);
    }

    fn own_address(&mut self, of: &Interface) {
        const PERMANENT: u8 = 0x80;
        const HERE: u8 = 254;
        let scope = if of.flags & IS_LOOPBACK != 0 { HERE } else { 0 };
        self.put(&[AF_INET, of.mask.leading_ones() as u8, PERMANENT, scope]);
        self.put(&of.index.to_le_bytes());
        self.address(1, of.address);
        self.address(2, of.address);
        if of.broadcast != 0 {
            self.address(4, of.broadcast);
        }
        self.attribute(3, of.name());
        self.number(8, PERMANENT.into());
    }

    fn route(&mut self, route: &Route) {
        // The table, who made the route, how far it goes, and its kind.
        let [table, by, scope, kind] = if route.interface == LOOPBACK_INDEX {
            [255, 2, 254, 2]
        } else if route.router != 0 {
            [254, 16, 0, 1]
        } else {
            [254, 2, 253, 1]
        };
        self.put(&[AF_INET, route.length, 0, 0, table, by, scope, kind, 0, 0, 0, 0]);
        self.number(15, table.into());
        if route.length != 0 {
            self.address(1, route.target);
        }
        if route.router != 0 {
            self.address(5, route.router);
        }
        self.address(7, route.own);
        self.number(4, route.interface);
    }
}

struct Route {
    target: u32,
    /// How many bits of the target count.
    length: u8,
    /// Zero if the target is reached directly.
    router: u32,
    own: u32,
    interface: u32,
}

/// The way to everything, and the one to the network of the card.
fn routes(own: Own) -> [Option<Route>; 2] {
    let Own::With(Some(card)) = own else { return [None, None] };
    if card.address == 0 {
        return [None, None];
    }
    let route = |target, length, router| Route { target, length, router, own: card.address, interface: CARD_INDEX };
    [
        (card.router != 0).then(|| route(0, 0, card.router)),
        Some(route(card.address & card.mask, card.mask.leading_ones() as u8, 0)),
    ]
}

/// The way to one address.
fn route_to(own: Own, target: u32) -> Option<Route> {
    let Own::With(card) = own else { return None };
    let own_address = card.map_or(0, |card| card.address);
    let route = |router, own, interface| Some(Route { target, length: 32, router, own, interface });
    if target >> 24 == 127 {
        return route(0, LOOPBACK, LOOPBACK_INDEX);
    }
    let card = card.filter(|_| own_address != 0)?;
    if target == own_address {
        return route(0, own_address, LOOPBACK_INDEX);
    }
    if target == !0 || (target ^ own_address) & card.mask == 0 {
        return route(0, own_address, CARD_INDEX);
    }
    if card.router == 0 { None } else { route(card.router, own_address, CARD_INDEX) }
}

fn half(bytes: &[u8], at: usize) -> Option<u16> {
    bytes.get(at..at + 2)?.try_into().ok().map(u16::from_le_bytes)
}

fn whole(bytes: &[u8], at: usize) -> Option<u32> {
    bytes.get(at..at + 4)?.try_into().ok().map(u32::from_le_bytes)
}

/// The value of an attribute of this kind.
fn find(mut attributes: &[u8], wanted: u16) -> Option<&[u8]> {
    loop {
        let length = usize::from(half(attributes, 0)?);
        if length < 4 {
            return None;
        }
        if half(attributes, 2)? == wanted {
            return attributes.get(4..length);
        }
        attributes = attributes.get(length.next_multiple_of(4)..)?;
    }
}

/// Answer what a program has sent to the kernel. `port` is the number of its
/// socket, and `may_change` whether it has the right to change the network. Every
/// request that wants one gets one answer.
pub fn answer(mut requests: &[u8], port: u32, own: Own, may_change: bool, mut give: impl FnMut(&[u8])) {
    while let (Some(length), Some(kind), Some(flags), Some(sequence)) =
        (whole(requests, 0), half(requests, 4), half(requests, 6), whole(requests, 8))
    {
        let Some(request) = requests.get(..length as usize).filter(|request| request.len() >= HEADER) else { return };
        requests = requests.get(request.len().next_multiple_of(4)..).unwrap_or(&[]);
        // Messages below this number ask for nothing.
        if kind < NEW_LINK {
            continue;
        }
        let mut messages = Messages::NONE;
        let result = respond(&mut messages, request, kind, flags, sequence, port, own, may_change);
        if let (Ok(()), 0) = (result, flags & WANTS_CONFIRMATION) {
            if messages.length != 0 {
                give(messages.text());
            }
            continue;
        }
        if result.is_err() {
            messages = Messages::NONE;
        }
        // Lists end with a message of their own.
        if messages.length == 0 || flags & LIST != LIST {
            messages.begin(ERROR, CAPPED, sequence, port);
            messages.put(&(result.err().unwrap_or(0) as i32).to_le_bytes());
            messages.put(request.get(..HEADER).unwrap_or(&[]));
            messages.end();
        }
        give(messages.text());
    }
}

fn respond(
    messages: &mut Messages, request: &[u8], kind: u16, flags: u16, sequence: u32, port: u32, own: Own,
    may_change: bool,
) -> Result<(), i64> {
    let body = request.get(HEADER..).unwrap_or(&[]);
    // The third kind of every four asks, and the others change something.
    if kind % 4 != GET_LINK % 4 && !may_change {
        return Err(EPERM);
    }
    let interfaces = || own.interfaces().into_iter().flatten();
    if flags & LIST == LIST && matches!(kind, GET_LINK | GET_ADDRESS | GET_ROUTE) {
        let family = body.first().copied().unwrap_or(0);
        let wanted = family == 0 || family == AF_INET || kind == GET_LINK && family == AF_PACKET;
        if wanted {
            // Every answer has the number before that of its question.
            let mut one = |item| messages.whole(kind - 2, MANY, sequence, port, item);
            match kind {
                GET_LINK => interfaces().for_each(|of| one(Item::Link(of))),
                GET_ADDRESS => interfaces().filter(|of| of.address != 0).for_each(|of| one(Item::Address(of))),
                _ => routes(own).into_iter().flatten().for_each(|route| one(Item::Route(route))),
            }
        }
        messages.begin(DONE, MANY, sequence, port);
        messages.put(&[0; 4]);
        messages.end();
        return Ok(());
    }
    match kind {
        GET_LINK => {
            let index = whole(body, 4).ok_or(EINVAL)?;
            let name = body.get(16..).and_then(|attributes| find(attributes, 3));
            if index == 0 && name.is_none() {
                return Err(EINVAL);
            }
            let is_wanted = |of: &Interface| if index != 0 { of.index == index } else { name.is_some_and(|name| of.has_name(name)) };
            let of = interfaces().find(is_wanted).ok_or(ENODEV)?;
            messages.whole(NEW_LINK, 0, sequence, port, Item::Link(of));
        }
        GET_ROUTE => {
            if body.first() != Some(&AF_INET) {
                return Err(EOPNOTSUPP);
            }
            let target = body.get(12..).and_then(|attributes| find(attributes, 1)).and_then(|value| value.get(..4)?.try_into().ok());
            let route = route_to(own, target.map_or(0, u32::from_be_bytes)).ok_or(ENETUNREACH)?;
            messages.whole(NEW_ROUTE, 0, sequence, port, Item::Route(route));
        }
        _ => return Err(EOPNOTSUPP),
    }
    Ok(())
}

/// Tell what is different about the card: `give` gets a group and a message for it.
pub fn news(before: Card, now: Card, mut give: impl FnMut(u32, &[u8])) {
    let [before, now] = [before, now].map(|card| Own::With(Some(card)));
    let card = |own: Own| own.interfaces()[1];
    let (Some(old), Some(new)) = (card(before), card(now)) else { return };
    let mut tell = |group, kind, item| {
        let mut messages = Messages::NONE;
        messages.whole(kind, 0, 0, 0, item);
        give(group, messages.text());
    };
    if old.address != 0 {
        for route in routes(before).into_iter().flatten() {
            tell(ROUTE_NEWS, NEW_ROUTE + TO_DELETE, Item::Route(route));
        }
        tell(ADDRESS_NEWS, NEW_ADDRESS + TO_DELETE, Item::Address(old));
    }
    if old.flags != new.flags {
        tell(LINK_NEWS, NEW_LINK, Item::Link(new));
    }
    if new.address != 0 {
        tell(ADDRESS_NEWS, NEW_ADDRESS, Item::Address(new));
        // The network of the card has to be known before its router.
        for route in routes(now).into_iter().rev().flatten() {
            tell(ROUTE_NEWS, NEW_ROUTE, Item::Route(route));
        }
    }
}

/// The size of an `ifreq`: a name and a value.
pub const REQUEST: usize = 40;
const NAME: usize = 16;

/// An address as programs have it in a `sockaddr`.
fn internet(address: u32) -> [u8; 24] {
    let mut value = [0; 24];
    let [a, b, c, d] = address.to_be_bytes();
    let [family, ..] = &mut value;
    *family = AF_INET;
    if let Some(place) = value.get_mut(4..8) {
        place.copy_from_slice(&[a, b, c, d]);
    }
    value
}

fn number(number: u32) -> [u8; 24] {
    let mut value = [0; 24];
    if let Some(place) = value.get_mut(..4) {
        place.copy_from_slice(&number.to_le_bytes());
    }
    value
}

/// Whether `control` knows this `ioctl`.
pub const fn is_known(command: u32) -> bool {
    matches!(command, 0x8910 | 0x8913 | 0x8915 | 0x8919 | 0x891B | 0x8921 | 0x8927 | 0x8933 | 0x8942)
}

/// Fill in what an `ioctl` about one interface asks for.
pub fn control(command: u32, request: &mut [u8; REQUEST], own: Own) -> Result<(), i64> {
    let interfaces = || own.interfaces().into_iter().flatten();
    if command == 0x8910 {
        let index = whole(request, NAME).unwrap_or(0);
        let of = interfaces().find(|of| of.index == index).ok_or(ENODEV)?;
        let (name, _) = request.split_at_mut(NAME);
        name.fill(0);
        name.iter_mut().zip(of.name()).for_each(|(place, &byte)| *place = byte);
        return Ok(());
    }
    let of = interfaces().find(|of| of.has_name(request.get(..NAME).unwrap_or(&[]))).ok_or(ENODEV)?;
    if of.address == 0 && matches!(command, 0x8915 | 0x8919 | 0x891B) {
        return Err(EADDRNOTAVAIL);
    }
    let value = match command {
        // There are only 16 bits for these.
        0x8913 => number(of.flags & 0xFFFF),
        0x8915 => internet(of.address),
        0x8919 => internet(of.broadcast),
        0x891B => internet(of.mask),
        0x8921 => number(of.longest),
        0x8927 => {
            let mut value = number(of.kind.into());
            value.iter_mut().skip(2).zip(of.mac).for_each(|(place, byte)| *place = byte);
            value
        }
        0x8933 => number(of.index),
        // No frame waits for the card outside its own memory.
        0x8942 => number(0),
        _ => return Err(EINVAL),
    };
    let (_, place) = request.split_at_mut(NAME);
    place.copy_from_slice(&value);
    Ok(())
}

/// The interfaces with an address, as `SIOCGIFCONF` lists them.
pub fn configured(own: Own) -> impl Iterator<Item = [u8; REQUEST]> {
    own.interfaces().into_iter().flatten().filter(|of| of.address != 0).map(|of| {
        let mut record = [0; REQUEST];
        let (name, value) = record.split_at_mut(NAME);
        name.iter_mut().zip(of.name()).for_each(|(place, &byte)| *place = byte);
        value.copy_from_slice(&internet(of.address));
        record
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{vec, vec::Vec};

    const WITH_ADDRESS: Card = Card {
        mac: [0x52, 0x54, 0, 1, 2, 3], address: 0x0A00_020F, mask: 0xFFFF_FF00, router: 0x0A00_0202,
    };
    const WITHOUT: Card = Card { address: 0, mask: 0, router: 0, ..WITH_ADDRESS };
    const OWN: Own = Own::With(Some(WITH_ADDRESS));

    fn request(kind: u16, flags: u16, body: &[u8]) -> Vec<u8> {
        let mut bytes = (16 + body.len() as u32).to_le_bytes().to_vec();
        bytes.extend(kind.to_le_bytes());
        bytes.extend((flags | 1).to_le_bytes());
        bytes.extend([9, 0, 0, 0, 0, 0, 0, 0]);
        bytes.extend(body);
        bytes.resize(bytes.len().next_multiple_of(4), 0);
        bytes
    }

    /// The kinds and bodies of all messages in the answers.
    fn ask(own: Own, may_change: bool, requests: &[u8]) -> Vec<(u16, Vec<u8>)> {
        let mut found = vec![];
        answer(requests, 77, own, may_change, |mut text| {
            while !text.is_empty() {
                let length = whole(text, 0).unwrap() as usize;
                assert_eq!((whole(text, 8), whole(text, 12)), (Some(9), Some(77)));
                found.push((half(text, 4).unwrap(), text[16..length].to_vec()));
                text = &text[length..];
            }
        });
        found
    }

    fn error(answers: &[(u16, Vec<u8>)]) -> i32 {
        assert_eq!((answers.len(), answers[0].0), (1, ERROR));
        i32::from_le_bytes(answers[0].1[..4].try_into().unwrap())
    }

    #[test]
    fn interfaces_are_listed_with_their_addresses() {
        let links = ask(OWN, false, &request(GET_LINK, LIST, &[0; 16]));
        assert_eq!(links.iter().map(|link| link.0).collect::<Vec<_>>(), [NEW_LINK, NEW_LINK, DONE]);
        assert_eq!(find(&links[0].1[16..], 3), Some(&b"lo\0"[..]));
        assert_eq!(find(&links[1].1[16..], 3), Some(&b"eth0\0"[..]));
        assert_eq!(find(&links[1].1[16..], 1), Some(&WITH_ADDRESS.mac[..]));
        assert_eq!(whole(&links[1].1, 8), Some(0x11043));
        let addresses = ask(OWN, false, &request(GET_ADDRESS, LIST, &[0]));
        assert_eq!(addresses.len(), 3);
        assert_eq!(addresses[1].1[..8], [AF_INET, 24, 0x80, 0, 2, 0, 0, 0]);
        assert_eq!(find(&addresses[1].1[8..], 2), Some(&[10, 0, 2, 15][..]));
        assert_eq!(find(&addresses[1].1[8..], 4), Some(&[10, 0, 2, 255][..]));
        // There are no addresses of another family.
        let others = ask(OWN, false, &request(GET_ADDRESS, LIST, &[10]));
        assert_eq!((others.len(), others[0].0), (1, DONE));
    }

    #[test]
    fn a_network_of_its_own_has_nothing_that_works() {
        let links = ask(Own::Alone, false, &request(GET_LINK, LIST, &[0]));
        assert_eq!((links.len(), whole(&links[0].1, 8)), (2, Some(IS_LOOPBACK)));
        for kind in [GET_ADDRESS, GET_ROUTE] {
            assert_eq!(ask(Own::Alone, false, &request(kind, LIST, &[0])).len(), 1);
        }
        assert_eq!(configured(Own::Alone).count(), 0);
        assert_eq!(ask(Own::With(None), false, &request(GET_ADDRESS, LIST, &[0])).len(), 2);
    }

    #[test]
    fn one_interface_is_found_by_number_or_name() {
        let mut body = [0; 16];
        body[4] = 2;
        let by_number = ask(OWN, false, &request(GET_LINK, 0, &body));
        body[4] = 0;
        let mut named = body.to_vec();
        named.extend([9, 0, 3, 0]);
        named.extend(b"eth0\0");
        assert_eq!(ask(OWN, false, &request(GET_LINK, 0, &named)), by_number);
        assert_eq!(by_number.len(), 1);
        assert_eq!(i64::from(error(&ask(OWN, false, &request(GET_LINK, 0, &body)))), EINVAL);
        body[4] = 3;
        assert_eq!(i64::from(error(&ask(OWN, false, &request(GET_LINK, 0, &body)))), ENODEV);
    }

    #[test]
    fn routes_lead_through_the_router_or_not() {
        let to = |own, target: [u8; 4]| {
            let mut body = vec![AF_INET, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8, 0, 1, 0];
            body.extend(target);
            ask(own, false, &request(GET_ROUTE, 0, &body))
        };
        let part = |answers: &[(u16, Vec<u8>)], kind| find(&answers[0].1[12..], kind).map(<[u8]>::to_vec);
        let away = to(OWN, [1, 1, 1, 1]);
        assert_eq!((part(&away, 5), part(&away, 4)), (Some(vec![10, 0, 2, 2]), Some(vec![2, 0, 0, 0])));
        let near = to(OWN, [10, 0, 2, 3]);
        assert_eq!((part(&near, 5), part(&near, 7)), (None, Some(vec![10, 0, 2, 15])));
        for own in [[127, 0, 0, 1], [10, 0, 2, 15]] {
            assert_eq!(part(&to(OWN, own), 4), Some(vec![1, 0, 0, 0]));
        }
        for own in [Own::Alone, Own::With(None), Own::With(Some(WITHOUT))] {
            assert_eq!(i64::from(error(&to(own, [1, 1, 1, 1]))), ENETUNREACH);
        }
        assert_eq!(ask(OWN, false, &request(GET_ROUTE, LIST, &[0])).len(), 3);
    }

    #[test]
    fn changes_are_refused() {
        for (may_change, wanted) in [(false, EPERM), (true, EOPNOTSUPP)] {
            assert_eq!(i64::from(error(&ask(OWN, may_change, &request(NEW_ADDRESS, 4, &[0; 8])))), wanted);
        }
    }

    #[test]
    fn several_and_broken_requests() {
        let mut both = request(GET_ADDRESS, LIST, &[0]);
        both.extend(request(GET_LINK, LIST, &[0]));
        assert_eq!(ask(OWN, false, &both).len(), 6);
        // One that wants a confirmation gets it after what it asked for.
        let mut body = [0; 16];
        body[4] = 1;
        let kinds: Vec<_> = ask(OWN, false, &request(GET_LINK, 4, &body)).iter().map(|answer| answer.0).collect();
        assert_eq!(kinds, [NEW_LINK, ERROR]);
        for length in 0..both.len() {
            ask(OWN, false, &both[..length]);
        }
        for length in [0u32, 15, 4000, u32::MAX] {
            let mut broken = request(GET_LINK, LIST, &[0]);
            broken[..4].copy_from_slice(&length.to_le_bytes());
            assert_eq!(ask(OWN, false, &broken), []);
        }
        // An attribute that claims no length ends the search.
        assert_eq!(find(&[0; 8], 3), None);
        assert_eq!(find(&[200, 0, 3, 0, 1], 3), None);
    }

    #[test]
    fn news_tell_what_came_and_went() {
        let told = |before, now| {
            let mut found = vec![];
            news(before, now, |group, text| found.push((group, half(text, 4).unwrap())));
            found
        };
        let came = [(LINK_NEWS, NEW_LINK), (ADDRESS_NEWS, NEW_ADDRESS), (ROUTE_NEWS, NEW_ROUTE), (ROUTE_NEWS, NEW_ROUTE)];
        assert_eq!(told(WITHOUT, WITH_ADDRESS), came);
        let went = [(ROUTE_NEWS, 25), (ROUTE_NEWS, 25), (ADDRESS_NEWS, 21), (LINK_NEWS, NEW_LINK)];
        assert_eq!(told(WITH_ADDRESS, WITHOUT), went);
        assert_eq!(told(WITH_ADDRESS, Card { address: 0x0A00_0210, ..WITH_ADDRESS }).len(), 6);
    }

    #[test]
    fn controls_fill_in_the_request() {
        let named = |name: &[u8]| {
            let mut request = [0xEE; REQUEST];
            request[..16].fill(0);
            request[..name.len()].copy_from_slice(name);
            request
        };
        let run = |command, name: &[u8], own| {
            let mut request = named(name);
            control(command, &mut request, own).map(|()| request[16..].to_vec())
        };
        assert_eq!(run(0x8915, b"eth0", OWN).unwrap()[..8], [2, 0, 0, 0, 10, 0, 2, 15]);
        assert_eq!(run(0x891B, b"eth0", OWN).unwrap()[4..8], [255, 255, 255, 0]);
        assert_eq!(run(0x8927, b"eth0", OWN).unwrap()[..8], [1, 0, 0x52, 0x54, 0, 1, 2, 3]);
        assert_eq!(run(0x8913, b"lo", OWN).unwrap()[..4], [0x49, 0, 0, 0]);
        assert_eq!(run(0x8915, b"eth0", Own::With(Some(WITHOUT))), Err(EADDRNOTAVAIL));
        assert_eq!(run(0x8933, b"eth", OWN), Err(ENODEV));
        let mut request = [0xEE; REQUEST];
        request[16..20].copy_from_slice(&2u32.to_le_bytes());
        control(0x8910, &mut request, OWN).unwrap();
        assert_eq!(request[..16], *b"eth0\0\0\0\0\0\0\0\0\0\0\0\0");
        assert_eq!(configured(OWN).count(), 2);
    }
}
