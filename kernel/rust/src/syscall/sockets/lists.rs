//! `/proc/net/tcp`, `udp` and `unix`: which sockets there are, in the columns of Linux.
//! Programs find out with their numbers whose descriptors they are.

use super::{network, number, Address, Internet, Name, Network, Socket, Sockets, DATAGRAM, SOCKETS};
use super::super::system_files::{Line, Output};
use crate::namespaces::{self, Kind};
use crate::net::{packet::End, tcp::table::CONNECTIONS};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum List {
    Tcp,
    Udp,
    Unix,
}

const OPEN: u8 = 1;
const CLOSED: u8 = 7;

/// What a line about a socket of the internet tells.
struct Entry {
    place: usize,
    own: End,
    other: End,
    state: u8,
    /// The bytes on their way out and in.
    out: u32,
    ready: u32,
    user: u32,
    /// Zero if no program has it open.
    number: u32,
}

/// Linux writes these with capital letters.
fn push_hex(line: &mut Line, number: u32, digits: u32) {
    for digit in (0..digits).rev() {
        let digit = (number >> (digit * 4) & 15) as u8;
        line.push(&[if digit < 10 { b'0' + digit } else { b'A' - 10 + digit }]);
    }
}

/// Add a number with spaces in front.
fn push_column(line: &mut Line, number: u64, width: usize) {
    let mut digits = Line::<20>::EMPTY;
    digits.push_number(number, 10);
    for _ in digits.text().len()..width {
        line.push(b" ");
    }
    line.push(digits.text());
}

/// Lines have the same length, so that programs can count them.
fn fill(mut line: Line, width: usize) -> Line {
    while line.text().len() < width {
        line.push(b" ");
    }
    line.push(b"\n");
    line
}

fn title(list: List) -> Line {
    let mut line = <Line>::EMPTY;
    if list == List::Unix {
        line.push(b"Num       RefCount Protocol Flags    Type St Inode Path\n");
        return line;
    }
    if list == List::Udp {
        line.push(b" ");
    }
    line.push(b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode");
    if list == List::Udp {
        line.push(b" ref pointer drops");
    }
    fill(line, width(list))
}

fn width(list: List) -> usize {
    if list == List::Udp { 127 } else { 149 }
}

fn internet_line(list: List, entry: &Entry) -> Line {
    let mut line = <Line>::EMPTY;
    push_column(&mut line, entry.place as u64, if list == List::Udp { 5 } else { 4 });
    line.push(b": ");
    for end in [entry.own, entry.other] {
        push_hex(&mut line, end.address.swap_bytes(), 8);
        line.push(b":");
        push_hex(&mut line, end.port.into(), 4);
        line.push(b" ");
    }
    push_hex(&mut line, entry.state.into(), 2);
    line.push(b" ");
    push_hex(&mut line, entry.out, 8);
    line.push(b":");
    push_hex(&mut line, entry.ready, 8);
    // The timer and its repeats.
    line.push(b" 00:00000000 00000000 ");
    push_column(&mut line, entry.user.into(), 5);
    line.push(b"        0 ");
    line.push_number(entry.number.into(), 10);
    // Who uses it, and its address in the kernel, which nobody needs to know.
    line.push(b" 1 0000000000000000");
    line.push(if list == List::Udp { b" 0" } else { b" 0 0 0 10 -1" });
    fill(line, width(list))
}

fn unix_line(socket: &Socket, number: u32) -> Line {
    let mut line = <Line>::EMPTY;
    line.push(b"0000000000000000: ");
    push_hex(&mut line, socket.users + 1, 8);
    line.push(b" 00000000 ");
    push_hex(&mut line, if socket.listening { 0x10000 } else { 0 }, 8);
    line.push(b" ");
    push_hex(&mut line, socket.kind.into(), 4);
    line.push(if socket.peer != 0 { b" 03 " } else { b" 01 " });
    push_column(&mut line, number.into(), 5);
    push_name(&mut line, &socket.name);
    line.push(b"\n");
    line
}

/// Names of files end at the first NUL. The others begin with one.
fn push_name(line: &mut Line, name: &Name) {
    let bytes = name.bytes();
    let is_file = bytes.first().is_some_and(|&byte| byte != 0);
    for (place, &byte) in bytes.iter().enumerate() {
        if byte == 0 && is_file {
            break;
        }
        line.push(if place == 0 { b" " } else { b"" });
        line.push(&[if byte == 0 { b'@' } else { byte }]);
    }
}

fn end_of(address: Address) -> End {
    End { address: address.groups, port: address.port as u16 }
}

impl Sockets {
    /// The UDP socket at this place, if it has a port in the network.
    fn datagrams(&self, place: usize, own_network: Network) -> Option<Entry> {
        let socket = self.list.get(place)?;
        let Socket { used: true, kind: DATAGRAM, internet: Some(Internet { own, to, .. }), .. } = *socket else {
            return None;
        };
        (own.port != 0 && socket.network == own_network).then(|| Entry {
            place, own: end_of(own), other: end_of(to), state: if to.port == 0 { CLOSED } else { OPEN },
            out: 0, ready: socket.queue.used, user: socket.owner[1], number: number(place),
        })
    }

    fn unix(&self, place: usize, own_network: Network) -> Option<&Socket> {
        self.list.get(place).filter(|socket| {
            socket.used && socket.network == own_network
                && socket.netlink.is_none() && socket.internet.is_none() && socket.tcp.is_none()
        })
    }

    /// One more than the socket of every connection, or zero.
    fn owners(&self) -> [u16; CONNECTIONS] {
        let mut owners = [0; CONNECTIONS];
        for (place, socket) in self.list.iter().enumerate().filter(|(_, socket)| socket.used) {
            if let Some(owner) = socket.tcp.and_then(|connection| owners.get_mut(connection)) {
                *owner = place as u16 + 1;
            }
        }
        owners
    }
}

/// Write what the caller's network has.
pub fn push(list: List, output: &mut Output) {
    let own_network = namespaces::own().network;
    let sockets = super::sockets();
    output.push(title(list).text());
    if list == List::Tcp {
        let owners = sockets.owners();
        for (place, &owner) in owners.iter().enumerate() {
            let Some(shown) = network::tcp(|table, _, _| table.shown(place)) else { continue };
            if shown.network != own_network.number {
                continue;
            }
            let socket = usize::from(owner).checked_sub(1);
            let user = socket.and_then(|socket| sockets.list.get(socket)).map_or(0, |socket| socket.owner[1]);
            let entry = Entry {
                place, own: shown.own, other: shown.other, state: shown.state, out: shown.out, ready: shown.ready,
                user: namespaces::shown(Kind::User, user), number: socket.map_or(0, number),
            };
            output.push(internet_line(list, &entry).text());
        }
        return;
    }
    for place in 0..SOCKETS {
        if output.is_full() {
            return;
        }
        if list == List::Unix {
            if let Some(socket) = sockets.unix(place, own_network) {
                output.push(unix_line(socket, number(place)).text());
            }
        } else if let Some(mut entry) = sockets.datagrams(place, own_network) {
            entry.user = namespaces::shown(Kind::User, entry.user);
            output.push(internet_line(list, &entry).text());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::STREAM;
    use std::{boxed::Box, string::{String, ToString}, vec::Vec};

    fn text(line: Line) -> String {
        std::str::from_utf8(line.text()).unwrap().to_string()
    }

    #[test]
    fn lines_have_the_columns_of_linux() {
        let entry = Entry {
            place: 3, own: End { address: 0x7F00_0001, port: 44101 }, other: End { address: 0x0A00_020F, port: 443 },
            state: 1, out: 0x1A, ready: 5, user: 1000, number: 77,
        };
        let line = text(internet_line(List::Tcp, &entry));
        assert!(line.starts_with("   3: 0100007F:AC45 0F02000A:01BB 01 0000001A:00000005 00:00000000 00000000  1000        0 77 1 "));
        assert_eq!((line.len(), text(title(List::Tcp)).len()), (150, 150));
        let line = text(internet_line(List::Udp, &entry));
        assert!(line.starts_with("    3: 0100007F:AC45 "));
        assert_eq!((line.len(), text(title(List::Udp)).len()), (128, 128));
        // The columns that programs count from the left.
        let fields: Vec<_> = line.split_whitespace().collect();
        assert_eq!((fields[7], fields[9], fields.len()), ("1000", "77", 13));
    }

    #[test]
    fn only_sockets_of_the_same_kind_and_network_are_listed() {
        let mut sockets = Box::new(Sockets::NEW);
        let owner = [7, 1000, 100];
        let stream = sockets.create(STREAM, owner).unwrap();
        let datagrams = sockets.create(DATAGRAM, owner).unwrap();
        let connection = sockets.create(STREAM, owner).unwrap();
        sockets.at(datagrams).internet = Some(Internet::NEW);
        sockets.at(connection).tcp = Some(9);
        assert!(sockets.datagrams(datagrams, Network::FIRST).is_none(), "it has no port yet");
        sockets.at(datagrams).internet = Some(Internet { own: Address { port: 53, groups: 0 }, ..Internet::NEW });
        let listed = |own_network| {
            let datagrams: Vec<_> = (0..SOCKETS).filter(|&place| sockets.datagrams(place, own_network).is_some()).collect();
            let unix: Vec<_> = (0..SOCKETS).filter(|&place| sockets.unix(place, own_network).is_some()).collect();
            (datagrams, unix)
        };
        assert_eq!(listed(Network::FIRST), (vec![datagrams], vec![stream]));
        assert_eq!(listed(Network { number: 5, ..Network::FIRST }), (vec![], vec![]));
        let owners = sockets.owners();
        assert_eq!((usize::from(owners[9]), owners[8]), (connection + 1, 0));
        let entry = sockets.datagrams(datagrams, Network::FIRST).unwrap();
        assert_eq!((entry.state, entry.user, entry.number), (CLOSED, 1000, number(datagrams)));
    }

    #[test]
    fn names_of_unix_sockets_are_told() {
        let mut socket = Socket { used: true, users: 1, kind: STREAM, listening: true, ..Socket::FREE };
        let mut shown = |bytes: &[u8]| {
            socket.name = Name::NONE;
            socket.name.path[..bytes.len()].copy_from_slice(bytes);
            socket.name.length = bytes.len();
            text(unix_line(&socket, 12))
        };
        assert_eq!(shown(b""), "0000000000000000: 00000002 00000000 00010000 0001 01    12\n");
        assert!(shown(b"/run/x\0").ends_with(" 01    12 /run/x\n"));
        assert!(shown(b"\0hidden\0a").ends_with("    12 @hidden@a\n"));
    }
}
