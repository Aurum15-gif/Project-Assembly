use super::table::{Table, Wire};
use super::*;
use crate::net::packet::End;
use crate::net::sharing::Sharing;
use std::{boxed::Box, vec, vec::Vec};

const MS: u64 = MILLISECOND;
const SERVER: End = End { address: 0x0A00_0002, port: 80 };
const CLIENT: u32 = 0x0A00_0001;

struct Flying {
    at: u64,
    from: End,
    to: End,
    segment: Vec<u8>,
}

/// Two computers and the network between them.
struct World {
    now: u64,
    tables: [Box<Table>; 2],
    flying: Vec<Flying>,
    /// One of so many segments is lost, twice, or late. Zero for none.
    trouble: u32,
    random: u32,
    count: u32,
}

struct Network<'a> {
    now: u64,
    flying: &'a mut Vec<Flying>,
    trouble: u32,
    random: &'a mut u32,
    count: &'a mut u32,
}

fn dice(random: &mut u32) -> u32 {
    *random ^= *random << 13;
    *random ^= *random >> 17;
    *random ^= *random << 5;
    *random
}

impl Wire for Network<'_> {
    fn send(&mut self, from: End, to: End, segment: &Segment, bytes: &Bytes, offset: u32, length: u32) -> bool {
        assert!(length <= SEGMENT_DATA);
        let start = segment.header_length();
        let mut whole = vec![0; start + length as usize];
        segment.write(from.port, to.port, &mut whole);
        bytes.read(offset, length, |place, done, part| {
            // SAFETY: the place holds `part` bytes.
            let part = unsafe { std::slice::from_raw_parts(place, part) };
            whole[start + done..start + done + part.len()].copy_from_slice(part);
        });
        *self.count += 1;
        let (mut copies, mut delay) = (1, 10 * MS);
        if self.trouble != 0 {
            let number = dice(self.random);
            match (number % self.trouble, number >> 16 & 3) {
                (0, 0 | 1) => copies = 0,
                (0, 2) => copies = 2,
                (0, _) => delay += 15 * MS,
                _ => {}
            }
        }
        for _ in 0..copies {
            self.flying.push(Flying { at: self.now + delay, from, to, segment: whole.clone() });
        }
        true
    }
}

impl World {
    fn new(trouble: u32, random: u32) -> Self {
        let tables = [Box::new(Table::NEW), Box::new(Table::NEW)];
        Self { now: 0, tables, flying: Vec::new(), trouble, random, count: 0 }
    }

    fn with<R>(&mut self, side: usize, work: impl FnOnce(&mut Table, u64, u32, &mut Network<'_>) -> R) -> R {
        let random = dice(&mut self.random);
        let mut network = Network {
            now: self.now, flying: &mut self.flying, trouble: self.trouble, random: &mut self.random,
            count: &mut self.count,
        };
        work(&mut self.tables[side], self.now, random, &mut network)
    }

    fn step(&mut self) {
        self.now += MS;
        let mut index = 0;
        while index < self.flying.len() {
            if self.flying[index].at > self.now {
                index += 1;
                continue;
            }
            let Flying { from, to, segment, .. } = self.flying.remove(index);
            let (_, _, header, data) = Segment::read(&segment).unwrap();
            let side = usize::from(to.address == SERVER.address);
            self.with(side, |table, now, random, network| {
                table.arrive(now, from, to, &header, data, random, network);
            });
        }
        for side in 0..2 {
            self.with(side, |table, now, _, network| table.poll(now, network));
        }
    }

    fn steps(&mut self, count: u32) {
        for _ in 0..count {
            self.step();
        }
    }

    fn connect(&mut self) -> (usize, usize) {
        let listener = self.tables[1].create(0).unwrap();
        self.tables[1].bind(listener, End { address: 0, ..SERVER }, 0).unwrap();
        self.tables[1].listen(listener, 5, 0).unwrap();
        let client = self.tables[0].create(0).unwrap();
        let mut result = self.tables[0].connect(client, CLIENT, SERVER, 0xFFFF_FF00_0000_0007, false);
        while result == Err(-11) {
            self.step();
            result = self.tables[0].connect(client, CLIENT, SERVER, 0, false);
        }
        result.unwrap();
        let mut server = self.tables[1].accept(listener);
        while server == Err(-11) {
            self.step();
            server = self.tables[1].accept(listener);
        }
        (client, server.unwrap())
    }

    fn send(&mut self, side: usize, index: usize, text: &[u8]) -> Result<u32, i64> {
        self.tables[side].send(index, text.len() as u64, |place, done, part| {
            // SAFETY: the place has room for `part` bytes.
            unsafe { std::ptr::copy_nonoverlapping(text[done..done + part].as_ptr(), place, part) };
        })
    }

    fn receive(&mut self, side: usize, index: usize, most: usize) -> Result<Vec<u8>, i64> {
        let mut text = vec![0; most];
        let count = self.tables[side].receive(index, most as u64, false, |place, done, part| {
            // SAFETY: the place holds `part` bytes.
            unsafe { std::ptr::copy_nonoverlapping(place, text[done..done + part].as_mut_ptr(), part) };
        })?;
        text.truncate(count as usize);
        Ok(text)
    }

    fn leave(&mut self, side: usize, index: usize, at_once: bool) {
        self.with(side, |table, now, _, network| table.leave(index, now, at_once, network));
    }
}

#[test]
fn a_header_is_read_as_it_was_written() {
    let mut segment = Segment {
        sequence: 0x0102_0304, confirmed: 5, flags: SYN, window: 700, most: Some(1460), scale: Some(3),
    };
    let mut bytes = [0xEE; 40];
    for scale in [Some(3), None] {
        segment.scale = scale;
        segment.write(80, 1000, &mut bytes);
        let (source, target, read, data) = Segment::read(&bytes).unwrap();
        assert_eq!((source, target, read, data.len()), (80, 1000, segment, 12));
    }
    for length in 0..LONGEST_HEADER {
        assert!(Segment::read(&bytes[..length]).is_none());
    }
    // Options that lie about their length.
    for wrong in [[2, 0], [9, 0], [9, 200], [2, 4], [3, 1]] {
        bytes[26..28].copy_from_slice(&wrong);
        bytes[20..26].fill(1);
        assert_eq!(Segment::read(&bytes).unwrap().2.most, None);
    }
}

#[test]
fn data_arrives_whole_over_a_bad_network() {
    for (trouble, seed) in [(0, 1), (30, 2), (8, 3), (8, 4), (4, 5)] {
        let mut world = World::new(trouble, seed);
        let (client, server) = world.connect();
        let data: Vec<u8> = (0..700_000u32).map(|value| (value * 31 >> 7) as u8).collect();
        let (mut sent, mut got) = ([0; 2], [Vec::new(), Vec::new()]);
        let ends = [client, server];
        while got.iter().any(|got| got.len() < data.len()) {
            for side in 0..2 {
                if sent[side] < data.len() {
                    match world.send(side, ends[side], &data[sent[side]..]) {
                        Ok(count) => sent[side] += count as usize,
                        Err(error) => assert_eq!(error, -11),
                    }
                    if sent[side] == data.len() {
                        world.tables[side].shut_down(ends[side], false, true).unwrap();
                    }
                }
                // The second side reads slowly, so its window fills up.
                if side == 0 || world.now / MS % 200 == 0 {
                    match world.receive(side, ends[side], 50_000) {
                        Ok(part) => got[side].extend(part),
                        Err(error) => assert_eq!(error, -11),
                    }
                }
            }
            world.step();
            assert!(world.now < 3000 * SECOND, "trouble {trouble}: {} and {}", got[0].len(), got[1].len());
        }
        assert!(got[0] == data && got[1] == data);
        while world.receive(0, client, 1) != Ok(vec![]) || world.receive(1, server, 1) != Ok(vec![]) {
            world.step();
        }
        world.leave(0, client, false);
        world.leave(1, server, false);
        world.steps(200_000);
        assert_eq!((world.tables[0].used(), world.tables[1].used()), (0, 1));
        assert!(world.flying.is_empty());
    }
}

#[test]
fn a_small_piece_is_sent_and_confirmed_at_once() {
    let mut world = World::new(0, 1);
    let (client, server) = world.connect();
    world.steps(50);
    world.count = 0;
    for _ in 0..3 {
        world.send(0, client, b"key").unwrap();
        world.step();
    }
    // Nothing waits for a confirmation.
    assert_eq!(world.count, 3);
    world.steps(6);
    assert_eq!(world.receive(1, server, 99), Err(-11));
    world.steps(5);
    assert_eq!(world.receive(1, server, 99).unwrap(), b"keykeykey");
    assert_eq!(world.count, 6);
}

#[test]
fn a_closed_port_and_a_silent_computer_are_told_apart() {
    let mut world = World::new(0, 1);
    let client = world.tables[0].create(0).unwrap();
    assert_eq!(world.tables[0].connect(client, CLIENT, SERVER, 7, true), Err(-115));
    assert_eq!(world.tables[0].connect(client, CLIENT, SERVER, 7, true), Err(-114));
    assert_eq!(world.tables[0].readiness(client), 0);
    world.steps(30);
    assert_eq!(world.tables[0].readiness(client) & 0xD, 0xD);
    assert_eq!(world.tables[0].take_error(client), ECONNREFUSED);
    // The same socket can try again.
    assert_eq!(world.tables[0].connect(client, CLIENT, SERVER, 7, false), Err(-11));
    while world.tables[0].connect(client, CLIENT, SERVER, 7, false) == Err(-11) {
        world.step();
        world.flying.clear();
    }
    assert!((60 * SECOND..200 * SECOND).contains(&world.now));
    world.leave(0, client, false);
    world.step();
    assert_eq!(world.tables[0].used(), 0);
}

#[test]
fn unread_data_and_a_lost_program_reset_the_other_side() {
    let mut world = World::new(0, 1);
    let (client, server) = world.connect();
    world.send(0, client, b"unread").unwrap();
    world.steps(20);
    world.leave(1, server, false);
    world.steps(20);
    assert_eq!(world.receive(0, client, 9), Err(ECONNRESET));
    assert_eq!(world.receive(0, client, 9), Ok(vec![]));
    assert_eq!(world.send(0, client, b"x"), Err(-32));

    let mut world = World::new(0, 1);
    let (client, server) = world.connect();
    world.leave(1, server, false);
    world.steps(20);
    assert_eq!(world.receive(0, client, 9), Ok(vec![]));
    assert_eq!(world.tables[0].readiness(client), 0x2005);
    world.send(0, client, b"to nobody").unwrap();
    world.steps(30);
    assert_eq!(world.send(0, client, b"x"), Err(ECONNRESET));
}

#[test]
fn forged_segments_do_not_break_a_connection() {
    let mut world = World::new(0, 9);
    let (client, server) = world.connect();
    world.steps(30);
    let own = world.tables[0].own(client);
    for sequence in 0..2000u32 {
        for flags in [RST, RST | ACK, SYN, SYN | ACK, FIN, ACK, 0, 0xFF] {
            let segment = Segment {
                sequence: sequence.wrapping_mul(0x9E37_79B1), confirmed: 77, flags, window: 1, most: None, scale: None,
            };
            world.with(1, |table, now, random, network| {
                table.arrive(now, own, SERVER, &segment, b"evil", random, network)
            });
            world.flying.retain(|flying| flying.to.port != own.port);
        }
    }
    world.send(0, client, b"good").unwrap();
    world.steps(300);
    assert_eq!(world.receive(1, server, 9).unwrap(), b"good");
}

#[test]
fn ports_are_taken_once_and_calls_wait_in_order() {
    let mut world = World::new(0, 1);
    let table = &mut world.tables[1];
    let listener = table.create(0).unwrap();
    table.bind(listener, SERVER, 0).unwrap();
    let other = table.create(0).unwrap();
    assert_eq!(table.bind(other, End { address: 0, ..SERVER }, 0), Err(-98));
    assert_eq!(table.accept(listener), Err(-22));
    // Another network has its own ports, and no call reaches it.
    let elsewhere = table.create(1).unwrap();
    table.bind(elsewhere, End { address: 0, ..SERVER }, 0).unwrap();
    table.listen(elsewhere, 2, 0).unwrap();
    table.listen(listener, 2, 0).unwrap();
    assert_eq!(table.readiness(listener), 0);
    let clients: Vec<_> = (0..3).map(|_| {
        let client = world.tables[0].create(0).unwrap();
        assert_eq!(world.tables[0].connect(client, CLIENT, SERVER, 5, false), Err(-11));
        world.step();
        client
    }).collect();
    world.steps(100);
    assert_eq!(world.tables[1].readiness(listener), 1);
    for client in &clients[..2] {
        let server = world.tables[1].accept(listener).unwrap();
        assert_eq!(world.tables[1].other(server), Some(world.tables[0].own(*client)));
        assert_eq!(world.tables[1].own(server), SERVER);
    }
    assert_eq!(world.tables[1].accept(listener), Err(-11));
    // The third one calls again.
    world.steps(1500);
    assert!(world.tables[1].accept(listener).is_ok());
    // The end of the listener does not end accepted calls.
    world.leave(1, listener, false);
    world.steps(50);
    assert_eq!(world.tables[0].readiness(clients[0]), 4);
}

#[test]
fn a_port_is_shared_by_those_who_agree() {
    let mut world = World::new(0, 1);
    let table = &mut world.tables[1];
    let shared = |user| Sharing { address: false, port: Some(user) };
    let reused = Sharing { address: true, port: None };
    let mut bind = |sharing, end| {
        let index = table.create(0).unwrap();
        table.share(index, sharing);
        table.bind(index, end, 0).map(|()| index)
    };
    let any = End { address: 0, ..SERVER };
    let first = bind(shared(1), SERVER).unwrap();
    let second = bind(shared(1), SERVER).unwrap();
    for sharing in [Sharing::NONE, reused, shared(2)] {
        assert_eq!(bind(sharing, any), Err(-98), "{sharing:?}");
    }
    // `SO_REUSEADDR` allows others only as long as nobody listens.
    let other = End { port: 81, ..any };
    let [one, two] = [(); 2].map(|()| bind(reused, other).unwrap());
    table.listen(one, 2, 0).unwrap();
    assert_eq!(table.listen(two, 2, 0), Err(-98));
    let late = table.create(0).unwrap();
    table.share(late, reused);
    assert_eq!(table.bind(late, other, 0), Err(-98));

    // Calls go to all who listen, but not to who listens at every address.
    let everywhere = table.create(0).unwrap();
    table.share(everywhere, shared(1));
    table.bind(everywhere, any, 0).unwrap();
    for index in [everywhere, first, second] {
        table.listen(index, 64, 0).unwrap();
    }
    for _ in 0..40 {
        let client = world.tables[0].create(0).unwrap();
        assert_eq!(world.tables[0].connect(client, CLIENT, SERVER, 5, false), Err(-11));
        world.step();
    }
    world.steps(100);
    let [first, second, everywhere] = [first, second, everywhere].map(|index| {
        (0..).take_while(|_| world.tables[1].accept(index).is_ok()).count()
    });
    assert!(first > 0 && second > 0 && first + second == 40 && everywhere == 0, "{first} {second} {everywhere}");
}

#[test]
fn a_list_shows_the_state_of_every_connection() {
    let mut world = World::new(0, 5);
    let (client, server) = world.connect();
    let states = |world: &World| [(0, client), (1, server)].map(|(side, index)| world.tables[side].shown(index).map(|shown| shown.state));
    let shown = world.tables[0].shown(client).unwrap();
    assert_eq!((shown.own.port, shown.other, shown.state), (world.tables[0].own(client).port, SERVER, 1));
    world.send(0, client, b"four").unwrap();
    assert_eq!(world.tables[0].shown(client).unwrap().out, 4);
    world.steps(50);
    assert_eq!((world.tables[0].shown(client).unwrap().out, world.tables[1].shown(server).unwrap().ready), (0, 4));
    world.tables[0].shut_down(client, false, true).unwrap();
    assert_eq!(states(&world), [Some(4), Some(1)]);
    world.steps(50);
    assert_eq!(states(&world), [Some(5), Some(8)]);
    world.tables[1].shut_down(server, false, true).unwrap();
    assert_eq!(states(&world), [Some(5), Some(9)]);
    world.steps(50);
    assert_eq!(states(&world)[0], Some(6));
    // A new socket is not in any list, and the server listens.
    let new = world.tables[0].create(0).unwrap();
    assert_eq!(world.tables[0].shown(new), None);
    let listener = |world: &World| (0..crate::net::tcp::table::CONNECTIONS)
        .find(|&index| world.tables[1].shown(index).is_some_and(|shown| shown.state == 10));
    let index = listener(&world).unwrap();
    let used = world.tables[1].used();
    world.leave(1, index, false);
    assert_eq!(listener(&world), None);
    // Its place is free again, and nobody answers any more.
    world.step();
    assert_eq!(world.tables[1].used(), used - 1);
    let mut result = Err(-11);
    while result == Err(-11) {
        result = world.tables[0].connect(new, CLIENT, SERVER, 3, false);
        world.step();
    }
    assert_eq!(result, Err(-111));
}
