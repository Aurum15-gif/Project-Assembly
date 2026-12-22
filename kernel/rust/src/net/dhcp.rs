//! Getting an address from the network's DHCP server (RFC 2131).

use super::packet::{put, read16, read32, Mac, MOST_DATA};

pub const CLIENT_PORT: u16 = 68;
pub const SERVER_PORT: u16 = 67;

const SECOND: u64 = 1_000_000_000;
const FIRST_WAIT: u64 = SECOND;
const LONGEST_WAIT: u64 = 16 * SECOND;
/// How often to ask for an offered address before looking for another one.
const ASKS: u8 = 4;
const RENEWAL_WAIT: u64 = 60 * SECOND;

const COOKIE_PLACE: usize = 236;
const COOKIE: u32 = 0x6382_5363;
const OPTIONS: usize = COOKIE_PLACE + 4;
/// Some servers ignore shorter messages.
const MESSAGE: usize = 300;

const DISCOVER: u8 = 1;
const OFFER: u8 = 2;
const REQUEST: u8 = 3;
const ACCEPTED: u8 = 5;
const REFUSED: u8 = 6;

/// What the server lets this computer use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lease {
    pub address: u32,
    pub mask: u32,
    /// Zero if there is none.
    pub router: u32,
    pub name_servers: [u32; 2],
    server: u32,
    /// When it ends.
    until: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Looking,
    /// Asking for the offered address, for the time with this number.
    Asking(u32, u8),
    Using,
}

pub struct Client {
    state: State,
    /// The number of the conversation.
    id: u32,
    /// When to send the next message.
    next: u64,
    wait: u64,
    lease: Option<Lease>,
    server: u32,
}

/// The value of an option.
fn option(message: &[u8], wanted: u8) -> Option<&[u8]> {
    const PADDING: u8 = 0;
    const END: u8 = 255;
    let mut rest = message.get(OPTIONS..)?;
    loop {
        rest = match rest {
            [PADDING, rest @ ..] => rest,
            [END, ..] => return None,
            [kind, length, rest @ ..] => {
                let (value, rest) = rest.split_at_checked(usize::from(*length))?;
                if *kind == wanted {
                    return Some(value);
                }
                rest
            }
            _ => return None,
        }
    }
}

/// Whether a computer can have this address.
fn is_usable(address: u32) -> bool {
    !matches!(address >> 24, 0 | 127 | 224..)
}

impl Client {
    pub const NEW: Self = Self {
        state: State::Looking, id: 0, next: 0, wait: FIRST_WAIT, lease: None, server: 0,
    };

    pub fn lease(&self) -> Option<&Lease> {
        self.lease.as_ref()
    }

    /// When there is something to do.
    pub fn next(&self) -> u64 {
        self.lease.map_or(self.next, |lease| self.next.min(lease.until))
    }

    fn look(&mut self, now: u64) {
        (self.state, self.next, self.wait, self.lease) = (State::Looking, now, FIRST_WAIT, None);
    }

    /// Write the message that is due and return its length. It goes to everyone,
    /// from the address of the lease if there is one.
    pub fn poll(&mut self, now: u64, random: u32, mac: Mac, message: &mut [u8]) -> Option<usize> {
        if self.lease.is_some_and(|lease| now >= lease.until) {
            self.look(now);
        }
        if now < self.next {
            return None;
        }
        let (kind, wanted, own) = match self.state {
            State::Looking => {
                self.id = random;
                (DISCOVER, 0, 0)
            }
            State::Asking(_, ASKS..) => {
                self.look(now);
                self.id = random;
                (DISCOVER, 0, 0)
            }
            State::Asking(address, count) => {
                self.state = State::Asking(address, count + 1);
                (REQUEST, address, 0)
            }
            // Any server may answer, so this needs no answer from the first.
            State::Using => (REQUEST, 0, self.lease?.address),
        };
        self.next = now + if self.state == State::Using { RENEWAL_WAIT } else { self.wait };
        self.wait = (self.wait * 2).min(LONGEST_WAIT);

        let message = message.get_mut(..MESSAGE)?;
        message.fill(0);
        put(message, 0, &[1, 1, 6, 0]);
        put(message, 4, &self.id.to_be_bytes());
        // Ask for an answer to everyone, as there is no address yet.
        put(message, 10, &(if own == 0 { 0x8000u16 } else { 0 }).to_be_bytes());
        put(message, 12, &own.to_be_bytes());
        put(message, 28, &mac);
        put(message, COOKIE_PLACE, &COOKIE.to_be_bytes());
        let mut at = OPTIONS;
        let mut add = |kind: u8, value: &[u8]| {
            put(message, at, &[kind, value.len() as u8]);
            put(message, at + 2, value);
            at += 2 + value.len();
        };
        add(53, &[kind]);
        // The mask, router, name servers and times.
        add(55, &[1, 3, 6, 51, 58]);
        add(57, &(MOST_DATA as u16).to_be_bytes());
        if wanted != 0 {
            add(50, &wanted.to_be_bytes());
            add(54, &self.server.to_be_bytes());
        }
        put(message, at, &[255]);
        Some(MESSAGE)
    }

    /// Read an answer.
    pub fn receive(&mut self, now: u64, mac: Mac, message: &[u8]) -> Option<()> {
        const FOREVER: u32 = !0;
        if *message.first()? != 2 || read32(message, 4)? != self.id
            || message.get(28..34)? != mac || read32(message, COOKIE_PLACE)? != COOKIE
        {
            return None;
        }
        let number = |kind| option(message, kind).and_then(|value| read32(value, 0));
        let address = read32(message, 16)?;
        match (*option(message, 53)?.first()?, self.state) {
            (OFFER, State::Looking) if is_usable(address) => {
                self.server = number(54)?;
                (self.state, self.next, self.wait) = (State::Asking(address, 0), now, FIRST_WAIT);
            }
            (ACCEPTED, State::Asking(..) | State::Using) if is_usable(address) => {
                let names = option(message, 6).unwrap_or(&[]);
                let seconds = |count: u32| now.saturating_add(u64::from(count.max(60)) * SECOND);
                let time = number(51).unwrap_or(FOREVER);
                let until = if time == FOREVER { u64::MAX } else { seconds(time) };
                self.lease = Some(Lease {
                    address,
                    mask: number(1).unwrap_or(0xFFFF_FF00),
                    router: number(3).unwrap_or(0),
                    name_servers: [read32(names, 0).unwrap_or(0), read32(names, 4).unwrap_or(0)],
                    server: self.server,
                    until,
                });
                self.state = State::Using;
                self.next = if until == u64::MAX { until } else { seconds(number(58).unwrap_or(time / 2)) };
            }
            (REFUSED, State::Asking(..) | State::Using) => self.look(now),
            _ => return None,
        }
        Some(())
    }
}

/// The lengths and places of a message that tests build.
#[cfg(test)]
pub fn answer(request: &[u8], kind: u8, address: u32) -> std::vec::Vec<u8> {
    let mut message = request[..OPTIONS].to_vec();
    message[0] = 2;
    put(&mut message, 16, &address.to_be_bytes());
    message.extend([53, 1, kind, 54, 4, 10, 0, 2, 2, 0, 1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 2, 2]);
    message.extend([6, 4, 10, 0, 2, 3, 51, 4, 0, 0, 0x0E, 0x10, 255]);
    message
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: Mac = [2, 0, 0, 0, 0, 1];
    const ADDRESS: u32 = 0x0A00_020F;

    fn send(client: &mut Client, now: u64) -> Option<std::vec::Vec<u8>> {
        let mut message = [0xEE; MOST_DATA];
        let length = client.poll(now, 77, MAC, &mut message)?;
        assert_eq!(read32(&message, 4), Some(77));
        Some(message[..length].to_vec())
    }

    fn kind(message: &[u8]) -> u8 {
        option(message, 53).unwrap()[0]
    }

    fn using() -> (Client, u64) {
        let mut client = Client::NEW;
        let discover = send(&mut client, 5).unwrap();
        assert_eq!(kind(&discover), DISCOVER);
        client.receive(6, MAC, &answer(&discover, OFFER, ADDRESS)).unwrap();
        let request = send(&mut client, 6).unwrap();
        assert_eq!((kind(&request), option(&request, 50)), (REQUEST, Some(&ADDRESS.to_be_bytes()[..])));
        assert_eq!(option(&request, 54), Some(&[10, 0, 2, 2][..]));
        assert!(client.lease().is_none());
        client.receive(7, MAC, &answer(&request, ACCEPTED, ADDRESS)).unwrap();
        (client, 7)
    }

    #[test]
    fn a_lease_is_asked_for_and_used() {
        let (client, _) = using();
        let lease = client.lease().unwrap();
        assert_eq!((lease.address, lease.mask, lease.router), (ADDRESS, 0xFFFF_FF00, 0x0A00_0202));
        assert_eq!(lease.name_servers, [0x0A00_0203, 0]);
    }

    #[test]
    fn a_lease_is_renewed_or_lost() {
        let (mut client, start) = using();
        let half = start + 1800 * SECOND;
        assert_eq!(client.next(), half);
        assert!(send(&mut client, half - 1).is_none());
        let request = send(&mut client, half).unwrap();
        assert_eq!((kind(&request), read32(&request, 12), option(&request, 50)), (REQUEST, Some(ADDRESS), None));
        client.receive(half, MAC, &answer(&request, ACCEPTED, ADDRESS)).unwrap();
        assert_eq!(client.next(), half + 1800 * SECOND);
        // Without an answer the address may not be used any longer.
        let end = half + 3600 * SECOND;
        assert_eq!(send(&mut client, end - 1).as_deref().map(kind), Some(REQUEST));
        assert_eq!(send(&mut client, end).as_deref().map(kind), Some(DISCOVER));
        assert!(client.lease().is_none());
    }

    #[test]
    fn a_silent_or_unwilling_server_is_left() {
        let mut client = Client::NEW;
        assert!(send(&mut client, 0).is_some());
        assert!(send(&mut client, SECOND - 1).is_none());
        let discover = send(&mut client, SECOND).unwrap();
        assert_eq!(client.next(), 3 * SECOND);
        client.receive(SECOND, MAC, &answer(&discover, OFFER, ADDRESS)).unwrap();
        let kinds: std::vec::Vec<_> = (0..5).map(|_| {
            let next = client.next();
            kind(&send(&mut client, next).unwrap())
        }).collect();
        assert_eq!(kinds, [REQUEST, REQUEST, REQUEST, REQUEST, DISCOVER]);
        let (mut client, now) = using();
        let next = client.next();
        let request = send(&mut client, next).unwrap();
        client.receive(now, MAC, &answer(&request, REFUSED, 0)).unwrap();
        assert!(client.lease().is_none());
    }

    #[test]
    fn broken_answers_are_ignored() {
        let mut client = Client::NEW;
        let good = answer(&send(&mut client, 0).unwrap(), OFFER, ADDRESS);
        for length in 0..OPTIONS + 9 {
            assert!(client.receive(1, MAC, &good[..length]).is_none());
        }
        assert!(client.receive(1, [1; 6], &good).is_none());
        assert!(client.receive(1, MAC, &answer(&good, ACCEPTED, ADDRESS)).is_none());
        assert!(client.receive(1, MAC, &answer(&good, OFFER, 0x7F00_0001)).is_none());
        assert!(client.receive(1, MAC, &good).is_some());
    }
}
