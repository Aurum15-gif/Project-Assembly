//! Socket options that are remembered. Only those with a name change anything here,
//! but programs read all of them back.

const EINVAL: i64 = -22;

pub(super) const SOCKET: u32 = 1;
pub(super) const IP: u32 = 0;
pub(super) const TCP: u32 = 6;

/// What a socket sends with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Transport {
    Tcp,
    Udp,
    /// Unix sockets and Netlink.
    Other,
}

const COUNT: usize = 12;

pub(super) const REUSE_ADDRESS: u32 = 2;
pub(super) const REUSE_PORT: u32 = 15;
/// How many computers may pass on what is sent to a group, whether this computer hears
/// it too, and whether a socket hears groups that only other sockets have joined.
pub(super) const GROUP_LIFE: u32 = 33;
pub(super) const GROUP_LOOP: u32 = 34;
pub(super) const GROUP_ALL: u32 = 49;

/// Any number but zero turns this one on.
const SWITCH: [u32; 2] = [0, 1];

/// The place of an option, what it is at first, and its smallest and largest value.
fn find(transport: Transport, level: u32, option: u32) -> Option<(usize, u32, [u32; 2])> {
    let is_internet = transport != Transport::Other;
    let is_tcp = transport == Transport::Tcp;
    Some(match (level, option) {
        (SOCKET, REUSE_ADDRESS) => (0, 0, SWITCH),
        (SOCKET, REUSE_PORT) => (8, 0, SWITCH),
        // SO_KEEPALIVE and SO_PRIORITY.
        (SOCKET, 9) => (1, 0, SWITCH),
        (SOCKET, 12) => (2, 0, [0, u32::MAX - 1]),
        // IP_TOS, IP_MTU_DISCOVER and IP_RECVERR.
        (IP, 1) if is_internet => (3, 0, [0, 255]),
        (IP, 10) if is_internet => (4, 1, [0, 5]),
        (IP, 11) if transport == Transport::Udp => (5, 0, SWITCH),
        (IP, GROUP_LIFE) if transport == Transport::Udp => (9, 1, [0, 255]),
        (IP, GROUP_LOOP) if transport == Transport::Udp => (10, 1, SWITCH),
        (IP, GROUP_ALL) if transport == Transport::Udp => (11, 1, SWITCH),
        // TCP_KEEPIDLE, TCP_KEEPINTVL and TCP_KEEPCNT.
        (TCP, 4) if is_tcp => (5, 7200, [1, 32767]),
        (TCP, 5) if is_tcp => (6, 75, [1, 32767]),
        (TCP, 6) if is_tcp => (7, 9, [1, 127]),
        _ => return None,
    })
}

/// One more than each option, or zero as long as nobody has changed it.
#[derive(Clone, Copy)]
pub(super) struct Options([u32; COUNT]);

impl Options {
    pub(super) const FIRST: Self = Self([0; COUNT]);

    pub(super) fn get(&self, transport: Transport, level: u32, option: u32) -> Option<u32> {
        let (place, first, _) = find(transport, level, option)?;
        Some(self.0.get(place)?.checked_sub(1).unwrap_or(first))
    }

    /// `None` if this is not one of these options.
    pub(super) fn set(&mut self, transport: Transport, level: u32, option: u32, value: u32) -> Option<Result<(), i64>> {
        let (place, _, limits) = find(transport, level, option)?;
        let value = match limits {
            SWITCH => u32::from(value != 0),
            // Only the lowest byte goes into a packet.
            _ if (level, option) == (IP, 1) => value & 0xFF,
            // This asks for the usual one.
            _ if (level, option) == (IP, GROUP_LIFE) && value == u32::MAX => 1,
            _ => value,
        };
        let [least, most] = limits;
        if !(least..=most).contains(&value) {
            return Some(Err(EINVAL));
        }
        *self.0.get_mut(place)? = value + 1;
        Some(Ok(()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn options_are_remembered_one_by_one() {
        for transport in [Transport::Tcp, Transport::Udp, Transport::Other] {
            let known = |level, option| Options::FIRST.get(transport, level, option).is_some();
            let all = || [IP, SOCKET, TCP].into_iter().flat_map(|level| (0..64).map(move |option| (level, option)));
            let mut options = Options::FIRST;
            let mut expected = std::vec::Vec::new();
            for ((level, option), value) in all().filter(|&(level, option)| known(level, option)).zip(2..) {
                assert_eq!(options.set(transport, level, option, value), Some(Ok(())), "{level} {option}");
                let is_switch = matches!((level, option), (SOCKET, 2 | 9 | 15) | (IP, 11 | 34 | 49));
                expected.push((level, option, if is_switch { 1 } else { value }));
            }
            assert_eq!(expected.len(), match transport { Transport::Tcp => 9, Transport::Udp => 10, _ => 4 });
            for (level, option, value) in expected {
                assert_eq!(options.get(transport, level, option), Some(value), "{level} {option}");
            }
        }
    }

    #[test]
    fn values_that_mean_nothing_are_refused() {
        let mut options = Options::FIRST;
        let mut set = |level, option, value| options.set(Transport::Tcp, level, option, value);
        for (level, option, value) in [(TCP, 4, 0), (TCP, 4, 32768), (TCP, 6, 128), (IP, 10, 6), (SOCKET, 12, u32::MAX)] {
            assert_eq!(set(level, option, value), Some(Err(EINVAL)), "{level} {option}");
        }
        assert_eq!(set(IP, 1, 0x1B8), Some(Ok(())));
        assert_eq!(set(IP, 11, 1), None);
        assert_eq!(options.get(Transport::Tcp, IP, 1), Some(0xB8));
        for (value, expected) in [(0, Some(0)), (u32::MAX, Some(1)), (256, None)] {
            let result = options.set(Transport::Udp, IP, GROUP_LIFE, value).unwrap();
            assert_eq!(result.ok().and_then(|()| options.get(Transport::Udp, IP, GROUP_LIFE)), expected);
        }
        assert_eq!([4, 5, 6].map(|option| options.get(Transport::Tcp, TCP, option)), [Some(7200), Some(75), Some(9)]);
    }
}
