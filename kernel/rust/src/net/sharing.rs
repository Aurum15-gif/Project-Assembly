//! Several sockets with the same port (`SO_REUSEADDR` and `SO_REUSEPORT`).

use super::packet::End;

/// What a socket allows others that want its port too.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sharing {
    /// `SO_REUSEADDR`.
    pub address: bool,
    /// Its user, with `SO_REUSEPORT`. Others get nothing that is meant for this user.
    pub port: Option<u32>,
}

impl Sharing {
    pub const NONE: Self = Self { address: false, port: None };

    /// Whether both have said that they share their ports with each other.
    pub fn shares_port(self, other: Self) -> bool {
        self.port.is_some() && self.port == other.port
    }

    pub fn shares_address(self, other: Self) -> bool {
        self.address && other.address
    }
}

/// Which of `count` sockets with `SO_REUSEPORT` serves a sender. It is always the same
/// one as long as there are as many.
pub fn choose(from: End, count: usize) -> usize {
    let mixed = (from.address ^ u32::from(from.port).rotate_left(16)).wrapping_mul(0x9E37_79B9);
    (mixed >> 16) as usize % count.max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn senders_are_spread_over_all_sockets() {
        for count in 1..5 {
            let mut served = [0; 5];
            for port in 40_000..41_000 {
                served[choose(End { address: 0x7F00_0001, port }, count)] += 1;
            }
            for (place, &some) in served.iter().enumerate() {
                assert_eq!(some > 500 / count, place < count, "{count} {served:?}");
            }
        }
    }

    #[test]
    fn both_have_to_agree() {
        let [mine, other] = [1, 2].map(|user| Sharing { address: false, port: Some(user) });
        let address = Sharing { address: true, port: None };
        assert!(mine.shares_port(mine) && !mine.shares_port(other));
        assert!(!address.shares_port(address) && !Sharing::NONE.shares_port(Sharing::NONE));
        assert!(address.shares_address(address) && !address.shares_address(mine));
    }
}
