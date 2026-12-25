//! The load: how many threads could run or wait for the disk, on average over the last
//! one, five and fifteen minutes, counted as Linux does.

/// The numbers have this many bits behind the point.
pub const BITS: u32 = 11;
const ONE: u64 = 1 << BITS;
/// The seconds between two looks at the threads.
pub const PERIOD: u64 = 5;
/// What remains of each average after that time: e^(-5/60), e^(-5/300) and e^(-5/900).
const KEPT: [u64; 3] = [1884, 2014, 2037];

#[derive(Clone, Copy)]
pub struct Load {
    pub averages: [u32; 3],
    /// The processor time of the next look, or zero before the first.
    next: u64,
}

impl Load {
    pub const NONE: Self = Self { averages: [0; 3], next: 0 };

    /// Whether it is time to look. `period` is that of `PERIOD` in processor time.
    pub fn is_due(&mut self, now: u64, period: u64) -> bool {
        if now < self.next {
            return false;
        }
        let is_first = self.next == 0;
        self.next = now.saturating_add(period);
        !is_first
    }

    /// So many threads have something to do.
    pub fn note(&mut self, busy: u64) {
        let busy = busy.min(u64::from(u16::MAX)) * ONE;
        for (average, kept) in self.averages.iter_mut().zip(KEPT) {
            let old = u64::from(*average);
            // Rounded towards the new value, so that it is reached.
            let rounding = if busy >= old { ONE - 1 } else { 0 };
            *average = ((old * kept + busy * (ONE - kept) + rounding) / ONE) as u32;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn averages_follow_at_their_own_speed() {
        let mut load = Load::NONE;
        for _ in 0..60 / PERIOD {
            load.note(2);
        }
        // After a minute, 1 - 1/e of the way for the first one.
        let [one, five, fifteen] = load.averages.map(|average| f64::from(average) / ONE as f64);
        assert!((1.24..1.29).contains(&one) && (0.35..0.38).contains(&five) && (0.12..0.15).contains(&fifteen),
            "{one} {five} {fifteen}");
        for _ in 0..2000 {
            load.note(2);
        }
        assert_eq!(load.averages, [2 * ONE as u32; 3]);
        for _ in 0..3000 {
            load.note(0);
        }
        assert_eq!(load.averages, [0; 3]);
    }

    #[test]
    fn it_looks_once_in_each_period() {
        let mut load = Load::NONE;
        let looks: std::vec::Vec<_> = (1..=40).filter(|&now| load.is_due(now, 10)).collect();
        assert_eq!(looks, [11, 21, 31]);
    }
}
