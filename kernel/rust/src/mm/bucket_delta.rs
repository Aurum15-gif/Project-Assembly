//! Translation-table bucket counting for page-table budget estimates.

/// Buckets of `1 << shift` bytes newly touched by `[start, end)`.
///
/// Returns `None` for a misaligned or empty interval. Otherwise returns the
/// number of buckets after `previous` (when given) and the interval's last
/// bucket, which the caller carries forward as the new `previous`.
pub fn bucket_delta(start: u64, end: u64, shift: u32, previous: Option<u64>) -> Option<(u64, u64)> {
    if start & 0xFFF != 0 || end <= start || shift > 63 {
        return None;
    }
    let mut first = start >> shift;
    let last = (end - 1) >> shift;
    if let Some(previous) = previous {
        match previous.checked_add(1) {
            None => return Some((0, last)),
            Some(next) => first = first.max(next),
        }
    }
    let count = if first > last { 0 } else { last - first + 1 };
    Some((count, last))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_new_buckets() {
        assert_eq!(bucket_delta(0x1000, 0x3000, 12, None), Some((2, 2)));
        assert_eq!(bucket_delta(0, 0x40_0000, 21, Some(0)), Some((1, 1)));
        assert_eq!(bucket_delta(0x1000, 0x3000, 12, Some(u64::MAX)), Some((0, 2)));
        assert_eq!(bucket_delta(0x1000, 0x3000, 12, Some(9)), Some((0, 2)));
        assert_eq!(bucket_delta(0x1001, 0x3000, 12, None), None);
        assert_eq!(bucket_delta(0x2000, 0x2000, 12, None), None);
    }

    #[test]
    fn agrees_with_counting_every_page() {
        for (start, length) in [(0u64, 0x1000u64), (0x1000, 0x2000), (0x1F_F000, 0x20_1000), (0x3FFF_F000, 0x60_0000)] {
            let end = start + length;
            for shift in [12, 21, 30, 39, 48] {
                let last = (end - 1) >> shift;
                for previous in [None, Some(0), Some(last.saturating_sub(1)), Some(last), Some(last + 5)] {
                    let mut new: Vec<u64> = (start..end).step_by(0x1000).map(|page| page >> shift).collect();
                    new.dedup();
                    new.retain(|&bucket| previous.is_none_or(|previous| bucket > previous));
                    assert_eq!(bucket_delta(start, end, shift, previous), Some((new.len() as u64, last)));
                }
            }
        }
    }
}
