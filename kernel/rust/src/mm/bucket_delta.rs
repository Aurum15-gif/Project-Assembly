//! Translation-table bucket counting for page-table budget estimates
//! (ported from `direct_map_install_bucket_delta` in
//! `kernel/mm/direct_map_install.asm`). Self-contained, so the host harness
//! can build it for the native tests.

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

/// Native-test ABI: RDI = start, RSI = end, EDX = shift, RCX = previous
/// last bucket, R8D = previous valid; RAX = buckets added or all ones.
#[no_mangle]
pub extern "sysv64" fn direct_map_install_bucket_delta(start: u64, end: u64, shift: u32, previous: u64, valid: u32) -> u64 {
    bucket_delta(start, end, shift, (valid != 0).then_some(previous)).map_or(u64::MAX, |(count, _)| count)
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
}
