//! Map each other processor's stack and per-processor record into the new
//! kernel page tables, and clear them, before those tables are sealed.

const PAGE: u64 = 4096;
/// The first processor's stack ends here. Each stack has six pages and an
/// unmapped guard page.
const FIRST_STACK_TOP: u64 = 0xFFFF_C000_0000_5000;
const STACK_STRIDE: u64 = 7 * PAGE;
/// Per-processor records take the first unused page from here on.
const LOCAL_BASE: u64 = 0xFFFF_D000_0000_0000;
const LOCAL_PAGES: u64 = 256;

/// What a check found out about one virtual page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Use {
    Free,
    Taken,
    /// The records are damaged, so the search must stop.
    Unknown,
}

fn stack_top(slot: u32) -> Option<u64> {
    FIRST_STACK_TOP.checked_add(u64::from(slot).checked_mul(STACK_STRIDE)?)
}

/// The first free page for a per-processor record. The firmware's page
/// tables may already use some of these pages.
fn choose_local_page(mut inspect: impl FnMut(u64) -> Use) -> Option<u64> {
    for index in 0..LOCAL_PAGES {
        let page = LOCAL_BASE.checked_add(index.checked_mul(PAGE)?)?;
        match inspect(page) {
            Use::Free => return Some(page),
            Use::Taken => {}
            Use::Unknown => return None,
        }
    }
    None
}

/// Whether recorded ranges, each a first address and a page count, overlap
/// the page. A page can be absent and still belong to a recorded range.
fn ranges_use(ranges: impl Iterator<Item = (u64, u64)>, page: u64) -> Use {
    let Some(page_end) = page.checked_add(PAGE) else { return Use::Unknown };
    for (base, pages) in ranges {
        let Some(end) = pages.checked_mul(PAGE).and_then(|bytes| base.checked_add(bytes)) else {
            return Use::Unknown;
        };
        if base < page_end && page < end {
            return Use::Taken;
        }
    }
    Use::Free
}

#[cfg(target_os = "none")]
mod kernel;
#[cfg(target_os = "none")]
pub(crate) use kernel::kernel_processors_memory_map;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stacks_leave_a_guard_page_between_them() {
        assert_eq!(stack_top(0), Some(FIRST_STACK_TOP));
        let first = stack_top(0).unwrap();
        let second = stack_top(1).unwrap();
        assert_eq!(second - 6 * PAGE, first + PAGE);
        assert_eq!(stack_top(u32::MAX), None);
    }

    #[test]
    fn the_first_free_page_is_chosen() {
        let free = LOCAL_BASE + 2 * PAGE;
        let page = choose_local_page(|page| if page < free { Use::Taken } else { Use::Free });
        assert_eq!(page, Some(free));
    }

    #[test]
    fn the_search_is_bounded_and_stops_at_damage() {
        let mut seen = 0;
        assert_eq!(choose_local_page(|_| { seen += 1; Use::Taken }), None);
        assert_eq!(seen, LOCAL_PAGES);
        seen = 0;
        assert_eq!(choose_local_page(|_| { seen += 1; Use::Unknown }), None);
        assert_eq!(seen, 1);
    }

    #[test]
    fn recorded_ranges_are_half_open() {
        let page = LOCAL_BASE;
        let check = |base, pages| ranges_use([(base, pages)].into_iter(), page);
        assert_eq!(ranges_use([].into_iter(), page), Use::Free);
        assert_eq!(check(page - PAGE, 1), Use::Free);
        assert_eq!(check(page - PAGE, 2), Use::Taken);
        assert_eq!(check(page + PAGE, 1), Use::Free);
        assert_eq!(check(page, 1), Use::Taken);
        assert_eq!(check(page, u64::MAX), Use::Unknown);
        assert_eq!(check(u64::MAX - PAGE, 2), Use::Unknown);
    }
}
