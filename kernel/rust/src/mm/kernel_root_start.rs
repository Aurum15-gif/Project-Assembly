//! Leave the firmware's page tables for the kernel's own, and check the new
//! ones from inside.

use crate::mm::records::{
    PagingResult, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_WRITABLE,
};

/// What one page must look like in the new page tables.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    /// Read-only and executable, at this physical address.
    Code(u64),
    /// Writable and not executable, at this physical address.
    Data(u64),
    Absent,
}

/// Compare a page-table lookup with what is expected. `None` means that the
/// page is absent, and any other failed lookup must be reported as an error.
fn matches(expected: Expected, found: Option<&PagingResult>) -> bool {
    const KIND: u64 = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
    let (physical, kind) = match expected {
        Expected::Code(physical) => (physical, PAGING_RESULT_PRESENT),
        Expected::Data(physical) => (physical, KIND),
        Expected::Absent => return found.is_none(),
    };
    found.is_some_and(|page| page.physical_address == physical && page.effective_flags & KIND == kind)
}

#[cfg(target_os = "none")]
pub(crate) mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    const RX: u64 = PAGING_RESULT_PRESENT;
    const RW: u64 = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;

    fn page(physical_address: u64, effective_flags: u64) -> PagingResult {
        PagingResult { physical_address, effective_flags, ..Default::default() }
    }

    #[test]
    fn code_is_read_only_and_executable() {
        let code = Expected::Code(0x1000);
        assert!(matches(code, Some(&page(0x1000, RX))));
        assert!(!matches(code, Some(&page(0x2000, RX))));
        assert!(!matches(code, Some(&page(0x1000, RX | PAGING_RESULT_WRITABLE))));
        assert!(!matches(code, Some(&page(0x1000, RX | PAGING_RESULT_NO_EXECUTE))));
        assert!(!matches(code, Some(&page(0x1000, 0))));
        assert!(!matches(code, None));
    }

    #[test]
    fn data_is_writable_and_not_executable() {
        let data = Expected::Data(0x1000);
        assert!(matches(data, Some(&page(0x1000, RW))));
        assert!(!matches(data, Some(&page(0x2000, RW))));
        for missing in [PAGING_RESULT_PRESENT, PAGING_RESULT_WRITABLE, PAGING_RESULT_NO_EXECUTE] {
            assert!(!matches(data, Some(&page(0x1000, RW & !missing))));
        }
        assert!(!matches(data, None));
    }

    #[test]
    fn an_absent_page_must_not_be_found() {
        assert!(matches(Expected::Absent, None));
        assert!(!matches(Expected::Absent, Some(&page(0, 0))));
    }
}
