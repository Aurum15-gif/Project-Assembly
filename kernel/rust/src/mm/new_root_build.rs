//! Fill the kernel's new page tables, and check that they are ready for use.
//!
//! The kernel still runs on the firmware's page tables here.

use crate::address_space_build::ActivationReportView;
use crate::mm::records::{
    PagingSpaceInfo, PAGING_SPACE_FLAG_SEALED, PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED, PAGING_SPACE_FLAG_VALID,
};

/// Every `ADDRESS_SPACE_ACTIVATION_REPORT_*` flag
/// (include/address_space_build.inc).
const REPORT_READY: u32 = 0x7F;
/// `ADDRESS_SPACE_ACTIVATION_CR3_FLUSH_PCID0`.
const FLUSH_ALL: u32 = 1;
const SPACE_READY: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED;

/// Whether the new page tables may be used: `report` passed every check, and
/// still describes the tables at `root` as `space` and the page allocator
/// record them.
fn is_ready(report: &ActivationReportView, root: u64, space: &PagingSpaceInfo, allocator_generation: u64) -> bool {
    *report
        == (ActivationReportView {
            flags: REPORT_READY,
            last_error: 0,
            root_physical: root,
            space_generation: space.generation,
            allocator_generation,
            activation_generation: space.activation_generation,
            required_cr3_flush: FLUSH_ALL,
            pcid: 0,
        })
        && space.flags == SPACE_READY
        && space.pcid == 0
}

#[cfg(target_os = "none")]
mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> (ActivationReportView, PagingSpaceInfo) {
        let report = ActivationReportView {
            flags: 0x7F, root_physical: 0x5000, space_generation: 3, allocator_generation: 4,
            activation_generation: 5, required_cr3_flush: 1, ..Default::default()
        };
        let space = PagingSpaceInfo { flags: 0b1011, generation: 3, activation_generation: 5, ..Default::default() };
        (report, space)
    }

    #[test]
    fn a_matching_report_is_ready() {
        let (report, space) = good();
        assert!(is_ready(&report, 0x5000, &space, 4));
        assert!(!is_ready(&report, 0x6000, &space, 4));
        assert!(!is_ready(&report, 0x5000, &space, 5));
    }

    #[test]
    fn every_changed_field_is_found() {
        let changes: [fn(&mut ActivationReportView, &mut PagingSpaceInfo); 9] = [
            |r, _| r.flags = 0x3F,
            |r, _| r.last_error = 1,
            |r, _| r.required_cr3_flush = 0,
            |r, _| r.pcid = 1,
            |r, _| r.activation_generation = 6,
            |_, s| s.generation = 9,
            |_, s| s.activation_generation = 9,
            |_, s| s.flags |= 1 << 2,
            |_, s| s.pcid = 1,
        ];
        for change in changes {
            let (mut report, mut space) = good();
            change(&mut report, &mut space);
            assert!(!is_ready(&report, 0x5000, &space, 4));
        }
    }
}
