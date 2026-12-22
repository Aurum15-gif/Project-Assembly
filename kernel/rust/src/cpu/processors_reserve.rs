//! Reserve a stack and a private page for every other processor.
//!
//! The pages are only set aside here. They are mapped later.

use crate::cpu::ap_records::ResourceRecord;
use crate::mm::direct_map_install::PageAllocatorInfo;

/// `AP_TRAMPOLINE_RESOURCE_*` (include/ap_trampoline.inc).
const STATE_READY: u32 = 2;
const RECORD_VALID: u32 = 1;
/// Four stacks for interrupts and system calls, then two for threads.
const STACK_PAGES: u64 = 6;
const LOCAL_PAGES: u64 = 1;
/// `PAGE_OWNER_*` (include/page_allocator.inc).
const OWNER_STACK: u32 = 6;
const OWNER_LOCAL: u32 = 7;
const OWNER_VALID: u32 = 1;

/// `PAGE_OWNER_RANGE`.
#[repr(C)]
#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Owner {
    base: u64,
    pages: u64,
    owner: u32,
    flags: u32,
}
const _: () = assert!(core::mem::size_of::<Owner>() == 24);

/// The identity of the processor in a firmware table row, if it is enabled
/// and is not the running processor `own`.
fn other_processor(row: &[u8; 16], own: u32) -> Option<u32> {
    let [_, _, _, _, a, b, c, d, enabled, ..] = *row;
    let id = u32::from_le_bytes([a, b, c, d]);
    (enabled & 1 != 0 && id != own).then_some(id)
}

/// Whether a reservation gave processor `id` exactly what it needs: `record`
/// is complete, and the allocator gained only the two `added` rows after its
/// first `owners_before`.
fn is_complete(
    record: &ResourceRecord, id: u32, allocator: &PageAllocatorInfo, owners_before: u32, added: &[Owner; 2],
) -> bool {
    let stack = Owner { base: record.stack_base, pages: STACK_PAGES, owner: OWNER_STACK, flags: OWNER_VALID };
    let local = Owner { base: record.cpu_local_base, pages: LOCAL_PAGES, owner: OWNER_LOCAL, flags: OWNER_VALID };
    record.state == STATE_READY
        && record.flags == RECORD_VALID
        && record.apic_id == id
        && record.stack_page_count == STACK_PAGES
        && record.cpu_local_page_count == LOCAL_PAGES
        && record.allocator_generation == allocator.generation
        && owners_before.checked_add(2) == Some(allocator.owner_count)
        && *added == [stack, local]
}

#[cfg(target_os = "none")]
mod kernel;
#[cfg(target_os = "none")]
pub(crate) use kernel::{check_reservation, reserve};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_other_enabled_processors_are_started() {
        let row = |id: u32, flags: u8| {
            let mut row = [0; 16];
            row[4..8].copy_from_slice(&id.to_le_bytes());
            row[8] = flags;
            row
        };
        assert_eq!(other_processor(&row(0x102, 1), 0), Some(0x102));
        assert_eq!(other_processor(&row(0x102, 1), 0x102), None);
        assert_eq!(other_processor(&row(0x102, 2), 0), None);
    }

    fn good() -> (ResourceRecord, PageAllocatorInfo, [Owner; 2]) {
        let record = ResourceRecord {
            state: STATE_READY, flags: 1, apic_id: 3, allocator_generation: 9,
            stack_base: 0x10_0000, stack_page_count: 6, cpu_local_base: 0x20_0000, cpu_local_page_count: 1,
            ..Default::default()
        };
        let allocator = PageAllocatorInfo { owner_count: 7, generation: 9, ..Default::default() };
        let added = [
            Owner { base: 0x10_0000, pages: 6, owner: 6, flags: 1 },
            Owner { base: 0x20_0000, pages: 1, owner: 7, flags: 1 },
        ];
        (record, allocator, added)
    }

    #[test]
    fn a_reservation_must_match_the_allocator() {
        let (record, allocator, added) = good();
        assert!(is_complete(&record, 3, &allocator, 5, &added));
        assert!(!is_complete(&record, 4, &allocator, 5, &added));
        assert!(!is_complete(&record, 3, &allocator, 6, &added));
        assert!(!is_complete(&record, 3, &allocator, u32::MAX, &added));
        let [stack, local] = added;
        assert!(!is_complete(&record, 3, &allocator, 5, &[local, stack]));
    }

    #[test]
    fn every_changed_field_is_found() {
        let changes: [fn(&mut ResourceRecord, &mut PageAllocatorInfo, &mut [Owner; 2]); 11] = [
            |r, _, _| r.state = 1,
            |r, _, _| r.flags = 0,
            |r, _, _| r.stack_base += 4096,
            |r, _, _| r.stack_page_count = 5,
            |r, _, _| r.cpu_local_base += 4096,
            |r, _, _| r.cpu_local_page_count = 2,
            |r, _, _| r.allocator_generation = 8,
            |_, a, _| a.owner_count = 8,
            |_, _, o| o[0].pages = 5,
            |_, _, o| o[1].owner = 6,
            |_, _, o| o[1].flags = 0,
        ];
        for change in changes {
            let (mut record, mut allocator, mut added) = good();
            change(&mut record, &mut allocator, &mut added);
            assert!(!is_complete(&record, 3, &allocator, 5, &added));
        }
    }
}
