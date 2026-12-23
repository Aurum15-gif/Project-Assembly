//! The guard page below each processor's stack: which addresses of a page-table
//! root are kept for the page and the stack above it.

use crate::allocator::PAGE;
use crate::machine::{at, seen, set, Machine, Shared};
use crate::page_aliases::tables_at;
use crate::table_windows;
use project_rust_host_harness as kernel;
use kernel::guard_registry::*;
use kernel::records::{PagingInfo, PagingSpaceContext, PagingSpaceInfo, PagingSpaceMapping};

const ROOT: u64 = 0x3000;
const GUARD: u64 = 0x40_0000;
const ROWS: usize = 256;

// Answers of reserving and releasing.
const OK: u32 = 0;
const INVALID: u32 = 1;
const LOCK: u32 = 2;
const CAPACITY: u32 = 3;
const CONFLICT: u32 = 4;
const MAPPED: u32 = 5;
const LEDGER: u32 = 6;
const GENERATION: u32 = 7;
const REGISTRY: u32 = 8;
const STATE: u32 = 9;

/// Two stack pages above the guard page.
fn row() -> PagingGuardRange {
    PagingGuardRange {
        root_physical: ROOT,
        guard_virtual_base: GUARD,
        stack_virtual_base: GUARD + PAGE,
        stack_page_count: 2,
        launch_generation: 9,
        apic_id: 2,
        owner_id: 1,
        virtual_address_bits: 48,
        flags: 1,
        reserved: 0,
        reserved2: 0,
    }
}

fn moved(guard: u64, pages: u64) -> PagingGuardRange {
    PagingGuardRange { guard_virtual_base: guard, stack_virtual_base: guard.wrapping_add(PAGE), stack_page_count: pages, ..row() }
}

pub fn publish(rows: &[PagingGuardRange], generation: u64) {
    // SAFETY: the callers hold the machine, and the table has room.
    let table = unsafe { &mut *(&raw mut paging_guard_registry_rows) };
    table[..rows.len()].copy_from_slice(rows);
    set! {
        paging_guard_registry_state = 1;
        paging_guard_registry_count = rows.len() as u32;
        paging_guard_registry_generation = generation;
    }
}

/// A guard page and one stack page at this address of [`ROOT`].
pub fn publish_one(guard: u64) {
    publish(&[moved(guard, 1)], 1);
}

/// State, rows in use, and changes.
fn registry() -> (u32, u32, u64) {
    (
        seen!(paging_guard_registry_state),
        seen!(paging_guard_registry_count),
        seen!(paging_guard_registry_generation),
    )
}

fn first() -> PagingGuardRange {
    seen!(paging_guard_registry_rows)[0]
}

fn valid() -> bool {
    let result = paging_guard_validate_registry();
    assert_eq!(result, paging_guard_registry_validate_internal());
    result == 1
}

#[test]
fn a_registry_needs_sound_rows() {
    let _machine = Machine::new();
    assert!(valid());
    for (state, count, generation, expected) in
        [(0, 1, 0, false), (0, 0, 1, false), (2, 0, 0, false), (3, 0, 0, false), (1, ROWS as u32 + 1, 1, false), (1, 0, 0, false), (1, 0, 1, true)]
    {
        set! {
            paging_guard_registry_state = state;
            paging_guard_registry_count = count;
            paging_guard_registry_generation = generation;
        }
        assert_eq!(valid(), expected, "{state} {count} {generation}");
    }

    publish(&[row()], 1);
    assert!(valid());
    publish(&[PagingGuardRange { virtual_address_bits: 57, ..moved(0xFF00_0000_0000_0000, 2) }], 1);
    assert!(valid());
    // Ranges of one root must not overlap.
    publish(&[row(), moved(GUARD + 3 * PAGE, 1)], 1);
    assert!(valid());
    publish(&[row(), moved(GUARD + 2 * PAGE, 1)], 1);
    assert!(!valid());
    publish(&[row(), PagingGuardRange { root_physical: 0x2000, ..row() }], 1);
    assert!(valid());

    let damage: [fn(&mut PagingGuardRange); 15] = [
        |row| row.root_physical = 0,
        |row| row.root_physical += 1,
        |row| row.guard_virtual_base += 1,
        |row| row.stack_virtual_base += PAGE,
        |row| row.stack_page_count = 0,
        |row| row.stack_page_count = 17,
        |row| row.launch_generation = 0,
        |row| row.owner_id = 2,
        |row| row.virtual_address_bits = 49,
        |row| row.flags = 0,
        |row| row.reserved = 1,
        |row| row.reserved2 = 1,
        // Addresses that no processor can use, and the end of all addresses.
        |row| *row = moved(0x0000_8000_0000_0000, 2),
        |row| *row = moved(0x0000_7FFF_FFFF_F000, 1),
        |row| row.guard_virtual_base = u64::MAX - 0xFFF,
    ];
    for (index, damage) in damage.into_iter().enumerate() {
        let mut row = row();
        damage(&mut row);
        publish(&[row], 1);
        assert!(!valid(), "damage {index}");
    }
}

#[test]
fn a_mapping_must_not_cover_a_guard_page() {
    const COVERED: u32 = 27;
    const REFUSED: u32 = 28;
    let _machine = Machine::new();
    assert_eq!(paging_guard_check_range(ROOT, GUARD, PAGE), 0);
    publish(&[row(), PagingGuardRange { root_physical: 0x2000, ..row() }], 1);
    for (root, base, length, expected) in [
        (ROOT, GUARD, PAGE, COVERED),
        (0x2000, GUARD, PAGE, COVERED),
        (ROOT, GUARD - PAGE, 2 * PAGE, COVERED),
        (ROOT, GUARD - 16 * PAGE, 32 * PAGE, COVERED),
        // The stack itself is there to be mapped.
        (ROOT, GUARD + PAGE, PAGE, 0),
        (ROOT, GUARD - PAGE, PAGE, 0),
        (0x1000, GUARD - 16 * PAGE, 32 * PAGE, 0),
        (0, GUARD, PAGE, REFUSED),
        (ROOT + 1, GUARD, PAGE, REFUSED),
        (ROOT, GUARD + 1, PAGE, REFUSED),
        (ROOT, GUARD, 0, REFUSED),
        (ROOT, u64::MAX - 0xFFF, 2 * PAGE, REFUSED),
    ] {
        assert_eq!(paging_guard_check_range(root, base, length), expected, "{root:#x} {base:#x} {length:#x}");
    }
    let unsound: [fn(); 4] = [
        || set!(paging_guard_registry_state = 2;),
        || set!(paging_guard_registry_count = ROWS as u32 + 1;),
        || set!(paging_guard_registry_generation = 0;),
        || publish(&[moved(0x0000_8000_0000_0000, 2)], 1),
    ];
    for unsound in unsound {
        publish(&[row()], 1);
        unsound();
        assert_eq!(paging_guard_check_range(ROOT, GUARD, PAGE), REFUSED);
    }
}

#[test]
fn a_root_that_ends_gives_up_its_guard_pages() {
    let _machine = Machine::new();
    let other = PagingGuardRange { root_physical: 0x2000, ..row() };
    publish(&[row(), moved(GUARD + 3 * PAGE, 1), other], 1);
    assert_eq!(paging_guard_forget_root(ROOT), 0);
    assert_eq!(kernel::paging_global_lock_try_acquire(), 1);
    assert_eq!(paging_guard_forget_root(ROOT + 1), 0);
    assert_eq!(registry(), (1, 3, 1));
    assert_eq!(paging_guard_forget_root(ROOT), 1);
    assert_eq!((registry(), first().root_physical), ((1, 1, 3), 0x2000));
    assert!(valid());
    // Nothing left to forget.
    assert_eq!(paging_guard_forget_root(ROOT), 1);
    assert_eq!(registry(), (1, 1, 3));

    set!(paging_guard_registry_generation = u64::MAX;);
    assert_eq!(paging_guard_forget_root(0x2000), 0);
    assert_eq!((registry(), first().root_physical), ((1, 1, u64::MAX), 0x2000));
    kernel::paging_global_lock_release();
}

/// A root that is not in use, with nothing mapped.
struct Space {
    target: Shared<PagingInfo>,
    info: Shared<PagingSpaceInfo>,
    context: Shared<PagingSpaceContext>,
    mapping: Shared<PagingSpaceMapping>,
}

fn space(root: u64) -> Space {
    let target = Shared::new(PagingInfo { physical_address_bits: 48, ..tables_at(root) });
    let mapping = Shared::new(PagingSpaceMapping {
        virtual_base: GUARD + PAGE,
        physical_base: 0x8000,
        page_count: 1,
        owner_id: 2,
        map_flags: 0x1F,
        flags: 1,
        reserved: 0,
    });
    let info = Shared::new(PagingSpaceInfo {
        flags: 1 | 8,
        root_physical: root,
        generation: 1,
        mapping_capacity: 1,
        level_count: 4,
        physical_address_bits: 48,
        ..Default::default()
    });
    let context = Shared::new(PagingSpaceContext {
        target_paging_info: target.at(),
        active_paging_info: target.at(),
        table_resolver: 1,
        table_owner_validator: 2,
        target_validator: 3,
        serialization_lock: 0x8000,
        flags: 1,
        ..Default::default()
    });
    Space { target, info, context, mapping }
}

/// What a processor asks for: a row without its root.
#[repr(C)]
struct Request {
    guard: u64,
    stack: u64,
    pages: u64,
    launch: u64,
    apic: u32,
    owner: u32,
    bits: u32,
    flags: u32,
    reserved: [u32; 2],
}

impl Space {
    fn call(&self, row: PagingGuardRange, function: unsafe extern "sysv64" fn(u64, u64, u64) -> u32) -> u32 {
        assert_eq!(seen!(paging_guard_host_lock_owned), 0);
        assert_eq!(self.context.get().target_paging_info, self.target.at());
        let mut request = Request {
            guard: row.guard_virtual_base,
            stack: row.stack_virtual_base,
            pages: row.stack_page_count,
            launch: row.launch_generation,
            apic: row.apic_id,
            owner: row.owner_id,
            bits: row.virtual_address_bits,
            flags: row.flags,
            reserved: [row.reserved, row.reserved2],
        };
        // SAFETY: complete records.
        let result = unsafe { function(self.info.at(), self.context.at(), at(&mut request)) };
        assert_eq!(seen!(paging_guard_host_lock_owned), 0);
        result
    }

    fn reserve(&self, row: PagingGuardRange) -> u32 {
        self.call(row, paging_guard_reserve)
    }

    fn release(&self, row: PagingGuardRange) -> u32 {
        self.call(row, paging_guard_release)
    }

    /// Map the first stack page, according to the list of mappings only.
    fn list_mapping(&self, listed: bool) {
        self.info.change(|info| {
            info.mapping_count = u32::from(listed);
            info.mappings_pointer = if listed { self.mapping.at() } else { 0 };
        });
    }
}

/// Another start of the same processor.
fn later() -> PagingGuardRange {
    PagingGuardRange { launch_generation: 10, ..row() }
}

#[test]
fn a_stack_is_reserved_once_in_each_root() {
    let _machine = Machine::new();
    let first_space = space(ROOT);
    assert_eq!((first_space.reserve(row()), registry()), (OK, (1, 1, 1)));
    let found = first();
    assert_eq!((found.root_physical, found.guard_virtual_base, found.stack_virtual_base), (ROOT, GUARD, GUARD + PAGE));
    assert_eq!((found.stack_page_count, found.launch_generation, found.apic_id), (2, 9, 2));
    // The same request again is fine, even with the stack in use.
    set!(paging_guard_host_walk_present_va = GUARD + PAGE;);
    assert_eq!((first_space.reserve(row()), registry()), (OK, (1, 1, 1)));
    set!(paging_guard_host_walk_present_va = 0;);
    assert_eq!(first_space.reserve(later()), CONFLICT);
    assert_eq!(first_space.reserve(moved(GUARD + 2 * PAGE, 1)), CONFLICT);
    assert_eq!((space(0x4000).reserve(row()), registry()), (OK, (1, 2, 2)));
}

#[test]
fn a_stack_is_reserved_only_where_nothing_is() {
    let _machine = Machine::new();
    let space = space(ROOT);
    for page in [GUARD, GUARD + 2 * PAGE] {
        set!(paging_guard_host_walk_present_va = page;);
        assert_eq!(space.reserve(row()), MAPPED);
    }
    set!(paging_guard_host_walk_present_va = 0;);
    space.list_mapping(true);
    assert_eq!(space.reserve(row()), LEDGER);
    space.list_mapping(false);
    table_windows::publish_one(ROOT, 0);
    assert_eq!(space.reserve(row()), CONFLICT);
    set!(paging_aperture_registry_state = 0; paging_aperture_registry_count = 0; paging_aperture_token_counter = 0;);

    set!(paging_guard_host_pair_status = 1;);
    assert_eq!(space.reserve(row()), STATE);
    set!(paging_guard_host_pair_status = 0; paging_guard_host_lock_available = 0;);
    assert_eq!(space.reserve(row()), LOCK);
    set!(paging_guard_host_lock_available = 1; paging_guard_host_ledger_status = 1;);
    assert_eq!(space.reserve(row()), LEDGER);
    set!(paging_guard_host_ledger_status = 0; paging_guard_registry_state = 2;);
    assert_eq!(space.reserve(row()), REGISTRY);
    set!(paging_guard_registry_state = 0;);
    assert_eq!(space.reserve(PagingGuardRange { owner_id: 9, ..row() }), INVALID);
    // A sealed root takes no more changes.
    space.info.change(|info| info.flags |= 2);
    assert_eq!(space.reserve(row()), STATE);
    space.info.change(|info| info.flags &= !2);

    let rows: Vec<_> = (0..ROWS as u64).map(|index| moved(0x1000_0000 + index * 0x2_0000, 1)).collect();
    publish(&rows, 1);
    assert_eq!(space.reserve(row()), CAPACITY);
    publish(&[], u64::MAX);
    assert_eq!(space.reserve(row()), GENERATION);
}

#[test]
fn a_stack_is_released_once_nothing_is_mapped() {
    let _machine = Machine::new();
    let space = space(ROOT);
    set!(paging_guard_host_lock_available = 0;);
    assert_eq!(space.release(row()), LOCK);
    set!(paging_guard_host_lock_available = 1;);
    assert_eq!(space.release(row()), CONFLICT);

    assert_eq!(space.reserve(row()), OK);
    assert_eq!(space.release(later()), CONFLICT);
    for page in [GUARD, GUARD + 2 * PAGE] {
        set!(paging_guard_host_walk_present_va = page;);
        assert_eq!(space.release(row()), MAPPED);
    }
    set!(paging_guard_host_walk_present_va = 0;);
    space.list_mapping(true);
    assert_eq!(space.release(row()), LEDGER);
    space.list_mapping(false);
    set!(paging_guard_registry_generation = u64::MAX;);
    assert_eq!((space.release(row()), registry()), (REGISTRY, (1, 1, u64::MAX)));
    set!(paging_guard_registry_generation = 1;);
    assert_eq!((space.release(row()), registry()), (OK, (1, 0, 2)));
}
