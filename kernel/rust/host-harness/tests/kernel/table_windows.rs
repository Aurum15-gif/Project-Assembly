//! The window of a page-table root through which the firmware's page tables
//! are read: 256 MiB of addresses, with one slot for each table that a list
//! (the manifest) names. A window is reserved, then built, then verified.

use crate::allocator::PAGE;
use crate::machine::{seen, set, Machine, Shared};
use crate::page_aliases::tables_at;
use crate::stack_guards;
use project_rust_host_harness as kernel;
use kernel::aperture_registry::*;
use kernel::records::*;

const ROOT: u64 = 0x3000;
const BASE: u64 = 0x4000_0000;
const SIZE: u64 = 0x1000_0000;
/// The table that the stand-in for the manifest finds, and its slot.
const TABLE: u64 = 0x9000;
const SLOT: u64 = BASE + 5 * PAGE;
const ROWS: usize = 16;

const RESERVED: u32 = 1;
const BUILDING: u32 = 2;
const VERIFIED: u32 = 3;

const INPUT: u32 = 45;
const INTERRUPTS: u32 = 46;
const LOCK: u32 = 47;
const SPACE: u32 = 48;
const ROOT_SET: u32 = 49;
const MANIFEST: u32 = 50;
const RANGE: u32 = 51;
const MAPPED: u32 = 52;
const CONFLICT: u32 = 53;
const CAPACITY: u32 = 54;
const REGISTRY: u32 = 55;
const TOKEN: u32 = 56;
const VERIFY: u32 = 57;

fn manifest_hash() -> u64 {
    (&raw const kernel::paging_alias_manifest_hash) as u64
}

fn row() -> PagingApertureRow {
    PagingApertureRow {
        root_physical: ROOT,
        root_set_pointer: 0x8000,
        root_generation: 4,
        root_set_generation: 7,
        manifest_generation: 7,
        manifest_fingerprint: 0x1234_5678,
        manifest_hash: manifest_hash(),
        virtual_base: BASE,
        virtual_end: BASE + SIZE,
        capability: 1,
        manifest_count: 8,
        virtual_address_bits: 48,
        flags: RESERVED,
        reserved: 0,
    }
}

fn moved(base: u64, capability: u64) -> PagingApertureRow {
    PagingApertureRow { virtual_base: base, virtual_end: base.wrapping_add(SIZE), capability, ..row() }
}

fn rows() -> &'static mut [PagingApertureRow; ROWS] {
    // SAFETY: every caller holds the machine and keeps no other borrow.
    unsafe { &mut *(&raw mut paging_aperture_registry_rows).cast() }
}

fn publish(windows: &[PagingApertureRow], token: u64) {
    rows()[..windows.len()].copy_from_slice(windows);
    set! {
        paging_aperture_registry_state = 1;
        paging_aperture_registry_count = windows.len() as u32;
        paging_aperture_token_counter = token;
    }
}

/// A window of this root at this address.
pub fn publish_one(root: u64, base: u64) {
    publish(&[PagingApertureRow { root_physical: root, ..moved(base, 1) }], 1);
}

/// State, rows in use, and the last capability given out.
fn registry() -> (u32, u32, u64) {
    (
        seen!(paging_aperture_registry_state),
        seen!(paging_aperture_registry_count),
        seen!(paging_aperture_token_counter),
    )
}

fn valid() -> bool {
    paging_aperture_registry_validate_internal() == 1
}

#[test]
fn a_registry_needs_sound_rows() {
    let _machine = Machine::new();
    assert!(valid());
    for (state, count) in [(0, 1), (2, 0), (1, ROWS as u32 + 1)] {
        set!(paging_aperture_registry_state = state; paging_aperture_registry_count = count;);
        assert!(!valid(), "{state} {count}");
    }
    for flags in [RESERVED, BUILDING, VERIFIED] {
        publish(&[PagingApertureRow { flags, ..row() }], 8);
        assert!(valid());
    }
    let other_root = |window| PagingApertureRow { root_physical: 0x2000, ..window };
    for (second, expected) in [
        (moved(BASE + SIZE, 2), true),
        (moved(BASE + SIZE / 2, 2), false),
        (other_root(moved(BASE, 2)), true),
        // A capability names one window, whatever the root.
        (other_root(moved(BASE + 2 * SIZE, 1)), false),
    ] {
        publish(&[row(), second], 2);
        assert_eq!(valid(), expected);
    }

    let damage: [fn(&mut PagingApertureRow); 21] = [
        |row| row.root_set_pointer = 0,
        |row| row.root_set_pointer += 1,
        |row| row.root_physical = 0,
        |row| row.root_physical += 1,
        |row| row.root_generation = 0,
        |row| row.root_set_generation = 0,
        |row| row.root_set_generation = 8,
        |row| row.manifest_generation = 6,
        |row| row.manifest_hash += 64,
        |row| row.virtual_base += PAGE,
        |row| row.virtual_end += PAGE,
        |row| row.capability = 0,
        |row| row.capability = 9,
        |row| row.manifest_count = 0,
        |row| row.manifest_count = 32_769,
        |row| row.virtual_address_bits = 49,
        |row| row.flags = 0,
        |row| row.flags = 4,
        |row| row.reserved = 1,
        |row| *row = moved(0x0000_8000_0000_0000, 1),
        |row| (row.virtual_base, row.virtual_end) = (u64::MAX - 0x7FF_FFFF, 0),
    ];
    for (index, damage) in damage.into_iter().enumerate() {
        let mut row = row();
        damage(&mut row);
        publish(&[row], 8);
        assert!(!valid(), "damage {index}");
    }
}

#[test]
fn a_mapping_must_not_reach_into_a_window() {
    let _machine = Machine::new();
    assert_eq!(paging_aperture_check_range(ROOT, BASE, PAGE), 0);
    publish(&[row()], 8);
    for (root, base, length, expected) in [
        (ROOT, BASE, PAGE, CONFLICT),
        (ROOT, BASE - PAGE, 2 * PAGE, CONFLICT),
        (ROOT, BASE + SIZE - PAGE, 2 * PAGE, CONFLICT),
        (ROOT, BASE - 16 * PAGE, 16 * PAGE, 0),
        (ROOT, BASE + SIZE, PAGE, 0),
        (0x2000, BASE, PAGE, 0),
        (0, BASE, PAGE, INPUT),
        (ROOT + 1, BASE, PAGE, INPUT),
        (ROOT, BASE, 0, INPUT),
        (ROOT, u64::MAX - 0x7FF, PAGE, INPUT),
    ] {
        assert_eq!(paging_aperture_check_range(root, base, length), expected, "{root:#x} {base:#x} {length:#x}");
    }
    let has_window = paging_aperture_root_has_reservation;
    assert_eq!([0, ROOT + 1, 0x2000, ROOT].map(|root| has_window(root)), [2, 2, 0, 1]);
    set!(paging_aperture_registry_state = 2;);
    assert_eq!((paging_aperture_check_range(ROOT, BASE, PAGE), has_window(ROOT)), (REGISTRY, 2));
    publish(&[PagingApertureRow { manifest_hash: manifest_hash() + 8, ..row() }], 8);
    assert_eq!(paging_aperture_check_range(ROOT, BASE, PAGE), REGISTRY);
}

/// A sealed root that is not in use, in a list of roots.
struct World {
    target: Shared<PagingInfo>,
    root: Shared<PagingRootDescriptor>,
    root_set: Shared<PagingRootSetInfo>,
    space: Shared<PagingSpaceInfo>,
    context: Shared<PagingSpaceContext>,
    mapping: Shared<PagingSpaceMapping>,
}

fn world() -> World {
    let target = Shared::new(PagingInfo { physical_address_bits: 48, ..tables_at(ROOT) });
    let root = Shared::new(PagingRootDescriptor {
        paging_info: target.at(),
        table_resolver: 1,
        table_owner_validator: 2,
        flags: 1 | 4,
        ..Default::default()
    });
    let root_set = Shared::new(PagingRootSetInfo {
        flags: 7,
        count: 1,
        capacity: 1,
        generation: 7,
        roots_pointer: root.at(),
        ..Default::default()
    });
    let space = Shared::new(PagingSpaceInfo {
        flags: 1 | 2 | 8,
        root_physical: ROOT,
        generation: 4,
        mapping_capacity: 1,
        level_count: 4,
        physical_address_bits: 48,
        ..Default::default()
    });
    let context = Shared::new(PagingSpaceContext {
        target_paging_info: target.at(),
        table_resolver: 1,
        table_owner_validator: 2,
        target_validator: 3,
        serialization_lock: 0x8000,
        flags: 1,
        ..Default::default()
    });
    let mapping = Shared::new(PagingSpaceMapping {
        virtual_base: BASE + SIZE / 16,
        physical_base: 0x8000,
        page_count: 1,
        owner_id: 2,
        map_flags: 0x1F,
        flags: 1,
        reserved: 0,
    });
    World { target, root, root_set, space, context, mapping }
}

impl World {
    /// The answer, and the capability that names the window.
    fn reserve(&self, base: u64) -> (u32, u64) {
        // SAFETY: complete records, here and below.
        let result = unsafe { paging_aperture_reserve(self.root_set.at(), self.space.at(), self.context.at(), base) };
        assert_eq!(seen!(paging_guard_host_lock_owned), 0);
        (result.status as u32, result.capability)
    }

    fn verify(&self, capability: u64) -> u32 {
        let result = unsafe { paging_aperture_verify(self.root_set.at(), self.space.at(), self.context.at(), capability) };
        assert_eq!(seen!(paging_guard_host_lock_owned), 0);
        result
    }

    fn release(&self, capability: u64) -> u32 {
        let result = unsafe { paging_aperture_release(self.root_set.at(), self.space.at(), self.context.at(), capability) };
        assert_eq!(seen!(paging_guard_host_lock_owned), 0);
        result
    }

    /// This root's own window, in the given state, as the only one.
    fn publish(&self, flags: u32) {
        publish(&[PagingApertureRow { root_set_pointer: self.root_set.at(), flags, ..row() }], 1);
    }

    /// One mapping inside the window, according to the list of mappings only.
    fn list_mapping(&self, listed: bool) {
        self.space.change(|space| {
            space.mapping_count = u32::from(listed);
            space.mappings_pointer = if listed { self.mapping.at() } else { 0 };
        });
    }

    fn edit(&self) -> PagingEditContext {
        PagingEditContext {
            paging_info: self.target.at(),
            table_resolver: 1,
            resolver_cookie: 2,
            target_validator: 3,
            target_cookie: 4,
            target_owner_id: 2,
            flags: 0,
            reserved: 1,
        }
    }
}

#[test]
fn a_window_is_reserved_for_one_root() {
    let _machine = Machine::new();
    let world = world();
    assert_eq!((world.reserve(BASE), registry()), ((0, 1), (1, 1, 1)));
    let found = rows()[0];
    assert_eq!((found.root_physical, found.root_set_pointer), (ROOT, world.root_set.at()));
    assert_eq!((found.root_generation, found.root_set_generation, found.manifest_generation), (4, 7, 7));
    assert_eq!((found.virtual_base, found.virtual_end, found.capability), (BASE, BASE + SIZE, 1));
    assert_eq!((found.manifest_count, found.virtual_address_bits, found.flags), (8, 48, RESERVED));
}

#[test]
fn a_refused_window_leaves_the_registry_alone() {
    let _machine = Machine::new();
    let world = world();
    let refused = |base, error| {
        let before = registry();
        assert_eq!((world.reserve(base), registry()), ((error, 0), before));
    };
    refused(BASE + PAGE, RANGE);
    set!(paging_aperture_host_if_enabled = 1;);
    refused(BASE, INTERRUPTS);
    set!(paging_aperture_host_if_enabled = 0; paging_guard_host_lock_available = 0;);
    refused(BASE, LOCK);
    set!(paging_guard_host_lock_available = 1; paging_aperture_host_root_set_status = 0;);
    refused(BASE, ROOT_SET);
    set!(paging_aperture_host_root_set_status = 1; paging_guard_host_pair_status = 1;);
    refused(BASE, SPACE);
    set!(paging_guard_host_pair_status = 0; paging_guard_host_ledger_status = 1;);
    refused(BASE, SPACE);
    set!(paging_guard_host_ledger_status = 0;);
    // Only a sealed root.
    world.space.change(|space| space.flags = 1 | 8);
    refused(BASE, SPACE);
    world.space.change(|space| space.flags = 1 | 2 | 8);

    set!(paging_alias_manifest_generation = 8;);
    refused(BASE, MANIFEST);
    set!(paging_alias_manifest_generation = 7; paging_aperture_host_manifest_success = 0;);
    refused(BASE, MANIFEST);
    set!(paging_aperture_host_manifest_success = 1; paging_alias_manifest_count = 0;);
    refused(BASE, MANIFEST);
    set!(paging_alias_manifest_count = 8; paging_guard_host_walk_present_va = BASE + 9 * PAGE;);
    refused(BASE, MAPPED);
    set!(paging_guard_host_walk_present_va = 0;);
    world.list_mapping(true);
    refused(BASE, CONFLICT);
    world.list_mapping(false);
    stack_guards::publish_one(BASE);
    refused(BASE, CONFLICT);
    set! {
        paging_guard_registry_state = 0;
        paging_guard_registry_count = 0;
        paging_guard_registry_generation = 0;
    }
    publish_one(ROOT, BASE);
    refused(BASE, CONFLICT);

    let windows: Vec<_> = (1..=ROWS as u64)
        .map(|index| PagingApertureRow { root_physical: index * PAGE, ..moved(index * SIZE, index) })
        .collect();
    publish(&windows, ROWS as u64);
    refused(BASE, CAPACITY);
    set! {
        paging_aperture_registry_state = 0;
        paging_aperture_registry_count = 0;
        paging_aperture_token_counter = u64::MAX;
    }
    refused(BASE, CAPACITY);
}

#[test]
fn only_a_named_table_is_planned_into_its_slot() {
    let _machine = Machine::new();
    let world = world();
    assert_eq!(world.reserve(BASE), (0, 1));
    let edit = Shared::new(world.edit());
    let plan = |slot, access, length| unsafe {
        paging_aperture_authorize_plan(edit.at(), slot, TABLE, access, length)
    };
    assert_eq!(plan(SLOT, 4, PAGE), 0);
    // Another slot, an executable page, more than a page.
    assert_eq!(plan(SLOT - PAGE, 4, PAGE), CONFLICT);
    assert_eq!(plan(SLOT, 0, PAGE), CONFLICT);
    assert_eq!(plan(SLOT, 4, 2 * PAGE), CONFLICT);
    let changes: [fn(&mut PagingEditContext); 2] = [|edit| edit.target_owner_id = 1, |edit| edit.reserved = 2];
    for change in changes {
        edit.change(change);
        assert_eq!(plan(SLOT, 4, PAGE), CONFLICT);
        edit.set(world.edit());
    }
    let wrong: [fn(); 4] = [
        || set!(paging_aperture_host_manifest_find_slot = 4;),
        || set!(paging_alias_manifest_generation = 8;),
        || set!(paging_aperture_host_manifest_find_success = 0;),
        || set!(paging_aperture_registry_state = 2;),
    ];
    for wrong in wrong {
        wrong();
        assert_eq!(plan(SLOT, 4, PAGE), CONFLICT);
        set! {
            paging_aperture_host_manifest_find_slot = 5;
            paging_alias_manifest_generation = 7;
            paging_aperture_host_manifest_find_success = 1;
            paging_aperture_registry_state = 1;
        }
    }
    assert_eq!(plan(SLOT, 4, PAGE), 0);
}

#[test]
fn the_first_table_makes_a_window_one_that_is_being_built() {
    let _machine = Machine::new();
    let world = world();
    assert_eq!(world.reserve(BASE), (0, 1));
    let edit = Shared::new(PagingEditContext { flags: 1, ..world.edit() });
    let context = Shared::new(PagingCommitContext {
        edit_context: edit.at(),
        table_owner_validator: 1,
        table_owner_cookie: 2,
        writable_alias_resolver: 3,
        writable_cookie: 4,
        serialization_lock: 0x8000,
        flags: 1,
        table_owner_id: 2,
        reserved: world.space.at(),
        ..Default::default()
    });
    let plan = Shared::new(PagingEditPlan {
        virtual_address: SLOT,
        physical_address: TABLE,
        map_flags: 4,
        owner_id: 2,
        root_physical: ROOT,
        ..Default::default()
    });
    let commit = || unsafe { paging_aperture_authorize_commit(context.at(), plan.at()) };
    assert_eq!(commit(), TOKEN);
    assert_eq!(kernel::paging_global_lock_try_acquire(), 1);

    let refused = |change: &dyn Fn(), restore: &dyn Fn()| {
        change();
        assert_eq!((commit(), rows()[0].flags), (TOKEN, RESERVED));
        restore();
    };
    refused(&|| plan.change(|plan| plan.root_physical = 0x4000), &|| plan.change(|plan| plan.root_physical = ROOT));
    refused(&|| world.space.change(|space| space.flags = 1 | 8), &|| world.space.change(|space| space.flags = 1 | 2 | 8));
    refused(&|| world.root.change(|root| root.flags = 1 | 2), &|| world.root.change(|root| root.flags = 1 | 4));
    refused(&|| rows()[0].root_generation = 5, &|| rows()[0].root_generation = 4);
    refused(&|| set!(paging_aperture_host_if_enabled = 1;), &|| set!(paging_aperture_host_if_enabled = 0;));
    refused(
        &|| set!(paging_aperture_host_manifest_fingerprint = 0x8765_4321;),
        &|| set!(paging_aperture_host_manifest_fingerprint = 0x1234_5678;),
    );
    refused(&|| set!(paging_alias_manifest_generation = 8;), &|| set!(paging_alias_manifest_generation = 7;));
    refused(
        &|| set!(paging_aperture_host_manifest_find_slot = 4;),
        &|| set!(paging_aperture_host_manifest_find_slot = 5;),
    );

    for _ in 0..2 {
        assert_eq!((commit(), rows()[0].flags, registry()), (0, BUILDING, (1, 1, 1)));
        assert_eq!(seen!(paging_guard_host_lock_owned), 1);
    }
    rows()[0].flags = VERIFIED;
    assert_eq!(commit(), TOKEN);

    // An edit that names no window has nothing to do with this.
    edit.change(|edit| edit.reserved = 0);
    assert_eq!(commit(), TOKEN);
    context.change(|context| context.reserved = 0);
    assert_eq!(commit(), 0);
    kernel::paging_global_lock_release();
}

/// The manifest names one table, in the first slot.
fn name_table(entry: u64) {
    // SAFETY: the callers hold the machine.
    unsafe { (&raw mut kernel::paging_alias_manifest_hash).cast::<u64>().write(entry) };
}

#[test]
fn a_window_is_verified_slot_by_slot() {
    let _machine = Machine::new();
    let world = world();
    name_table(TABLE | 1);
    world.publish(BUILDING);
    // Mapped to be read only.
    set! {
        page_allocator_host_walk_leaf_entry = 1 << 63 | 1;
        page_allocator_host_walk_effective_flags = PAGING_RESULT_PRESENT | PAGING_RESULT_NO_EXECUTE;
    }
    set!(paging_guard_host_walk_present_va = BASE; paging_guard_host_walk_present_pa = TABLE + PAGE;);
    assert_eq!(world.verify(1), VERIFY);
    world.publish(BUILDING);
    set!(paging_guard_host_walk_present_pa = TABLE;);
    for _ in 0..2 {
        assert_eq!((world.verify(1), rows()[0].flags, registry()), (0, VERIFIED, (1, 1, 1)));
    }
    name_table(1);
    set!(paging_guard_host_walk_present_va = 0;);
    world.publish(BUILDING);
    assert_eq!(world.verify(1), VERIFY);

    world.publish(RESERVED);
    assert_eq!(world.verify(1), TOKEN);
    world.publish(BUILDING);
    assert_eq!(world.verify(2), TOKEN);
    set!(paging_aperture_host_if_enabled = 1;);
    assert_eq!(world.verify(1), INTERRUPTS);
    set!(paging_aperture_host_if_enabled = 0; paging_guard_host_lock_available = 0;);
    assert_eq!(world.verify(1), LOCK);
    set!(paging_guard_host_lock_available = 1; paging_aperture_host_root_set_status = 0;);
    assert_eq!(world.verify(1), ROOT_SET);
    set!(paging_aperture_host_root_set_status = 1; paging_guard_host_pair_status = 1;);
    assert_eq!(world.verify(1), SPACE);
    set!(paging_guard_host_pair_status = 0; paging_guard_host_ledger_status = 1;);
    assert_eq!(world.verify(1), SPACE);
}

/// Who asks for a table, and which window that asker knows.
#[repr(C)]
#[derive(Clone, Copy)]
struct Reader {
    root_set: u64,
    root: u64,
    root_generation: u64,
    root_set_generation: u64,
    manifest_generation: u64,
    capability: u64,
    flags: u32,
    reserved: u32,
}

#[test]
fn a_verified_window_leads_to_a_named_table() {
    /// Only for a caller that holds the lock, or for any.
    const HOLDER: u32 = 1;
    const ANYONE: u32 = 2;
    let _machine = Machine::new();
    let world = world();
    world.publish(VERIFIED);
    let reader = Shared::new(Reader {
        root_set: world.root_set.at(),
        root: ROOT,
        root_generation: 4,
        root_set_generation: 7,
        manifest_generation: 7,
        capability: 1,
        flags: ANYONE,
        reserved: 0,
    });
    let find = || {
        let owned = seen!(paging_guard_host_lock_owned);
        let found = unsafe { paging_aperture_table_resolver(TABLE, reader.at()) };
        assert_eq!(seen!(paging_guard_host_lock_owned), owned);
        found
    };
    assert_eq!(find(), SLOT);
    rows()[0].flags = BUILDING;
    assert_eq!(find(), 0);
    rows()[0].flags = VERIFIED;
    reader.change(|reader| reader.root_generation = 5);
    assert_eq!(find(), 0);
    reader.change(|reader| reader.root_generation = 4);
    set!(paging_aperture_host_manifest_find_success = 0;);
    assert_eq!(find(), 0);
    set!(paging_aperture_host_manifest_find_success = 1; paging_aperture_host_manifest_find_slot = 65_536;);
    assert_eq!(find(), 0);
    set!(paging_aperture_host_manifest_find_slot = 5;);

    reader.change(|reader| reader.flags = HOLDER);
    assert_eq!(find(), 0);
    assert_eq!(kernel::paging_global_lock_try_acquire(), 1);
    assert_eq!(find(), SLOT);
    reader.change(|reader| reader.flags = ANYONE);
    assert_eq!(find(), SLOT);
    kernel::paging_global_lock_release();
}

#[test]
fn a_window_is_released_once_it_is_empty() {
    let _machine = Machine::new();
    let world = world();
    world.publish(RESERVED);
    assert_eq!(world.release(2), TOKEN);
    world.root.change(|root| root.flags = 1 | 2);
    assert_eq!(world.release(1), ROOT_SET);
    world.root.change(|root| root.flags = 1 | 4);
    world.list_mapping(true);
    assert_eq!(world.release(1), CONFLICT);
    world.list_mapping(false);
    set!(paging_guard_host_walk_present_va = SLOT;);
    assert_eq!((world.release(1), registry()), (MAPPED, (1, 1, 1)));
    set!(paging_guard_host_walk_present_va = 0;);
    assert_eq!((world.release(1), registry(), rows()[0].capability), (0, (0, 0, 1), 0));

    world.publish(RESERVED);
    let mine = rows()[0];
    publish(&[mine, PagingApertureRow { root_physical: 0x4000, ..moved(BASE + 2 * SIZE, 2) }], 2);
    assert_eq!((world.release(1), registry()), (0, (1, 1, 2)));
    assert_eq!((rows()[0].root_physical, rows()[0].capability), (0x4000, 2));
}
