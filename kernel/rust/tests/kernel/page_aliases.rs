//! The addresses at which the kernel reaches a page while it edits page
//! tables, each one proved with a walk through the tables in use.

use crate::allocator::{ledger, owned, PAGE};
use crate::machine::{at, seen, set, Machine, Shared};
use project_rust_kernel::host as kernel;
use kernel::allocator_mapping::*;
use kernel::records::PagingInfo;

const PRESENT: u64 = 1;
const WRITABLE: u64 = 2;
const USER: u64 = 4;
const NO_EXECUTE: u64 = 8;

pub fn tables_at(root: u64) -> PagingInfo {
    PagingInfo {
        flags: 1,
        root_physical: root,
        physical_address_bits: 52,
        virtual_address_bits: 48,
        level_count: 4,
        ..PagingInfo::default()
    }
}

/// Where the kernel looks a page up: tables in use, how to read them, and
/// the caching of physical memory.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Lookup {
    pub paging: u64,
    pub resolver: u64,
    pub cache: u64,
    pub flags: u32,
    pub reserved: u32,
}

/// Everything behind a [`Lookup`]. `R` is what its resolver points to.
struct World<R> {
    paging: Shared<PagingInfo>,
    resolver: Shared<R>,
    cache: Shared<[u64; 19]>,
    lookup: Shared<Lookup>,
}

fn world<R: Copy>(root: u64, resolver: impl FnOnce(u64) -> R) -> World<R> {
    let paging = Shared::new(tables_at(root));
    let resolver = Shared::new(resolver(paging.at()));
    let cache = Shared::new([0; 19]);
    let lookup = Shared::new(Lookup {
        paging: paging.at(),
        resolver: resolver.at(),
        cache: cache.at(),
        flags: 1,
        reserved: 0,
    });
    World { paging, resolver, cache, lookup }
}

/// Each change of a record alone makes the lookup fail.
fn each_breaks<T: Copy>(record: &Shared<T>, changes: &[fn(&mut T)], find: &dyn Fn() -> u64) {
    let sound = record.get();
    for (index, change) in changes.iter().enumerate() {
        record.change(change);
        assert_eq!(find(), 0, "change {index}");
        record.set(sound);
    }
    assert_ne!(find(), 0);
}

fn cached_range() -> (u64, u64, u64) {
    (
        seen!(page_allocator_host_cache_policy_info),
        seen!(page_allocator_host_cache_policy_base),
        seen!(page_allocator_host_cache_policy_length),
    )
}

#[test]
fn a_page_is_edited_at_its_own_address() {
    const PHYSICAL: u64 = 0x9000;
    const LARGE: u64 = 0x20_0000;
    const HUGE: u64 = 0x4000_0000;
    let _machine = Machine::new();
    let world = world(0, |paging| [0x1000, paging]);
    // SAFETY: complete records, or an address that must be refused.
    let find_in = |page, lookup| unsafe { page_allocator_mapping_resolve_writable_alias(page, lookup) };
    let find = || find_in(PHYSICAL, world.lookup.at());
    let walk = |resolved, size, leaf, access| {
        set! {
            paging_guard_host_walk_present_va = PHYSICAL;
            paging_guard_host_walk_present_pa = resolved;
            page_allocator_host_walk_page_size = size;
            page_allocator_host_walk_leaf_entry = leaf;
            page_allocator_host_walk_effective_flags = access;
        }
    };
    let sound = || walk(PHYSICAL, PAGE, PRESENT, PRESENT | WRITABLE);
    sound();
    assert_eq!(find(), PHYSICAL);
    assert_eq!(seen!(page_allocator_host_walk_paging_info), world.paging.at());
    assert_eq!(seen!(page_allocator_host_walk_virtual_address), PHYSICAL);
    assert_eq!(seen!(page_allocator_host_walk_cookie), world.resolver.at());
    assert_ne!(seen!(page_allocator_host_walk_resolver), 0);
    assert_eq!(cached_range(), (world.cache.at(), PHYSICAL, PAGE));

    assert_eq!(find_in(PHYSICAL, 0), 0);
    assert_eq!(find_in(PHYSICAL, world.lookup.at() + 1), 0);
    assert_eq!(find_in(PHYSICAL + 1, world.lookup.at()), 0);
    assert_eq!(find_in(1 << 52, world.lookup.at()), 0);
    each_breaks(&world.lookup, &[
        |lookup| lookup.flags = 0,
        |lookup| lookup.reserved = 1,
        |lookup| lookup.paging = 0,
        |lookup| lookup.resolver = 0,
        |lookup| lookup.cache = 0,
        |lookup| lookup.cache += 1,
    ], &find);
    each_breaks(&world.paging, &[
        |paging| paging.flags = 0,
        |paging| paging.physical_address_bits = 31,
        |paging| paging.physical_address_bits = 53,
    ], &find);
    each_breaks(&world.resolver, &[|resolver| resolver[1] = 0x1000], &find);

    let access = PRESENT | WRITABLE;
    for (resolved, size, leaf, access, found) in [
        (PHYSICAL + PAGE, PAGE, PRESENT, access, 0),
        (PHYSICAL, 0x40_0000, PRESENT, access, 0),
        // Not cached as ordinary memory. Large pages use another bit.
        (PHYSICAL, PAGE, PRESENT | 1 << 3, access, 0),
        (PHYSICAL, PAGE, PRESENT | 1 << 4, access, 0),
        (PHYSICAL, PAGE, PRESENT | 1 << 7, access, 0),
        (PHYSICAL, LARGE, PRESENT | 1 << 12, access, 0),
        (PHYSICAL, HUGE, PRESENT | 1 << 12, access, 0),
        (PHYSICAL, LARGE, PRESENT, access, PHYSICAL),
        (PHYSICAL, HUGE, PRESENT, access, PHYSICAL),
        (PHYSICAL, PAGE, PRESENT, PRESENT, 0),
        (PHYSICAL, PAGE, PRESENT, access | USER, 0),
    ] {
        walk(resolved, size, leaf, access);
        assert_eq!(find(), found, "{resolved:#x} {size:#x} {leaf:#x} {access}");
    }
    sound();
    set!(page_allocator_host_walk_status = 7;);
    assert_eq!(find(), 0);
    set!(page_allocator_host_walk_status = 0; page_allocator_host_cache_policy_status = 26;);
    assert_eq!(find(), 0);
}

#[repr(C)]
#[derive(Clone, Copy)]
struct DirectMap {
    plan: u64,
    installed: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Installed {
    flags: u32,
    error: u32,
    root: u64,
    rest: [u64; 9],
}

#[test]
fn a_range_is_reached_through_the_direct_map() {
    const PHYSICAL: u64 = 0x12_0000;
    const ALIAS: u64 = 0xFFFF_8000_0012_0000;
    const BUILT: u32 = 1 | 8;
    let _machine = Machine::new();
    let mut plan = [0u64; 9];
    let plan = at(&mut plan);
    let installed = Shared::new(Installed { flags: BUILT, error: 0, root: 0x20_0000, rest: [0; 9] });
    let world = world(0x20_0000, |_| DirectMap { plan, installed: installed.at(), flags: 1, reserved: 0 });
    // SAFETY: complete records, or an address that must be refused.
    let find_in = |page, count, lookup| unsafe { page_allocator_mapping_resolve_direct_alias(page, count, lookup) };
    let find = || find_in(PHYSICAL, 3, world.lookup.at());
    let sound = || {
        set! {
            page_allocator_host_direct_plan_status = 0;
            page_allocator_host_direct_plan_alias = ALIAS;
            page_allocator_host_walk_status = 0;
            paging_guard_host_walk_present_va = ALIAS;
            paging_guard_host_walk_present_pa = PHYSICAL;
            page_allocator_host_walk_effective_flags = PRESENT | WRITABLE | NO_EXECUTE;
            page_allocator_host_cache_policy_status = 0;
            PAGE_ALLOCATOR_INACTIVE_MAPPING_DATA_BASE = 0xAB_CDEF;
        }
    };
    let planned = || (
        seen!(page_allocator_host_direct_plan_info),
        seen!(page_allocator_host_direct_plan_physical),
        seen!(page_allocator_host_direct_plan_length),
    );
    sound();
    // SAFETY: complete records.
    let one = unsafe { page_allocator_mapping_resolve_direct_alias_one(PHYSICAL, world.lookup.at()) };
    assert_eq!((one, planned()), (ALIAS, (plan, PHYSICAL, PAGE)));
    assert_eq!(cached_range(), (world.cache.at(), PHYSICAL, PAGE));
    assert_eq!(seen!(PAGE_ALLOCATOR_INACTIVE_MAPPING_DATA_BASE), 0xAB_CDEF);

    assert_eq!((find(), planned()), (ALIAS, (plan, PHYSICAL, 3 * PAGE)));
    assert_eq!(cached_range(), (world.cache.at(), PHYSICAL, 3 * PAGE));
    assert_eq!(seen!(page_allocator_host_walk_virtual_address), ALIAS);
    assert_eq!(seen!(page_allocator_host_walk_cookie), world.resolver.at());
    assert_ne!(seen!(page_allocator_host_walk_resolver), 0);

    for (page, count) in [(PHYSICAL, 0), (PHYSICAL + 1, 3), (PHYSICAL, 1 << 52), (u64::MAX - 0xFFF, 2)] {
        assert_eq!(find_in(page, count, world.lookup.at()), 0, "{page:#x} {count}");
    }
    assert_eq!(find_in(PHYSICAL, 3, 0), 0);
    assert_eq!(find_in(PHYSICAL, 3, world.lookup.at() + 1), 0);
    each_breaks(&world.lookup, &[
        |lookup| lookup.flags = 0,
        |lookup| lookup.reserved = 1,
        |lookup| lookup.paging = 0,
        |lookup| lookup.resolver = 0,
        |lookup| lookup.cache = 0,
    ], &find);
    each_breaks(&world.paging, &[
        |paging| paging.flags = 0,
        |paging| paging.virtual_address_bits = 32,
    ], &find);
    each_breaks(&world.resolver, &[
        |direct| direct.flags = 0,
        |direct| direct.reserved = 1,
        |direct| direct.plan = 0,
        |direct| direct.installed = 0,
    ], &find);
    each_breaks(&installed, &[
        |installed| installed.flags = 1,
        |installed| installed.flags = BUILT | 1 << 4,
        |installed| installed.flags = BUILT | 1 << 5,
        |installed| installed.root = 0x30_0000,
    ], &find);

    let wrong: [fn(); 8] = [
        || set!(page_allocator_host_direct_plan_status = 5;),
        || set!(page_allocator_host_direct_plan_alias = 0;),
        || set!(page_allocator_host_direct_plan_alias = ALIAS + 1;),
        || set!(page_allocator_host_walk_status = 7;),
        || set!(paging_guard_host_walk_present_pa = PHYSICAL + PAGE;),
        || set!(page_allocator_host_walk_effective_flags = PRESENT | WRITABLE;),
        || set!(page_allocator_host_walk_effective_flags = PRESENT | WRITABLE | USER | NO_EXECUTE;),
        || set!(page_allocator_host_cache_policy_status = 26;),
    ];
    for (index, wrong) in wrong.into_iter().enumerate() {
        sound();
        wrong();
        assert_eq!(find(), 0, "answer {index}");
    }
}

/// The pages that the kernel may write through a known address.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Access {
    pub flags: u32,
    pub error: u32,
    pub count: u32,
    pub capacity: u32,
    pub rows: u64,
    pub generation: u64,
    pub width: u32,
    pub reserved: u32,
}

/// One range of them.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct AccessRow {
    pub virtual_base: u64,
    pub physical_base: u64,
    pub pages: u64,
    pub owner: u32,
    pub flags: u32,
}

/// The row of one page that is reached at its own address.
pub fn reached(page: u64, owner: u32) -> AccessRow {
    AccessRow { virtual_base: page, physical_base: page, pages: 1, owner, flags: 0x1F }
}

/// The record that the first mappings of a new root work from.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct RootContext {
    pub allocator: u64,
    pub access: u64,
    pub active: u64,
    pub resolver: u64,
    pub cache: u64,
    pub root_set: u64,
    pub target: u64,
    pub descriptor: u64,
    pub space: u64,
    pub space_context: u64,
    pub mappings: u64,
    pub mapping_capacity: u32,
    pub flags: u32,
    pub reserved: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TableJournal {
    allocator: u64,
    pages: u64,
    capacity: u32,
    count: u32,
    flags: u32,
    reserved: u32,
}

#[test]
fn the_reachable_pages_are_the_root_its_data_and_its_tables() {
    const ROOT: u64 = 0x10_0000;
    const DATA: u64 = 0x20_0000;
    const TABLES: u64 = 0x30_0000;
    let _machine = Machine::new();
    set!(page_allocator_host_walk_any_present = 1;);
    let allocator = ledger(&[], &[owned(ROOT, 1, 2), owned(DATA, 2, 5), owned(TABLES, 2, 2)]);
    allocator.change(|tables| tables.header.generation = 7);
    let world = world(0x90_0000, |paging| [0x8000, paging]);
    let target = Shared::new(tables_at(ROOT));
    let rows = Shared::new([AccessRow::default(); 8]);
    let access = Shared::new(Access { capacity: 8, rows: rows.at(), ..Access::default() });
    let context = Shared::new(RootContext {
        allocator: allocator.at(),
        access: access.at(),
        active: world.paging.at(),
        target: target.at(),
        ..RootContext::default()
    });
    let mut pages = [TABLES, TABLES + PAGE];
    let journal = Shared::new(TableJournal {
        allocator: allocator.at(),
        pages: at(&mut pages),
        capacity: 2,
        count: 2,
        flags: 1,
        reserved: 0,
    });
    // SAFETY: complete records, or an address that must be refused.
    let refresh = |data, journal, count| unsafe {
        page_allocator_mapping_refresh_access(context.at(), world.lookup.at(), data, journal, 0, count)
    };

    assert_eq!(refresh(DATA, journal.at(), 2), 1);
    let expected = Access { flags: 1, count: 5, capacity: 8, rows: rows.at(), generation: 7, width: 48, ..Access::default() };
    assert_eq!(access.get(), expected);
    assert_eq!(rows.get()[..5], [
        reached(ROOT, 2),
        reached(DATA, 5),
        reached(DATA + PAGE, 5),
        reached(TABLES, 2),
        reached(TABLES + PAGE, 2),
    ]);
    let without_data = || u64::from(refresh(0, journal.at(), 0));
    assert_eq!((without_data(), access.get().count), (1, 3));

    assert_eq!(refresh(DATA, journal.at(), 0), 0);
    each_breaks(&journal, &[
        |journal| journal.flags = 0,
        |journal| journal.reserved = 1,
        |journal| journal.count = 3,
        |journal| journal.pages = u64::MAX - 7,
    ], &without_data);
    set!(page_allocator_host_walk_status = 7;);
    assert_eq!(without_data(), 0);
    set!(page_allocator_host_walk_status = 0;);
    each_breaks(&context, &[
        |context| context.access = 0,
        |context| context.target = 0,
    ], &|| u64::from(refresh(0, 0, 0)));
}
