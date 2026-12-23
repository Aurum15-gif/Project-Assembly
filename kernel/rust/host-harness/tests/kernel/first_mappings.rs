//! The start-up checks that build a page-table root which is not in use, and
//! map and unmap pages in it. The page tables themselves are a stand-in.

use crate::allocator::{ledger, owned, Tables, PAGE};
use crate::machine::{at, seen, set, Machine, Shared};
use crate::page_aliases::{reached, tables_at, Access, AccessRow, RootContext};
use project_rust_host_harness as kernel;
use kernel::allocator_mapping::*;
use kernel::allocator_owner_validation::*;
use kernel::records::*;

const PAGE_SIZE: usize = PAGE as usize;
/// Set in the record of the tables that the processor uses.
const ACTIVE: u32 = 1 << 7;

/// Real memory: these checks write to the pages that they allocate.
#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Pages<const N: usize>([[u8; PAGE_SIZE]; N]);

fn active_tables() -> PagingInfo {
    PagingInfo { cr0: 0x8000_0033, cr3_raw: 0x1000, cr4: 0x20, efer: 0x500, ..tables_at(0x1000) }
}

/// The caching of physical memory, known for 52 address bits.
fn cache_policy() -> [u64; 19] {
    let mut policy = [0; 19];
    policy[0] = 1 | 2 | 8;
    policy[1] = 52;
    policy
}

struct NewRoot {
    page: Shared<Pages<1>>,
    allocator: Shared<Tables>,
    rows: Shared<[AccessRow; 8]>,
    access: Shared<Access>,
    roots: Shared<[PagingRootDescriptor; 4]>,
    root_set: Shared<PagingRootSetInfo>,
    target: Shared<PagingInfo>,
    space: Shared<PagingSpaceInfo>,
}

/// Build a root in the only free page. Returns the check's answer too.
fn build_root() -> (u32, NewRoot) {
    let page = Shared::new(Pages([[0xA5; PAGE_SIZE]; 1]));
    let allocator = ledger(&[(page.at(), 1)], &[]);
    let rows = Shared::new([AccessRow::default(); 8]);
    let access = Shared::new(Access { flags: 1, capacity: 8, rows: rows.at(), ..Access::default() });
    let mut active = PagingInfo { flags: 1 | ACTIVE, ..active_tables() };
    let mut resolver = [0x8000, at(&mut active)];
    let mut cache = cache_policy();
    let first = PagingRootDescriptor {
        paging_info: at(&mut active),
        table_resolver: 1,
        resolver_cookie: 1,
        table_owner_validator: 1,
        owner_cookie: 1,
        flags: 1 | 2 | 8,
        reserved: 0,
    };
    let roots = Shared::new([first, Default::default(), Default::default(), Default::default()]);
    let root_set = Shared::new(PagingRootSetInfo {
        flags: 7,
        count: 1,
        capacity: 4,
        generation: 1,
        roots_pointer: roots.at(),
        ..Default::default()
    });
    let target = Shared::new(PagingInfo::default());
    let space = Shared::new(PagingSpaceInfo::default());
    let mut descriptor = PagingRootDescriptor::default();
    let mut space_context = PagingSpaceContext::default();
    let mut mappings = [PagingSpaceMapping::default(); 8];
    let mut context = RootContext {
        allocator: allocator.at(),
        access: access.at(),
        active: at(&mut active),
        resolver: at(&mut resolver),
        cache: at(&mut cache),
        root_set: root_set.at(),
        target: target.at(),
        descriptor: at(&mut descriptor),
        space: space.at(),
        space_context: at(&mut space_context),
        mappings: at(&mut mappings),
        mapping_capacity: 8,
        flags: 1,
        reserved: 0,
    };
    // SAFETY: complete records.
    let result = unsafe { page_allocator_inactive_root_smoke(at(&mut context)) };
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
    (result, NewRoot { page, allocator, rows, access, roots, root_set, target, space })
}

impl NewRoot {
    /// Number of roots, changes of that list plus one, and the pages.
    fn state(&self) -> (u32, u64, (u64, u64, u64)) {
        let set = self.root_set.get();
        (set.count, set.generation, self.allocator.get().totals())
    }
}

#[test]
fn a_new_root_is_one_empty_page() {
    let _machine = Machine::new();
    set!(page_allocator_host_walk_any_present = 1;);
    let (result, root) = build_root();
    let page = root.page.at();
    assert_eq!((result, root.state()), (0, (2, 2, (0, 1, 2))));
    let second = root.roots.get()[1];
    assert_eq!((second.paging_info, second.flags), (root.target.at(), 5));
    let target = root.target.get();
    assert_eq!((target.root_physical, target.flags & ACTIVE), (page, 0));
    let space = root.space.get();
    assert_eq!((space.flags, space.generation, space.mapping_count, space.root_physical), (9, 1, 0, page));
    let access = root.access.get();
    assert_eq!((access.count, access.generation), (1, 2));
    assert_eq!(root.rows.get()[0], reached(page, 2));
    assert!(root.page.get().0[0].iter().all(|&byte| byte == 0));
}

#[test]
fn a_root_that_cannot_be_used_gives_its_page_back() {
    let _machine = Machine::new();
    set!(page_allocator_host_walk_any_present = 1;);
    let given_back = |root: &NewRoot| {
        assert_eq!(root.roots.get()[1].paging_info, 0);
        assert_eq!((root.access.get().count, root.access.get().generation), (0, 3));
    };
    set!(page_allocator_host_root_register_status = 5;);
    let (result, root) = build_root();
    assert_eq!((result, root.state()), (9, (1, 1, (1, 0, 3))));
    given_back(&root);
    set!(page_allocator_host_root_register_status = 0; page_allocator_host_root_validate_result = 0;);
    let (result, root) = build_root();
    // The list changed twice. A reader must not take it for the old one.
    assert_eq!((result, root.state()), (10, (1, 3, (1, 0, 3))));
    given_back(&root);

    // A root that stays in the list keeps its page.
    set!(page_allocator_host_root_unregister_status = 7;);
    let (result, root) = build_root();
    assert_eq!((result, root.state()), (0xFF, (2, 2, (0, 1, 2))));
    assert_eq!(root.roots.get()[1].paging_info, root.target.at());
    assert_eq!(root.target.get().root_physical, root.page.at());

    set!(paging_guard_host_lock_available = 0;);
    assert_eq!(build_root().0, 2);
    // SAFETY: a null record is refused.
    assert_eq!(unsafe { page_allocator_inactive_root_smoke(0) }, 1);
}

#[repr(C)]
struct DeviceMemory {
    flags: u32,
    capacity: u32,
    count: u32,
    lock: u32,
    rows: u64,
    next_generation: u64,
    reserved: u64,
}

#[repr(C)]
struct MappingContext {
    root: u64,
    device_memory: u64,
    virtual_address: u64,
    flags: u32,
    reserved: u32,
}

struct Mapped {
    memory: Shared<Pages<32>>,
    allocator: Shared<Tables>,
    access: Shared<Access>,
    space: Shared<PagingSpaceInfo>,
}

/// Map four pages in a root of its own, look at them and unmap them again.
fn map_and_unmap() -> (u32, Mapped) {
    let memory = Shared::new(Pages([[0; PAGE_SIZE]; 32]));
    let root = memory.at();
    let allocator = ledger(&[(root + PAGE, 31)], &[owned(root, 1, 2)]);
    let mut rows = [AccessRow::default(); 16];
    let access = Shared::new(Access { capacity: 16, rows: at(&mut rows), ..Access::default() });
    let mut active = active_tables();
    let mut resolver = [0x8000, at(&mut active)];
    let mut cache = cache_policy();
    let target = Shared::new(PagingInfo { flags: 1 | 2, cr3_raw: root, root_physical: root, ..active_tables() });
    let mut mappings = [PagingSpaceMapping::default(); 8];
    let space = Shared::new(PagingSpaceInfo {
        flags: 1 | 8,
        root_physical: root,
        generation: 1,
        mapping_capacity: 8,
        mappings_pointer: at(&mut mappings),
        level_count: 4,
        physical_address_bits: 52,
        ..Default::default()
    });
    let mut space_context = PagingSpaceContext {
        target_paging_info: target.at(),
        active_paging_info: at(&mut active),
        table_resolver: 1,
        resolver_cookie: at(&mut resolver),
        table_owner_validator: page_allocator_validate_table_owner as *const () as u64,
        table_owner_cookie: allocator.at(),
        target_validator: page_allocator_validate_mapping_owner as *const () as u64,
        target_cookie: allocator.at(),
        serialization_lock: (&raw const kernel::paging_global_mutation_lock) as u64,
        flags: 1,
        reserved: 0,
    };
    let mut context = RootContext {
        allocator: allocator.at(),
        access: access.at(),
        active: at(&mut active),
        resolver: at(&mut resolver),
        cache: at(&mut cache),
        target: target.at(),
        space: space.at(),
        space_context: at(&mut space_context),
        mappings: at(&mut mappings),
        mapping_capacity: 8,
        flags: 1,
        ..RootContext::default()
    };
    let mut devices = [0u64; 24];
    let mut device_memory = DeviceMemory {
        flags: 1,
        capacity: 4,
        count: 0,
        lock: 0,
        rows: at(&mut devices),
        next_generation: 1,
        reserved: 0,
    };
    let mut context = MappingContext {
        root: at(&mut context),
        device_memory: at(&mut device_memory),
        virtual_address: 0x4000_0000,
        flags: 1,
        reserved: 0,
    };
    set! {
        page_allocator_host_walk_any_present = 1;
        page_allocator_host_mapping_target_info = target.at();
        page_allocator_host_mapping_leaf_count = 0;
        page_allocator_inactive_mapping_data_base = 0;
    }
    // SAFETY: complete records.
    let result = unsafe { page_allocator_inactive_mapping_smoke(at(&mut context)) };
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
    (result, Mapped { memory, allocator, access, space })
}

impl Mapped {
    /// Ranges in the space, its changes plus one, and pages still mapped.
    fn space(&self) -> (u32, u64, u32) {
        let space = self.space.get();
        (space.mapping_count, space.generation, seen!(page_allocator_host_mapping_leaf_count))
    }
}

#[test]
fn unmapping_the_last_page_frees_the_tables_but_not_the_data() {
    let _machine = Machine::new();
    let (result, mapped) = map_and_unmap();
    assert_eq!((result, mapped.space()), (0, (0, 7, 0)));
    assert_eq!(mapped.space.get().table_page_release_failures, 0);
    let calls = [
        seen!(page_allocator_host_mapping_plan_calls),
        seen!(page_allocator_host_mapping_commit_calls),
        seen!(page_allocator_host_mapping_register_calls),
        seen!(page_allocator_host_mapping_unmap_calls),
    ];
    assert_eq!(calls, [4, 4, 2, 4]);
    let (root, tables) = (mapped.memory.at(), mapped.allocator.get());
    assert_eq!(tables.totals(), (27, 5, 8));
    assert_eq!(tables.owners(), [owned(root, 1, 2), owned(root + PAGE, 4, 5)]);
    assert_eq!(tables.free(), [(root + 5 * PAGE, 27)]);
    assert_eq!((mapped.access.get().count, mapped.access.get().generation), (5, 8));
    assert_eq!(seen!(page_allocator_inactive_mapping_data_base), root + PAGE);
}

#[test]
fn a_failed_mapping_frees_only_what_is_not_mapped() {
    let _machine = Machine::new();
    let check = |(result, mapped): (u32, Mapped), expected, pages, owners, space, reachable| {
        assert_eq!((result, mapped.space()), (expected, space));
        let tables = mapped.allocator.get();
        assert_eq!((tables.totals(), tables.owners().len()), (pages, owners));
        assert_eq!((mapped.access.get().count, mapped.access.get().generation), (reachable, pages.2));
        assert_eq!(seen!(page_allocator_inactive_mapping_data_base), 0);
    };
    // Before the first table, after the first of three, and once all is mapped.
    set!(page_allocator_host_mapping_plan_status = 13;);
    check(map_and_unmap(), 13, (31, 1, 3), 1, (0, 1, 0), 1);
    set!(page_allocator_host_mapping_plan_status = 0; page_allocator_host_mapping_table_fail_after = 1;);
    check(map_and_unmap(), 0x50, (31, 1, 5), 1, (0, 1, 0), 1);
    set!(page_allocator_host_mapping_table_fail_after = u32::MAX; page_allocator_host_mapping_unmap_status = 33;);
    check(map_and_unmap(), 33, (24, 8, 5), 5, (2, 3, 4), 8);
}
