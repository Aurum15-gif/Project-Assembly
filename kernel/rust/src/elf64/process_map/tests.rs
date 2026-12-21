use super::*;

const STACK: u64 = 0x7000_0000;
const TEXT: u64 = 0x400000;

// The stack comes first in both plans but last in the VA-sorted ledger.
fn plans() -> (PagePlan, BackingPlan) {
    let mut pages = PagePlan {
        flags: PAGE_PLAN_FLAG_VALID, segment_count: 2, entry_point: TEXT,
        total_page_count: 3, image_size: 4096, ..PagePlan::default()
    };
    let mut backing = BackingPlan {
        flags: BACKING_PLAN_FLAG_VALID, segment_count: 2, entry_point: TEXT,
        total_page_count: 3, image_size: 4096, ..BackingPlan::default()
    };
    for (i, (va, pa, count, flags)) in [
        (STACK, 0x8000, 2, PAGE_MAP_USER | PAGE_MAP_WRITE | PAGE_MAP_NX),
        (TEXT, 0x3000, 1, PAGE_MAP_USER),
    ].into_iter().enumerate() {
        pages.segments[i] = PageSegment {
            virtual_page_base: va, page_count: count, map_flags: flags, ..PageSegment::default()
        };
        backing.segments[i] = BackingSegment {
            virtual_page_base: va, physical_base: pa, page_count: count,
            flags: BACKING_SEGMENT_FLAG_VALID, reserved: 0,
        };
    }
    (pages, backing)
}

fn ledger() -> (PagingSpaceInfo, [PagingSpaceMapping; 2]) {
    let space = PagingSpaceInfo { mapping_count: 2, generation: 3, ..PagingSpaceInfo::default() };
    let text = PagingSpaceMapping {
        virtual_base: TEXT, physical_base: 0x3000, page_count: 1, owner_id: 8,
        map_flags: 2, flags: 1, reserved: 0,
    };
    let stack = PagingSpaceMapping {
        virtual_base: STACK, physical_base: 0x8000, page_count: 2, map_flags: 7, ..text
    };
    (space, [text, stack])
}

fn walk(va: u64) -> Result<PagingResult, u32> {
    let (pa, leaf, effective) = match va {
        TEXT => (0x3000, 5, 5),
        STACK | 0x7000_1000 => (0x8000 + va - STACK, 7 | (1u64 << 63), 15),
        0x6fff_f000 => return Err(7),
        _ => panic!("unexpected address {va:#x}"),
    };
    Ok(PagingResult { physical_address: pa, page_size: 4096, leaf_entry: pa | leaf, effective_flags: effective })
}

#[test]
fn matches_backing_by_segment_and_ledger_by_va() {
    let (pages, mut backing) = plans();
    let (space, rows) = ledger();
    let mut visits = Vec::new();
    let image = Image::new(&pages, &backing, 0).unwrap();
    let bounds = image.verify(&space, &rows, |va| {
        visits.push(va);
        walk(va)
    });
    assert_eq!(bounds, Ok((STACK, STACK + 8192)));
    assert_eq!(visits, [STACK, STACK + 4096, TEXT, STACK - 4096]);
    backing.segments[1].physical_base = 0x4000;
    let changed = Image::new(&pages, &backing, 0).unwrap();
    assert_eq!(changed.verify(&space, &rows, walk), Err(LEDGER));
}

#[test]
fn rejects_inconsistent_counts_overflow_and_bad_stack_index() {
    let (mut pages, mut backing) = plans();
    assert!(matches!(Image::new(&pages, &backing, 2), Err(PLAN)));
    backing.flags |= 2;
    assert!(matches!(Image::new(&pages, &backing, 0), Err(PLAN)));
    backing.flags = 1;
    pages.segments[0].page_count = u64::MAX;
    assert!(matches!(Image::new(&pages, &backing, 0), Err(PLAN)));
    pages.segments[0].page_count = 1;
    assert!(matches!(Image::new(&pages, &backing, 0), Err(PLAN)));
    pages.segment_count = 17;
    backing.segment_count = 17;
    assert!(matches!(Image::new(&pages, &backing, 0), Err(PLAN)));
}

#[test]
fn translates_user_permissions_and_rejects_bad_extents() {
    let (pages, backing) = plans();
    let mut page = pages.segments[0];
    let mut back = backing.segments[0];
    for (flags, expected) in [(1, 2), (5, 6), (7, 7)] {
        page.map_flags = flags;
        assert_eq!(request(&page, &back).unwrap().map_flags, expected);
    }
    for (flags, stage) in [(0, 0x54), (8 | 1, 0x54), (3, 0x55)] {
        page.map_flags = flags;
        assert_eq!(request(&page, &back), Err(stage));
    }
    page.map_flags = 7;
    for (pa, stage) in [(0, 0x52), (0x8001, 0x52), (u64::MAX - 4095, 0x57)] {
        back.physical_base = pa;
        assert_eq!(request(&page, &back), Err(stage));
    }
    back.physical_base = 0x8000;
    back.reserved = 1;
    assert_eq!(request(&page, &back), Err(0x53));
    back.virtual_page_base = 0;
    assert_eq!(request(&page, &back), Err(0x51));
    back.page_count = 1;
    assert_eq!(request(&page, &back), Err(5));
}

#[test]
fn rejects_wrong_permissions_in_either_leaf_or_ancestors() {
    for (va, pa, flags) in [(TEXT, 0x3000, 2), (STACK, 0x8000, 7)] {
        let result = walk(va).unwrap();
        assert!(leaf_matches(&result, pa, flags));
        assert!(!leaf_matches(&result, pa + 4096, flags));
        assert!(!leaf_matches(&PagingResult { page_size: 1 << 21, ..result }, pa, flags));
        for bit in [1, 2, 4, 1 << 63] {
            let bad = PagingResult { leaf_entry: result.leaf_entry ^ bit, ..result };
            assert!(!leaf_matches(&bad, pa, flags));
        }
        for bit in [1, 2, 4, 8] {
            let bad = PagingResult { effective_flags: result.effective_flags ^ bit, ..result };
            assert!(!leaf_matches(&bad, pa, flags));
        }
    }
}

#[test]
fn a_walk_error_is_not_evidence_of_a_guard_page() {
    let (pages, backing) = plans();
    let (space, rows) = ledger();
    let image = Image::new(&pages, &backing, 0).unwrap();
    for guard in [walk(TEXT), Err(6)] {
        assert_eq!(image.verify(&space, &rows, |va| if va == STACK - PAGE_SIZE { guard } else { walk(va) }), Err(WALK));
    }
    assert_eq!(Image::new(&pages, &backing, 1).unwrap().stack_bounds(), Err(PLAN));
    let stale = PagingSpaceInfo { generation: 2, ..space };
    assert_eq!(image.verify(&stale, &rows, walk), Err(LEDGER));
    assert_eq!(image.verify(&space, &rows[..1], walk), Err(LEDGER));
    for bad in [
        PagingSpaceMapping { owner_id: 2, ..rows[0] },
        PagingSpaceMapping { page_count: 2, ..rows[0] },
        PagingSpaceMapping { flags: 0, ..rows[0] },
        PagingSpaceMapping { map_flags: 7, ..rows[0] },
    ] {
        assert_eq!(image.verify(&space, &[bad, rows[1]], walk), Err(LEDGER));
    }
}

#[test]
fn removes_in_lifo_order_and_rechecks_ownership() {
    let (pages, backing) = plans();
    let image = Image::new(&pages, &backing, 0).unwrap();
    let mut removed = Vec::new();
    image.unmap(|va| { removed.push(va); Ok(()) }).unwrap();
    assert_eq!(removed, [TEXT, STACK + PAGE_SIZE, STACK]);
    let mut owned = Vec::new();
    assert_eq!(image.check_absent(|_| Err(7), |pa| { owned.push(pa); true }, UNMAP), Ok(()));
    assert_eq!(owned, [0x8000, 0x9000, 0x3000]);
    assert_eq!(image.check_absent(|_| Err(7), |pa| pa != 0x9000, UNMAP), Err(OWNER));
    assert_eq!(image.check_absent(walk, |_| true, UNMAP), Err(UNMAP));
    assert_eq!(image.check_absent(|_| Err(6), |_| true, WALK), Err(WALK));
    removed.clear();
    assert_eq!(image.unmap(|va| { removed.push(va); Err(UNMAP) }), Err(UNMAP));
    assert_eq!(removed, [TEXT]);
}

#[test]
fn accepts_only_an_inactive_unsealed_root_with_matching_identities() {
    let descriptor = PagingRootDescriptor { flags: INACTIVE, paging_info: 24, ..Default::default() };
    let paging = PagingInfo { root_physical: 0x4000, physical_address_bits: 48, ..Default::default() };
    let context = PagingSpaceContext { active_paging_info: 8, target_paging_info: 24, ..Default::default() };
    let space = PagingSpaceInfo { flags: 9, root_physical: 0x4000, generation: 4, mapping_count: 3, ..Default::default() };
    let check = |s, generation| retained(0x4000, 8, 24, generation, &descriptor, &paging, &s, &context);
    assert!(check(space, 7));
    assert!(!check(space, 0));
    assert!(!check(PagingSpaceInfo { flags: 11, ..space }, 7));
    assert!(!check(PagingSpaceInfo { pcid: 1, ..space }, 7));
    assert!(!check(PagingSpaceInfo { root_physical: 0x5000, ..space }, 7));
    assert!(active_unchanged(&paging, 0x4008));
    assert!(!active_unchanged(&paging, 0x5008));
    assert!(!active_unchanged(&PagingInfo { physical_address_bits: 64, ..paging }, 0x4000));
}

#[test]
fn checks_context_and_publishes_only_a_stack_pointer_inside_the_extent() {
    let mut c = ProcessMapContext {
        flags: VALID | KEEP_ROOT, allocator_info: 8, root_set: 16, active_paging_info: 24,
        direct_map_context: 32, direct_alias_context: 40, mmio_registry: 48, cache_policy: 56,
        page_access_info: 64, page_access_ranges: 72, ..Default::default()
    };
    assert!(c.valid());
    c.page_access_ranges += 1;
    assert!(!c.valid());
    let mut state = ProcessState {
        stack_base: STACK, stack_top: STACK + 8192, initial_rsp: STACK, ..Default::default()
    };
    assert_eq!(publication_flags(&state), Err(FINALIZE));
    state.kernel_build_context = 16;
    state.kernel_root_physical = 0x4000;
    assert_eq!(publication_flags(&state), Ok(0x3f));
    for rsp in [0, STACK - 1, STACK + 8192] {
        state.initial_rsp = rsp;
        assert_eq!(publication_flags(&state), Err(ACCESS));
    }
}

#[test]
fn kernel_supervisor_mapping_publication_requires_complete_installs_and_ledger_growth() {
    let build = KernelMapBuildInfo {
        flags: KERNEL_MAP_BUILD_READY_FLAGS,
        last_error: 0,
        root_physical: 0x9000,
        ..KernelMapBuildInfo::default()
    };
    let direct = DirectMapInstallInfo {
        flags: DIRECT_MAP_INSTALL_INFO_VALID | DIRECT_MAP_INSTALL_INFO_BUILT_INACTIVE,
        root_physical: 0x9000,
        expected_4k_leaves: 3,
        expected_2m_leaves: 4,
        committed_4k_leaves: 3,
        committed_2m_leaves: 4,
        committed_bytes: 0x800000,
        ..DirectMapInstallInfo::default()
    };
    let boot = KernelMapBootInstallInfo {
        flags: KERNEL_MAP_BOOT_INSTALL_READY_FLAGS,
        root_physical: 0x9000,
        expected_pages: 12,
        committed_pages: 12,
        committed_bytes: 12 * PAGE_SIZE,
        ..KernelMapBootInstallInfo::default()
    };
    let space = PagingSpaceInfo {
        flags: PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_TLB_FLUSH_REQUIRED,
        root_physical: 0x9000,
        generation: 15,
        mapping_count: 11,
        pcid: 0,
        ..PagingSpaceInfo::default()
    };

    assert!(kernel_mapping_installations_complete(
        0x9000, 7, 9, &build, &direct, &boot, &space
    ));

    let mut incomplete_direct = direct;
    incomplete_direct.committed_4k_leaves -= 1;
    assert!(!kernel_mapping_installations_complete(
        0x9000, 7, 9, &build, &incomplete_direct, &boot, &space
    ));

    let mut incomplete_boot = boot;
    incomplete_boot.plan_error = 1;
    assert!(!kernel_mapping_installations_complete(
        0x9000, 7, 9, &build, &direct, &incomplete_boot, &space
    ));

    let mut incomplete_build = build;
    incomplete_build.flags |= 1 << 5;
    assert!(!kernel_mapping_installations_complete(
        0x9000, 7, 9, &incomplete_build, &direct, &boot, &space
    ));

    let mut stale_space = space;
    stale_space.generation = 9;
    assert!(!kernel_mapping_installations_complete(
        0x9000, 7, 9, &build, &direct, &boot, &stale_space
    ));
}
