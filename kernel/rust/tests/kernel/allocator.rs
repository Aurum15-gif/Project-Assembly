//! The page allocator: a list of free ranges and a list of owned ones.

use crate::machine::{at, set, Machine, Shared};
use project_rust_kernel::host as kernel;
use kernel::allocator_claim::*;
use kernel::allocator_init::page_allocator_init;
use kernel::allocator_owner_validation::*;

pub const PAGE: u64 = 4096;
/// The last page of the address space, whose end cannot be written down.
const LAST_PAGE: u64 = u64::MAX - 0xFFF;

const INPUT: u32 = 1;
const CAPACITY: u32 = 2;
const OVERFLOW: u32 = 3;
const NOT_FREE: u32 = 4;
const LEDGER: u32 = 5;
const TOTALS: u32 = 6;
const NOT_OWNED: u32 = 7;
const OTHER_OWNER: u32 = 8;
const LOCK: u32 = 9;
const PROCESSORS: u32 = 10;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Header {
    pub flags: u32,
    pub error: u32,
    pub free_count: u32,
    pub free_capacity: u32,
    pub owner_count: u32,
    pub owner_capacity: u32,
    pub total_pages: u64,
    pub free_pages: u64,
    pub owned_pages: u64,
    pub free: u64,
    pub owners: u64,
    pub generation: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Owned {
    pub base: u64,
    pub pages: u64,
    pub owner: u32,
    pub valid: u32,
}

pub fn owned(base: u64, pages: u64, owner: u32) -> Owned {
    Owned { base, pages, owner, valid: 1 }
}

const ROWS: usize = 8;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Tables {
    pub header: Header,
    /// Address and number of pages.
    pub free: [(u64, u64); ROWS],
    pub owners: [Owned; ROWS],
}

/// An allocator with these free and owned ranges.
pub fn ledger(free: &[(u64, u64)], owners: &[Owned]) -> Shared<Tables> {
    let free_pages = free.iter().map(|range| range.1).sum();
    let owned_pages = owners.iter().map(|range| range.pages).sum();
    let mut tables = Tables {
        header: Header {
            flags: 1,
            free_count: free.len() as u32,
            free_capacity: ROWS as u32,
            owner_count: owners.len() as u32,
            owner_capacity: ROWS as u32,
            total_pages: free_pages + owned_pages,
            free_pages,
            owned_pages,
            generation: 1,
            ..Header::default()
        },
        free: [(0, 0); ROWS],
        owners: [Owned::default(); ROWS],
    };
    tables.free[..free.len()].copy_from_slice(free);
    tables.owners[..owners.len()].copy_from_slice(owners);
    let ledger = Shared::new(tables);
    ledger.change(|tables| {
        tables.header.free = ledger.at() + std::mem::offset_of!(Tables, free) as u64;
        tables.header.owners = ledger.at() + std::mem::offset_of!(Tables, owners) as u64;
    });
    ledger
}

impl Tables {
    pub fn free(&self) -> &[(u64, u64)] {
        &self.free[..self.header.free_count as usize]
    }

    pub fn owners(&self) -> &[Owned] {
        &self.owners[..self.header.owner_count as usize]
    }

    /// Free and owned pages, and the number of changes plus one.
    pub fn totals(&self) -> (u64, u64, u64) {
        assert_eq!(self.header.total_pages, self.header.free_pages + self.header.owned_pages);
        (self.header.free_pages, self.header.owned_pages, self.header.generation)
    }
}

fn locked<T>(call: impl FnOnce() -> T) -> T {
    assert_eq!(kernel::paging_global_lock_try_acquire(), 1);
    let result = call();
    kernel::paging_global_lock_release();
    result
}

/// The call fails with this error and changes nothing else.
fn refused(ledger: &Shared<Tables>, error: u32, call: impl FnOnce(u64) -> u32) {
    let mut expected = ledger.get();
    expected.header.error = error;
    assert_eq!(call(ledger.at()), 0);
    assert_eq!(ledger.get(), expected);
}

// SAFETY of the calls below: the tables outlive every call, and wherever a
// test passes a wrong address the kernel must refuse it before use.

fn claim(base: u64, pages: u64, owner: u32) -> impl FnOnce(u64) -> u32 {
    move |ledger| unsafe { page_allocator_claim(ledger, base, pages, owner) }
}

fn release(base: u64, pages: u64, owner: u32) -> impl FnOnce(u64) -> u32 {
    move |ledger| unsafe { page_allocator_release(ledger, base, pages, owner) }
}

fn allocate(pages: u64, alignment: u64, owner: u32, output: u64) -> impl FnOnce(u64) -> u32 {
    move |ledger| unsafe { page_allocator_allocate(ledger, pages, alignment, owner, output) }
}

/// Everything that a change needs besides a sound ledger.
fn needs_the_lock_and_no_other_processor(
    ledger: &Shared<Tables>,
    call: impl Fn(u64) -> u32,
) {
    refused(ledger, LOCK, &call);
    locked(|| {
        set!(page_allocator_host_reclamation_allowed = 0;);
        refused(ledger, PROCESSORS, &call);
        set!(page_allocator_host_reclamation_allowed = 1; PAGING_SMP_HOST_INTERRUPTS_ENABLED = 1;);
        refused(ledger, LOCK, &call);
        set!(PAGING_SMP_HOST_INTERRUPTS_ENABLED = 0;);
    });
}

#[test]
fn a_claim_takes_its_pages_out_of_a_free_range() {
    let _machine = Machine::new();
    // Free ranges, the claim, and what stays free.
    let cases: [(&[(u64, u64)], (u64, u64), &[(u64, u64)]); 4] = [
        (&[(0x10_0000, 8)], (0x10_2000, 2), &[(0x10_0000, 2), (0x10_4000, 4)]),
        (&[(0x10_0000, 1), (0x20_0000, 2)], (0x10_0000, 1), &[(0x20_0000, 2)]),
        (&[(0x30_0000, 4)], (0x30_0000, 2), &[(0x30_2000, 2)]),
        (&[(0x40_0000, 4)], (0x40_2000, 2), &[(0x40_0000, 2)]),
    ];
    for (free, (base, pages), rest) in cases {
        let ledger = ledger(free, &[]);
        let total = ledger.get().header.total_pages;
        assert_eq!(locked(|| claim(base, pages, 5)(ledger.at())), 1);
        let after = ledger.get();
        assert_eq!((after.free(), after.owners()), (rest, &[owned(base, pages, 5)][..]));
        assert_eq!((after.totals(), after.header.error), ((total - pages, pages, 2), 0));
    }
}

#[test]
fn a_refused_claim_changes_nothing() {
    let _machine = Machine::new();
    let check = |ledger: &Shared<Tables>, error, (base, pages): (u64, u64)| {
        locked(|| refused(ledger, error, claim(base, pages, 5)));
    };
    // The middle of a range needs a second row.
    let full = ledger(&[(0x50_0000, 4)], &[]);
    full.change(|tables| tables.header.free_capacity = 1);
    check(&full, CAPACITY, (0x50_1000, 1));
    let full = ledger(&[(0x90_0000, 2)], &[owned(0xA0_0000, 1, 2)]);
    full.change(|tables| tables.header.owner_capacity = 1);
    check(&full, CAPACITY, (0x90_0000, 1));

    check(&ledger(&[(0x60_0000, 1), (0x60_2000, 1)], &[]), NOT_FREE, (0x60_0000, 2));
    check(&ledger(&[(0x70_0000, 2)], &[owned(0x70_0000, 1, 2)]), LEDGER, (0x70_0000, 1));
    let wrong = ledger(&[(0x80_0000, 2)], &[]);
    wrong.change(|tables| tables.header.total_pages = 9);
    check(&wrong, TOTALS, (0x80_0000, 1));

    let sound = ledger(&[(0xB0_0000, 2)], &[]);
    check(&sound, INPUT, (0xB0_0001, 1));
    check(&sound, OVERFLOW, (0xB0_0000, 1 << 52));
    check(&sound, OVERFLOW, (LAST_PAGE, 2));
    needs_the_lock_and_no_other_processor(&sound, |ledger| claim(0xB0_0000, 1, 5)(ledger));
    sound.change(|tables| tables.header.generation = u64::MAX);
    check(&sound, OVERFLOW, (0xB0_0000, 1));
    sound.change(|tables| (tables.header.generation, tables.header.free) = (1, u64::MAX - 7));
    check(&sound, OVERFLOW, (0xB0_0000, 1));
}

#[test]
fn an_allocation_takes_the_first_place_that_fits() {
    let _machine = Machine::new();
    // Free ranges, pages, alignment, the answer, and what stays free.
    let cases: [(&[(u64, u64)], u64, u64, u64, &[(u64, u64)]); 3] = [
        (&[(0x10_0000, 3), (0x20_0000, 8)], 4, 4, 0x20_0000, &[(0x10_0000, 3), (0x20_4000, 4)]),
        (&[(0x30_0000, 4)], 2, 1, 0x30_0000, &[(0x30_2000, 2)]),
        (&[(0x30_1000, 8)], 2, 4, 0x30_4000, &[(0x30_1000, 3), (0x30_6000, 3)]),
    ];
    for (free, pages, alignment, base, rest) in cases {
        let ledger = ledger(free, &[]);
        let output = Shared::new(0u64);
        assert_eq!(locked(|| allocate(pages, alignment, 41, output.at())(ledger.at())), 1);
        let after = ledger.get();
        assert_eq!(output.get(), base);
        assert_eq!((after.free(), after.owners()), (rest, &[owned(base, pages, 41)][..]));
        after.totals();
    }
}

#[test]
fn a_refused_allocation_gives_no_address() {
    let _machine = Machine::new();
    let output = Shared::new(0xDEAD_BEEFu64);
    let check = |ledger: &Shared<Tables>, error, (pages, alignment, owner)| {
        locked(|| refused(ledger, error, allocate(pages, alignment, owner, output.at())));
        assert_eq!(output.get(), 0xDEAD_BEEF);
    };
    // Address zero means "no page"; free ranges that touch must be one range.
    check(&ledger(&[(0, 2)], &[]), LEDGER, (1, 1, 41));
    check(&ledger(&[(0x50_0000, 1), (0x50_1000, 1)], &[]), LEDGER, (1, 1, 5));
    let full = ledger(&[(0x60_0000, 2)], &[owned(0x70_0000, 1, 2)]);
    full.change(|tables| tables.header.owner_capacity = 1);
    check(&full, CAPACITY, (1, 1, 5));

    let sound = ledger(&[(0x40_0000, 4)], &[]);
    for request in [(0, 1, 5), (1, 3, 5), (1, 1, 0)] {
        check(&sound, INPUT, request);
    }
    check(&sound, NOT_FREE, (5, 1, 5));
    let free = sound.get().header.free;
    // The answer must not land in the allocator's own tables.
    for (output, error) in [(sound.at(), INPUT), (free, INPUT), (u64::MAX - 7, OVERFLOW)] {
        locked(|| refused(&sound, error, allocate(1, 1, 5, output)));
    }
    needs_the_lock_and_no_other_processor(&sound, |ledger| allocate(1, 1, 5, output.at())(ledger));
    assert_eq!(output.get(), 0xDEAD_BEEF);
}

#[test]
fn released_pages_join_the_free_ranges_beside_them() {
    let _machine = Machine::new();
    // Free ranges, the owned range, the release, then both lists.
    type Ranges = &'static [(u64, u64)];
    let cases: [(Ranges, (u64, u64), (u64, u64), Ranges, Ranges); 7] = [
        (&[(0x10_0000, 2), (0x10_4000, 2)], (0x10_2000, 2), (0x10_2000, 2), &[(0x10_0000, 6)], &[]),
        (&[(0x20_0000, 2)], (0x20_2000, 2), (0x20_2000, 2), &[(0x20_0000, 4)], &[]),
        (&[(0x30_2000, 2)], (0x30_0000, 2), (0x30_0000, 2), &[(0x30_0000, 4)], &[]),
        (&[(0x50_0000, 2)], (0x40_0000, 2), (0x40_0000, 2), &[(0x40_0000, 2), (0x50_0000, 2)], &[]),
        // Part of an owned range: its end, its start, its middle.
        (&[], (0x60_0000, 4), (0x60_2000, 2), &[(0x60_2000, 2)], &[(0x60_0000, 2)]),
        (&[], (0x70_0000, 4), (0x70_0000, 2), &[(0x70_0000, 2)], &[(0x70_2000, 2)]),
        (&[], (0x80_0000, 5), (0x80_2000, 1), &[(0x80_2000, 1)], &[(0x80_0000, 2), (0x80_3000, 2)]),
    ];
    for (free, owner, (base, pages), free_after, owned_after) in cases {
        let other = owned(0xB0_0000, 1, 7);
        let ledger = ledger(free, &[owned(owner.0, owner.1, 5), other]);
        let before = ledger.get().header;
        assert_eq!(locked(|| release(base, pages, 5)(ledger.at())), 1);
        let after = ledger.get();
        assert_eq!(after.free(), free_after);
        let mut owners: Vec<_> = owned_after.iter().map(|&(base, pages)| owned(base, pages, 5)).collect();
        owners.push(other);
        let mut found = after.owners().to_vec();
        found.sort_by_key(|row| row.base);
        assert_eq!(found, owners);
        assert_eq!(after.totals(), (before.free_pages + pages, before.owned_pages - pages, 2));
        assert_eq!(after.header.error, 0);
    }
}

#[test]
fn a_refused_release_changes_nothing() {
    let _machine = Machine::new();
    let check = |ledger: &Shared<Tables>, error, (base, pages): (u64, u64)| {
        locked(|| refused(ledger, error, release(base, pages, 5)));
    };
    let full = ledger(&[(0xC0_0000, 1)], &[owned(0xB0_0000, 2, 5)]);
    full.change(|tables| tables.header.free_capacity = 1);
    check(&full, CAPACITY, (0xB0_0000, 2));
    let full = ledger(&[], &[owned(0xD0_0000, 4, 5)]);
    full.change(|tables| tables.header.owner_capacity = 1);
    check(&full, CAPACITY, (0xD0_1000, 1));

    check(&ledger(&[(0xE0_0000, 2)], &[]), NOT_OWNED, (0xE0_0000, 1));
    check(&ledger(&[], &[owned(0xF0_0000, 2, 9)]), OTHER_OWNER, (0xF0_0000, 1));
    check(&ledger(&[], &[owned(0x110_0000, 2, 5)]), NOT_OWNED, (0x10F_F000, 2));
    check(&ledger(&[(0x120_0000, 1)], &[owned(0x120_0000, 1, 5)]), LEDGER, (0x120_0000, 1));
    let twice = ledger(&[], &[owned(0x130_0000, 2, 5), owned(0x130_1000, 1, 7)]);
    check(&twice, LEDGER, (0x130_0000, 1));

    let sound = ledger(&[], &[owned(0x140_0000, 1, 5)]);
    check(&sound, INPUT, (0x140_0001, 1));
    check(&sound, OVERFLOW, (LAST_PAGE, 2));
    needs_the_lock_and_no_other_processor(&sound, |ledger| release(0x140_0000, 1, 5)(ledger));
    sound.change(|tables| tables.header.generation = u64::MAX);
    check(&sound, OVERFLOW, (0x140_0000, 1));
    sound.change(|tables| (tables.header.generation, tables.header.total_pages) = (1, 9));
    check(&sound, TOTALS, (0x140_0000, 1));
}

#[test]
fn the_check_at_start_up_leaves_the_allocator_as_it_was() {
    let _machine = Machine::new();
    // SAFETY: complete tables.
    let smoke = |ledger: &Shared<Tables>| unsafe { page_allocator_runtime_smoke(ledger.at()) };
    let sound = ledger(&[(0x20_0000, 1024)], &[]);
    assert_eq!(smoke(&sound), 0);
    let after = sound.get();
    assert_eq!((after.free(), after.owners(), after.totals()), (&[(0x20_0000, 1024)][..], &[][..], (1024, 0, 5)));

    set!(paging_guard_host_lock_available = 0;);
    assert_eq!(smoke(&sound), 2);
    set!(paging_guard_host_lock_available = 1; PAGING_SMP_HOST_INTERRUPTS_ENABLED = 1;);
    assert_eq!(smoke(&sound), 2);
    set!(PAGING_SMP_HOST_INTERRUPTS_ENABLED = 0;);
    sound.change(|tables| tables.header.flags = 0);
    assert_eq!(smoke(&sound), 1);

    let small = ledger(&[(0x20_1000, 1)], &[]);
    assert_eq!(smoke(&small), 7);
    assert_eq!(small.get().totals(), (1, 0, 1));
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
}

/// What the boot loader's memory map says is usable.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Usable {
    flags: u32,
    candidates: u32,
    blocked: u32,
    count: u32,
    bytes: u64,
    pages: u64,
    ranges: u64,
    capacity: u32,
    reserved: u32,
}

/// Set up an allocator for these ranges (address, bytes), over old contents.
fn initialize(
    ranges: &mut [(u64, u64)],
    free_capacity: u32,
    change: impl FnOnce(&mut Usable),
) -> (u32, Shared<Tables>) {
    let mut usable = Usable {
        flags: 1,
        count: ranges.len() as u32,
        bytes: ranges.iter().map(|range| range.1).sum(),
        pages: ranges.iter().map(|range| range.1 / PAGE).sum(),
        ranges: at(ranges),
        capacity: ranges.len() as u32,
        ..Usable::default()
    };
    change(&mut usable);
    let tables = ledger(&[], &[]);
    let (free, owners) = (tables.get().header.free, tables.get().header.owners);
    tables.change(|tables| {
        tables.header = Header { flags: 0xA5A5_A5A5, ..Header::default() };
        tables.owners[..3].fill(owned(1, 1, 1));
    });
    // SAFETY: the tables have room for the given numbers of rows.
    let result = unsafe {
        page_allocator_init(at(&mut usable), tables.at(), free, free_capacity, owners, 3)
    };
    (result, tables)
}

#[test]
fn an_allocator_starts_with_the_usable_memory() {
    let _machine = Machine::new();
    let mut memory = [(0x10_0000, 2 * PAGE), (0x20_0000, PAGE)];
    for (memory, free) in [
        (&mut memory[..], &[(0x10_0000, 2), (0x20_0000, 1)][..]),
        (&mut [], &[]),
    ] {
        let (result, tables) = initialize(memory, 4, |_| ());
        let tables = tables.get();
        assert_eq!((result, tables.header.flags, tables.header.error), (1, 1, 0));
        assert_eq!((tables.free(), tables.owners()), (free, &[][..]));
        assert_eq!(tables.totals(), (free.iter().map(|range| range.1).sum(), 0, 1));
        assert_eq!((tables.header.free_capacity, tables.header.owner_capacity), (4, 3));
        assert_eq!(tables.owners, [Owned::default(); ROWS]);
        assert_ne!((tables.header.free, tables.header.owners), (0, 0));
    }
}

#[test]
fn an_allocator_refuses_a_wrong_memory_map() {
    let _machine = Machine::new();
    let check = |ranges: &mut [(u64, u64)], capacity, error, change: fn(&mut Usable)| {
        let (result, tables) = initialize(ranges, capacity, change);
        let tables = tables.get();
        assert_eq!((result, tables.header.flags, tables.header.error), (0, 0, error), "{ranges:x?}");
        assert_eq!(tables.free[0], (0, 0));
    };
    let unusual: [&mut [(u64, u64)]; 6] = [
        &mut [(0, PAGE)],
        &mut [(0x10_0001, PAGE)],
        &mut [(0x10_0000, 0)],
        &mut [(0x10_2000, PAGE), (0x10_0000, PAGE)],
        &mut [(0x10_0000, 2 * PAGE), (0x10_2000, PAGE)],
        &mut [(0x10_0000, 2 * PAGE), (0x10_1000, PAGE)],
    ];
    for ranges in unusual {
        check(ranges, 4, INPUT, |_| ());
    }
    check(&mut [(0x10_0000, PAGE), (0x20_0000, PAGE)], 1, CAPACITY, |_| ());
    check(&mut [(LAST_PAGE, 2 * PAGE)], 4, OVERFLOW, |_| ());
    let one = &mut [(0x10_0000, PAGE)];
    check(one, 4, INPUT, |usable| usable.flags = 0);
    check(one, 4, INPUT, |usable| usable.pages = 2);
    check(one, 4, OVERFLOW, |usable| usable.ranges = u64::MAX - 7);
}

#[test]
fn a_page_belongs_to_exactly_one_owner() {
    let _machine = Machine::new();
    let ledger = ledger(&[(0x8000, 4)], &[owned(0x2000, 1, 2), owned(0x5000, 1, 5)]);
    // SAFETY: complete tables, or an address that must be refused.
    let table = |page, owner, ledger| unsafe { page_allocator_validate_table_owner(page, owner, ledger) };
    let mapping = |page, owner, ledger| unsafe {
        // The access that a mapping asks for makes no difference.
        let results = [0, 0xDEAD_BEEF].map(|flags| page_allocator_validate_mapping_owner(page, owner, flags, ledger));
        assert_eq!(results[0], results[1]);
        results[0]
    };
    for (page, owner, as_table, as_mapping) in [
        (0x2000, 2, 1, 1),
        (0x2000, 1, 0, 0),
        (0x2001, 2, 0, 0),
        (0x5000, 5, 0, 1),
        (0x5000, 2, 0, 0),
        (0x5000, 0, 0, 0),
        (0x8000, 2, 0, 0),
        (LAST_PAGE, 2, 0, 0),
    ] {
        let results = (table(page, owner, ledger.at()), mapping(page, owner, ledger.at()));
        assert_eq!(results, (as_table, as_mapping), "{page:#x} {owner}");
        assert_eq!((table(page, owner, 0), mapping(page, owner, 0)), (0, 0));
    }
    ledger.change(|tables| tables.header.flags = 0);
    assert_eq!((table(0x2000, 2, ledger.at()), mapping(0x5000, 5, ledger.at())), (0, 0));
}

/// Damage to the ledger or a missing lock takes away the claim to 0x2000.
fn a_claim_needs_a_sound_ledger(owner: u32, holds: &dyn Fn(u64, u64) -> u32) {
    let sound = || ledger(&[], &[owned(0x2000, 1, owner), owned(0x5000, 1, 9)]);
    let tables = sound();
    assert_eq!(holds(0x2000, tables.at()), 1);
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
    // A lock that the caller holds stays held.
    locked(|| {
        assert_eq!(holds(0x2000, tables.at()), 1);
        assert_eq!(kernel::paging_global_lock_is_owned(), 1);
    });
    for page in [0x5000, 0x2001, LAST_PAGE] {
        assert_eq!(holds(page, tables.at()), 0);
    }
    assert_eq!((holds(0x2000, 0), holds(0x2000, u64::MAX - 7)), (0, 0));

    set!(paging_guard_host_lock_available = 0;);
    assert_eq!(holds(0x2000, tables.at()), 0);
    set!(paging_guard_host_lock_available = 1; PAGING_SMP_HOST_INTERRUPTS_ENABLED = 1;);
    assert_eq!(holds(0x2000, tables.at()), 0);
    set!(PAGING_SMP_HOST_INTERRUPTS_ENABLED = 0;);

    let damage: [fn(&mut Tables); 12] = [
        |tables| tables.header.flags = 0,
        |tables| tables.header.generation = 0,
        |tables| tables.header.owner_count = 0,
        |tables| tables.header.owner_capacity = 1,
        |tables| tables.header.owners = u64::MAX - 7,
        |tables| tables.owners[0].valid = 0,
        |tables| tables.owners[1].valid = 0,
        |tables| tables.owners[1].owner = 0,
        |tables| tables.owners[1].pages = 1 << 52,
        |tables| (tables.owners[1].base, tables.owners[1].pages) = (LAST_PAGE, 2),
        // Listed twice, by the same owner or by another.
        |tables| tables.owners[1] = tables.owners[0],
        |tables| tables.owners[1].base = 0x2000,
    ];
    for (index, damage) in damage.into_iter().enumerate() {
        let tables = sound();
        tables.change(damage);
        assert_eq!(holds(0x2000, tables.at()), 0, "damage {index}");
    }
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
}

#[test]
fn a_claim_to_a_page_table_needs_a_sound_ledger() {
    let _machine = Machine::new();
    // SAFETY: complete tables, or an address that must be refused.
    let holds = |page, owner, ledger| unsafe { page_allocator_validate_table_owner_claim(page, owner, ledger) };
    a_claim_needs_a_sound_ledger(2, &|page, ledger| holds(page, 2, ledger));
    let tables = ledger(&[], &[owned(0x2000, 1, 2)]);
    assert_eq!(holds(0x2000, 1, tables.at()), 0);
}

#[test]
fn a_claim_to_a_program_page_needs_a_sound_ledger_and_allowed_access() {
    const WRITE: u32 = 1;
    const USER: u32 = 2;
    const NO_EXECUTE: u32 = 4;
    const PROGRAM: u32 = 8;
    let _machine = Machine::new();
    // SAFETY: complete tables, or an address that must be refused.
    let holds = |page, owner, access, ledger| unsafe {
        page_allocator_validate_mapping_owner_claim(page, owner, access, ledger)
    };
    a_claim_needs_a_sound_ledger(PROGRAM, &|page, ledger| holds(page, PROGRAM, USER, ledger));
    let tables = ledger(&[], &[owned(0x2000, 1, PROGRAM)]);
    for (owner, access, expected) in [
        (PROGRAM, USER | NO_EXECUTE, 1),
        (PROGRAM, USER | WRITE | NO_EXECUTE, 1),
        // Never both writable and executable, never the kernel's.
        (PROGRAM, USER | WRITE, 0),
        (PROGRAM, 0, 0),
        (PROGRAM, USER | 8, 0),
        (2, USER, 0),
    ] {
        assert_eq!(holds(0x2000, owner, access, tables.at()), expected, "{owner} {access}");
    }
}
