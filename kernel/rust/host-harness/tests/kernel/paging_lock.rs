//! The lock around page-table changes, with a made-up processor number.

use crate::machine::Machine;
use project_rust_host_harness as kernel;
use project_rust_host_harness::paging_smp_lock::*;
use std::sync::atomic::Ordering::SeqCst;

const NO_PROCESSOR: u32 = u32::MAX;

/// Run on this processor, with or without interrupts.
fn run_on(processor: u32, interrupts: bool) {
    // SAFETY: every caller holds the machine.
    unsafe {
        paging_smp_host_apic_id = processor;
        paging_smp_host_interrupts_enabled = u32::from(interrupts);
    }
}

fn set(lock: u64, owner: u64) {
    paging_smp_host_mutation_lock.0.store(lock, SeqCst);
    paging_global_mutation_lock_owner.store(owner, SeqCst);
}

fn state() -> (u64, u64) {
    (paging_smp_host_mutation_lock.0.load(SeqCst), paging_global_mutation_lock_owner.load(SeqCst))
}

#[test]
fn only_the_owner_releases_the_lock() {
    let _machine = Machine::new();
    set(0, 0);
    run_on(0x1234_5678, false);
    assert_eq!(kernel::paging_global_lock_try_acquire(), 1);
    assert_eq!(state(), (1, 0x1234_5679));
    assert_eq!(kernel::paging_global_lock_is_owned(), 1);
    assert_eq!(kernel::paging_global_lock_is_held_by(0x1234_5678), 1);

    run_on(0x1234_5679, false);
    assert_eq!(kernel::paging_global_lock_is_owned(), 0);
    assert_eq!(kernel::paging_global_lock_is_held_by(0x1234_5679), 0);
    assert_eq!(paging_global_lock_try_acquire_inner(), 0);
    kernel::paging_global_lock_release();
    paging_global_lock_release_inner();
    assert_eq!(state(), (1, 0x1234_5679));

    run_on(0x1234_5678, false);
    kernel::paging_global_lock_release();
    assert_eq!(state(), (0, 0));
}

#[test]
fn the_lock_needs_interrupts_off_and_a_known_processor() {
    let _machine = Machine::new();
    for (processor, interrupts) in [(0x55, true), (NO_PROCESSOR, false)] {
        run_on(processor, interrupts);
        set(0, 0);
        assert_eq!(paging_global_lock_try_acquire_inner(), 0);
        assert_eq!(state(), (0, 0));
        let owner = u64::from(processor) + 1;
        set(1, owner);
        assert_eq!(paging_global_lock_is_owned_inner(), 0);
        assert_eq!(paging_global_lock_is_held_by_inner(u64::from(processor)), 0);
        paging_global_lock_release_inner();
        assert_eq!(state(), (1, owner));
    }
    set(0, 0);
    run_on(0, false);
}

#[test]
fn other_processors_see_the_owner_of_a_held_lock_only() {
    let _machine = Machine::new();
    run_on(0, false);
    set(1, 0xFFFF_FFFF);
    assert_eq!(paging_global_lock_is_held_by_inner(0xFFFF_FFFE), 1);
    assert_eq!(paging_global_lock_is_held_by_inner(0xFFFF_FFFF), 0);
    set(0, 0xFFFF_FFFF);
    assert_eq!(paging_global_lock_is_held_by_inner(0xFFFF_FFFE), 0);
    set(0, 0);
}
