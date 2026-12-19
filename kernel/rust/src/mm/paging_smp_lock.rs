//! Owner-aware global page-table mutation lock.
//!
//! The lock word remains the shared ABI object exported by mm::alias_guard.
//! This module owns the APIC-ID sidecar and all four lock entry points.

use core::sync::atomic::{fence, AtomicU64, Ordering};

const INVALID_APIC_ID: u32 = u32::MAX;
const MAX_VALID_APIC_ID: u64 = 0xFFFF_FFFE;
const INTERRUPT_FLAG: u64 = 1 << 9;

/// Owner sidecar: zero means unpublished/unlocked; otherwise APIC ID plus one.
#[no_mangle]
pub static paging_global_mutation_lock_owner: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "none")]
extern "C" {
    // SAFETY: mm::alias_guard defines the shared, 64-byte-aligned qword lock.
    static mut paging_global_mutation_lock: u64;
}

#[inline(always)]
fn mutation_lock_owner() -> &'static AtomicU64 {
    #[cfg(target_os = "none")]
    {
        // SAFETY: this exported sidecar is resident and naturally aligned.
        // LEA keeps its address PC-relative for the flat image.
        let address: *const AtomicU64;
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym paging_global_mutation_lock_owner,
                options(nomem, nostack, preserves_flags),
            );
            &*address
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        &paging_global_mutation_lock_owner
    }
}


#[cfg(target_os = "none")]
extern "sysv64" {
    fn paging_smp_current_apic_id() -> u32;
}

#[cfg(not(target_os = "none"))]
#[repr(C, align(64))]
pub struct HostMutationLockWord(pub AtomicU64);

#[cfg(not(target_os = "none"))]
#[no_mangle]
pub static paging_smp_host_mutation_lock: HostMutationLockWord =
    HostMutationLockWord(AtomicU64::new(0));

#[cfg(not(target_os = "none"))]
#[no_mangle]
pub static mut paging_smp_host_apic_id: u32 = 0;

#[cfg(not(target_os = "none"))]
#[no_mangle]
pub static mut paging_smp_host_interrupts_enabled: u32 = 0;

#[inline(always)]
fn mutation_lock_word() -> &'static AtomicU64 {
    #[cfg(target_os = "none")]
    {
        // SAFETY: the production lock is an aligned AtomicU64-compatible qword
        // exported by alias_guard.rs and remains resident for the kernel lifetime.
        let address: *const AtomicU64;
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym paging_global_mutation_lock,
                options(nomem, nostack, preserves_flags),
            );
            &*address
        }
    }
    #[cfg(not(target_os = "none"))]
    {
        &paging_smp_host_mutation_lock.0
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn interrupts_enabled() -> bool {
    let flags: u64;
    // SAFETY: balanced PUSHFQ/POP reads RFLAGS without changing interrupt state.
    unsafe {
        core::arch::asm!(
            "pushfq",
            "pop {}",
            out(reg) flags,
            options(nomem, preserves_flags),
        );
    }
    flags & INTERRUPT_FLAG != 0
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn interrupts_enabled() -> bool {
    // SAFETY: native tests serialize updates to this host-only IF fixture.
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_smp_host_interrupts_enabled)) != 0
    }
}

#[cfg(target_os = "none")]
#[inline(always)]
fn current_apic_id() -> u32 {
    // SAFETY: the existing CPUID discovery routine is a no-argument SysV ABI leaf.
    unsafe { paging_smp_current_apic_id() }
}

#[cfg(not(target_os = "none"))]
#[inline(always)]
fn current_apic_id() -> u32 {
    // SAFETY: native tests serialize updates to this host-only APIC-ID fixture.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(paging_smp_host_apic_id)) }
}

/// Try to acquire the shared mutation lock without spinning.
///
/// IF must be clear. Returns EAX=1 only after the owner sidecar is published;
/// an interrupt-enabled caller, invalid APIC ID, or contender gets EAX=0.
#[no_mangle]
pub extern "sysv64" fn paging_global_lock_try_acquire_inner() -> u32 {
    if interrupts_enabled() {
        return 0;
    }
    let apic_id = current_apic_id();
    if apic_id == INVALID_APIC_ID {
        return 0;
    }
    let Some(owner) = (apic_id as u64).checked_add(1) else {
        return 0;
    };

    if mutation_lock_word()
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        return 0;
    }

    mutation_lock_owner().store(owner, Ordering::Release);
    fence(Ordering::SeqCst);
    1
}

/// Return EAX=1 only when the current CPU owns the lock with IF clear.
#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_owned_inner() -> u32 {
    if interrupts_enabled() || mutation_lock_word().load(Ordering::Acquire) != 1 {
        return 0;
    }
    let apic_id = current_apic_id();
    if apic_id == INVALID_APIC_ID {
        return 0;
    }
    let expected_owner = apic_id as u64 + 1;
    u32::from(mutation_lock_owner().load(Ordering::Acquire) == expected_owner)
}

/// Read-only cross-CPU owner query.
///
/// RDI is the expected APIC ID. It is accepted only through 0xFFFFFFFE because
/// the sidecar stores the ID plus one and reserves zero for no owner.
#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_held_by_inner(apic_id: u64) -> u32 {
    if interrupts_enabled()
        || apic_id > MAX_VALID_APIC_ID
        || mutation_lock_word().load(Ordering::Acquire) != 1
    {
        return 0;
    }
    u32::from(mutation_lock_owner().load(Ordering::Acquire) == apic_id + 1)
}

/// Release the lock only when called by its owner with IF clear.
///
/// The owner sidecar is cleared before the release-store to the lock word,
/// preserving the original lock publication and reclamation ordering.
#[no_mangle]
pub extern "sysv64" fn paging_global_lock_release_inner() {
    if interrupts_enabled() {
        return;
    }
    let apic_id = current_apic_id();
    if apic_id == INVALID_APIC_ID
        || mutation_lock_word().load(Ordering::Acquire) != 1
        || mutation_lock_owner().load(Ordering::Acquire) != apic_id as u64 + 1
    {
        return;
    }

    mutation_lock_owner().store(0, Ordering::Release);
    fence(Ordering::SeqCst);
    mutation_lock_word().store(0, Ordering::Release);
}



// Preserve the legacy internal calling convention. These helpers were called
// by handwritten NASM that expects all GPRs except EAX to survive; release
// also preserves RAX. The Rust inner functions implement the policy.
#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".text",
    ".global paging_global_lock_try_acquire",
    ".type paging_global_lock_try_acquire, @function",
    "paging_global_lock_try_acquire:",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call paging_global_lock_try_acquire_inner",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    "pop rbx",
    "ret",
    ".size paging_global_lock_try_acquire, .-paging_global_lock_try_acquire",

    ".global paging_global_lock_is_owned",
    ".type paging_global_lock_is_owned, @function",
    "paging_global_lock_is_owned:",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call paging_global_lock_is_owned_inner",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    "pop rbx",
    "ret",
    ".size paging_global_lock_is_owned, .-paging_global_lock_is_owned",

    ".global paging_global_lock_is_held_by",
    ".type paging_global_lock_is_held_by, @function",
    "paging_global_lock_is_held_by:",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call paging_global_lock_is_held_by_inner",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    "pop rbx",
    "ret",
    ".size paging_global_lock_is_held_by, .-paging_global_lock_is_held_by",

    ".global paging_global_lock_release",
    ".type paging_global_lock_release, @function",
    "paging_global_lock_release:",
    "push rax",
    "push r12",
    "push rbx",
    "push rcx",
    "push rdx",
    "push rsi",
    "push rdi",
    "push r8",
    "push r9",
    "push r10",
    "push r11",
    "call paging_global_lock_release_inner",
    "pop r11",
    "pop r10",
    "pop r9",
    "pop r8",
    "pop rdi",
    "pop rsi",
    "pop rdx",
    "pop rcx",
    "pop rbx",
    "pop r12",
    "pop rax",
    "ret",
    ".size paging_global_lock_release, .-paging_global_lock_release",
);

