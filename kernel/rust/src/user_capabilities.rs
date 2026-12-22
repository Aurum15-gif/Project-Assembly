//! The current Linux capability sets for the single initial user process.
//!
//! The ABI entry is a tiny global-assembly leaf because existing NASM callers
//! consume three return registers: RAX (effective), RDX (permitted), and RCX
//! (inheritable). The mask covers capability bits 0 through 40.

pub const CAPABILITY_LAST: u32 = 40;
pub const ALL_CAPABILITIES: u64 = (0x1ff_u64 << 32) | 0xffff_ffff;

/// Derive the effective and permitted sets by removing dropped capabilities.
///
/// The inheritable set is stored directly. Bits beyond capability 40 are not
/// introduced into the effective or permitted masks.
pub const fn capability_snapshot(
    effective_dropped: u64,
    permitted_dropped: u64,
    inheritable: u64,
) -> (u64, u64, u64) {
    (
        ALL_CAPABILITIES ^ effective_dropped,
        ALL_CAPABILITIES ^ permitted_dropped,
        inheritable,
    )
}

#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".global kernel_user_caps_load",
    "kernel_user_caps_load:",
    "mov rcx, {all_capabilities}",
    "mov rax, rcx",
    "xor rax, qword ptr [rip + kernel_user_cap_effective_dropped]",
    "mov rdx, rcx",
    "xor rdx, qword ptr [rip + kernel_user_cap_permitted_dropped]",
    "mov rcx, qword ptr [rip + kernel_user_cap_inheritable]",
    "ret",
    ".global kernel_user_caps_store",
    "kernel_user_caps_store:",
    "mov rax, {all_capabilities}",
    "xor rax, rdi",
    "mov qword ptr [rip + kernel_user_cap_effective_dropped], rax",
    "mov rax, {all_capabilities}",
    "xor rax, rsi",
    "mov qword ptr [rip + kernel_user_cap_permitted_dropped], rax",
    "ret",
    all_capabilities = const ALL_CAPABILITIES,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capability_snapshot_starts_with_all_supported_bits() {
        assert_eq!(
            capability_snapshot(0, 0, 0x55),
            (ALL_CAPABILITIES, ALL_CAPABILITIES, 0x55)
        );
        assert_eq!(ALL_CAPABILITIES, 0x1ff_ffff_ffff);
        assert_eq!(CAPABILITY_LAST, 40);
    }

    #[test]
    fn dropped_capabilities_are_removed_independently() {
        let effective_dropped = (1_u64 << 1) | (1_u64 << 33);
        let permitted_dropped = (1_u64 << 7) | (1_u64 << 40);
        let inheritable = (1_u64 << 3) | (1_u64 << 39) | (1_u64 << 63);

        let (effective, permitted, inherited) =
            capability_snapshot(effective_dropped, permitted_dropped, inheritable);

        assert_eq!(effective, ALL_CAPABILITIES ^ effective_dropped);
        assert_eq!(permitted, ALL_CAPABILITIES ^ permitted_dropped);
        assert_eq!(inherited, inheritable);
        assert_eq!(effective & effective_dropped, 0);
        assert_eq!(permitted & permitted_dropped, 0);
    }

    #[test]
    fn dropped_bits_outside_the_supported_capability_range_are_ignored() {
        let outside = 1_u64 << 63;
        assert_eq!(
            capability_snapshot(outside, outside, outside),
            (ALL_CAPABILITIES | outside, ALL_CAPABILITIES | outside, outside)
        );
    }

    #[test]
    fn reset_restores_the_initial_root_capability_sets() {
        // SAFETY: this unit test has exclusive access to the state globals.
        unsafe {
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(kernel_user_cap_effective_dropped),
                1 << 4,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(kernel_user_cap_permitted_dropped),
                1 << 7,
            );
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(kernel_user_cap_inheritable),
                1 << 39,
            );
        }
        reset();
        // SAFETY: this unit test has exclusive access to the state globals.
        unsafe {
            assert_eq!(
                core::ptr::read_volatile(core::ptr::addr_of!(kernel_user_cap_effective_dropped)),
                0
            );
            assert_eq!(
                core::ptr::read_volatile(core::ptr::addr_of!(kernel_user_cap_permitted_dropped)),
                0
            );
            assert_eq!(
                core::ptr::read_volatile(core::ptr::addr_of!(kernel_user_cap_inheritable)),
                0
            );
        }
    }
}

/// Kernel-owned capability state consumed by the assembly ABI leaf above.
#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_cap_effective_dropped: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_cap_permitted_dropped: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_cap_inheritable: u64 = 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilityRegisters {
    pub effective: u64,
    pub permitted: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CapabilitySets {
    pub effective: u64,
    pub permitted: u64,
    pub inheritable: u64,
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
    fn kernel_user_caps_store(effective: u64, permitted: u64);
}

/// Return the fixed BSS address without creating a GOT-relative reference.
#[cfg(target_os = "none")]
#[inline]
fn inheritable_capabilities_pointer() -> *mut u64 {
    let address: u64;
    // SAFETY: RIP-relative LEA forms the fixed kernel symbol address directly.
    // This avoids a GOT relocation in the flat, relocation-audited kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_cap_inheritable,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u64
}

/// The native host harness links the same exported BSS word into its shared library.
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn inheritable_capabilities_pointer() -> *mut u64 {
    core::ptr::addr_of_mut!(kernel_user_cap_inheritable)
}

/// Read the current task's three capability sets.
#[cfg(not(test))]
pub fn current_sets() -> CapabilitySets {
    // SAFETY: the ABI leaf reads only fixed kernel-owned capability state.
    let registers = unsafe { kernel_user_caps_load() };
    let pointer = inheritable_capabilities_pointer();
    // SAFETY: the helper returns the aligned kernel-owned inheritable-set word.
    let inheritable = unsafe { core::ptr::read_volatile(pointer) };
    CapabilitySets {
        effective: registers.effective,
        permitted: registers.permitted,
        inheritable,
    }
}

/// Publish a prevalidated replacement capability state.
#[cfg(not(test))]
pub fn publish_sets(sets: CapabilitySets) {
    // SAFETY: the ABI leaf updates only the two kernel-owned dropped masks.
    unsafe { kernel_user_caps_store(sets.effective, sets.permitted) };
    let pointer = inheritable_capabilities_pointer();
    // SAFETY: the helper returns the aligned kernel-owned inheritable-set word.
    unsafe { core::ptr::write_volatile(pointer, sets.inheritable) };
}

/// Restore the initial task's root capability sets during process reset.
#[cfg(not(test))]
pub fn reset() {
    publish_sets(CapabilitySets {
        effective: ALL_CAPABILITIES,
        permitted: ALL_CAPABILITIES,
        inheritable: 0,
    });
}

#[cfg(test)]
pub fn reset() {
    // SAFETY: unit tests exclusively own these capability-state globals.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_cap_effective_dropped),
            0,
        );
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_cap_permitted_dropped),
            0,
        );
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_cap_inheritable),
            0,
        );
    }
}
