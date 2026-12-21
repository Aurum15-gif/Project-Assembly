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
}
