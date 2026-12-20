//! Small random words for ELF auxiliary-vector and user startup data.

use crate::cpu_info::CpuInfo;

pub const RDRAND_RETRY_LIMIT: u32 = 10;
pub const RDRAND_MASK: u32 = 1 << 30;
pub const TSC_MIX_MULTIPLIER: u64 = 0x9E37_79B9_7F4A_7C15;
pub const CPU_INFO_LEAF1_ECX_OFFSET: u32 =
    core::mem::offset_of!(CpuInfo, leaf1_ecx) as u32;

#[cfg(target_os = "none")]
extern "C" {
    static cpu_info_record: CpuInfo;
}

/// Whether the captured CPUID.01H:ECX result advertises RDRAND.
pub const fn rdrand_supported(leaf1_ecx: u32) -> bool {
    leaf1_ecx & RDRAND_MASK != 0
}

/// Retain the original TSC fallback mix used when RDRAND is unavailable or
/// its bounded retry loop never succeeds.
pub const fn mix_tsc_sample(sample: u64) -> u64 {
    let product = sample.wrapping_mul(TSC_MIX_MULTIPLIER);
    product ^ (product >> 29)
}

/// No-argument System V ABI: RAX receives one 64-bit word; only RCX and RDX
/// are clobbered. RDRAND is executed only when the saved CPUID bit permits it.
#[cfg(target_os = "none")]
core::arch::global_asm!(
    ".global kernel_random_qword",
    "kernel_random_qword:",
    "test dword ptr [rip + {cpu_info_record} + {leaf1_ecx_offset}], {rdrand_mask}",
    "jz .Lrandom_tsc",
    "mov ecx, {retry_limit}",
    ".Lrandom_retry:",
    "rdrand rax",
    "jc .Lrandom_done",
    "dec ecx",
    "jnz .Lrandom_retry",
    ".Lrandom_tsc:",
    "rdtsc",
    "shl rdx, 32",
    "or rax, rdx",
    "mov rdx, {mix_multiplier}",
    "imul rax, rdx",
    "mov rdx, rax",
    "shr rdx, 29",
    "xor rax, rdx",
    ".Lrandom_done:",
    "ret",
    cpu_info_record = sym cpu_info_record,
    leaf1_ecx_offset = const CPU_INFO_LEAF1_ECX_OFFSET,
    rdrand_mask = const RDRAND_MASK,
    retry_limit = const RDRAND_RETRY_LIMIT,
    mix_multiplier = const TSC_MIX_MULTIPLIER,
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feature_gate_uses_the_captured_leaf_one_ecx_bit() {
        assert!(!rdrand_supported(0));
        assert!(rdrand_supported(RDRAND_MASK));
        assert!(rdrand_supported(RDRAND_MASK | (1 << 28)));
        assert!(!rdrand_supported(1 << 29));
    }

    #[test]
    fn tsc_fallback_mix_matches_the_legacy_transform() {
        assert_eq!(mix_tsc_sample(0), 0);
        assert_eq!(mix_tsc_sample(1), 0x9e37_79bd_8ef1_b1de);
        assert_eq!(
            mix_tsc_sample(0x1234_5678_9abc_def0),
            0xc93a_7b7f_e709_527d
        );
        assert_eq!(
            mix_tsc_sample(u64::MAX),
            0x61c8_8645_8ef1_b1df
        );
    }

    #[test]
    fn retry_budget_is_nonzero_and_bounded() {
        assert_eq!(RDRAND_RETRY_LIMIT, 10);
        assert_eq!(CPU_INFO_LEAF1_ECX_OFFSET, 20);
    }
}
