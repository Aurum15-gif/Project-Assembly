//! CPU capability record filled by `cpu_detect` (kernel/cpu/cpuid.asm).
//!
//! Mirrors `struc CPU_INFO` in include/cpu_info.inc byte for byte; the
//! compile-time assertions below fail the build if the layouts diverge.

use core::mem::{offset_of, size_of};

/// CPUID leaf that reports MAXPHYADDR in EAX[7:0].
pub const MAXPHYADDR_LEAF: u32 = 0x8000_0008;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct CpuInfo {
    pub vendor: [u8; 12],
    pub max_basic_leaf: u32,
    pub max_extended_leaf: u32,
    pub leaf1_ecx: u32,
    pub leaf1_edx: u32,
    pub leaf7_ebx: u32,
    pub ext1_ecx: u32,
    pub ext1_edx: u32,
    pub ext7_edx: u32,
    pub logical_processors: u32,
    pub physical_address_bits: u8,
    pub virtual_address_bits: u8,
    pub reserved: u16,
    /// 64-bit feature bitmap at byte offset 52. NASM `struc` does not align
    /// it, so it is stored as two little-endian dwords; see [`Self::features`].
    pub features_words: [u32; 2],
    pub padding: u32,
}

impl CpuInfo {
    /// The `CPU_FEAT_*` feature bitmap.
    pub fn features(&self) -> u64 {
        u64::from(self.features_words[0]) | (u64::from(self.features_words[1]) << 32)
    }
}

const _: () = {
    assert!(size_of::<CpuInfo>() == 64);
    assert!(core::mem::align_of::<CpuInfo>() == 4);
    assert!(offset_of!(CpuInfo, max_basic_leaf) == 12);
    assert!(offset_of!(CpuInfo, max_extended_leaf) == 16);
    assert!(offset_of!(CpuInfo, logical_processors) == 44);
    assert!(offset_of!(CpuInfo, physical_address_bits) == 48);
    assert!(offset_of!(CpuInfo, virtual_address_bits) == 49);
    assert!(offset_of!(CpuInfo, features_words) == 52);
    assert!(offset_of!(CpuInfo, padding) == 60);
};
