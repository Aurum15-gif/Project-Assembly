//! x86-64 CPU feature discovery.
//!
//! Replaces kernel/cpu/cpuid.asm. Reads CPUID only: no XGETBV, no
//! control-register changes and no optional instructions.

use crate::cpu_info::CpuInfo;

pub const CPU_FEAT_FPU: u32 = 0;
pub const CPU_FEAT_TSC: u32 = 1;
pub const CPU_FEAT_MSR: u32 = 2;
pub const CPU_FEAT_PAE: u32 = 3;
pub const CPU_FEAT_APIC: u32 = 4;
pub const CPU_FEAT_SSE2: u32 = 5;
pub const CPU_FEAT_HTT: u32 = 6;
pub const CPU_FEAT_X2APIC: u32 = 7;
pub const CPU_FEAT_XSAVE: u32 = 8;
pub const CPU_FEAT_OSXSAVE: u32 = 9;
pub const CPU_FEAT_AVX: u32 = 10;
pub const CPU_FEAT_AVX2: u32 = 11;
pub const CPU_FEAT_SYSCALL: u32 = 12;
pub const CPU_FEAT_NX: u32 = 13;
pub const CPU_FEAT_PAGE_1G: u32 = 14;
pub const CPU_FEAT_RDTSCP: u32 = 15;
pub const CPU_FEAT_LONG_MODE: u32 = 16;
pub const CPU_FEAT_INVARIANT_TSC: u32 = 17;
pub const CPU_FEAT_MTRR: u32 = 18;
pub const CPU_FEAT_PAT: u32 = 19;

/// CPUID result registers `(eax, ebx, ecx, edx)`.
pub type Leaf = (u32, u32, u32, u32);

/// `(register bit, feature)` pairs for one CPUID output register.
const LEAF1_EDX: [(u32, u32); 9] = [
    (0, CPU_FEAT_FPU),
    (4, CPU_FEAT_TSC),
    (5, CPU_FEAT_MSR),
    (6, CPU_FEAT_PAE),
    (9, CPU_FEAT_APIC),
    (12, CPU_FEAT_MTRR),
    (16, CPU_FEAT_PAT),
    (26, CPU_FEAT_SSE2),
    (28, CPU_FEAT_HTT),
];
const LEAF1_ECX: [(u32, u32); 4] =
    [(21, CPU_FEAT_X2APIC), (26, CPU_FEAT_XSAVE), (27, CPU_FEAT_OSXSAVE), (28, CPU_FEAT_AVX)];
const EXT1_EDX: [(u32, u32); 5] = [
    (11, CPU_FEAT_SYSCALL),
    (20, CPU_FEAT_NX),
    (26, CPU_FEAT_PAGE_1G),
    (27, CPU_FEAT_RDTSCP),
    (29, CPU_FEAT_LONG_MODE),
];

fn features_from(register: u32, map: &[(u32, u32)]) -> u64 {
    map.iter()
        .filter(|&&(bit, _)| register & (1 << bit) != 0)
        .fold(0, |features, &(_, feature)| features | 1 << feature)
}

/// Build the CPU record from a CPUID oracle `cpuid(leaf, subleaf)`, querying
/// exactly the leaves the NASM routine queried, in the same order.
pub fn detect(mut cpuid: impl FnMut(u32, u32) -> Leaf) -> CpuInfo {
    let mut info = CpuInfo::default();
    let mut features = 0u64;

    let (max_basic, vendor_b, vendor_c, vendor_d) = cpuid(0, 0);
    info.max_basic_leaf = max_basic;
    let mut vendor = [0u8; 12];
    for (chunk, word) in vendor.chunks_exact_mut(4).zip([vendor_b, vendor_d, vendor_c]) {
        for (byte, value) in chunk.iter_mut().zip(word.to_le_bytes()) {
            *byte = value;
        }
    }
    info.vendor = vendor;

    if max_basic >= 1 {
        let (_, b, c, d) = cpuid(1, 0);
        info.leaf1_ecx = c;
        info.leaf1_edx = d;
        info.logical_processors = (b >> 16) & 0xFF;
        features |= features_from(d, &LEAF1_EDX) | features_from(c, &LEAF1_ECX);
        if max_basic >= 7 {
            let (_, b, _, _) = cpuid(7, 0);
            info.leaf7_ebx = b;
            if b & (1 << 5) != 0 {
                features |= 1 << CPU_FEAT_AVX2;
            }
        }
    }

    let (max_extended, _, _, _) = cpuid(0x8000_0000, 0);
    info.max_extended_leaf = max_extended;
    if max_extended >= 0x8000_0001 {
        let (_, _, c, d) = cpuid(0x8000_0001, 0);
        info.ext1_ecx = c;
        info.ext1_edx = d;
        features |= features_from(d, &EXT1_EDX);
    }
    if max_extended >= 0x8000_0007 {
        let (_, _, _, d) = cpuid(0x8000_0007, 0);
        info.ext7_edx = d;
        if d & (1 << 8) != 0 {
            features |= 1 << CPU_FEAT_INVARIANT_TSC;
        }
    }
    if max_extended >= 0x8000_0008 {
        let (a, _, _, _) = cpuid(0x8000_0008, 0);
        info.physical_address_bits = a as u8;
        info.virtual_address_bits = (a >> 8) as u8;
    }
    info.features_words = [features as u32, (features >> 32) as u32];
    info
}

#[inline]
fn native_leaf(leaf: u32, subleaf: u32) -> Leaf {
    // SAFETY: CPUID is available on every x86-64 processor.
    #[allow(unused_unsafe)]
    let result = unsafe { core::arch::x86_64::__cpuid_count(leaf, subleaf) };
    (result.eax, result.ebx, result.ecx, result.edx)
}

fn current_id(mut cpuid: impl FnMut(u32, u32) -> Leaf) -> u32 {
    let maximum = cpuid(0, 0).0;
    for leaf in [0x1f, 0x0b] {
        if maximum >= leaf {
            let (_, count, _, id) = cpuid(leaf, 0);
            if count != 0 {
                return id;
            }
        }
    }
    if cpuid(0x8000_0000, 0).0 >= 0x8000_001e {
        cpuid(0x8000_001e, 0).0
    } else {
        cpuid(1, 0).1 >> 24
    }
}

/// Read the executing processor's full APIC ID on each call. The owner
/// lock and interrupt handlers must never use a cached BSP identity.
#[no_mangle]
pub extern "sysv64" fn paging_smp_current_apic_id() -> u32 {
    current_id(native_leaf)
}

/// Kernel ABI (unchanged): RDI = writable 64-byte `CPU_INFO` record (any
/// alignment); returns RAX = 0. A null record is left untouched.
///
/// # Safety
/// A non-null `info` must be writable for 64 bytes.
#[no_mangle]
pub unsafe extern "sysv64" fn cpu_detect(info: *mut CpuInfo) -> u64 {
    if info.is_null() {
        return 0;
    }
    let record = detect(native_leaf);
    // SAFETY: the caller guarantees 64 writable bytes; no alignment assumed.
    unsafe { info.write_unaligned(record) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn oracle(leaves: &[(u32, Leaf)]) -> (impl FnMut(u32, u32) -> Leaf, std::rc::Rc<std::cell::RefCell<Vec<u32>>>) {
        let table: BTreeMap<u32, Leaf> = leaves.iter().copied().collect();
        let calls = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let log = calls.clone();
        (move |leaf, subleaf| {
            assert_eq!(subleaf, 0);
            log.borrow_mut().push(leaf);
            table.get(&leaf).copied().unwrap_or((0, 0, 0, 0))
        }, calls)
    }

    #[test]
    fn topology_prefers_full_edx_and_skips_empty_levels() {
        let (read, calls) = oracle(&[
            (0, (0x1f, 0, 0, 0)),
            (0x1f, (1, 2, 3, 0xffff_fffe)),
            (0x0b, (4, 5, 6, 7)),
        ]);
        assert_eq!(current_id(read), 0xffff_fffe);
        assert_eq!(*calls.borrow(), [0, 0x1f]);

        let (read, calls) = oracle(&[
            (0, (0x1f, 0, 0, 0)),
            (0x1f, (1, 0, 3, 0xffff_ffff)),
            (0x0b, (1, 2, 3, 0x1234_5678)),
        ]);
        assert_eq!(current_id(read), 0x1234_5678);
        assert_eq!(*calls.borrow(), [0, 0x1f, 0x0b]);
    }

    #[test]
    fn topology_fallback_respects_leaf_limits_and_registers() {
        let (read, calls) = oracle(&[
            (0, (0x0b, 0, 0, 0)),
            (0x8000_0000, (0x8000_001e, 0, 0, 0)),
            (0x8000_001e, (0xaaaa_5555, 1, 2, 3)),
        ]);
        assert_eq!(current_id(read), 0xaaaa_5555);
        assert_eq!(*calls.borrow(), [0, 0x0b, 0x8000_0000, 0x8000_001e]);

        let (read, calls) = oracle(&[
            (0, (1, 0, 0, 0)),
            (0x8000_0000, (0x8000_001d, 0, 0, 0)),
            (1, (1, 0xab12_3456, 2, 3)),
        ]);
        assert_eq!(current_id(read), 0xab);
        assert_eq!(*calls.borrow(), [0, 0x8000_0000, 1]);
    }

    #[test]
    fn modern_cpu_is_fully_decoded() {
        let (cpuid, calls) = oracle(&[
            (0, (0x16, u32::from_le_bytes(*b"Genu"), u32::from_le_bytes(*b"ntel"), u32::from_le_bytes(*b"ineI"))),
            (1, (0, 12 << 16, 1 << 21 | 1 << 26 | 1 << 28, 1 | 1 << 4 | 1 << 5 | 1 << 6 | 1 << 9 | 1 << 12 | 1 << 16 | 1 << 26 | 1 << 28)),
            (7, (0, 1 << 5, 0, 0)),
            (0x8000_0000, (0x8000_0008, 0, 0, 0)),
            (0x8000_0001, (0, 0, 0x21, 1 << 11 | 1 << 20 | 1 << 26 | 1 << 27 | 1 << 29)),
            (0x8000_0007, (0, 0, 0, 1 << 8)),
            (0x8000_0008, (0x3027, 0, 0, 0)),
        ]);
        let info = detect(cpuid);
        assert_eq!(&info.vendor, b"GenuineIntel");
        assert_eq!((info.max_basic_leaf, info.max_extended_leaf), (0x16, 0x8000_0008));
        assert_eq!(info.logical_processors, 12);
        assert_eq!((info.physical_address_bits, info.virtual_address_bits), (39, 48));
        assert_eq!(info.ext1_ecx, 0x21);
        let all: u64 = (1 << 20) - 1 & !(1 << CPU_FEAT_OSXSAVE);
        assert_eq!(info.features(), all);
        assert_eq!(*calls.borrow(), vec![0, 1, 7, 0x8000_0000, 0x8000_0001, 0x8000_0007, 0x8000_0008]);
    }

    #[test]
    fn missing_leaves_are_not_queried_and_stay_zero() {
        let (cpuid, calls) = oracle(&[(0, (0, 0, 0, 0)), (0x8000_0000, (0x8000_0000, 0, 0, 0))]);
        let info = detect(cpuid);
        assert_eq!(*calls.borrow(), vec![0, 0x8000_0000]);
        assert_eq!(info.features(), 0);
        assert_eq!(info.physical_address_bits, 0);

        let (cpuid, calls) = oracle(&[(0, (6, 0, 0, 0)), (0x8000_0000, (0x8000_0007, 0, 0, 0))]);
        detect(cpuid);
        assert_eq!(*calls.borrow(), vec![0, 1, 0x8000_0000, 0x8000_0001, 0x8000_0007]);
    }

    #[test]
    fn ffi_writes_an_unaligned_record() {
        let mut buffer = [0xAAu8; 65];
        // SAFETY: 64 writable bytes at offset 1; the host CPU answers CPUID.
        assert_eq!(unsafe { cpu_detect(buffer.as_mut_ptr().add(1).cast()) }, 0);
        assert_eq!(buffer[0], 0xAA);
        // SAFETY: a null record is left untouched.
        assert_eq!(unsafe { cpu_detect(core::ptr::null_mut()) }, 0);
    }
}
