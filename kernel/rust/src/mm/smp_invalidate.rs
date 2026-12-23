//! Local TLB invalidation for the SMP shootdown handler.

const PAGE: u32 = 1;
const ROOT: u32 = 2;
const GLOBAL: u32 = 3;
const INVALID: u32 = 1;
const UNSUPPORTED: u32 = 14;
const PGE: u64 = 1 << 7;
const PCIDE: u64 = 1 << 17;
const NOFLUSH: u64 = 1 << 63;

#[derive(Debug, PartialEq)]
enum Flush {
    Page(u64),
    Reload(u64),
    ToggleGlobals { cr4: u64, cr3: u64 },
    AllContexts,
}

// Defer register reads and feature discovery until the selected scope needs them.
fn plan(
    scope: u32,
    address: u64,
    cr3: impl FnOnce() -> u64,
    cr4: impl FnOnce() -> u64,
    invpcid: impl FnOnce() -> bool,
) -> Result<Flush, u32> {
    match scope {
        PAGE => Ok(Flush::Page(address)),
        ROOT => Ok(Flush::Reload(cr3() & !NOFLUSH)),
        GLOBAL => {
            let mode = cr4();
            if mode & PCIDE != 0 {
                return if invpcid() { Ok(Flush::AllContexts) } else { Err(UNSUPPORTED) };
            }
            let root = cr3() & !NOFLUSH;
            if mode & PGE == 0 {
                Ok(Flush::Reload(root))
            } else {
                Ok(Flush::ToggleGlobals { cr4: mode, cr3: root })
            }
        }
        _ => Err(INVALID),
    }
}

fn supports_invpcid(max_leaf: u32, leaf7_ebx: impl FnOnce() -> u32) -> bool {
    max_leaf >= 7 && leaf7_ebx() & (1 << 10) != 0
}

#[cfg(not(test))]
pub(crate) mod kernel {
    use super::*;
    use core::arch::{asm, x86_64::__cpuid_count};

    fn has_invpcid() -> bool {
        // SAFETY: CPUID is available on x86-64. Check the basic leaf bound first.
        #[allow(unused_unsafe)]
        unsafe {
            supports_invpcid(__cpuid_count(0, 0).eax, || __cpuid_count(7, 0).ebx)
        }
    }

    /// # Safety
    /// Called at CPL0 with interrupts disabled after the IPI handler validates
    /// the mailbox, active root and (for PAGE) canonical address.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_smp_invalidate_local(scope: u32, address: u64) -> u32 {
        let read_cr3 = || {
            let value: u64;
            // SAFETY: the handler runs at CPL0 with a stable current root.
            unsafe { asm!("mov {}, cr3", out(reg) value, options(nostack, preserves_flags)) };
            value
        };
        let read_cr4 = || {
            let value: u64;
            // SAFETY: CPL0 read of the local translation mode.
            unsafe { asm!("mov {}, cr4", out(reg) value, options(nostack, preserves_flags)) };
            value
        };
        let flush = match plan(scope, address, read_cr3, read_cr4, has_invpcid) {
            Ok(flush) => flush,
            Err(status) => return status,
        };
        match flush {
            Flush::Page(va) => {
                // SAFETY: the handler checked this address for the active paging mode.
                unsafe { asm!("invlpg [{}]", in(reg) va, options(nostack, preserves_flags)) };
            }
            Flush::Reload(root) => {
                // SAFETY: reload the current root and PCID with NOFLUSH cleared.
                unsafe { asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags)) };
            }
            Flush::ToggleGlobals { cr4, cr3 } => {
                // SAFETY: PCIDE is clear. Drop only PGE, reload the same root,
                // then restore the exact original mode before leaving this block.
                unsafe {
                    asm!(
                        "mov cr4, {temporary}",
                        "mov cr3, {root}",
                        "mov cr4, {original}",
                        temporary = in(reg) cr4 & !PGE,
                        root = in(reg) cr3,
                        original = in(reg) cr4,
                        options(nostack, preserves_flags),
                    );
                }
            }
            Flush::AllContexts => {
                let descriptor = [0u64; 2];
                // SAFETY: CPUID confirmed INVPCID. Type 2 includes globals and
                // all PCIDs. The 16-byte descriptor is live for this instruction.
                unsafe {
                    asm!("invpcid {}, [{}]", in(reg) 2u64, in(reg) descriptor.as_ptr(),
                         options(nostack, preserves_flags));
                }
            }
        }
        // SAFETY: order successful invalidation before mailbox acknowledgement.
        unsafe { asm!("mfence", options(nostack, preserves_flags)) };
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unexpected<T>() -> T {
        panic!("unexpected control register or feature query")
    }

    #[test]
    fn page_and_invalid_scopes_skip_register_reads() {
        let va = 0xffff_8000_1234_5678;
        assert_eq!(plan(PAGE, va, unexpected, unexpected, unexpected), Ok(Flush::Page(va)));
        for scope in [0, 4, u32::MAX] {
            assert_eq!(plan(scope, va, unexpected, unexpected, unexpected), Err(INVALID));
        }
    }

    #[test]
    fn reload_preserves_the_root_and_pcid_but_clears_noflush() {
        assert_eq!(plan(ROOT, 0, || NOFLUSH | 0x1234_5abc, unexpected, unexpected),
                   Ok(Flush::Reload(0x1234_5abc)));
    }

    #[test]
    fn global_without_pcid_restores_the_original_mode() {
        let root = || NOFLUSH | 0x4000;
        assert_eq!(plan(GLOBAL, 0, root, || 0x20, unexpected), Ok(Flush::Reload(0x4000)));
        assert_eq!(plan(GLOBAL, 0, root, || PGE | 0x20, unexpected),
                   Ok(Flush::ToggleGlobals { cr4: PGE | 0x20, cr3: 0x4000 }));
    }

    #[test]
    fn invpcid_requires_a_supported_leaf_and_the_exact_feature_bit() {
        assert!(!supports_invpcid(6, unexpected));
        assert!(!supports_invpcid(7, || !(1 << 10)));
        assert!(supports_invpcid(7, || 1 << 10));
        assert!(supports_invpcid(0x1f, || u32::MAX));
    }

    #[test]
    fn global_with_pcid_never_falls_back_to_a_partial_flush() {
        for mode in [PCIDE, PCIDE | PGE] {
            assert_eq!(plan(GLOBAL, 0, unexpected, || mode, || true), Ok(Flush::AllContexts));
            assert_eq!(plan(GLOBAL, 0, unexpected, || mode, || false), Err(UNSUPPORTED));
        }
    }
}
