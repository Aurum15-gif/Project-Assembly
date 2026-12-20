//! `arch_init_syscall() -> EAX=1`: enable the `SYSCALL` instruction on the
//! BSP.
//!
//! Sets `EFER.SCE`, then programs `STAR` with the kernel CS in bits 47:32
//! (SS = CS + 8) and 0x10 in bits 63:48, so `SYSRET` would load user SS 0x1B
//! and CS 0x23 from the GDT; `LSTAR` with the `isr_syscall_entry` stub; and
//! `SFMASK` to clear TF, IF, DF, NT and AC on entry.

pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_SFMASK: u32 = 0xC000_0084;
pub const EFER_SCE: u64 = 1 << 0;
pub const KERNEL_CS_SELECTOR: u64 = 0x08;
pub const STAR_USER_BASE: u64 = 0x10;
/// TF, IF, DF, NT and AC.
pub const SFMASK: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 14) | (1 << 18);

/// The `STAR` value: SYSCALL and SYSRET selector bases, no 32-bit target.
pub const fn star() -> u64 {
    ((STAR_USER_BASE << 16) | KERNEL_CS_SELECTOR) << 32
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn isr_syscall_entry();
    }

    /// # Safety
    /// Ring 0; `msr` exists on the CPU.
    unsafe fn read_msr(msr: u32) -> u64 {
        let (low, high): (u32, u32);
        // SAFETY: forwarded.
        unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags)) };
        (u64::from(high) << 32) | u64::from(low)
    }

    /// # Safety
    /// Ring 0; `value` is valid for `msr`.
    unsafe fn write_msr(msr: u32, value: u64) {
        // SAFETY: forwarded.
        unsafe {
            core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32,
                options(nostack, preserves_flags));
        }
    }

    /// See the module documentation.
    #[no_mangle]
    pub extern "sysv64" fn arch_init_syscall() -> u32 {
        let entry: u64;
        // SAFETY: LEA computes the PC-relative address of the entry stub.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) entry, sym isr_syscall_entry,
                options(nomem, nostack, preserves_flags));
        }
        // SAFETY: ring 0 boot path on the BSP; architectural MSRs.
        unsafe {
            write_msr(MSR_EFER, read_msr(MSR_EFER) | EFER_SCE);
            write_msr(MSR_STAR, star());
            write_msr(MSR_LSTAR, entry);
            write_msr(MSR_SFMASK, SFMASK);
        }
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn star_selects_the_kernel_and_user_segments() {
        let star = star();
        assert_eq!(star & 0xFFFF_FFFF, 0, "no 32-bit SYSCALL target");
        assert_eq!((star >> 32) & 0xFFFF, 0x08, "SYSCALL CS; SS = 0x10");
        let sysret_base = star >> 48;
        assert_eq!((sysret_base + 8) | 3, 0x1B, "SYSRET SS");
        assert_eq!((sysret_base + 16) | 3, 0x23, "SYSRET CS");
    }

    #[test]
    fn sfmask_clears_trap_interrupt_direction_nested_and_alignment_flags() {
        assert_eq!(SFMASK, 0x0004_4700);
    }
}
