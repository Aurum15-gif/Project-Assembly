//! `arch_init_syscall() -> EAX=1`: enable the `SYSCALL` instruction on the
//! BSP.
//!
//! Sets `EFER.SCE`, then programs `STAR` with the kernel CS in bits 47:32
//! (SS = CS + 8) and 0x20 in bits 63:48, so `SYSRET` would load user SS 0x2B
//! and CS 0x33 from the GDT; `LSTAR` with the `isr_syscall_entry` stub; and
//! `SFMASK` to clear TF, IF, DF, NT and AC on entry.
//!
//! 32-bit programs enter with `int 0x80`. On AMD's processors their `SYSCALL`
//! would go to `CSTAR`, whose stub reports an unknown instruction, and without a
//! code segment `SYSENTER` is an error of the program.

pub const MSR_EFER: u32 = 0xC000_0080;
pub const MSR_STAR: u32 = 0xC000_0081;
pub const MSR_LSTAR: u32 = 0xC000_0082;
pub const MSR_CSTAR: u32 = 0xC000_0083;
pub const MSR_SYSENTER_CS: u32 = 0x174;
pub const MSR_SFMASK: u32 = 0xC000_0084;
pub const EFER_SCE: u64 = 1 << 0;
pub const KERNEL_CS_SELECTOR: u64 = 0x08;
pub const STAR_USER_BASE: u64 = 0x20;
/// TF, IF, DF, NT and AC.
pub const SFMASK: u64 = (1 << 8) | (1 << 9) | (1 << 10) | (1 << 14) | (1 << 18);

/// The `STAR` value: SYSCALL and SYSRET selector bases, no 32-bit target.
pub const fn star() -> u64 {
    ((STAR_USER_BASE << 16) | KERNEL_CS_SELECTOR) << 32
}

#[cfg(target_os = "none")]
pub(crate) mod kernel {
    use super::*;

    extern "sysv64" {
        fn isr_syscall_entry();
        fn isr_syscall32_entry();
    }

    /// # Safety
    /// Ring 0; `msr` exists on the CPU.
    pub(in crate::cpu) unsafe fn read_msr(msr: u32) -> u64 {
        let (low, high): (u32, u32);
        // SAFETY: forwarded.
        unsafe { core::arch::asm!("rdmsr", in("ecx") msr, out("eax") low, out("edx") high, options(nomem, nostack, preserves_flags)) };
        (u64::from(high) << 32) | u64::from(low)
    }

    /// # Safety
    /// Ring 0; `value` is valid for `msr`.
    pub(in crate::cpu) unsafe fn write_msr(msr: u32, value: u64) {
        // SAFETY: forwarded.
        unsafe {
            core::arch::asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32,
                options(nostack, preserves_flags));
        }
    }

    /// See the module documentation.
    pub extern "sysv64" fn arch_init_syscall() -> u32 {
        // SAFETY: ring 0 boot path on the BSP; architectural MSRs.
        unsafe {
            write_msr(MSR_EFER, read_msr(MSR_EFER) | EFER_SCE);
            set_entries(address!(isr_syscall_entry), address!(isr_syscall32_entry));
        }
        1
    }

    /// Let `SYSCALL` lead to these addresses, the second one from 32-bit code.
    ///
    /// # Safety
    /// They are entries for this processor.
    pub(in crate::cpu) unsafe fn set_entries(entry: u64, narrow_entry: u64) {
        // SAFETY: architectural MSRs.
        unsafe {
            write_msr(MSR_STAR, star());
            write_msr(MSR_LSTAR, entry);
            write_msr(MSR_CSTAR, narrow_entry);
            write_msr(MSR_SYSENTER_CS, 0);
            write_msr(MSR_SFMASK, SFMASK);
        }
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
        assert_eq!((sysret_base + 8) | 3, 0x2B, "SYSRET SS");
        assert_eq!((sysret_base + 16) | 3, 0x33, "SYSRET CS");
    }

    #[test]
    fn sfmask_clears_trap_interrupt_direction_nested_and_alignment_flags() {
        assert_eq!(SFMASK, 0x0004_4700);
    }
}
