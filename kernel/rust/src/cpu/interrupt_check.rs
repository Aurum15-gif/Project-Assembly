//! The start-up check of the interrupt path: a breakpoint must return with
//! every register intact, vector 32 must reach its callback, and the local
//! APIC timer must deliver ticks.

/// What the processor held right after the breakpoint returned.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Returned {
    /// RAX, RBX, RCX, RDX, RBP, RSI, RDI and R8 to R15.
    pub registers: [u64; 15],
    pub rsp: u64,
    pub rflags: u64,
    /// RSP just before the breakpoint.
    pub rsp_before: u64,
}

const _: () = assert!(core::mem::size_of::<Returned>() == 144);

const RFLAGS_FIXED: u64 = 1 << 1;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_DF: u64 = 1 << 10;
/// Register `n`, counted from one, holds `n` times this value.
const PATTERN: u64 = 0x0101_0101;

impl Returned {
    /// Whether the breakpoint changed nothing. The direction flag was set and
    /// interrupts were off before it.
    pub fn intact(&self) -> bool {
        self.registers.iter().zip(1..).all(|(&value, n)| value == n * PATTERN)
            && self.rsp == self.rsp_before
            && self.rflags & (RFLAGS_FIXED | RFLAGS_IF | RFLAGS_DF) == RFLAGS_FIXED | RFLAGS_DF
    }
}

#[cfg(target_os = "none")]
pub(crate) mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_changed_register_or_flag_is_noticed() {
        let good = Returned {
            registers: core::array::from_fn(|index| (index as u64 + 1) * PATTERN),
            rsp: 0x8000, rflags: 0x446, rsp_before: 0x8000,
        };
        assert!(good.intact());
        assert_eq!((good.registers[0], good.registers[14]), (0x0101_0101, 0x0F0F_0F0F));
        for index in 0..15 {
            let mut bad = good;
            bad.registers[index] ^= 1 << 40;
            assert!(!bad.intact(), "register {index}");
        }
        assert!(!Returned { rsp: 0x7FF8, ..good }.intact());
        assert!(!Returned { rflags: 0x046, ..good }.intact(), "direction flag lost");
        assert!(!Returned { rflags: 0x646, ..good }.intact(), "interrupts on");
        assert!(!Returned { rflags: 0x444, ..good }.intact(), "fixed bit clear");
        assert!(!Returned::default().intact());
    }
}
