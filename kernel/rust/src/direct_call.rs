//! Calls to functions that are reached by symbol name.
//!
//! rustc calls undeclared-local functions through the GOT
//! (`call [rip + f@GOTPCREL]`), but the flat kernel image allows only
//! PC-relative relocations (tools/check_relocations.py). `direct_call!` emits
//! a direct `call f` through an `asm!` `sym` operand instead, and realigns
//! the stack to 16 bytes as the System V ABI requires at the call.

/// Call a System V AMD64 function with up to six integer arguments and
/// return its RAX. The routine must be declared in an `extern "sysv64"`
/// block. Must be used inside `unsafe`; the caller upholds the routine's
/// contract.
macro_rules! direct_call {
    ($f:path $(, $arg:expr)* $(,)?) => {{
        let args: [u64; 6] = $crate::direct_call::pad_args(&[$(($arg) as u64),*]);
        let result: u64;
        core::arch::asm!(
            "push rbp",
            "mov rbp, rsp",
            "and rsp, -16",
            "call {f}",
            "mov rsp, rbp",
            "pop rbp",
            f = sym $f,
            inout("rdi") args[0] => _,
            inout("rsi") args[1] => _,
            inout("rdx") args[2] => _,
            inout("rcx") args[3] => _,
            inout("r8") args[4] => _,
            inout("r9") args[5] => _,
            lateout("rax") result,
            clobber_abi("sysv64"),
        );
        result
    }};
}

pub(crate) use direct_call;

/// Zero-extend an argument list to the six System V integer registers.
#[inline(always)]
pub const fn pad_args(args: &[u64]) -> [u64; 6] {
    let mut registers = [0u64; 6];
    let mut index = 0;
    while index < args.len() && index < 6 {
        registers[index] = args[index];
        index += 1;
    }
    registers
}

#[cfg(test)]
mod tests {
    use super::pad_args;

    #[test]
    fn arguments_fill_registers_in_order() {
        assert_eq!(pad_args(&[]), [0; 6]);
        assert_eq!(pad_args(&[1, 2, 3]), [1, 2, 3, 0, 0, 0]);
        assert_eq!(pad_args(&[1, 2, 3, 4, 5, 6]), [1, 2, 3, 4, 5, 6]);
    }
}
