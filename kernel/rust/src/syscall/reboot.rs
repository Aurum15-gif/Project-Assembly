//! Linux reboot(2) policy for the single-task kernel.

const CAP_SYS_BOOT: u64 = 1 << 22;
const MAGIC1: u32 = 0xfee1_dead;
const CAD_OFF: u32 = 0;
const CAD_ON: u32 = 0x89ab_cdef;
const RESTART: u32 = 0x0123_4567;
const HALT: u32 = 0xcdef_0123;
const POWER_OFF: u32 = 0x4321_fedc;
const RESTART2: u32 = 0xa1b2_c3d4;
const SW_SUSPEND: u32 = 0xd000_fce2;

const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const ENOSYS: i64 = -38;

use super::IrqFrame;

#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityRegisters {
    effective: u64,
    permitted: u64,
}

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
}

#[cfg(target_os = "none")]
extern "C" {
    static mut kernel_user_cad_enabled: u8;
}

#[cfg(target_os = "none")]
fn cad_state_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the exported NASM policy byte address
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_cad_enabled,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(not(target_os = "none"))]
static mut HOST_CAD_ENABLED: u8 = 0;

#[cfg(not(target_os = "none"))]
fn cad_state_pointer() -> *mut u8 {
    core::ptr::addr_of_mut!(HOST_CAD_ENABLED)
}

/// Execute reboot(2) using the effective capability snapshot and shared CAD policy.
#[cfg(not(test))]
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    // SAFETY: the capability helper reads the current process's kernel-owned
    // capability snapshot; it does not consume syscall-controlled pointers.
    let effective = unsafe { kernel_user_caps_load() }.effective;
    // SAFETY: this points to the single kernel-owned Ctrl-Alt-Del policy byte.
    unsafe {
        kernel_user_reboot(
            effective,
            frame.rdi as u32,
            frame.rsi as u32,
            frame.rdx as u32,
            cad_state_pointer(),
        )
    }
}

/// Only CAD commands can update the system-wide Ctrl-Alt-Del policy.
///
/// # Safety
/// The caller must provide exclusive access to the kernel's CAD byte.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_reboot(
    effective: u64,
    magic1: u32,
    magic2: u32,
    command: u32,
    cad: *mut u8,
) -> i64 {
    if effective & CAP_SYS_BOOT == 0 {
        return EPERM;
    }
    if magic1 != MAGIC1 || !matches!(magic2, 672274793 | 85072278 | 369367448 | 537993216) {
        return EINVAL;
    }
    match command {
        CAD_OFF | CAD_ON => {
            // SAFETY: The dispatcher supplies its own writable policy byte.
            unsafe { cad.write(u8::from(command == CAD_ON)) };
            0
        }
        RESTART | HALT | POWER_OFF | RESTART2 | SW_SUSPEND => ENOSYS,
        // Kexec has no loaded image and follows the invalid-command path.
        _ => EINVAL,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reboot_checks_capability_before_magic_and_command() {
        let mut cad = 1u8;
        // SAFETY: cad is a live writable local policy byte.
        assert_eq!(
            unsafe { kernel_user_reboot(0, 0, 0, RESTART, &mut cad) },
            EPERM
        );
        assert_eq!(cad, 1);
    }

    #[test]
    fn cad_commands_update_only_the_policy_byte() {
        let mut cad = 0u8;
        // SAFETY: cad is a live writable local policy byte.
        assert_eq!(
            unsafe { kernel_user_reboot(CAP_SYS_BOOT, 0xfee1_dead, 672274793, CAD_ON, &mut cad) },
            0
        );
        assert_eq!(cad, 1);
        // SAFETY: reuse the same live policy byte.
        assert_eq!(
            unsafe { kernel_user_reboot(CAP_SYS_BOOT, 0xfee1_dead, 672274793, CAD_OFF, &mut cad) },
            0
        );
        assert_eq!(cad, 0);
    }

    #[test]
    fn hardware_power_operations_remain_unsupported() {
        let mut cad = 0u8;
        for command in [RESTART, HALT, POWER_OFF, RESTART2, SW_SUSPEND] {
            // SAFETY: cad is a live writable local policy byte.
            assert_eq!(
                unsafe { kernel_user_reboot(CAP_SYS_BOOT, 0xfee1_dead, 672274793, command, &mut cad) },
                ENOSYS
            );
        }
        assert_eq!(cad, 0);
    }
}

