//! Linux reboot(2): turning the computer off, stopping it and restarting it.

const CAP_SYS_BOOT: u64 = 1 << 22;
const MAGIC1: u32 = 0xfee1_dead;
const CAD_OFF: u32 = 0;
const CAD_ON: u32 = 0x89ab_cdef;
const RESTART: u32 = 0x0123_4567;
const HALT: u32 = 0xcdef_0123;
const POWER_OFF: u32 = 0x4321_fedc;
const RESTART2: u32 = 0xa1b2_c3d4;

const EPERM: i64 = -1;
const EINVAL: i64 = -22;
#[cfg(target_os = "none")]
const EFAULT: i64 = -14;

/// What is to happen to the whole computer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Restart,
    Halt,
    PowerOff,
}

/// The end that a command asks for, if it asks for one.
fn end_of(command: u32) -> Option<End> {
    match command {
        RESTART | RESTART2 => Some(End::Restart),
        HALT => Some(End::Halt),
        POWER_OFF => Some(End::PowerOff),
        _ => None,
    }
}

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
extern "sysv64" {
    fn kernel_user_range_readable(address: u64, length: u64) -> u32;
}

#[cfg(target_os = "none")]
fn cad_state_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the exported policy byte address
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
    let result = unsafe {
        kernel_user_reboot(
            effective,
            frame.rdi as u32,
            frame.rsi as u32,
            frame.rdx as u32,
            cad_state_pointer(),
        )
    };
    #[cfg(target_os = "none")]
    if let (0, Some(end)) = (result, end_of(frame.rdx as u32)) {
        // A text for the firmware comes with this one. No firmware here reads it.
        // SAFETY: the check only looks at the program's memory map.
        if frame.rdx as u32 == RESTART2 && unsafe { kernel_user_range_readable(frame.r10, 1) } == 0 {
            return EFAULT;
        }
        finish(end);
    }
    result
}

/// Save all files, then end everything. Linux leaves the saving to the program,
/// but to lose files here helps nobody.
#[cfg(target_os = "none")]
fn finish(end: End) -> ! {
    use crate::firmware::power::kernel as power;
    // SAFETY: the serialized call holds no reference to user memory or to the
    // snapshot, and no program runs again.
    unsafe {
        if !crate::fs::ext4_user::close_disk() {
            crate::serial::hardware::arch_serial_write(
                c"Project Rust: some files could not be saved\r\n".as_ptr().cast(),
            );
        }
        match end {
            End::Restart => power::restart(),
            End::Halt => power::halt(),
            End::PowerOff => power::turn_off(),
        }
    }
}

/// Check the call and update the Ctrl-Alt-Del policy, which only its two
/// commands do. Zero for a command that ends everything means that it may.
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
        // There is no loaded second kernel, and no sleeping on the disk.
        _ if end_of(command).is_none() => EINVAL,
        _ => 0,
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
    fn only_known_commands_end_everything() {
        let mut cad = 0u8;
        let (sleep, second_kernel) = (0xd000_fce2, 0x4558_4543);
        for (command, end, result) in [
            (RESTART, Some(End::Restart), 0), (RESTART2, Some(End::Restart), 0),
            (HALT, Some(End::Halt), 0), (POWER_OFF, Some(End::PowerOff), 0),
            (CAD_OFF, None, 0), (sleep, None, EINVAL), (second_kernel, None, EINVAL),
        ] {
            assert_eq!(end_of(command), end);
            // SAFETY: cad is a live writable local policy byte.
            assert_eq!(
                unsafe { kernel_user_reboot(CAP_SYS_BOOT, 0xfee1_dead, 672274793, command, &mut cad) },
                result
            );
        }
        assert_eq!(cad, 0);
    }
}

