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
