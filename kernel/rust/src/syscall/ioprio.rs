//! Linux ioprio_get/ioprio_set validation and per-process priority state.

use super::IrqFrame;

pub const IOPRIO_SET: u64 = 251;
pub const IOPRIO_GET: u64 = 252;

const IOPRIO_CLASS_NONE: u32 = 0;
const IOPRIO_CLASS_RT: u32 = 1;
const IOPRIO_CLASS_BE: u32 = 2;
const IOPRIO_CLASS_IDLE: u32 = 3;
const IOPRIO_CLASS_SHIFT: u32 = 13;
const IOPRIO_DATA_MASK: u32 = 0x1fff;

const ERRNO_EPERM: i64 = -1;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EINVAL: i64 = -22;

#[cfg(target_os = "none")]
extern "C" {
    static mut kernel_user_ioprio: u32;
}

#[cfg(not(target_os = "none"))]
static mut HOST_KERNEL_USER_IOPRIO: u32 = 0;

#[cfg(target_os = "none")]
fn current_priority_pointer() -> *mut u32 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the NASM-owned per-process state address
    // without introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_ioprio,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u32
}

#[cfg(not(target_os = "none"))]
fn current_priority_pointer() -> *mut u32 {
    core::ptr::addr_of_mut!(HOST_KERNEL_USER_IOPRIO)
}

/// Read or update the current task's I/O priority from a validated syscall frame.
pub fn read_from_frame(frame: &IrqFrame) -> i64 {
    // SAFETY: the pointer identifies the aligned kernel-owned per-task priority
    // word; syscall arguments are truncated to the unsigned 32-bit ABI values.
    unsafe {
        kernel_user_ioprio_syscall(
            frame.rax,
            frame.rdi as u32,
            frame.rsi as u32,
            frame.rdx as u32,
            current_priority_pointer(),
        )
    }
}

/// Validate and execute one ioprio_get/ioprio_set request.
///
/// The priority pointer addresses the kernel's current-task priority word.
/// Selector arguments intentionally use their low 32 bits, matching the
/// existing x86-64 syscall implementation.
///
/// # Safety
/// A non-null current_priority must be aligned and readable; it must also be
/// writable when operation is IOPRIO_SET. The syscall entry passes a kernel
/// BSS word, not a user-supplied pointer.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_ioprio_syscall(
    operation: u64,
    which: u32,
    who: u32,
    priority: u32,
    current_priority: *mut u32,
) -> i64 {
    if !matches!(which, 1 | 2 | 3) {
        return ERRNO_EINVAL;
    }
    if who != 0 && (which == 3 || who != 1) {
        return ERRNO_ESRCH;
    }
    if current_priority.is_null() {
        return ERRNO_EINVAL;
    }

    if operation == IOPRIO_GET {
        // SAFETY: the syscall entry path passes the aligned kernel BSS word
        // backing the current task's scheduling I/O priority.
        return i64::from(unsafe { core::ptr::read_volatile(current_priority) });
    }
    if operation != IOPRIO_SET {
        return ERRNO_EINVAL;
    }

    let class = priority >> IOPRIO_CLASS_SHIFT;
    let data = priority & IOPRIO_DATA_MASK;
    if class == IOPRIO_CLASS_RT {
        return ERRNO_EPERM;
    }
    let valid = match class {
        IOPRIO_CLASS_NONE | IOPRIO_CLASS_IDLE => data == 0,
        IOPRIO_CLASS_BE => data <= 7,
        _ => false,
    };
    if !valid {
        return ERRNO_EINVAL;
    }

    // SAFETY: the syscall entry path passes the aligned kernel BSS word
    // backing the current task's scheduling I/O priority.
    unsafe { core::ptr::write_volatile(current_priority, priority) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn call(
        operation: u64,
        which: u32,
        who: u32,
        priority: u32,
        current: &mut u32,
    ) -> i64 {
        // SAFETY: current points to the aligned local word owned by this test.
        unsafe {
            kernel_user_ioprio_syscall(
                operation,
                which,
                who,
                priority,
                current as *mut u32,
            )
        }
    }

    #[test]
    fn reads_and_writes_supported_priority_classes() {
        let mut current = 0;
        assert_eq!(call(IOPRIO_GET, 1, 0, 0, &mut current), 0);
        for priority in [
            0,
            IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT,
            (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 7,
            IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT,
        ] {
            assert_eq!(call(IOPRIO_SET, 1, 0, priority, &mut current), 0);
            assert_eq!(current, priority);
            assert_eq!(call(IOPRIO_GET, 1, 0, 0, &mut current), i64::from(priority));
        }
    }

    #[test]
    fn rejects_real_time_and_malformed_priority_values_without_mutation() {
        let mut current = 0x4003;
        for (priority, expected) in [
            (IOPRIO_CLASS_RT << IOPRIO_CLASS_SHIFT, ERRNO_EPERM),
            (4 << IOPRIO_CLASS_SHIFT, ERRNO_EINVAL),
            ((IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 8, ERRNO_EINVAL),
            (1, ERRNO_EINVAL),
            ((IOPRIO_CLASS_IDLE << IOPRIO_CLASS_SHIFT) | 1, ERRNO_EINVAL),
        ] {
            assert_eq!(call(IOPRIO_SET, 1, 0, priority, &mut current), expected);
            assert_eq!(current, 0x4003);
        }
    }

    #[test]
    fn syscall_dispatch_reads_and_updates_the_shared_priority_word() {
        let mut frame = IrqFrame::default();
        let priority = (IOPRIO_CLASS_BE << IOPRIO_CLASS_SHIFT) | 3;
        frame.rax = IOPRIO_SET;
        frame.rdi = 1;
        frame.rsi = 0;
        frame.rdx = u64::from(priority);
        assert_eq!(read_from_frame(&frame), 0);

        frame.rax = IOPRIO_GET;
        frame.rdx = 0;
        assert_eq!(read_from_frame(&frame), i64::from(priority));
    }

    #[test]
    fn validates_selector_and_operation_arguments() {
        let mut current = 0;
        assert_eq!(call(IOPRIO_GET, 0, 0, 0, &mut current), ERRNO_EINVAL);
        assert_eq!(call(IOPRIO_GET, 4, 0, 0, &mut current), ERRNO_EINVAL);
        assert_eq!(call(IOPRIO_GET, 1, 2, 0, &mut current), ERRNO_ESRCH);
        assert_eq!(call(IOPRIO_GET, 3, 1, 0, &mut current), ERRNO_ESRCH);
        assert_eq!(call(999, 1, 0, 0, &mut current), ERRNO_EINVAL);
        assert_eq!(
            unsafe {
                kernel_user_ioprio_syscall(IOPRIO_GET, 1, 0, 0, core::ptr::null_mut())
            },
            ERRNO_EINVAL
        );
    }
}
