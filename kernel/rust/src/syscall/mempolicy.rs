//! NUMA policy on the single-node target. Task policy is persistent, but
//! mappings always reside on node zero and have no separate range policy.

use super::plan::{PAGE_MASK, PAGE_SIZE};
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::IrqFrame;

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_mempolicy: u8 = 0;

#[cfg(target_os = "none")]
#[inline]
fn current_policy_pointer() -> *mut u8 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the Rust-owned policy word without
    // introducing a GOT relocation into the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_mempolicy,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u8
}

#[cfg(not(target_os = "none"))]
#[inline]
fn current_policy_pointer() -> *mut u8 {
    core::ptr::addr_of_mut!(kernel_user_mempolicy)
}

/// Rust syscall dispatcher entry for the current task's NUMA policy.
#[no_mangle]
pub extern "sysv64" fn kernel_user_memory_policy_dispatch(frame: &IrqFrame) -> i64 {
    // SAFETY: the policy word is private current-task state; syscall entry
    // serializes reads and updates before returning to user mode.
    unsafe { kernel_user_memory_policy(frame, &mut *current_policy_pointer()) }
}


const SYS_MBIND: u64 = 237;
const SYS_SET_MEMPOLICY: u64 = 238;
const SYS_GET_MEMPOLICY: u64 = 239;
const SYS_SET_MEMPOLICY_HOME_NODE: u64 = 450;

const DEFAULT: u32 = 0;
const PREFERRED: u32 = 1;
const LOCAL: u32 = 4;
const WEIGHTED_INTERLEAVE: u32 = 6;
const STATIC_NODES: u32 = 1 << 15;
const RELATIVE_NODES: u32 = 1 << 14;
const NUMA_BALANCING: u32 = 1 << 13;
const MODE_FLAGS: u32 = STATIC_NODES | RELATIVE_NODES | NUMA_BALANCING;

const NODE: u32 = 1;
const ADDR: u32 = 2;
const ADDR_NODE: u32 = ADDR | NODE;
const MEMS_ALLOWED: u32 = 4;
const EFAULT: i64 = -14;
const EINVAL: i64 = -22;

/// Linux uses the low maxnode - 1 bits of the caller's input mask. Only
/// the first word is relevant to the existing single-node implementation.
fn first_word(mask: u64, maxnode: u64) -> Result<u64, i64> {
    if mask == 0 || maxnode <= 1 {
        return Ok(0);
    }
    if kernel_user_range_readable(mask, 8) == 0 {
        return Err(EFAULT);
    }
    // SAFETY: the active user plan covers the full, possibly unaligned word.
    let word = unsafe { (mask as *const u64).read_unaligned() };
    let bits = maxnode - 1;
    Ok(if bits < 64 { word & ((1u64 << bits) - 1) } else { word })
}

fn validate_policy(
    raw: u32,
    mask: u64,
    maxnode: u64,
    start: u64,
    length: u64,
) -> Result<u8, i64> {
    let mode = raw & !MODE_FLAGS;
    let placement = STATIC_NODES | RELATIVE_NODES;
    if start & PAGE_MASK != 0 || mode > WEIGHTED_INTERLEAVE || raw & placement == placement {
        return Err(EINVAL);
    }
    if length != 0 && kernel_user_range_readable(start, length) == 0 {
        return Err(EFAULT);
    }
    let nodes = first_word(mask, maxnode)?;
    let valid = match mode {
        DEFAULT | LOCAL => nodes == 0,
        PREFERRED => true,
        _ => nodes & 1 != 0,
    };
    if valid { Ok(mode as u8) } else { Err(EINVAL) }
}

fn get_policy(frame: &IrqFrame, current: u8) -> i64 {
    let (output, mask, maxnode, address) = (frame.rdi, frame.rsi, frame.rdx, frame.r10);
    if mask != 0 && !(1..=PAGE_SIZE * 8).contains(&maxnode) {
        return EINVAL;
    }

    let (mode, node_bits) = match frame.r8 as u32 {
        MEMS_ALLOWED => (DEFAULT, 1u8),
        ADDR | ADDR_NODE => {
            if kernel_user_range_readable(address, 1) == 0 {
                return EFAULT;
            }
            (DEFAULT, 0)
        }
        0 if address == 0 => match u32::from(current) {
            DEFAULT | LOCAL => (DEFAULT, 0),
            mode => (mode, 1),
        },
        _ => return EINVAL,
    };

    // Preserve Linux copy order: a valid policy output is visible even when
    // the subsequent mask copy faults.
    if output != 0 {
        if kernel_user_range_writable(output, 4) == 0 {
            return EFAULT;
        }
        // SAFETY: the complete output word was checked above.
        unsafe { (output as *mut u32).write_unaligned(mode) };
    }
    if mask != 0 {
        let bytes = maxnode.div_ceil(64) * 8;
        if kernel_user_range_writable(mask, bytes) == 0 {
            return EFAULT;
        }
        // SAFETY: bytes is a positive, page-bounded whole number of words
        // and the complete mask is writable. Only bit zero can be set.
        unsafe {
            core::ptr::write_bytes(mask as *mut u8, 0, bytes as usize);
            (mask as *mut u8).write(node_bits);
        }
    }
    0
}

/// Dispatch mbind, set_mempolicy, get_mempolicy and set_mempolicy_home_node.
/// Only a successful set_mempolicy may replace the task's policy byte.
#[no_mangle]
pub extern "sysv64" fn kernel_user_memory_policy(frame: &IrqFrame, current: &mut u8) -> i64 {
    match frame.rax {
        SYS_MBIND => {
            match validate_policy(frame.rdx as u32, frame.r10, frame.r8, frame.rdi, frame.rsi) {
                Ok(_) => 0,
                Err(error) => error,
            }
        }
        SYS_SET_MEMPOLICY => {
            match validate_policy(frame.rdi as u32, frame.rsi, frame.rdx, 0, 0) {
                Ok(mode) => {
                    *current = mode;
                    0
                }
                Err(error) => error,
            }
        }
        SYS_GET_MEMPOLICY => get_policy(frame, *current),
        SYS_SET_MEMPOLICY_HOME_NODE => {
            if frame.r10 != 0 || frame.rdx != 0 || frame.rdi & PAGE_MASK != 0
                || frame.rdi.checked_add(frame.rsi).is_none()
            {
                return EINVAL;
            }
            0
        }
        _ => EINVAL,
    }
}
#[cfg(test)]
mod dispatch_tests {
    use super::*;

    #[test]
    fn set_policy_updates_state_only_after_successful_validation() {
        let mut current = DEFAULT as u8;
        let mut frame = IrqFrame::default();
        frame.rax = SYS_SET_MEMPOLICY;
        frame.rdi = PREFERRED as u64;
        assert_eq!(kernel_user_memory_policy(&frame, &mut current), 0);
        assert_eq!(current, PREFERRED as u8);

        frame.rdi = 3;
        assert_eq!(kernel_user_memory_policy(&frame, &mut current), EINVAL);
        assert_eq!(current, PREFERRED as u8);
    }

    #[test]
    fn mbind_validation_does_not_change_task_policy() {
        let mut current = PREFERRED as u8;
        let mut frame = IrqFrame::default();
        frame.rax = SYS_MBIND;
        assert_eq!(kernel_user_memory_policy(&frame, &mut current), 0);
        assert_eq!(current, PREFERRED as u8);
    }
}

