//! CPL3 syscall preflight before dispatch to the Rust syscall table.

use super::{ProcessState, PROCESS_STATE_RETAINED_FLAGS};
use crate::cpu::user_descriptors::{USER_CS_SELECTOR, USER_DS_SELECTOR, USER_SYSCALL_VECTOR};
use crate::irq_frame::IrqFrame;
use crate::mm::records::{
    PagingSpaceInfo, PAGING_SPACE_FLAG_EVER_ACTIVATED, PAGING_SPACE_FLAG_SEALED,
    PAGING_SPACE_FLAG_VALID,
};

const ACTIVE_SPACE_FLAGS: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED;

/// Distinguish an invalid entry frame from dispatcher results (0=fallback,
/// 1=handled, 2=process exit). The assembly boundary converts this to its
/// existing nonzero interrupt-failure result.
const INVALID_PREFLIGHT: u32 = 3;

fn exit_preflight_valid(
    frame: &IrqFrame,
    state: &ProcessState,
    cr3: u64,
    exit_count: u64,
    space_flags: Option<u32>,
) -> bool {
    frame.vector == USER_SYSCALL_VECTOR as u64
        && frame.cs == u64::from(USER_CS_SELECTOR)
        && frame.ss == u64::from(USER_DS_SELECTOR)
        && exit_count == 0
        && state.flags == PROCESS_STATE_RETAINED_FLAGS
        && cr3 & !0xfff == state.root_physical
        && state.space_info != 0
        && space_flags == Some(ACTIVE_SPACE_FLAGS)
        && state.root_set != 0
        && state.kernel_root_physical != 0
}

#[cfg(target_os = "none")]
unsafe extern "C" {
    static kernel_elf64_process_state: u8;
    static mut kernel_user_exit_count: u64;
}

#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn ext4_reclaim_at_syscall_boundary();
}

/// Validate the normalized CPL3 syscall frame and the active process root,
/// reclaim ext4 rows at the syscall boundary, then dispatch in Rust.
///
/// # Safety
/// frame must be the writable, kernel-owned normalized IRQ frame passed by
/// the vector-0x80 entry path. The entry path runs with IF clear on the BSP.
#[cfg(target_os = "none")]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_exit_preflight(frame: *mut IrqFrame) -> u32 {
    let Some(frame_ref) = (unsafe { frame.as_ref() }) else {
        return INVALID_PREFLIGHT;
    };

    // SAFETY: kernel_elf64_process_state is a pinned, aligned kernel-owned
    // record published only after the complete inactive-root verification.
    let state_ptr =
        core::ptr::addr_of!(kernel_elf64_process_state).cast::<ProcessState>();
    let state = unsafe { &*state_ptr };

    let space_ptr = state.space_info as *const PagingSpaceInfo;
    let space_flags = if space_ptr.is_null() {
        None
    } else {
        // SAFETY: a nonzero space_info is the pinned paging-space record
        // published with ProcessState; the assembly path used this same field.
        Some(unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*space_ptr).flags)) })
    };

    let cr3: u64;
    // SAFETY: the handler runs at CPL0 with interrupts disabled.
    unsafe {
        core::arch::asm!(
            "mov {}, cr3",
            out(reg) cr3,
            options(nomem, nostack, preserves_flags)
        );
    }

    // SAFETY: this is the fixed kernel-owned syscall exit counter.
    let exit_count = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(kernel_user_exit_count))
    };
    if !exit_preflight_valid(frame_ref, state, cr3, exit_count, space_flags) {
        return INVALID_PREFLIGHT;
    }

    // SAFETY: the reclaimer operates only on the pinned kernel ext4 snapshot
    // and descriptor rows at the serialized syscall boundary.
    unsafe { ext4_reclaim_at_syscall_boundary() };

    // SAFETY: the preflight has validated the frame pointer and the entry
    // stub exclusively owns this mutable normalized interrupt frame.
    let frame = unsafe { &mut *frame };
    crate::syscall::dispatch::kernel_user_dispatch(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_frame() -> IrqFrame {
        IrqFrame {
            vector: USER_SYSCALL_VECTOR as u64,
            cs: u64::from(USER_CS_SELECTOR),
            ss: u64::from(USER_DS_SELECTOR),
            ..IrqFrame::default()
        }
    }

    fn valid_state() -> ProcessState {
        ProcessState {
            flags: PROCESS_STATE_RETAINED_FLAGS,
            root_physical: 0x2000,
            root_set: 0x3000,
            space_info: 0x4000,
            kernel_root_physical: 0x1000,
            ..ProcessState::default()
        }
    }

    #[test]
    fn accepts_only_the_first_syscall_on_the_published_active_user_root() {
        assert!(exit_preflight_valid(
            &valid_frame(),
            &valid_state(),
            0x2abc,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }

    #[test]
    fn rejects_non_syscall_frames_and_wrong_user_selectors() {
        let state = valid_state();
        let mut frame = valid_frame();

        frame.vector = 3;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        frame = valid_frame();
        frame.cs = 0x08;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        frame = valid_frame();
        frame.ss = 0x10;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }

    #[test]
    fn rejects_repeated_exits_and_nonretained_process_states() {
        let frame = valid_frame();
        let mut state = valid_state();

        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            1,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        state.flags ^= 1;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }

    #[test]
    fn requires_matching_cr3_root_and_the_active_sealed_space() {
        let frame = valid_frame();
        let mut state = valid_state();

        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x5000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        assert!(!exit_preflight_valid(&frame, &state, 0x2000, 0, None));
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED),
        ));

        state.space_info = 0;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        state = valid_state();
        state.root_set = 0;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        state = valid_state();
        state.kernel_root_physical = 0;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }
}
