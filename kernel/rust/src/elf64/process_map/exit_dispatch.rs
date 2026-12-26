//! CPL3 preflight before a system call is dispatched, a fault of the running
//! program becomes a signal, or the timer ends its turn.

use super::{ProcessState, PROCESS_STATE_RETAINED_FLAGS};
use crate::cpu::user_descriptors::{USER32_CS_SELECTOR, USER_CS_SELECTOR, USER_DS_SELECTOR, USER_SYSCALL_VECTOR};
use crate::cpu::{bsp_descriptors::PROGRAM_IPI_VECTOR, timer_irq::BSP_TIMER_VECTOR};
use crate::irq_frame::IrqFrame;
use crate::process::fault;
#[cfg(target_os = "none")]
use crate::process::processors::kernel::{self as processors, Entrance};
#[cfg(target_os = "none")]
use crate::{mm::user_memory::Outcome, process::kernel as process, syscall::i386};
use crate::mm::records::{
    PagingSpaceInfo, PAGING_SPACE_FLAG_EVER_ACTIVATED, PAGING_SPACE_FLAG_SEALED,
    PAGING_SPACE_FLAG_VALID,
};

const SYSCALL: u64 = USER_SYSCALL_VECTOR as u64;
const PROGRAM_IPI: u64 = PROGRAM_IPI_VECTOR as u64;
const ACTIVE_SPACE_FLAGS: u32 =
    PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED | PAGING_SPACE_FLAG_EVER_ACTIVATED;

#[cfg(target_os = "none")]
const HANDLED: u32 = 0;
/// Tells the interrupt entry that the frame did not come from the process.
#[cfg(target_os = "none")]
const INVALID: u32 = 1;

fn exit_preflight_valid(
    frame: &IrqFrame,
    state: &ProcessState,
    cr3: u64,
    process_root: u64,
    exit_count: u64,
    space_flags: Option<u32>,
) -> bool {
    (matches!(frame.vector, SYSCALL | BSP_TIMER_VECTOR | PROGRAM_IPI) || fault::signal(frame.vector).is_some())
        && (frame.cs == u64::from(USER_CS_SELECTOR) || frame.cs == u64::from(USER32_CS_SELECTOR))
        && frame.ss == u64::from(USER_DS_SELECTOR)
        && exit_count == 0
        && state.flags == PROCESS_STATE_RETAINED_FLAGS
        && cr3 & !0xfff == process_root
        && state.space_info != 0
        && space_flags == Some(ACTIVE_SPACE_FLAGS)
        && state.root_set != 0
        && state.kernel_root_physical != 0
}

#[cfg(target_os = "none")]
use crate::fs::ext4_rows::ext4_reclaim_at_syscall_boundary;
#[cfg(target_os = "none")]
unsafe extern "sysv64" {
    fn kernel_user_exit_return();
}

/// Validate the normalized CPL3 frame and the active process root. A fault
/// becomes a signal, and the timer lets others run. For a system call, reclaim
/// ext4 rows at the syscall boundary, then run it. The frame then belongs to whichever process continues. The end of the first
/// process rewrites it to resume on the kernel-root trampoline.
///
/// # Safety
/// frame must be the writable, kernel-owned normalized IRQ frame passed by
/// the vector-0x80 or exception entry path. Both run with IF clear on the BSP.
#[cfg(target_os = "none")]
#[inline(never)]
pub unsafe extern "sysv64" fn kernel_user_exit_handler(frame: *mut IrqFrame) -> u32 {
    // SAFETY: the entry stub supplies a live, aligned frame for this call.
    let Some(frame_ref) = (unsafe { frame.as_mut() }) else {
        return INVALID;
    };
    // Every other segment that a program can have here is only another name for its memory, and
    // it may be gone when the program goes on.
    if frame_ref.cs & 3 == 3 {
        frame_ref.ss = USER_DS_SELECTOR.into();
    }

    let entrance = processors::enter(frame_ref);
    if entrance == Entrance::Return {
        return HANDLED;
    }
    let result = run(frame_ref, entrance == Entrance::Other);
    if result == HANDLED && frame_ref.cs & 3 == 3 {
        processors::leave();
    } else if result == HANDLED {
        processors::leave_programs();
    }
    result
}

/// The part of `kernel_user_exit_handler` that one processor at a time does.
#[cfg(target_os = "none")]
#[inline(never)]
fn run(frame_ref: &mut IrqFrame, is_for_other: bool) -> u32 {
    let frame = frame_ref as *mut IrqFrame;
    // SAFETY: kernel_elf64_process_state is a pinned, aligned kernel-owned
    // record published only after the complete inactive-root verification.
    let state = unsafe { &*super::kernel::state_ptr() };

    let space_ptr = state.space_info as *const PagingSpaceInfo;
    let space_flags = if space_ptr.is_null() {
        None
    } else {
        // SAFETY: a nonzero space_info is the pinned paging-space record
        // published with ProcessState.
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
        core::ptr::read_volatile(crate::syscall::process_reset::exit_count_pointer())
    };
    let process_root = process::current_root(state.root_physical);
    if !is_for_other && !exit_preflight_valid(frame_ref, state, cr3, process_root, exit_count, space_flags) {
        return INVALID;
    }

    let vector = frame_ref.vector;
    let mut is_later = false;
    let caused = if is_for_other || matches!(vector, SYSCALL | BSP_TIMER_VECTOR | PROGRAM_IPI) {
        None
    } else {
        let outcome = process::provide_page(frame_ref);
        if outcome == Outcome::Ready {
            return HANDLED;
        }
        if outcome == Outcome::Later {
            is_later = true;
            None
        } else {
            let Some(caused) = process::read_fault(frame_ref) else { return INVALID };
            Some(if outcome == Outcome::Failed { caused.without_memory() } else { caused })
        }
    };

    // SAFETY: the frame pointer was checked above and the entry stub
    // exclusively owns this normalized interrupt frame.
    let registers = unsafe { &mut *frame };
    let mut next = match caused {
        None if is_later => process::wait_for_page(registers),
        None if is_for_other => process::run_other(registers),
        None if matches!(vector, BSP_TIMER_VECTOR | PROGRAM_IPI) => process::end_turn(registers),
        None => process::begin_call(registers),
        Some(caused) => match process::take_fault(registers, &caused) {
            Some(next) => next,
            None => return INVALID,
        },
    };
    loop {
        match next {
            process::Next::Return => return HANDLED,
            process::Next::Call => {}
            process::Next::Stop => break,
        }
        // SAFETY: the reclaimer operates only on the pinned kernel ext4
        // snapshot and descriptor rows at the serialized syscall boundary.
        unsafe { ext4_reclaim_at_syscall_boundary() };

        let number = registers.rax;
        let result = if i386::is_narrow(registers) {
            i386::make_call(registers)
        } else {
            crate::syscall::dispatch::kernel_user_dispatch(registers)
        };
        let ended = result == crate::syscall::dispatch::EXIT;
        next = process::finish_call(registers, number, ended);
        if matches!(next, process::Next::Call) && processors::let_others_in() == Entrance::Other {
            next = process::run_other(registers);
        }
    }

    let trampoline = address!(kernel_user_exit_return);
    // SAFETY: the frame is still live and writable, and the trampoline is
    // the linked continuation for this exact frame layout.
    let status = unsafe {
        crate::syscall::process_reset::kernel_user_process_exit_prepare(frame, trampoline)
    };
    if status == 0 { HANDLED } else { INVALID }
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
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }

    #[test]
    fn accepts_the_timer_and_faults_of_the_program_but_not_of_the_machine() {
        for (vector, accepted) in [(32, true), (33, false), (0, true), (6, true), (13, true), (14, true), (2, false), (8, false), (18, false)] {
            let frame = IrqFrame { vector, ..valid_frame() };
            assert_eq!(
                exit_preflight_valid(
                    &frame, &valid_state(), 0x2000, 0x2000, 0, Some(ACTIVE_SPACE_FLAGS),
                ),
                accepted,
            );
        }
    }

    #[test]
    fn rejects_unknown_frames_and_wrong_user_selectors() {
        let state = valid_state();
        let mut frame = valid_frame();

        frame.vector = 8;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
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
            0x2000,
            1,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        state.flags ^= 1;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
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
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));

        assert!(!exit_preflight_valid(&frame, &state, 0x2000, 0x2000, 0, None));
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
            0x2000,
            0,
            Some(PAGING_SPACE_FLAG_VALID | PAGING_SPACE_FLAG_SEALED),
        ));

        state.space_info = 0;
        assert!(!exit_preflight_valid(
            &frame,
            &state,
            0x2000,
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
            0x2000,
            0,
            Some(ACTIVE_SPACE_FLAGS),
        ));
    }
}
