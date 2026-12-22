//! Reset the single-process syscall state before the next executable starts.

use super::fd_table::NOFILE_LIMIT;
use super::IrqFrame;

pub const HOST_PROCESS_STATE_BYTES: usize = 512;

#[cfg(not(test))]
extern "sysv64" {
    fn kernel_user_fd_state(fd: u64) -> u32;
    fn kernel_user_fd_release(fd: u64);
}

#[cfg(not(test))]
extern "C" {
    static mut kernel_user_exit_status: u64;
    static mut kernel_user_exit_count: u64;
    static mut kernel_user_write_count: u64;

    #[cfg(target_os = "none")]
    static mut kernel_user_saved_fs_base: u64;
    #[cfg(target_os = "none")]
    static mut kernel_user_fs_saved: u8;

    #[cfg(target_os = "none")]
    static mut kernel_user_process_state_start: u8;
    #[cfg(target_os = "none")]
    static mut kernel_user_process_state_end: u8;

    #[cfg(not(target_os = "none"))]
    static mut kernel_user_process_state_host: [u8; HOST_PROCESS_STATE_BYTES];
}

#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_exit_status: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_exit_count: u64 = 0;
#[cfg(test)]
#[allow(non_upper_case_globals)]
static mut kernel_user_write_count: u64 = 0;
#[cfg(test)]
static mut kernel_user_process_state_host: [u8; HOST_PROCESS_STATE_BYTES] =
    [0; HOST_PROCESS_STATE_BYTES];

#[cfg(not(test))]
extern "C" {
    #[cfg(not(target_os = "none"))]
    static mut kernel_user_fd_xor: [u8; NOFILE_LIMIT];
    static mut kernel_user_pipes: [u8; super::fd_table::PIPE_COUNT * super::fd_table::PIPE_SIZE];
    static mut kernel_user_eventfds:
        [u8; super::fd_table::EVENTFD_COUNT * super::fd_table::EVENTFD_SIZE];
    static mut kernel_user_ext4_files:
        [u8; super::fd_table::EXT4_FD_COUNT * super::fd_table::EXT4_FD_SIZE];
}

#[cfg(target_os = "none")]
macro_rules! kernel_symbol_pointer {
    ($symbol:ident) => {{
        let address: u64;
        // SAFETY: RIP-relative LEA materializes a flat-image address without a GOT relocation.
        unsafe {
            core::arch::asm!(
                "lea {}, [rip + {}]",
                out(reg) address,
                sym $symbol,
                options(nomem, nostack, preserves_flags)
            );
        }
        address as usize
    }};
}

#[cfg(target_os = "none")]
fn process_state_range() -> Option<(*mut u8, usize)> {
    let start = kernel_symbol_pointer!(kernel_user_process_state_start);
    let end = kernel_symbol_pointer!(kernel_user_process_state_end);
    let length = end.checked_sub(start)?;
    Some((start as *mut u8, length))
}

#[cfg(all(not(target_os = "none"), not(test)))]
fn process_state_range() -> Option<(*mut u8, usize)> {
    // SAFETY: the host harness exports a fixed-size backing block for this ABI.
    let start = unsafe {
        core::ptr::addr_of_mut!(kernel_user_process_state_host).cast::<u8>()
    };
    Some((start, HOST_PROCESS_STATE_BYTES))
}

#[cfg(test)]
fn process_state_range() -> Option<(*mut u8, usize)> {
    // SAFETY: unit tests own this isolated fixed-size state block.
    let start = unsafe {
        core::ptr::addr_of_mut!(kernel_user_process_state_host).cast::<u8>()
    };
    Some((start, HOST_PROCESS_STATE_BYTES))
}

#[cfg(target_os = "none")]
#[inline]
fn exit_status_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_user_exit_status) as *mut u64
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn exit_status_pointer() -> *mut u64 {
    // SAFETY: the host harness exports the matching u64 counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_exit_status) }
}
#[cfg(test)]
#[inline]
fn exit_status_pointer() -> *mut u64 {
    // SAFETY: unit tests own this counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_exit_status) }
}

#[cfg(target_os = "none")]
#[inline]
pub(crate) fn exit_count_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_user_exit_count) as *mut u64
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn exit_count_pointer() -> *mut u64 {
    // SAFETY: the host harness exports the matching u64 counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_exit_count) }
}
#[cfg(test)]
#[inline]
fn exit_count_pointer() -> *mut u64 {
    // SAFETY: unit tests own this counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_exit_count) }
}

#[cfg(target_os = "none")]
#[inline]
fn write_count_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_user_write_count) as *mut u64
}
#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
fn write_count_pointer() -> *mut u64 {
    // SAFETY: the host harness exports the matching u64 counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_write_count) }
}
#[cfg(test)]
#[inline]
fn write_count_pointer() -> *mut u64 {
    // SAFETY: unit tests own this counter.
    unsafe { core::ptr::addr_of_mut!(kernel_user_write_count) }
}

#[cfg(test)]
#[inline]
fn descriptor_state(fd: u64) -> u32 {
    crate::syscall::fd_table::kernel_user_fd_state_impl(fd)
}

#[cfg(not(test))]
#[inline]
fn descriptor_state(fd: u64) -> u32 {
    // SAFETY: the descriptor table exports the legacy System V entry point.
    unsafe { kernel_user_fd_state(fd) }
}

#[cfg(test)]
#[inline]
fn release_descriptor(fd: u64) {
    crate::syscall::fd_table::kernel_user_fd_release_impl(fd);
}

#[cfg(not(test))]
#[inline]
fn release_descriptor(fd: u64) {
    // SAFETY: the descriptor table exports the legacy System V entry point.
    unsafe { kernel_user_fd_release(fd) };
}

#[inline]
unsafe fn clear_bytes(start: *mut u8, length: usize) {
    if start.is_null() || length == 0 {
        return;
    }
    // SAFETY: callers provide a writable static state range of exactly length bytes.
    unsafe { core::ptr::write_bytes(start, 0, length) };
}

#[cfg(all(not(target_os = "none"), not(test)))]
unsafe fn clear_host_descriptor_tables() {
    // The host harness stores descriptor arrays as separate statics, whereas
    // the kernel stores them inside the process-state BSS range.
    unsafe {
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(kernel_user_fd_xor).cast::<u8>(),
            0,
            NOFILE_LIMIT,
        );
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(kernel_user_pipes).cast::<u8>(),
            0,
            super::fd_table::PIPE_COUNT * super::fd_table::PIPE_SIZE,
        );
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(kernel_user_eventfds).cast::<u8>(),
            0,
            super::fd_table::EVENTFD_COUNT * super::fd_table::EVENTFD_SIZE,
        );
        core::ptr::write_bytes(
            core::ptr::addr_of_mut!(kernel_user_ext4_files).cast::<u8>(),
            0,
            super::fd_table::EXT4_FD_COUNT * super::fd_table::EXT4_FD_SIZE,
        );
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_process_reset() {
    super::signal_state::kernel_user_signal_state_reset();
    super::sigaltstack::reset();
    let mut fd = 0u64;
    while fd < NOFILE_LIMIT as u64 {
        if descriptor_state(fd) != 0 {
            release_descriptor(fd);
        }
        fd += 1;
    }

    super::membarrier::reset();
    super::brk::reset();
    if let Some((start, length)) = process_state_range() {
        // SAFETY: the process-state linker symbols (or host backing block)
        // delimit a writable byte range whose lifetime spans this call.
        unsafe { clear_bytes(start, length) };
    }
    #[cfg(target_os = "none")]
    {
        fn clear<T>(table: usize) {
            // SAFETY: each caller names a resident table of plain bytes.
            unsafe { clear_bytes(table as *mut u8, core::mem::size_of::<T>()) };
        }
        use super::fd_table::*;
        clear::<[u8; PIPE_COUNT * PIPE_SIZE]>(kernel_symbol_pointer!(kernel_user_pipes));
        clear::<[u8; EVENTFD_COUNT * EVENTFD_SIZE]>(kernel_symbol_pointer!(kernel_user_eventfds));
        clear::<[u8; EXT4_FD_COUNT * EXT4_FD_SIZE]>(kernel_symbol_pointer!(kernel_user_ext4_files));
        crate::process::kernel::reset();
    }

    // Capability storage is Rust-owned and lives beyond the process-state
    // range; restore root credentials explicitly before the next image runs.
    crate::user_capabilities::reset();

    #[cfg(all(not(target_os = "none"), not(test)))]
    {
        // SAFETY: host resource tables are separate fixed-size statics.
        unsafe { clear_host_descriptor_tables() };
    }

    super::prctl::reset();

    // These counters live outside the per-process state range.
    unsafe {
        core::ptr::write_volatile(exit_status_pointer(), 0);
        core::ptr::write_volatile(exit_count_pointer(), 0);
        core::ptr::write_volatile(write_count_pointer(), 0);
    }
}



const IA32_FS_BASE_MSR: u32 = 0xC000_0100;
const KERNEL_CS_SELECTOR: u64 = 0x08;
const KERNEL_DS_SELECTOR: u64 = 0x10;

/// Decide whether the current process has a saved kernel FS base to restore.
fn saved_fs_base(fs_saved: u8, value: u64) -> Option<u64> {
    if fs_saved == 0 { None } else { Some(value) }
}

/// Prepare the saved interrupt frame for the CPL0 exit trampoline.
///
/// The new stack pointer is exactly one byte past the 176-byte IRQ frame,
/// matching the TSS.RSP0 frame geometry used by kernel_user_exit_handler.
fn prepare_exit_frame(frame: &mut IrqFrame, return_ip: u64) -> Option<u64> {
    if return_ip == 0 {
        return None;
    }
    let stack_top = (frame as *mut IrqFrame as usize)
        .checked_add(core::mem::size_of::<IrqFrame>())?;
    let status = frame.rdi & 0xff;
    frame.rdi = status;
    frame.cs = KERNEL_CS_SELECTOR;
    frame.ss = KERNEL_DS_SELECTOR;
    frame.rsp = stack_top as u64;
    frame.rip = return_ip;
    frame.rflags = 2;
    Some(status)
}

#[cfg(target_os = "none")]
#[inline]
unsafe fn write_fs_base(value: u64) {
    // SAFETY: syscall exit runs in ring 0 and restores the saved IA32_FS_BASE.
    unsafe {
        core::arch::asm!(
            "wrmsr",
            in("ecx") IA32_FS_BASE_MSR,
            in("eax") value as u32,
            in("edx") (value >> 32) as u32,
            options(nostack, preserves_flags)
        );
    }
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
unsafe fn write_fs_base(_value: u64) {
    // The native harness has no architectural FS-base MSR to restore.
}

/// Restore per-process FS-base state and prepare the CPL0 exit IRET frame.
///
/// # Safety
/// frame points to the writable IRQ frame owned by the current syscall
/// handler; return_ip is the linked kernel-root exit trampoline.
#[cfg(not(test))]
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_process_exit_prepare(
    frame: *mut IrqFrame,
    return_ip: u64,
) -> u32 {
    if frame.is_null() || return_ip == 0 {
        return 1;
    }
    #[cfg(target_os = "none")]
    let (base, fs_saved_ptr) = (
        kernel_symbol_pointer!(kernel_user_saved_fs_base) as *const u64,
        kernel_symbol_pointer!(kernel_user_fs_saved) as *mut u8,
    );
    // The host harness keeps both at the start of its state block.
    #[cfg(not(target_os = "none"))]
    let (base, fs_saved_ptr) = {
        let Some((start, _)) = process_state_range() else {
            return 1;
        };
        (start.cast::<u64>().cast_const(), start.wrapping_add(core::mem::size_of::<u64>()))
    };
    // SAFETY: both name live, kernel-owned variables.
    let (saved_base, fs_saved) =
        unsafe { (core::ptr::read_unaligned(base), core::ptr::read_volatile(fs_saved_ptr)) };
    if let Some(value) = saved_fs_base(fs_saved, saved_base) {
        // SAFETY: the saved value came from this process's IA32_FS_BASE state.
        unsafe { write_fs_base(value) };
        // SAFETY: fs_saved_ptr is the bounded writable process-state flag.
        unsafe { core::ptr::write_volatile(fs_saved_ptr, 0) };
    }

    // SAFETY: the syscall handler passes the current writable IRQ frame.
    let frame = unsafe { &mut *frame };
    let Some(status) = prepare_exit_frame(frame, return_ip) else {
        return 1;
    };
    // SAFETY: exit_status_pointer names the fixed kernel-owned status word.
    unsafe { core::ptr::write_volatile(exit_status_pointer(), status) };
    0
}

#[cfg(test)]
mod tests {
    use super::*;


    #[test]
    fn fs_base_restore_is_skipped_when_arch_prctl_never_changed_fs() {
        assert_eq!(saved_fs_base(0, 0x1234), None);
        assert_eq!(saved_fs_base(1, 0x1234), Some(0x1234));
        assert_eq!(saved_fs_base(2, 0x5678), Some(0x5678));
    }

    #[test]
    fn exit_frame_uses_kernel_selectors_and_tss_stack_geometry() {
        let mut frame = IrqFrame {
            rdi: 0x1234,
            cs: 0x23,
            ss: 0x1b,
            rsp: 0x7fff_ffff_0000,
            rip: 0x400000,
            rflags: 0x202,
            ..IrqFrame::default()
        };
        let frame_address = &mut frame as *mut IrqFrame as usize;
        let status = prepare_exit_frame(&mut frame, 0xffff_8000_1234_5000);
        assert_eq!(status, Some(0x34));
        assert_eq!(frame.rdi, 0x34);
        assert_eq!(frame.cs, KERNEL_CS_SELECTOR);
        assert_eq!(frame.ss, KERNEL_DS_SELECTOR);
        assert_eq!(
            frame.rsp,
            (frame_address + core::mem::size_of::<IrqFrame>()) as u64
        );
        assert_eq!(frame.rip, 0xffff_8000_1234_5000);
        assert_eq!(frame.rflags, 2);
    }

    #[test]
    fn exit_frame_rejects_a_null_trampoline_without_mutating_the_frame() {
        let mut frame = IrqFrame {
            rdi: 0x1234,
            cs: 0x23,
            ss: 0x1b,
            rflags: 0x202,
            ..IrqFrame::default()
        };
        assert_eq!(prepare_exit_frame(&mut frame, 0), None);
        assert_eq!(frame.rdi, 0x1234);
        assert_eq!(frame.cs, 0x23);
        assert_eq!(frame.ss, 0x1b);
        assert_eq!(frame.rflags, 0x202);
    }

    #[test]
    fn clear_bytes_only_zeros_the_requested_process_state_span() {
        let mut bytes = [0x5a_u8; 8];
        // SAFETY: the array is writable and the range is three bytes inside it.
        unsafe { clear_bytes(bytes.as_mut_ptr().add(2), 3) };
        assert_eq!(bytes, [0x5a, 0x5a, 0, 0, 0, 0x5a, 0x5a, 0x5a]);
    }
}
