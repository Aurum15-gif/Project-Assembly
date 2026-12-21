//! Reset the single-process syscall state before the next executable starts.

use super::fd_table::NOFILE_LIMIT;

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
    static mut kernel_user_cap_inheritable: u64;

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

#[cfg(all(not(target_os = "none"), not(test)))]
extern "C" {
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
#[inline]
pub(super) fn inheritable_pointer() -> *mut u64 {
    kernel_symbol_pointer!(kernel_user_cap_inheritable) as *mut u64
}

#[cfg(all(not(target_os = "none"), not(test)))]
#[inline]
pub(super) fn inheritable_pointer() -> *mut u64 {
    core::ptr::addr_of_mut!(kernel_user_cap_inheritable)
}

#[cfg(target_os = "none")]
fn process_state_range() -> Option<(*mut u8, usize)> {
    let start = kernel_symbol_pointer!(kernel_user_saved_fs_base);
    let capability_word = inheritable_pointer() as usize;
    let end = capability_word.checked_add(core::mem::size_of::<u64>())?;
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
fn exit_count_pointer() -> *mut u64 {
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
    if let Some((start, length)) = process_state_range() {
        // SAFETY: the process-state linker symbols (or host backing block)
        // delimit a writable byte range whose lifetime spans this call.
        unsafe { clear_bytes(start, length) };
    }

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clear_bytes_only_zeros_the_requested_process_state_span() {
        let mut bytes = [0x5a_u8; 8];
        // SAFETY: the array is writable and the range is three bytes inside it.
        unsafe { clear_bytes(bytes.as_mut_ptr().add(2), 3) };
        assert_eq!(bytes, [0x5a, 0x5a, 0, 0, 0, 0x5a, 0x5a, 0x5a]);
    }
}
