//! Linux brk(2) within the running process's pre-mapped heap reserve.

/// Return the resulting break, leaving it unchanged on an invalid request.
/// Shrinking does not clear memory until a later growth exposes it again.
///
/// # Safety
/// The dispatcher must supply a writable, exclusively accessible mapped
/// reserve [base, limit) from the active process layout.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_user_brk(
    current: u64,
    requested: u64,
    base: u64,
    limit: u64,
) -> u64 {
    if requested < base || requested > limit || current < base || current > limit {
        return current;
    }
    if requested > current {
        let length = requested - current;
        // SAFETY: Both endpoints lie within the trusted heap bounds and
        // the upper endpoint is excluded from the write.
        unsafe { core::ptr::write_bytes(current as *mut u8, 0, length as usize) };
    }
    requested
}
