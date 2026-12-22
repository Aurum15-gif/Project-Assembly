//! Linux umask update, preserving the zero-default BSS representation.

pub const DEFAULT_UMASK: u32 = 0o022;
const PERMISSION_MASK: u32 = 0o777;

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
pub static mut kernel_user_umask_xor: u32 = 0;

#[cfg(target_os = "none")]
#[inline]
fn stored_xor_pointer() -> *mut u32 {
    let address: u64;
    // SAFETY: RIP-relative LEA obtains the Rust-owned BSS symbol address
    // without producing a GOT relocation in the flat kernel image.
    unsafe {
        core::arch::asm!(
            "lea {}, [rip + {}]",
            out(reg) address,
            sym kernel_user_umask_xor,
            options(nomem, nostack, preserves_flags)
        );
    }
    address as *mut u32
}

#[cfg(not(target_os = "none"))]
#[inline]
fn stored_xor_pointer() -> *mut u32 {
    core::ptr::addr_of_mut!(kernel_user_umask_xor)
}

/// The mask applied to the mode of a newly created inode.
pub(crate) fn current_umask() -> u32 {
    // SAFETY: the serialized process owns this aligned word.
    unsafe { stored_xor_pointer().read_volatile() ^ DEFAULT_UMASK }
}

/// Update the process umask and return its previous value.
#[no_mangle]
pub extern "sysv64" fn kernel_user_umask(mask: u64) -> i64 {
    // The Linux syscall argument is an unsigned 32-bit mode mask.
    // SAFETY: syscall dispatch serializes updates and file creation, which
    // reads the same word.
    unsafe {
        let pointer = stored_xor_pointer();
        let stored = core::ptr::read_volatile(pointer);
        let result = kernel_user_umask_update(mask as u32, stored);
        core::ptr::write_volatile(pointer, result as u32);
        (result >> 32) as i64
    }
}

/// Return the previous umask in the high word and the stored XOR value low.
///
/// The kernel stores `mask ^ DEFAULT_UMASK`, so a zero-filled BSS word
/// represents the conventional 022 default without an explicit initializer.
#[no_mangle]
pub extern "sysv64" fn kernel_user_umask_update(mask: u32, stored_xor: u32) -> u64 {
    let previous = stored_xor ^ DEFAULT_UMASK;
    let next = (mask & PERMISSION_MASK) ^ DEFAULT_UMASK;
    (u64::from(previous) << 32) | u64::from(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zero_filled_storage_decodes_to_default_umask() {
        let result = kernel_user_umask_update(0, 0);
        assert_eq!(result >> 32, u64::from(DEFAULT_UMASK));
        assert_eq!(result as u32, DEFAULT_UMASK);
    }

    #[test]
    fn update_returns_previous_mask_and_encodes_new_mask() {
        let first = kernel_user_umask_update(0o077, 0);
        assert_eq!(first >> 32, u64::from(DEFAULT_UMASK));
        assert_eq!(first as u32, 0o077 ^ DEFAULT_UMASK);

        let second = kernel_user_umask_update(0o027, first as u32);
        assert_eq!(second >> 32, 0o077);
        assert_eq!(second as u32, 0o027 ^ DEFAULT_UMASK);
    }

    #[test]
    fn syscall_updates_shared_zero_default_state_and_returns_previous_mask() {
        // SAFETY: this test is the only test that mutates the shared umask word.
        unsafe { core::ptr::write_volatile(stored_xor_pointer(), 0) };
        assert_eq!(kernel_user_umask(0o077), i64::from(DEFAULT_UMASK));
        // SAFETY: reading the module's state through its raw-pointer accessor.
        let stored = unsafe { core::ptr::read_volatile(stored_xor_pointer()) };
        assert_eq!(stored, 0o077 ^ DEFAULT_UMASK);
        assert_eq!(kernel_user_umask((1u64 << 32) | 0o027), 0o077);
        // SAFETY: reading the module's state through its raw-pointer accessor.
        let stored = unsafe { core::ptr::read_volatile(stored_xor_pointer()) };
        assert_eq!(stored, 0o027 ^ DEFAULT_UMASK);
    }

    #[test]
    fn masks_off_bits_outside_file_permissions() {
        let result = kernel_user_umask_update(u32::MAX, 0);
        assert_eq!(result as u32, PERMISSION_MASK ^ DEFAULT_UMASK);
        assert_eq!(result >> 32, u64::from(DEFAULT_UMASK));
    }
}
