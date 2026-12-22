//! Linux personality syscall state for the single current task.

const PERSONALITY_QUERY: u32 = u32::MAX;

#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut PERSONALITY: u32 = 0;

/// Return the previous personality and store the requested 32-bit value.
///
/// Linux uses 0xFFFFFFFF as a query-only value. The syscall ABI reads persona
/// as a 32-bit argument, so upper input bits are ignored.
fn update_personality(current: &mut u32, requested: u64) -> u64 {
    let previous = *current;
    let value = requested as u32;
    if value != PERSONALITY_QUERY {
        *current = value;
    }
    u64::from(previous)
}

/// Linux personality(persona) syscall implementation.
#[no_mangle]
pub extern "sysv64" fn kernel_user_personality(requested: u64) -> u64 {
    // SAFETY: the current task is the sole owner of this small state word.
    unsafe {
        update_personality(&mut *core::ptr::addr_of_mut!(PERSONALITY), requested)
    }
}

/// Host-only reset helper for independent syscall tests.
#[cfg(not(target_os = "none"))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_personality_reset() {
    // SAFETY: host tests serialize access to the single-task personality state.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(PERSONALITY), 0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_returns_previous_value_without_mutating_state() {
        let mut current = 0;
        assert_eq!(update_personality(&mut current, PERSONALITY_QUERY as u64), 0);
        assert_eq!(current, 0);
        assert_eq!(update_personality(&mut current, 0x0040000), 0);
        assert_eq!(update_personality(&mut current, PERSONALITY_QUERY as u64), 0x0040000);
        assert_eq!(current, 0x0040000);
    }

    #[test]
    fn persona_arguments_are_truncated_to_32_bits() {
        let mut current = 0;
        assert_eq!(update_personality(&mut current, (1u64 << 32) | 0x1234), 0);
        assert_eq!(current, 0x1234);
        assert_eq!(update_personality(&mut current, (1u64 << 32) | u64::from(PERSONALITY_QUERY)), 0x1234);
        assert_eq!(current, 0x1234);
    }
}
