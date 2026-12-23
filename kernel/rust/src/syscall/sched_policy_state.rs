//! Mutable scheduling-policy and nice state shared by syscall handlers.

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
pub static mut kernel_user_sched_policy: u8 = 0;

#[allow(non_upper_case_globals)]
#[no_mangle]
#[cfg_attr(target_os = "none", link_section = ".bss.thread_state")]
pub static mut kernel_user_nice: i32 = 0;

#[inline]
fn policy_pointer() -> *mut u8 {
    address!(kernel_user_sched_policy, *mut u8)
}

#[inline]
fn nice_pointer() -> *mut i32 {
    address!(kernel_user_nice, *mut i32)
}

#[inline]
pub fn current_policy() -> u32 {
    unsafe { u32::from(core::ptr::read_volatile(policy_pointer())) }
}

#[inline]
pub fn set_policy(policy: u32) {
    unsafe { core::ptr::write_volatile(policy_pointer(), policy as u8) };
}

#[inline]
pub fn current_nice() -> i32 {
    unsafe { core::ptr::read_volatile(nice_pointer()) }
}

#[inline]
pub fn set_nice(nice: i32) {
    unsafe { core::ptr::write_volatile(nice_pointer(), nice) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trips_and_uses_linux_defaults() {
        set_policy(0);
        set_nice(0);
        assert_eq!(current_policy(), 0);
        assert_eq!(current_nice(), 0);
        set_policy(3);
        set_nice(-7);
        assert_eq!(current_policy(), 3);
        assert_eq!(current_nice(), -7);
    }
}
