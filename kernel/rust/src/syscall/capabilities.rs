//! Linux capget(2) and capset(2) for the initial process capability sets.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

// Match the two-word return ABI of kernel_user_caps_load without depending on
// the filesystem module path used by the standalone native host harness.
#[repr(C)]
#[derive(Clone, Copy)]
struct CapabilityRegisters {
    effective: u64,
    permitted: u64,
}

const ALL_CAPABILITIES: u64 = (0x1ff_u64 << 32) | 0xffff_ffff;

const ERRNO_EPERM: i64 = -1;
const ERRNO_ESRCH: i64 = -3;
const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

const CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const INIT_PID: i32 = 1;
const CAP_SETPCAP: u32 = 8;
const CAP_DATA_SIZE: u64 = 24;
const CAP_HEADER_SIZE: u64 = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct CapabilitySets {
    effective: u64,
    permitted: u64,
    inheritable: u64,
}

/// Apply Linux root capset restrictions in the same order as the syscall ABI.
fn capset_transition(
    old: CapabilitySets,
    requested: CapabilitySets,
) -> Result<CapabilitySets, i64> {
    let next = CapabilitySets {
        effective: requested.effective & ALL_CAPABILITIES,
        permitted: requested.permitted & ALL_CAPABILITIES,
        inheritable: requested.inheritable & ALL_CAPABILITIES,
    };

    if old.effective & (1u64 << CAP_SETPCAP) == 0 {
        let inheritable_allowed = old.inheritable | old.permitted;
        if next.inheritable & !inheritable_allowed != 0 {
            return Err(ERRNO_EPERM);
        }
    }
    if next.permitted & !old.permitted != 0 {
        return Err(ERRNO_EPERM);
    }
    if next.effective & !next.permitted != 0 {
        return Err(ERRNO_EPERM);
    }
    Ok(next)
}

/// capget rejects negative pids, supports pid 0/current, then reports ESRCH.
fn capget_pid_result(pid: i32) -> i64 {
    if pid < 0 {
        ERRNO_EINVAL
    } else if pid == 0 || pid == INIT_PID {
        0
    } else {
        ERRNO_ESRCH
    }
}

/// capset supports only pid 0/current; every other pid returns EPERM.
fn capset_pid_result(pid: i32) -> i64 {
    if pid == 0 || pid == INIT_PID {
        0
    } else {
        ERRNO_EPERM
    }
}

#[inline]
fn validate_header_version(version: u32) -> Result<(), i64> {
    if version == CAPABILITY_VERSION_3 {
        Ok(())
    } else {
        Err(ERRNO_EINVAL)
    }
}

#[inline]
fn capget_data_probe(data: u64) -> bool {
    data == 0
}

#[cfg(not(test))]
unsafe extern "sysv64" {
    fn kernel_user_caps_load() -> CapabilityRegisters;
    fn kernel_user_caps_store(effective: u64, permitted: u64);
}

#[cfg(not(test))]
unsafe extern "C" {
    static mut kernel_user_cap_inheritable: u64;
}

#[cfg(not(test))]
#[inline]
fn read_u32(address: u64) -> u32 {
    // SAFETY: caller validates the complete containing header/data range first.
    unsafe { core::ptr::read_unaligned(address as *const u32) }
}

#[cfg(not(test))]
#[inline]
fn write_u32(address: u64, value: u32) {
    // SAFETY: caller validates the complete containing writable range first.
    unsafe { core::ptr::write_unaligned(address as *mut u32, value) };
}

#[cfg(not(test))]
fn read_data_word(base: u64, offset: u64) -> Result<u32, i64> {
    let address = field_address(base, offset)?;
    Ok(read_u32(address))
}

#[cfg(not(test))]
fn write_data_word(base: u64, offset: u64, value: u32) -> Result<(), i64> {
    let address = field_address(base, offset)?;
    write_u32(address, value);
    Ok(())
}

#[cfg(not(test))]
fn read_capability_words(data: u64) -> Result<CapabilitySets, i64> {
    let effective_low = u64::from(read_data_word(data, 0)?);
    let permitted_low = u64::from(read_data_word(data, 4)?);
    let inheritable_low = u64::from(read_data_word(data, 8)?);
    let effective_high = u64::from(read_data_word(data, 12)?);
    let permitted_high = u64::from(read_data_word(data, 16)?);
    let inheritable_high = u64::from(read_data_word(data, 20)?);
    Ok(CapabilitySets {
        effective: effective_low | (effective_high << 32),
        permitted: permitted_low | (permitted_high << 32),
        inheritable: inheritable_low | (inheritable_high << 32),
    })
}

#[cfg(not(test))]
fn write_capability_words(data: u64, sets: CapabilitySets) -> Result<(), i64> {
    write_data_word(data, 0, sets.effective as u32)?;
    write_data_word(data, 4, sets.permitted as u32)?;
    write_data_word(data, 8, sets.inheritable as u32)?;
    write_data_word(data, 12, (sets.effective >> 32) as u32)?;
    write_data_word(data, 16, (sets.permitted >> 32) as u32)?;
    write_data_word(data, 20, (sets.inheritable >> 32) as u32)?;
    Ok(())
}

#[cfg(not(test))]
#[inline]
fn field_address(base: u64, offset: u64) -> Result<u64, i64> {
    base.checked_add(offset).ok_or(ERRNO_EFAULT)
}

#[cfg(not(test))]
fn load_current_sets() -> CapabilitySets {
    // SAFETY: these kernel-owned state accessors do not dereference user data.
    let registers = unsafe { kernel_user_caps_load() };
    // SAFETY: the inheritable set is the fixed kernel BSS word paired with
    // the effective/permitted masks returned by kernel_user_caps_load.
    let inheritable = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(kernel_user_cap_inheritable))
    };
    CapabilitySets {
        effective: registers.effective,
        permitted: registers.permitted,
        inheritable,
    }
}

#[cfg(not(test))]
fn store_current_sets(sets: CapabilitySets) {
    // SAFETY: the store helper updates only the current process's kernel masks.
    unsafe { kernel_user_caps_store(sets.effective, sets.permitted) };
    // SAFETY: syscall entry serializes updates to this fixed BSS word.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_cap_inheritable),
            sets.inheritable,
        );
    }
}

/// Linux capget(header, data). A NULL data pointer is a valid version probe.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_capget(header: u64, data: u64) -> i64 {
    if kernel_user_range_writable(header, CAP_HEADER_SIZE) == 0 {
        return ERRNO_EFAULT;
    }
    let version_address = match field_address(header, 0) {
        Ok(address) => address,
        Err(error) => return error,
    };
    let version = read_u32(version_address);
    if validate_header_version(version).is_err() {
        // Linux writes back the supported version before returning EINVAL.
        write_u32(version_address, CAPABILITY_VERSION_3);
        return ERRNO_EINVAL;
    }

    let pid_address = match field_address(header, 4) {
        Ok(address) => address,
        Err(error) => return error,
    };
    let pid = read_u32(pid_address) as i32;
    let pid_result = capget_pid_result(pid);
    if pid_result != 0 {
        return pid_result;
    }
    if capget_data_probe(data) {
        return 0;
    }
    if kernel_user_range_writable(data, CAP_DATA_SIZE) == 0 {
        return ERRNO_EFAULT;
    }

    match write_capability_words(data, load_current_sets()) {
        Ok(()) => 0,
        Err(error) => error,
    }
}

/// Linux capset(header, data). Only dropping permitted capabilities is allowed.
#[cfg(not(test))]
#[no_mangle]
pub extern "sysv64" fn kernel_user_capset(header: u64, data: u64) -> i64 {
    if kernel_user_range_writable(header, CAP_HEADER_SIZE) == 0 {
        return ERRNO_EFAULT;
    }
    let version_address = match field_address(header, 0) {
        Ok(address) => address,
        Err(error) => return error,
    };
    let version = read_u32(version_address);
    if validate_header_version(version).is_err() {
        write_u32(version_address, CAPABILITY_VERSION_3);
        return ERRNO_EINVAL;
    }

    let pid_address = match field_address(header, 4) {
        Ok(address) => address,
        Err(error) => return error,
    };
    let pid = read_u32(pid_address) as i32;
    let pid_result = capset_pid_result(pid);
    if pid_result != 0 {
        return pid_result;
    }
    if kernel_user_range_readable(data, CAP_DATA_SIZE) == 0 {
        return ERRNO_EFAULT;
    }

    let requested = match read_capability_words(data) {
        Ok(sets) => sets,
        Err(error) => return error,
    };
    let next = match capset_transition(load_current_sets(), requested) {
        Ok(sets) => sets,
        Err(error) => return error,
    };
    store_current_sets(next);
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capget_and_capset_accept_only_version_three() {
        assert_eq!(validate_header_version(CAPABILITY_VERSION_3), Ok(()));
        assert_eq!(validate_header_version(0), Err(ERRNO_EINVAL));
        assert_eq!(validate_header_version(0x2008_0521), Err(ERRNO_EINVAL));
        assert!(capget_data_probe(0));
        assert!(!capget_data_probe(1));
    }

    #[test]
    fn capget_and_capset_preserve_distinct_pid_error_semantics() {
        assert_eq!(capget_pid_result(-1), ERRNO_EINVAL);
        assert_eq!(capget_pid_result(0), 0);
        assert_eq!(capget_pid_result(INIT_PID), 0);
        assert_eq!(capget_pid_result(2), ERRNO_ESRCH);

        assert_eq!(capset_pid_result(-1), ERRNO_EPERM);
        assert_eq!(capset_pid_result(0), 0);
        assert_eq!(capset_pid_result(INIT_PID), 0);
        assert_eq!(capset_pid_result(2), ERRNO_EPERM);
    }

    #[test]
    fn capset_can_only_reduce_permitted_and_effective_must_be_permitted() {
        let old = CapabilitySets {
            effective: 0b1111,
            permitted: 0b1111,
            inheritable: 0b0010,
        };
        assert_eq!(
            capset_transition(
                old,
                CapabilitySets {
                    effective: 0b0011,
                    permitted: 0b0111,
                    inheritable: 0b0011,
                },
            ),
            Ok(CapabilitySets {
                effective: 0b0011,
                permitted: 0b0111,
                inheritable: 0b0011,
            })
        );
        assert_eq!(
            capset_transition(
                old,
                CapabilitySets {
                    effective: 0b1000,
                    permitted: 0b0111,
                    inheritable: 0,
                },
            ),
            Err(ERRNO_EPERM)
        );
        assert_eq!(
            capset_transition(
                old,
                CapabilitySets {
                    effective: 0,
                    permitted: 0b1_0000,
                    inheritable: 0,
                },
            ),
            Err(ERRNO_EPERM)
        );
    }

    #[test]
    fn inheritable_growth_requires_cap_setpcap_and_all_sets_are_masked() {
        let old = CapabilitySets {
            effective: 0b1111,
            permitted: 0b1111,
            inheritable: 0,
        };
        let requested = CapabilitySets {
            effective: 0b1111,
            permitted: 0b1111,
            inheritable: 1u64 << 20,
        };
        assert_eq!(capset_transition(old, requested), Err(ERRNO_EPERM));

        let privileged = CapabilitySets {
            effective: old.effective | (1u64 << CAP_SETPCAP),
            ..old
        };
        let result = capset_transition(privileged, requested).unwrap();
        assert_eq!(result.inheritable, 1u64 << 20);

        let high_bits = CapabilitySets {
            effective: ALL_CAPABILITIES | (1u64 << 63),
            permitted: ALL_CAPABILITIES | (1u64 << 62),
            inheritable: ALL_CAPABILITIES | (1u64 << 61),
        };
        let masked = capset_transition(
            CapabilitySets {
                effective: ALL_CAPABILITIES,
                permitted: ALL_CAPABILITIES,
                inheritable: ALL_CAPABILITIES,
            },
            high_bits,
        )
        .unwrap();
        assert_eq!(masked.effective, ALL_CAPABILITIES);
        assert_eq!(masked.permitted, ALL_CAPABILITIES);
        assert_eq!(masked.inheritable, ALL_CAPABILITIES);
    }

    #[test]
    fn capability_mask_includes_bits_zero_through_forty() {
        assert_eq!(ALL_CAPABILITIES, 0x1ff_ffff_ffff);
        assert_eq!(CAP_SETPCAP, 8);
        assert_eq!(CAP_DATA_SIZE, 24);
        assert_eq!(CAP_HEADER_SIZE, 8);
    }
}
