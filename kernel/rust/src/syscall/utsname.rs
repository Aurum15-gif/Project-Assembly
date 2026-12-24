//! Linux uname(), sethostname() and setdomainname() record storage.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::IrqFrame;

const SYS_SETHOSTNAME: u64 = 170;
const SYS_SETDOMAINNAME: u64 = 171;
const CAP_SYS_ADMIN: u64 = 1 << 21;
const ERRNO_EPERM: i64 = -1;

pub const UTSNAME_FIELD_SIZE: usize = 65;
pub const UTSNAME_FIELD_COUNT: usize = 6;
pub const UTSNAME_SIZE: usize = UTSNAME_FIELD_SIZE * UTSNAME_FIELD_COUNT;
pub const UTSNAME_NAME_MAX: u64 = 64;

const ERRNO_EFAULT: i64 = -14;
const ERRNO_EINVAL: i64 = -22;

macro_rules! utsname_field {
    ($value:literal) => {{
        const VALUE: &[u8] = $value.as_bytes();
        let mut field = [0u8; UTSNAME_FIELD_SIZE];
        let mut index = 0usize;
        while index < VALUE.len() {
            field[index] = VALUE[index];
            index += 1;
        }
        field
    }};
}

const UTSNAME_TEMPLATE: [[u8; UTSNAME_FIELD_SIZE]; UTSNAME_FIELD_COUNT] = [
    utsname_field!("Linux"),
    utsname_field!("project-rust"),
    utsname_field!("6.1.0-project-rust"),
    utsname_field!("#1 Project Rust"),
    utsname_field!("x86_64"),
    utsname_field!("(none)"),
];

/// System-wide struct utsname storage, initialized to the platform defaults.
///
/// Keep this symbol private to the Rust crate: an exported global in the flat
/// kernel image would require an unsupported GOTPCREL relocation when code
/// takes its address.
static mut KERNEL_USER_UTSNAME: [[u8; UTSNAME_FIELD_SIZE]; UTSNAME_FIELD_COUNT] =
    UTSNAME_TEMPLATE;

#[cfg(test)]
fn update_field(
    fields: &mut [[u8; UTSNAME_FIELD_SIZE]; UTSNAME_FIELD_COUNT],
    field_index: usize,
    name: &[u8],
) -> Result<(), i64> {
    if field_index != 1 && field_index != 5 {
        return Err(ERRNO_EINVAL);
    }
    if name.len() > UTSNAME_NAME_MAX as usize {
        return Err(ERRNO_EINVAL);
    }
    let Some(field) = fields.get_mut(field_index) else {
        return Err(ERRNO_EINVAL);
    };
    field.fill(0);
    let Some(destination) = field.get_mut(..name.len()) else {
        return Err(ERRNO_EINVAL);
    };
    destination.copy_from_slice(name);
    Ok(())
}

/// One of the six names, by its place in `struct utsname`.
pub(super) fn field(index: usize) -> &'static [u8] {
    let fields = address!(KERNEL_USER_UTSNAME, *const [[u8; UTSNAME_FIELD_SIZE]; UTSNAME_FIELD_COUNT]);
    // SAFETY: system calls run one at a time, and only two of them change the names.
    let field = unsafe { &*fields }.get(index);
    field.and_then(|field| field.split(|&byte| byte == 0).next()).unwrap_or(&[])
}

/// Check all six fields before copying the first byte to userspace.
pub extern "sysv64" fn kernel_user_uname(output: u64) -> i64 {
    if kernel_user_range_writable(output, UTSNAME_SIZE as u64) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the complete user record is writable and disjoint from kernel data.
    unsafe { kernel_user_utsname_write(output as *mut u8) }
}

/// Validate privilege before the length and input range. Even an empty name
/// must designate a readable position in the current task's load plan.
pub extern "sysv64" fn kernel_user_set_utsname(frame: &IrqFrame, effective: u64) -> i64 {
    let field = match frame.rax {
        SYS_SETHOSTNAME => 1,
        SYS_SETDOMAINNAME => 5,
        _ => return ERRNO_EINVAL,
    };
    if effective & CAP_SYS_ADMIN == 0 {
        return ERRNO_EPERM;
    }
    let (name, length) = (frame.rdi, frame.rsi);
    if length > UTSNAME_NAME_MAX {
        return ERRNO_EINVAL;
    }
    if kernel_user_range_readable(name, length) == 0 {
        return ERRNO_EFAULT;
    }
    // SAFETY: the source is readable for length bytes and the single task
    // has exclusive access to the kernel's UTS record during the update.
    unsafe { kernel_user_utsname_set(field, name as *const u8, length) }
}

/// Dispatch boundary for sethostname(2) and setdomainname(2).
pub fn set_utsname_dispatch(frame: &IrqFrame) -> i64 {
    kernel_user_set_utsname(
        frame,
        super::credentials::current_effective_capabilities(),
    )
}

/// Copy the current 390-byte Linux struct utsname to a validated user buffer.
///
/// # Safety
/// output must point to a writable 390-byte range validated by the syscall
/// entry. The pointer may be unaligned and must not overlap kernel storage.
pub unsafe extern "sysv64" fn kernel_user_utsname_write(output: *mut u8) -> i64 {
    if output.is_null() {
        return ERRNO_EFAULT;
    }
    let source = core::ptr::addr_of!(KERNEL_USER_UTSNAME).cast::<u8>();
    // SAFETY: syscall entry validated the complete user output range. Both
    // pointers refer to disjoint ranges of at least UTSNAME_SIZE bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(source, output, UTSNAME_SIZE);
    }
    0
}

/// Replace the nodename (field 1) or domainname (field 5), zero-padding it.
///
/// # Safety
/// For nonzero length, name must point to at least length readable bytes;
/// syscall entry validates the user range before calling. Zero length may
/// use a null pointer.
pub unsafe extern "sysv64" fn kernel_user_utsname_set(
    field_index: u64,
    name: *const u8,
    length: u64,
) -> i64 {
    if field_index != 1 && field_index != 5 {
        return ERRNO_EINVAL;
    }
    if length > UTSNAME_NAME_MAX {
        return ERRNO_EINVAL;
    }
    if length != 0 && name.is_null() {
        return ERRNO_EFAULT;
    }

    let offset = (field_index as usize) * UTSNAME_FIELD_SIZE;
    let storage = core::ptr::addr_of_mut!(KERNEL_USER_UTSNAME).cast::<u8>();
    // SAFETY: field_index is restricted to 1 or 5, so offset identifies one
    // complete 65-byte field within the six-field kernel-owned record.
    let destination = unsafe { storage.add(offset) };
    // SAFETY: destination is a valid 65-byte kernel field. The user source
    // was validated by syscall entry and is copied only for nonzero length.
    unsafe {
        core::ptr::write_bytes(destination, 0, UTSNAME_FIELD_SIZE);
        if length != 0 {
            core::ptr::copy_nonoverlapping(name, destination, length as usize);
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn template_matches_linux_utsname_defaults_and_padding() {
        let expected: [&[u8]; 6] = [
            b"Linux",
            b"project-rust",
            b"6.1.0-project-rust",
            b"#1 Project Rust",
            b"x86_64",
            b"(none)",
        ];
        for (index, name) in expected.iter().enumerate() {
            let Some(field) = UTSNAME_TEMPLATE.get(index) else {
                panic!("missing UTS field {index}");
            };
            let Some(prefix) = field.get(..name.len()) else {
                panic!("field prefix is out of range");
            };
            assert_eq!(prefix, *name);
            let Some(terminator) = field.get(name.len()) else {
                panic!("field terminator is out of range");
            };
            assert_eq!(*terminator, 0);
            assert!(field.iter().skip(name.len()).all(|byte| *byte == 0));
        }
        assert_eq!(UTSNAME_SIZE, 390);
    }

    #[test]
    fn updating_hostname_and_domainname_replaces_only_the_selected_field() {
        let mut fields = UTSNAME_TEMPLATE;
        assert_eq!(update_field(&mut fields, 1, b"node"), Ok(()));
        assert_eq!(update_field(&mut fields, 5, b""), Ok(()));
        assert_eq!(fields.get(0), UTSNAME_TEMPLATE.get(0));
        assert_eq!(fields.get(1).and_then(|field| field.get(..5)), Some(&b"node\0"[..]));
        assert!(fields.get(1).is_some_and(|field| field.iter().skip(5).all(|byte| *byte == 0)));
        assert!(fields.get(5).is_some_and(|field| field.iter().all(|byte| *byte == 0)));
        assert_eq!(fields.get(2), UTSNAME_TEMPLATE.get(2));
    }

    #[test]
    fn rejects_unknown_fields_and_names_longer_than_linux_limit() {
        let mut fields = UTSNAME_TEMPLATE;
        assert_eq!(update_field(&mut fields, 0, b"host"), Err(ERRNO_EINVAL));
        assert_eq!(update_field(&mut fields, 6, b"host"), Err(ERRNO_EINVAL));
        assert_eq!(update_field(&mut fields, 1, &[b'x'; 65]), Err(ERRNO_EINVAL));
        assert_eq!(fields, UTSNAME_TEMPLATE);
    }

    #[test]
    fn exported_helpers_reject_invalid_pointer_inputs() {
        // SAFETY: null output is rejected before dereferencing.
        assert_eq!(unsafe { kernel_user_utsname_write(core::ptr::null_mut()) }, ERRNO_EFAULT);
        // SAFETY: invalid field is rejected before source validation or writes.
        assert_eq!(unsafe { kernel_user_utsname_set(3, core::ptr::null(), 0) }, ERRNO_EINVAL);
        // SAFETY: an overlong update is rejected before dereferencing the source.
        assert_eq!(unsafe { kernel_user_utsname_set(1, core::ptr::null(), 65) }, ERRNO_EINVAL);
        // SAFETY: a null source with nonzero length is rejected.
        assert_eq!(unsafe { kernel_user_utsname_set(1, core::ptr::null(), 1) }, ERRNO_EFAULT);
    }
}
