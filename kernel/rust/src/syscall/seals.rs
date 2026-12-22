//! Seals of `memfd_create` files: promises that a file no longer changes in
//! some way, which a program can check before it trusts a shared file.

pub const F_ADD_SEALS: u32 = 1033;
pub const F_GET_SEALS: u32 = 1034;

/// No further seals.
pub const SEAL: u8 = 1;
pub const SHRINK: u8 = 2;
pub const GROW: u8 = 4;
pub const WRITE: u8 = 8;
/// No new writes, but writable mappings that exist stay.
pub const FUTURE_WRITE: u8 = 0x10;
/// The execute permission cannot change.
pub const EXEC: u8 = 0x20;
/// The file came from `memfd_create`. Other files cannot be sealed.
pub const SEALABLE: u8 = 0x80;

const EPERM: i64 = -1;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;

/// The seals after `F_ADD_SEALS`. `written` tells whether a writable shared
/// mapping of the file exists.
fn add(current: u8, more: u64, written: impl FnOnce() -> bool) -> Result<u8, i64> {
    const ALL: u8 = SEAL | SHRINK | GROW | WRITE | FUTURE_WRITE | EXEC;
    let more = u8::try_from(more as u32).ok().filter(|more| more & !ALL == 0).ok_or(EINVAL)?;
    if current & SEALABLE == 0 {
        return Err(EINVAL);
    }
    if current & SEAL != 0 {
        return Err(EPERM);
    }
    if more & WRITE != 0 && current & WRITE == 0 && written() {
        return Err(EBUSY);
    }
    Ok(current | more)
}

fn get(current: u8) -> i64 {
    if current & SEALABLE == 0 { EINVAL } else { i64::from(current & !SEALABLE) }
}

/// `fcntl` with `F_ADD_SEALS` or `F_GET_SEALS`.
#[cfg(target_os = "none")]
pub fn fcntl(fd: u64, command: u32, value: u64) -> i64 {
    use super::ext4_user::{is_mapped_writable, seals, set_seals};
    let state = super::fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
    // A file that is open for reading only is not one of `memfd_create`,
    // whose descriptors are all writable.
    let row = match super::truncate::writable_file_node(state) {
        Ok(row) => row,
        Err(error) => return error,
    };
    // SAFETY: the descriptor pins its row, and system calls run one at a time.
    unsafe {
        if command == F_GET_SEALS {
            return get(seals(row));
        }
        match add(seals(row), value, || is_mapped_writable(row)) {
            Ok(new) => {
                set_seals(row, new);
                0
            }
            Err(error) => error,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seals_add_up_until_the_last_one() {
        let once = add(SEALABLE, u64::from(SHRINK), || panic!()).unwrap();
        let twice = add(once, u64::from(GROW | SEAL), || panic!()).unwrap();
        assert_eq!(get(twice), i64::from(SHRINK | GROW | SEAL));
        assert_eq!(add(twice, u64::from(WRITE), || false), Err(EPERM));
    }

    #[test]
    fn a_writable_mapping_prevents_only_the_write_seal() {
        assert_eq!(add(SEALABLE, u64::from(WRITE), || true), Err(EBUSY));
        assert_eq!(add(SEALABLE, u64::from(WRITE), || false), Ok(SEALABLE | WRITE));
        assert_eq!(add(SEALABLE, u64::from(FUTURE_WRITE), || true), Ok(SEALABLE | FUTURE_WRITE));
    }

    #[test]
    fn ordinary_files_and_unknown_seals_are_refused() {
        assert_eq!(get(0), EINVAL);
        assert_eq!(add(0, u64::from(SHRINK), || false), Err(EINVAL));
        for unknown in [0x40, 0x80, 0x100] {
            assert_eq!(add(SEALABLE, unknown, || false), Err(EINVAL));
        }
    }
}
