//! Bootstrap `/init` loading and initial user entry.

pub const fn failure_status(stage: u32, status: u32) -> u32 {
    stage | (status & 0xff)
}

pub const fn relocation_failure_status(stage: u32, status: u32) -> u32 {
    stage.wrapping_add(0x100).wrapping_add(status)
}

pub const fn packed_result(status: u32, exit_status: u32) -> u64 {
    ((exit_status as u64) << 32) | status as u64
}

pub const fn script_argv(interpreter: u64, argument: u64, script_path: u64) -> ([u64; 3], u32) {
    if interpreter == 0 {
        ([script_path, 0, 0], 1)
    } else if argument == 0 {
        ([interpreter, script_path, 0], 2)
    } else {
        ([interpreter, argument, script_path], 3)
    }
}

#[cfg(target_os = "none")]
pub(super) mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordinary_and_script_argv_follow_linux_order() {
        assert_eq!(script_argv(0, 0, 0x1000), ([0x1000, 0, 0], 1));
        assert_eq!(script_argv(0x2000, 0, 0x1000), ([0x2000, 0x1000, 0], 2));
        assert_eq!(script_argv(0x2000, 0x3000, 0x1000), ([0x2000, 0x3000, 0x1000], 3));
    }

    #[test]
    fn failure_codes_keep_only_the_low_errno_byte() {
        assert_eq!(failure_status(0x200, 13), 0x20d);
        assert_eq!(failure_status(0x486, 0x101), 0x487);
        assert_eq!(failure_status(0x900, 0xff), 0x9ff);
    }

    #[test]
    fn relocation_errors_keep_additive_encoding() {
        assert_eq!(relocation_failure_status(0x48c, 1), 0x58d);
        assert_eq!(relocation_failure_status(0x48d, 0x20), 0x5ad);
    }

    #[test]
    fn packed_result_preserves_both_return_values() {
        assert_eq!(packed_result(0, 0x2a), 0x0000_002a_0000_0000);
        assert_eq!(packed_result(0x48f, 0), 0x48f);
        assert_eq!(packed_result(1, 0x1234), 0x1234_0000_0001);
    }
}
