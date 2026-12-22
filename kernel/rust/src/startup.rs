//! The boot processor's path from the kernel entry point to the idle loop.
//!
//! `kernel::kernel_entry` sets up the stack and clears the kernel's memory,
//! then calls `kernel::kernel_start`.

use crate::mm::records::{PagingResult, PAGING_RESULT_PRESENT, PAGING_RESULT_USER};
use crate::mm::walk::{ERROR_ALIGNMENT, ERROR_NOT_PRESENT, ERROR_RESERVED, ERROR_RESOLVER, ERROR_UNSUPPORTED};
use core::ffi::CStr;

/// What is wrong with the firmware's mapping of the kernel's own memory at
/// `address`, if anything: it must be mapped to the same physical address,
/// for the kernel only.
fn mapping_problem(address: u64, found: &PagingResult) -> Option<&'static CStr> {
    if found.physical_address != address {
        Some(c"Project Assembly: kernel BSS translation is not identity-mapped\r\n")
    } else if found.effective_flags & PAGING_RESULT_PRESENT == 0 {
        Some(c"Project Assembly: kernel BSS translation is not present\r\n")
    } else if found.effective_flags & PAGING_RESULT_USER != 0 {
        Some(c"Project Assembly: kernel BSS identity mapping is user-accessible\r\n")
    } else {
        None
    }
}

const TEXT_SIZE: usize = 88;

/// A message that always ends in at least one zero byte.
type Text = [u8; TEXT_SIZE];

/// Copy `text` into a [`Text`].
const fn padded(text: &str) -> Text {
    let bytes = text.as_bytes();
    assert!(bytes.len() < TEXT_SIZE);
    let mut buffer = [0; TEXT_SIZE];
    let mut index = 0;
    while index < bytes.len() {
        buffer[index] = bytes[index];
        index += 1;
    }
    buffer
}

/// Why the firmware's page tables could not be read. The texts are stored in
/// the table itself: a table of pointers would need addresses fixed at link
/// time, which the kernel image does not allow.
static WALK_PROBLEMS: [(u32, Text); 5] = [
    (ERROR_RESOLVER, padded("Project Assembly: UEFI identity resolver rejected a page-table physical page\r\n")),
    (ERROR_NOT_PRESENT, padded("Project Assembly: initial page-table walk found a non-present entry\r\n")),
    (ERROR_RESERVED, padded("Project Assembly: initial page-table walk found reserved address bits\r\n")),
    (ERROR_ALIGNMENT, padded("Project Assembly: initial page-table walk received an unaligned table alias\r\n")),
    (ERROR_UNSUPPORTED, padded("Project Assembly: initial page-table walk rejected paging context metadata\r\n")),
];

static OTHER_WALK_PROBLEM: Text =
    padded("Project Assembly: initial page-table walk failed with another paging error\r\n");

/// Describe why the firmware's page tables could not be read.
fn walk_problem(error: u32) -> &'static Text {
    WALK_PROBLEMS
        .iter()
        .find(|(known, _)| *known == error)
        .map_or(&OTHER_WALK_PROBLEM, |(_, text)| text)
}

#[cfg(target_os = "none")]
mod kernel;

#[cfg(test)]
mod tests {
    use super::*;

    fn found(physical_address: u64, effective_flags: u64) -> PagingResult {
        PagingResult { physical_address, effective_flags, ..Default::default() }
    }

    #[test]
    fn only_a_private_identity_mapping_is_accepted() {
        let address = 0x20_0040;
        assert_eq!(mapping_problem(address, &found(address, PAGING_RESULT_PRESENT)), None);
        let problems = [
            found(address + 8, PAGING_RESULT_PRESENT),
            found(address, 0),
            found(address, PAGING_RESULT_PRESENT | PAGING_RESULT_USER),
        ]
        .map(|result| mapping_problem(address, &result).expect("a problem"));
        assert!(problems[0] != problems[1] && problems[1] != problems[2] && problems[0] != problems[2]);
    }

    #[test]
    fn each_known_walk_error_has_its_own_text() {
        let known = [ERROR_RESOLVER, ERROR_NOT_PRESENT, ERROR_RESERVED, ERROR_ALIGNMENT, ERROR_UNSUPPORTED];
        for (index, error) in known.iter().enumerate() {
            assert_ne!(walk_problem(*error), walk_problem(u32::MAX));
            for other in &known[index + 1..] {
                assert_ne!(walk_problem(*error), walk_problem(*other));
            }
        }
    }
}
