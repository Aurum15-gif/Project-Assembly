//! Host build of self-contained kernel modules for the Python tests.
//! The `#[no_mangle]` kernel ABI functions are exported unchanged, from a
//! shared library (cdylib) and from a static archive that native tests link
//! with NASM objects that still call them.

#![no_std]

#[path = "../../src/fs/ext4_directory.rs"]
pub mod ext4_directory;

#[path = "../../src/fs/ext4_extents.rs"]
pub mod ext4_extents;

#[path = "../../src/mm/bucket_delta.rs"]
pub mod bucket_delta;

#[path = "../../src/mm/guard_canonical.rs"]
pub mod guard_canonical;

#[path = "../../src/mm/guard_ledger.rs"]
pub mod guard_ledger;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
