//! Addresses of the kernel's own statics and functions.

/// The address of a static or a function, as a `u64` or as the pointer type
/// after the comma. Functions that the tests on the host use as well have a `fn`
/// before their name.
///
/// The flat kernel image has no global offset table. rustc would use one for a
/// symbol that is exported by name, or that comes from the linker script or an
/// `extern` block, so the address is computed from the instruction pointer.
#[cfg(target_os = "none")]
macro_rules! address {
    (fn $symbol:path) => { address!($symbol) };
    ($symbol:path) => {{
        let address: u64;
        // SAFETY: `lea` only computes the address of something that is always there.
        #[allow(unused_unsafe)]
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                options(nomem, nostack, preserves_flags));
        }
        address
    }};
    ($symbol:path, $pointer:ty) => { address!($symbol) as $pointer };
}

/// The same on the host, where the tests run.
#[cfg(not(target_os = "none"))]
#[allow(unused_macros)]
macro_rules! address {
    (fn $symbol:path) => { $symbol as *const () as u64 };
    ($symbol:path) => {{
        #[allow(unused_unsafe)]
        // SAFETY: nothing is read.
        unsafe { &raw const $symbol as u64 }
    }};
    ($symbol:path, $pointer:ty) => { address!($symbol) as $pointer };
}
