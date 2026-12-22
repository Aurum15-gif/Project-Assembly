//! Pages of memory for data that waits. The host harness has none, and no data.

/// A page of memory, or zero.
pub fn new_page() -> u64 {
    #[cfg(target_os = "none")]
    return crate::mm::user_memory::kernel::zero_frame();
    #[cfg(test)]
    return std::boxed::Box::into_raw(std::boxed::Box::new([0u64; 512])) as u64;
    #[cfg(not(any(test, target_os = "none")))]
    0
}

/// Give a page back. Zero is none.
pub fn free_page(page: u64) {
    if page != 0 {
        #[cfg(target_os = "none")]
        crate::mm::user_memory::kernel::free_frame(page);
        #[cfg(test)]
        // SAFETY: `new_page` made it.
        drop(unsafe { std::boxed::Box::from_raw(page as *mut [u64; 512]) });
    }
}

/// Where the kernel sees a page.
pub fn address(page: u64) -> u64 {
    #[cfg(target_os = "none")]
    return crate::mm::user_memory::kernel::alias(page);
    #[cfg(not(target_os = "none"))]
    page
}
