//! Small ABI adapters for allocator-backed mapping callbacks.

extern "sysv64" {
    fn page_allocator_mapping_resolve_direct_alias(
        page: u64,
        page_count: u64,
        context: u64,
    ) -> u64;
}

/// Resolve exactly one page through the shared direct-map alias validator.
///
/// RDI=table physical address, RSI=direct-alias context -> RAX=verified alias.
///
/// # Safety
/// The context must be a live, aligned direct-alias record accepted by the
/// delegated resolver. Its referenced paging and cache-policy state must stay
/// valid for the duration of the call.
#[no_mangle]
pub unsafe extern "sysv64" fn page_allocator_mapping_resolve_direct_alias_one(
    page: u64,
    context: u64,
) -> u64 {
    // SAFETY: this adapter forwards the caller's context unchanged and pins
    // the extent to the exact single page required by its ABI.
    unsafe { page_allocator_mapping_resolve_direct_alias(page, 1, context) }
}

/// Shared startup scratch word for the inactive-mapping smoke.
#[no_mangle]
pub static mut page_allocator_inactive_mapping_data_base: u64 = 0;
