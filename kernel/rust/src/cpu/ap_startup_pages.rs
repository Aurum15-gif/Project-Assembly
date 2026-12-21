//! Map one AP resource page in the inactive root and independently verify the leaf.

use super::ap_records::{Request, ResourceRecord};
use super::ap_resources_map::{
    MAP_COMMITTED, MAP_EXISTING, MAP_FAILED, MAP_FLAGS, PAGE_OWNER_AP_CPU_LOCAL,
    PAGE_OWNER_AP_STACK, STATE_READY, VERIFY_ABSENT, VERIFY_CONFLICT, VERIFY_PRESENT,
};
use crate::mm::plan::{ERROR_MAP_CONFLICT, PLAN_FLAG_MISSING, PLAN_FLAG_VALID};
use crate::mm::records::{
    PagingResult, PAGING_RESULT_NO_EXECUTE, PAGING_RESULT_PRESENT, PAGING_RESULT_WRITABLE,
};
use crate::mm::walk::ERROR_NOT_PRESENT;

const PAGE: u64 = 4096;
const MASK: u64 = PAGE - 1;
const REQUIRED: u64 = PAGING_RESULT_PRESENT | PAGING_RESULT_WRITABLE | PAGING_RESULT_NO_EXECUTE;
// PWT, PCD and the 4-KiB PAT bit must all be clear for index zero.
const CACHE_BITS: u64 = (1 << 3) | (1 << 4) | (1 << 7);

#[derive(Clone, Copy)]
struct Page {
    target: u64,
    va: u64,
    pa: u64,
    flags: u32,
    cookie: u64,
}

impl Page {
    fn valid(self, target: u64, resource: u64) -> bool {
        target != 0 && self.target == target && resource != 0 && self.cookie == resource
            && self.flags == MAP_FLAGS && self.pa != 0 && (self.va | self.pa) & MASK == 0
    }

    fn owner(self, record: &ResourceRecord, request: &Request) -> Option<u32> {
        if record.state != STATE_READY || request.flags != 0 {
            return None;
        }
        let bottom = request.stack_top.checked_sub(record.stack_bytes)?;
        if self.va >= bottom && self.va < request.stack_top {
            let expected = record.stack_base.checked_add(self.va - bottom)?;
            return (self.pa == expected).then_some(PAGE_OWNER_AP_STACK);
        }

        let local = request.cpu_local & !MASK;
        let size = record.cpu_local_page_count.checked_mul(PAGE)?;
        let end = local.checked_add(size)?;
        if self.va < local || self.va >= end {
            return None;
        }
        let expected = record.cpu_local_base.checked_add(self.va - local)?;
        (self.pa == expected).then_some(PAGE_OWNER_AP_CPU_LOCAL)
    }
}

trait Backend {
    fn target(&self) -> u64;
    fn resource(&self) -> u64;
    fn records(&self) -> (ResourceRecord, Request);
    fn plan(&mut self, page: Page, owner: u32) -> Result<u32, u32>;
    fn commit(&mut self) -> u32;
    fn walk(&mut self, page: Page) -> Result<PagingResult, u32>;
    fn write_back(&mut self, physical: u64) -> bool;
}

fn map_page(backend: &mut impl Backend, page: Page) -> u32 {
    if !page.valid(backend.target(), backend.resource()) {
        return MAP_FAILED;
    }
    let (record, request) = backend.records();
    let Some(owner) = page.owner(&record, &request) else {
        return MAP_FAILED;
    };
    match backend.plan(page, owner) {
        Err(ERROR_MAP_CONFLICT) => return MAP_EXISTING,
        Err(_) => return MAP_FAILED,
        Ok(flags) if flags == PLAN_FLAG_VALID || flags == (PLAN_FLAG_VALID | PLAN_FLAG_MISSING) => {}
        Ok(_) => return MAP_FAILED,
    }
    if backend.commit() == 0 { MAP_COMMITTED } else { MAP_FAILED }
}

fn verify_page(backend: &mut impl Backend, page: Page) -> u32 {
    if !page.valid(backend.target(), backend.resource()) {
        return VERIFY_CONFLICT;
    }
    let result = match backend.walk(page) {
        Ok(result) => result,
        Err(ERROR_NOT_PRESENT) => return VERIFY_ABSENT,
        Err(_) => return VERIFY_CONFLICT,
    };
    if result.page_size != PAGE || result.physical_address != page.pa
        || result.effective_flags != REQUIRED || result.leaf_entry & CACHE_BITS != 0
        || !backend.write_back(page.pa)
    {
        return VERIFY_CONFLICT;
    }
    VERIFY_PRESENT
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::cache_policy::{cache_policy_range_is_wb, CachePolicyInfo};
    use crate::mm::full::paging_commit_map_full;
    use crate::mm::plan::{paging_plan_map_4k, EDIT_CONTEXT_VALID};
    use crate::mm::records::{PagingEditContext, PagingEditPlan, PagingInfo};
    use crate::mm::walk::paging_walk_virtual;

    extern "sysv64" {
        static ap_startup_resource_record: ResourceRecord;
        static ap_startup_resource_request: Request;
        static inactive_root_smoke_target_info: PagingInfo;
        static mut direct_map_edit_context: PagingEditContext;
        static mut direct_map_install_plan_scratch: PagingEditPlan;
        static mut direct_map_commit_context: u8;
        static mut direct_map_table_alloc_context: u8;
        static address_space_mapping_owner_context_record: u8;
        static cache_policy_info_record: CachePolicyInfo;
        static paging_uefi_resolver_context: u8;
        fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64;
        fn address_space_build_validate_mapping_owner(
            page: u64, owner: u32, flags: u32, context: u64,
        ) -> u32;
    }

    // The flat kernel image resolves all of these symbols relative to RIP.
    macro_rules! address {
        ($symbol:ident) => {{
            let value: u64;
            // SAFETY: LEA takes the fixed symbol address without accessing its contents.
            unsafe {
                core::arch::asm!(
                    "lea {}, [rip + {}]", out(reg) value, sym $symbol,
                    options(nomem, nostack, preserves_flags)
                );
            }
            value
        }};
    }

    struct Startup;

    impl Backend for Startup {
        fn target(&self) -> u64 {
            address!(inactive_root_smoke_target_info)
        }

        fn resource(&self) -> u64 {
            address!(ap_startup_resource_record)
        }

        fn records(&self) -> (ResourceRecord, Request) {
            let record = self.resource() as *const ResourceRecord;
            let request = address!(ap_startup_resource_request) as *const Request;
            // SAFETY: the BSP owns the aligned current AP records for the entire operation.
            unsafe { (record.read(), request.read()) }
        }

        fn plan(&mut self, page: Page, owner: u32) -> Result<u32, u32> {
            let edit = address!(direct_map_edit_context);
            let scratch = address!(direct_map_install_plan_scratch) as *mut PagingEditPlan;
            let context = PagingEditContext {
                paging_info: page.target,
                table_resolver: address!(paging_resolve_uefi_identity),
                resolver_cookie: address!(paging_uefi_resolver_context),
                target_validator: address!(address_space_build_validate_mapping_owner),
                target_cookie: address!(address_space_mapping_owner_context_record),
                target_owner_id: owner,
                flags: EDIT_CONTEXT_VALID,
                reserved: 0,
            };
            // SAFETY: the BSP exclusively owns both scratch records. The target was
            // matched to the inactive root and the PFN to the exact resource offset.
            let status = unsafe {
                (edit as *mut PagingEditContext).write(context);
                paging_plan_map_4k(edit, page.va, page.pa, page.flags, scratch)
            };
            if status != 0 {
                return Err(status);
            }
            // SAFETY: successful planning initialized this exclusive scratch record.
            Ok(unsafe { (*scratch).plan_flags })
        }

        fn commit(&mut self) -> u32 {
            let context = address!(direct_map_commit_context);
            let plan = address!(direct_map_install_plan_scratch);
            let alloc = address!(direct_map_table_alloc_context);
            // SAFETY: the startup transaction retains the global mutation lock, and
            // only a validated one-page plan reaches this backend.
            unsafe { paging_commit_map_full(context, plan, alloc) }
        }

        fn walk(&mut self, page: Page) -> Result<PagingResult, u32> {
            let mut result = PagingResult::default();
            let resolver = address!(paging_resolve_uefi_identity);
            let cookie = address!(paging_uefi_resolver_context);
            // SAFETY: the inactive target and resolver remain stable throughout
            // this independent walk. Output goes to a fresh stack record.
            let status = unsafe {
                paging_walk_virtual(page.target as *mut PagingInfo, page.va, resolver, cookie, &mut result)
            };
            if status == 0 { Ok(result) } else { Err(status) }
        }

        fn write_back(&mut self, physical: u64) -> bool {
            let policy = address!(cache_policy_info_record) as *const CachePolicyInfo;
            // SAFETY: the BSP's cache policy and its range table are stable at CPL0.
            unsafe { cache_policy_range_is_wb(policy, physical, PAGE) == 0 }
        }
    }

    /// # Safety
    /// The BSP must hold exclusive startup access to the AP and paging records.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_startup_map_page(
        target: u64, va: u64, pa: u64, flags: u32, cookie: u64,
    ) -> u32 {
        map_page(&mut Startup, Page { target, va, pa, flags, cookie })
    }

    /// # Safety
    /// The BSP must keep the target page tables, resolver and cache policy stable.
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_startup_verify_page(
        target: u64, va: u64, pa: u64, flags: u32, cookie: u64,
    ) -> u32 {
        verify_page(&mut Startup, Page { target, va, pa, flags, cookie })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STACK: Page = Page {
        target: 0x1000, va: 0x9000, pa: 0x21000, flags: MAP_FLAGS, cookie: 0x2000,
    };
    const LOCAL: Page = Page { va: 0xd000, pa: 0x31000, ..STACK };
    const LEAF: PagingResult = PagingResult {
        physical_address: STACK.pa,
        page_size: PAGE,
        effective_flags: REQUIRED,
        leaf_entry: 3,
    };

    struct Fake {
        record: ResourceRecord,
        request: Request,
        plan_status: Result<u32, u32>,
        commit_status: u32,
        walk_result: Result<PagingResult, u32>,
        wb: bool,
        planned: Option<(u64, u64, u32)>,
        commits: u32,
        walks: u32,
        checked_pa: Option<u64>,
    }

    impl Fake {
        fn new() -> Self {
            Self {
                record: ResourceRecord {
                    state: STATE_READY, stack_base: 0x20000, stack_bytes: 2 * PAGE,
                    cpu_local_base: 0x30000, cpu_local_page_count: 2, ..Default::default()
                },
                request: Request { stack_top: 0xa000, cpu_local: 0xc123, ..Default::default() },
                plan_status: Ok(PLAN_FLAG_VALID),
                commit_status: 0,
                walk_result: Ok(LEAF),
                wb: true,
                planned: None,
                commits: 0,
                walks: 0,
                checked_pa: None,
            }
        }
    }

    impl Backend for Fake {
        fn target(&self) -> u64 { STACK.target }
        fn resource(&self) -> u64 { STACK.cookie }
        fn records(&self) -> (ResourceRecord, Request) { (self.record, self.request) }
        fn plan(&mut self, page: Page, owner: u32) -> Result<u32, u32> {
            self.planned = Some((page.va, page.pa, owner));
            self.plan_status
        }
        fn commit(&mut self) -> u32 {
            self.commits += 1;
            self.commit_status
        }
        fn walk(&mut self, page: Page) -> Result<PagingResult, u32> {
            assert_eq!(page.va, STACK.va);
            self.walks += 1;
            self.walk_result
        }
        fn write_back(&mut self, physical: u64) -> bool {
            self.checked_pa = Some(physical);
            self.wb
        }
    }

    #[test]
    fn maps_only_the_exact_page_and_owner_for_each_extent() {
        for (page, owner) in [
            (Page { va: 0x8000, pa: 0x20000, ..STACK }, PAGE_OWNER_AP_STACK),
            (STACK, PAGE_OWNER_AP_STACK),
            (Page { va: 0xc000, pa: 0x30000, ..STACK }, PAGE_OWNER_AP_CPU_LOCAL),
            (LOCAL, PAGE_OWNER_AP_CPU_LOCAL),
        ] {
            for flags in [PLAN_FLAG_VALID, PLAN_FLAG_VALID | PLAN_FLAG_MISSING] {
                let mut backend = Fake::new();
                backend.plan_status = Ok(flags);
                assert_eq!(map_page(&mut backend, page), MAP_COMMITTED);
                assert_eq!(backend.planned, Some((page.va, page.pa, owner)));
                assert_eq!(backend.commits, 1);
            }
        }
    }

    #[test]
    fn rejects_wrong_binding_or_page_before_any_backend_operation() {
        let mut backend = Fake::new();
        for page in [
            Page { target: 8, ..STACK }, Page { cookie: 0, ..STACK },
            Page { cookie: 8, ..STACK }, Page { flags: MAP_FLAGS | 2, ..STACK },
            Page { flags: 1, ..STACK }, Page { pa: 0, ..STACK },
            Page { va: STACK.va + 1, ..STACK }, Page { pa: STACK.pa + 1, ..STACK },
        ] {
            assert_eq!(map_page(&mut backend, page), MAP_FAILED);
            assert_eq!(verify_page(&mut backend, page), VERIFY_CONFLICT);
        }
        for page in [
            Page { va: 0xa000, ..STACK }, Page { va: 0xe000, ..LOCAL },
            Page { pa: 0x20000, ..STACK }, Page { pa: 0x30000, ..LOCAL },
        ] {
            assert_eq!(map_page(&mut backend, page), MAP_FAILED);
        }
        assert_eq!(backend.planned, None);
        assert_eq!((backend.commits, backend.walks), (0, 0));
    }

    #[test]
    fn rejects_unready_records_and_overflowing_geometry() {
        let mut backend = Fake::new();
        backend.request.flags = 1;
        assert_eq!(map_page(&mut backend, STACK), MAP_FAILED);
        backend.request.flags = 0;
        backend.record.state = 0;
        assert_eq!(map_page(&mut backend, STACK), MAP_FAILED);
        backend.record.state = STATE_READY;
        backend.record.stack_base = u64::MAX - MASK;
        assert_eq!(map_page(&mut backend, STACK), MAP_FAILED);
        backend.record.cpu_local_page_count = (1 << 52) + 2;
        assert_eq!(map_page(&mut backend, LOCAL), MAP_FAILED);
        backend.record.cpu_local_page_count = 2;
        backend.request.cpu_local = u64::MAX;
        assert_eq!(map_page(&mut backend, LOCAL), MAP_FAILED);
        backend.request.stack_top = PAGE;
        assert_eq!(map_page(&mut backend, STACK), MAP_FAILED);
        assert_eq!(backend.planned, None);
    }

    #[test]
    fn never_adopts_conflicts_or_commits_untrusted_plan_flags() {
        for (plan, expected) in [
            (Err(ERROR_MAP_CONFLICT), MAP_EXISTING), (Err(9), MAP_FAILED),
            (Ok(0), MAP_FAILED), (Ok(PLAN_FLAG_MISSING), MAP_FAILED),
            (Ok(PLAN_FLAG_VALID | 4), MAP_FAILED),
        ] {
            let mut backend = Fake::new();
            backend.plan_status = plan;
            assert_eq!(map_page(&mut backend, STACK), expected);
            assert_eq!(backend.commits, 0);
        }
        let mut backend = Fake::new();
        backend.commit_status = 1;
        assert_eq!(map_page(&mut backend, STACK), MAP_FAILED);
        assert_eq!(backend.commits, 1);
    }

    #[test]
    fn verifies_a_fresh_walk_exact_permissions_and_effective_cache_policy() {
        let mut backend = Fake::new();
        assert_eq!(verify_page(&mut backend, STACK), VERIFY_PRESENT);
        assert_eq!(backend.checked_pa, Some(STACK.pa));
        backend.wb = false;
        assert_eq!(verify_page(&mut backend, STACK), VERIFY_CONFLICT);
        backend.walk_result = Err(ERROR_NOT_PRESENT);
        assert_eq!(verify_page(&mut backend, STACK), VERIFY_ABSENT);
        backend.walk_result = Err(9);
        assert_eq!(verify_page(&mut backend, STACK), VERIFY_CONFLICT);
        assert_eq!(backend.walks, 4);
        assert_eq!(backend.commits, 0);
    }

    #[test]
    fn rejects_wrong_leaf_before_cache_lookup() {
        let mut backend = Fake::new();
        for leaf in [
            PagingResult { physical_address: STACK.pa + PAGE, ..LEAF },
            PagingResult { page_size: 1 << 21, ..LEAF },
            PagingResult { effective_flags: REQUIRED | 4, ..LEAF },
            PagingResult { effective_flags: REQUIRED & !PAGING_RESULT_WRITABLE, ..LEAF },
            PagingResult { effective_flags: REQUIRED & !PAGING_RESULT_NO_EXECUTE, ..LEAF },
            PagingResult { leaf_entry: 1 << 3, ..LEAF },
            PagingResult { leaf_entry: 1 << 4, ..LEAF },
            PagingResult { leaf_entry: 1 << 7, ..LEAF },
        ] {
            backend.walk_result = Ok(leaf);
            assert_eq!(verify_page(&mut backend, STACK), VERIFY_CONFLICT);
        }
        assert_eq!(backend.checked_pa, None);
    }
}
