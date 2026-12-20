//! Single-page physical allocator callbacks used by mapping and root teardown.

use super::direct_map_install::TableAllocCookie;

const TABLE: u32 = 2;
const MAX_TABLES: u32 = 256;

/// Two integer eightbytes returned in RAX and RDX.
#[repr(C)]
#[derive(Debug, Default, PartialEq)]
pub struct Allocation {
    success: u64,
    physical: u64,
}

trait Allocator {
    fn allocate(&self, info: u64) -> Option<u64>;
    fn release(&self, info: u64, page: u64) -> bool;
}

// The mutation lock protects both the allocator and this caller-owned stack.
// Validate the entire span before reading even a single tracked page.
unsafe fn slot(cookie: u64, pop: bool) -> Option<(u64, u32, *mut u64)> {
    if cookie == 0 || cookie & 7 != 0 { return None; }
    let end = cookie.checked_add(32)?;
    // SAFETY: the caller supplies a readable, aligned cookie.
    let c = unsafe { (cookie as *const TableAllocCookie).read() };
    let base = c.table_pages_pointer;
    if c.flags != 1 || c.reserved != 0 || !(1..=MAX_TABLES).contains(&c.table_capacity)
        || c.table_count > c.table_capacity || base == 0 || base & 7 != 0
    {
        return None;
    }
    let limit = base.checked_add(u64::from(c.table_capacity) * 8)?;
    if base < end && cookie < limit { return None; }
    let index = if pop { c.table_count.checked_sub(1)? } else { c.table_count };
    if index >= c.table_capacity { return None; }
    Some((c.allocator_info, index, (base + u64::from(index) * 8) as *mut u64))
}

unsafe fn allocate(a: &impl Allocator, owner: u32, cookie: u64) -> Allocation {
    if owner != TABLE { return Allocation::default(); }
    // SAFETY: the caller pins the cookie and all slots under the mutation lock.
    let Some((info, index, page)) = (unsafe { slot(cookie, false) }) else {
        return Allocation::default();
    };
    // SAFETY: slot validated the unused array index.
    if unsafe { page.read() } != 0 { return Allocation::default(); }
    let Some(physical) = a.allocate(info).filter(|&p| p != 0) else {
        return Allocation::default();
    };
    // SAFETY: successful allocation leaves the tracking stack exclusively ours.
    unsafe {
        page.write(physical);
        (*(cookie as *mut TableAllocCookie)).table_count = index + 1;
    }
    Allocation { success: 1, physical }
}

unsafe fn release(a: &impl Allocator, physical: u64, owner: u32, cookie: u64) -> u32 {
    if owner != TABLE || physical == 0 { return 0; }
    // SAFETY: the caller pins the cookie and all slots under the mutation lock.
    let Some((info, index, page)) = (unsafe { slot(cookie, true) }) else { return 0 };
    // SAFETY: slot identified the last live entry in the bounded stack.
    if unsafe { page.read() } != physical || !a.release(info, physical) {
        return 0;
    }
    // SAFETY: only a successful physical release consumes the top slot.
    unsafe {
        (*(cookie as *mut TableAllocCookie)).table_count = index;
        page.write(0);
    }
    1
}

fn release_root(a: &impl Allocator, root: u64, owner: u32, info: u64) -> u32 {
    u32::from(owner == TABLE && root != 0 && a.release(info, root))
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "sysv64" {
        fn page_allocator_allocate(info: u64, count: u64, alignment: u64, owner: u32, output: *mut u64) -> u32;
        fn page_allocator_release(info: u64, physical: u64, count: u64, owner: u32) -> u32;
    }

    struct Kernel;
    impl Allocator for Kernel {
        fn allocate(&self, info: u64) -> Option<u64> {
            let mut physical = 0;
            // SAFETY: caller holds the mutation lock and provides allocator state.
            let ok = unsafe { page_allocator_allocate(info, 1, 1, TABLE, &mut physical) };
            (ok == 1).then_some(physical)
        }
        fn release(&self, info: u64, page: u64) -> bool {
            // SAFETY: the serialized allocator verifies ownership of the exact page.
            unsafe { page_allocator_release(info, page, 1, TABLE) == 1 }
        }
    }

    /// # Safety
    /// Supply a resident cookie, disjoint writable slots and locked allocator.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_mapping_table_allocate(owner: u32, cookie: u64) -> Allocation {
        // SAFETY: forwarded callback contract.
        unsafe { allocate(&Kernel, owner, cookie) }
    }

    /// # Safety
    /// Same storage and serialization requirements as the allocation callback.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_mapping_table_release(page: u64, owner: u32, cookie: u64) -> u32 {
        // SAFETY: forwarded callback contract.
        unsafe { release(&Kernel, page, owner, cookie) }
    }

    /// # Safety
    /// The root must be detached and the caller must hold the mutation lock.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_process_root_release(root: u64, owner: u32, info: u64) -> u32 {
        release_root(&Kernel, root, owner, info)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::cell::Cell;

    #[derive(Default)]
    struct Fake {
        next: Cell<Option<u64>>,
        released: Cell<Option<u64>>,
        deny: Cell<bool>,
    }

    impl Allocator for Fake {
        fn allocate(&self, info: u64) -> Option<u64> {
            assert_eq!(info, 17);
            self.next.take()
        }
        fn release(&self, info: u64, page: u64) -> bool {
            assert_eq!(info, 17);
            self.released.set(Some(page));
            !self.deny.get()
        }
    }

    struct Stack {
        pages: [u64; 2],
        cookie: TableAllocCookie,
    }

    impl Stack {
        fn new() -> Self {
            Self {
                pages: [0; 2],
                cookie: TableAllocCookie {
                    allocator_info: 17, flags: 1, table_capacity: 2,
                    ..Default::default()
                },
            }
        }
        fn address(&mut self) -> u64 {
            self.cookie.table_pages_pointer = self.pages.as_mut_ptr() as u64;
            &mut self.cookie as *mut TableAllocCookie as u64
        }
        fn push(&mut self, a: &Fake) -> Allocation {
            // SAFETY: the fixture owns the resident cookie and page slots.
            unsafe { allocate(a, TABLE, self.address()) }
        }
        fn pop(&mut self, a: &Fake, page: u64) -> u32 {
            // SAFETY: the fixture owns the resident cookie and page slots.
            unsafe { release(a, page, TABLE, self.address()) }
        }
    }

    #[test]
    fn callbacks_track_exact_pages_in_reverse_allocation_order() {
        let a = Fake::default();
        let mut stack = Stack::new();
        for page in [0x2000, 0x3000] {
            a.next.set(Some(page));
            assert_eq!(stack.push(&a), Allocation { success: 1, physical: page });
        }
        a.next.set(Some(0x4000));
        assert_eq!(stack.push(&a), Allocation::default());
        assert_eq!(a.next.get(), Some(0x4000));
        assert_eq!(stack.pop(&a, 0x2000), 0);
        assert_eq!(a.released.get(), None);
        assert_eq!(stack.pages, [0x2000, 0x3000]);
        a.deny.set(true);
        assert_eq!(stack.pop(&a, 0x3000), 0);
        assert_eq!(stack.cookie.table_count, 2);
        assert_eq!(stack.pages[1], 0x3000);
        a.deny.set(false);
        assert_eq!(stack.pop(&a, 0x3000), 1);
        assert_eq!(stack.pop(&a, 0x2000), 1);
        assert_eq!(stack.pages, [0, 0]);
        assert_eq!(stack.cookie.table_count, 0);
        assert_eq!(stack.pop(&a, 0x2000), 0);
    }

    #[test]
    fn rejected_allocation_does_not_publish_a_slot() {
        let a = Fake::default();
        let mut stack = Stack::new();
        assert_eq!(stack.push(&a), Allocation::default());
        a.next.set(Some(0));
        assert_eq!(stack.push(&a), Allocation::default());
        a.next.set(Some(0x1000));
        stack.pages[0] = 1;
        assert_eq!(stack.push(&a), Allocation::default());
        stack.pages[0] = 0;
        stack.cookie.reserved = 1;
        assert_eq!(stack.push(&a), Allocation::default());
        stack.cookie.reserved = 0;
        // SAFETY: rejected inputs must not dereference invalid storage.
        unsafe {
            assert_eq!(allocate(&a, 1, stack.address()), Allocation::default());
            assert_eq!(allocate(&a, TABLE, 0), Allocation::default());
            assert_eq!(allocate(&a, TABLE, 7), Allocation::default());
        }
        assert_eq!(stack.cookie.table_count, 0);
        assert_eq!(stack.pages, [0, 0]);
        assert_eq!(a.next.get(), Some(0x1000));
    }

    #[test]
    fn corrupt_count_and_wrong_owner_never_reach_release() {
        let a = Fake::default();
        let mut stack = Stack::new();
        stack.cookie.table_count = 3;
        assert_eq!(stack.pop(&a, 0x1000), 0);
        assert_eq!(release_root(&a, 0x1000, 1, 17), 0);
        assert_eq!(release_root(&a, 0, TABLE, 17), 0);
        assert_eq!(a.released.get(), None);
        assert_eq!(release_root(&a, 0x1000, TABLE, 17), 1);
        assert_eq!(a.released.get(), Some(0x1000));
    }
}


#[cfg(not(target_os = "none"))]
mod host {
    use super::*;

    extern "sysv64" {
        fn page_allocator_allocate(
            info: u64,
            count: u64,
            alignment: u64,
            owner: u32,
            output: *mut u64,
        ) -> u32;
        fn page_allocator_release(
            info: u64,
            physical: u64,
            count: u64,
            owner: u32,
        ) -> u32;
    }

    struct Host;

    impl Allocator for Host {
        fn allocate(&self, info: u64) -> Option<u64> {
            let mut physical = 0u64;
            // SAFETY: the callback caller owns the modeled mutation lock and
            // the local output remains writable for the allocator call.
            let result = unsafe {
                page_allocator_allocate(info, 1, 1, TABLE, &mut physical)
            };
            (result == 1 && physical != 0).then_some(physical)
        }

        fn release(&self, info: u64, physical: u64) -> bool {
            // SAFETY: the callback caller owns the modeled mutation lock and
            // the allocator verifies the exact page-table owner extent.
            unsafe { page_allocator_release(info, physical, 1, TABLE) == 1 }
        }
    }

    /// Host-harness version of the production page-table allocation callback.
    ///
    /// # Safety
    /// The cookie, page slots and allocator must remain resident and writable;
    /// the caller must own the shared mutation lock with interrupts disabled.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_mapping_table_allocate(
        owner: u32,
        cookie: u64,
    ) -> Allocation {
        // SAFETY: forwarded callback contract.
        unsafe { allocate(&Host, owner, cookie) }
    }

    /// Host-harness version of the production page-table release callback.
    ///
    /// # Safety
    /// The cookie, page slots and allocator must remain resident and writable;
    /// the caller must own the shared mutation lock with interrupts disabled.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_mapping_table_release(
        physical: u64,
        owner: u32,
        cookie: u64,
    ) -> u32 {
        // SAFETY: forwarded callback contract.
        unsafe { release(&Host, physical, owner, cookie) }
    }

    /// Host-harness equivalent of the production detached-root page release.
    ///
    /// # Safety
    /// The root is detached and the caller owns the shared mutation lock.
    #[no_mangle]
    pub unsafe extern "sysv64" fn page_allocator_process_root_release(
        root: u64,
        owner: u32,
        info: u64,
    ) -> u32 {
        release_root(&Host, root, owner, info)
    }
}
