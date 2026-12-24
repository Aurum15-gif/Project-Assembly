//! Owner callback for the persistent address-space ledger. The ledger stores
//! permissions only. Boot validation also needs the original cache selector.

use super::{MappingOwnerContext, ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID};
use crate::memory_info::MEMORY_MAP_MAX_RANGES;
use crate::memory_ownership::aligned_record;
use crate::paging_flags::{PAGING_MAP_FLAG_NX, PAGING_MAP_FLAG_USER, PAGING_MAP_FLAG_WRITE};
use core::mem::{offset_of, size_of};

const LAPIC: u32 = 0x4c41_5049;
const NVME: u32 = 0x454d_564e;
const XHCI: u32 = 0x4943_4858;
const GRAPHICS: u32 = 0x5041_5247;
const USER_IMAGE: u32 = 8;
const DEVICE_FLAGS: u32 = PAGING_MAP_FLAG_WRITE | PAGING_MAP_FLAG_NX;
const LEDGER_FLAGS: u32 = DEVICE_FLAGS | PAGING_MAP_FLAG_USER;
const PLAN_ONLY_VALID: u32 = 1 | 2;
const UNDESCRIBED_FRAMEBUFFER: u32 = 1 << 5;

// Read-only layouts of the boot map records.
#[repr(C)]
#[derive(Default)]
struct BootContext {
    inputs: [u64; 9],
    plan: u64,
    install: u64,
    lock: u64,
    ranges: u64,
    capacity: u32,
    flags: u32,
    reserved: u64,
}

#[repr(C)]
#[derive(Default)]
struct Plan {
    flags: u32,
    error: u32,
    count: u32,
    capacity: u32,
    levels: u32,
    reserved: u32,
    ranges: u64,
    totals: [u64; 7],
}

#[repr(C)]
struct Range {
    base: u64,
    length: u64,
    flags: u32,
    owner: u32,
}

const _: () = {
    assert!(size_of::<BootContext>() == 120);
    assert!(offset_of!(BootContext, plan) == 72);
    assert!(offset_of!(BootContext, ranges) == 96);
    assert!(size_of::<Plan>() == 88);
    assert!(offset_of!(Plan, ranges) == 24);
    assert!(size_of::<Range>() == 24);
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Check {
    Allocator(u64),
    UserImage(u64),
    Boot(u64, u32),
}

// The caller keeps the context and every referenced record resident and
// stable. Validate all spans before creating references or a slice.
unsafe fn validate(
    page: u64, owner: u32, flags: u32, address: u64,
    mut check: impl FnMut(Check) -> bool, mut detail: impl FnMut(u32),
) -> bool {
    let ptr = address as *const MappingOwnerContext;
    if page & 4095 != 0 || owner == 0 || aligned_record(ptr).is_none() {
        return false;
    }
    // SAFETY: the caller pins the aligned context for the complete query.
    let context = unsafe { &*ptr };
    let boot = context.boot_map_context as *const BootContext;
    if context.flags != ADDRESS_SPACE_MAPPING_OWNER_CONTEXT_VALID || context.reserved != 0
        || context.allocator_info == 0 || context.allocator_info & 7 != 0
        || aligned_record(boot).is_none()
    {
        return false;
    }
    detail(2);
    match owner {
        LAPIC | NVME | XHCI | GRAPHICS => {
            let (base, length) = match owner {
                LAPIC => (context.lapic_physical_base, 4096),
                NVME => (context.nvme_physical_base, 8192),
                GRAPHICS => (context.graphics_physical_base, context.graphics_bytes),
                _ => (context.xhci_physical_base, context.xhci_bytes),
            };
            if flags != DEVICE_FLAGS || base == 0 || base & 4095 != 0 || page < base
                || !base.checked_add(length).is_some_and(|end| page < end)
            {
                return false;
            }
            detail(owner);
            return true;
        }
        USER_IMAGE => return check(Check::UserImage(context.allocator_info)),
        1..=7 => return check(Check::Allocator(context.allocator_info)),
        _ => {}
    }

    // SAFETY: boot is aligned, non-wrapping and pinned by the caller.
    let boot = unsafe { &*boot };
    let plan = boot.plan as *const Plan;
    if boot.flags != 1 || boot.reserved != 0 || aligned_record(plan).is_none() {
        return false;
    }
    // SAFETY: the immutable plan is resident and its full span was checked.
    let plan = unsafe { &*plan };
    if plan.flags & !UNDESCRIBED_FRAMEBUFFER != PLAN_ONLY_VALID {
        return false;
    }
    detail(3);
    let rows = plan.ranges as *const Range;
    if rows.is_null() || plan.ranges != boot.ranges || plan.ranges & 7 != 0 {
        return false;
    }
    detail(4);
    if plan.count == 0 || plan.count > plan.capacity || plan.count > boot.capacity
        || plan.count > MEMORY_MAP_MAX_RANGES + 8
        || plan.ranges.checked_add(u64::from(plan.count) * size_of::<Range>() as u64).is_none()
    {
        return false;
    }
    // SAFETY: both capacities cover the bounded, resident prefix. No writer
    // may change the plan or its rows during the callback.
    let ranges = unsafe { core::slice::from_raw_parts(rows, plan.count as usize) };
    for row in ranges {
        if row.owner != owner {
            detail(0x81);
        } else if row.flags & LEDGER_FLAGS != flags {
            detail(0x82);
        } else {
            detail(0x83);
            if check(Check::Boot(row as *const Range as u64, row.flags)) {
                detail(0xff);
                return true;
            }
            detail(0x84);
        }
    }
    false
}

#[cfg(target_os = "none")]
pub(crate) mod kernel {
    use super::*;
    use core::arch::asm;
    use crate::mm::allocator_owner_validation::{
        page_allocator_validate_mapping_owner, page_allocator_validate_mapping_owner_claim,
    };

    use crate::boot_map::boot_map_target_validate;
    use crate::storage::{
        address_space_build_owner_call_count, address_space_build_owner_callback_result,
        address_space_build_owner_detail, address_space_build_owner_flags,
        address_space_build_owner_owner, address_space_build_owner_pa, address_space_build_stage,
    };

    /// # Safety
    /// The caller serializes the build diagnostics and pins all referenced
    /// metadata and immutable boot ranges until the query returns.
    pub unsafe extern "sysv64" fn address_space_build_validate_mapping_owner(
        page: u64, owner: u32, flags: u32, context: u64,
    ) -> u32 {
        // SAFETY: these fixed RIP-relative diagnostics belong to the builder.
        unsafe {
            asm!(
                "inc dword ptr [rip + {count}]",
                "mov dword ptr [rip + {detail}], 1",
                "mov [rip + {pa}], {page}",
                "mov [rip + {tag}], {owner:e}",
                "mov [rip + {perms}], {flags:e}",
                count = sym address_space_build_owner_call_count,
                detail = sym address_space_build_owner_detail,
                pa = sym address_space_build_owner_pa,
                tag = sym address_space_build_owner_owner,
                perms = sym address_space_build_owner_flags,
                page = in(reg) page, owner = in(reg) owner, flags = in(reg) flags,
                options(nostack),
            );
        }
        // Early input rejection leaves the last completed callback result alone.
        if page & 4095 != 0 || owner == 0 || context == 0 || context & 7 != 0 {
            return 0;
        }
        let check = |request| {
            // SAFETY: each branch forwards the original pinned cookie or a
            // checked range pointer with that range's complete flags.
            let result = unsafe {
                match request {
                    Check::Allocator(info) => page_allocator_validate_mapping_owner(page, owner, flags.into(), info),
                    Check::UserImage(info) => page_allocator_validate_mapping_owner_claim(page, owner, flags, info),
                    Check::Boot(row, full) => boot_map_target_validate(page, owner, full, row),
                }
            };
            result == 1
        };
        let detail = |code: u32| {
            // SAFETY: update only the serialized startup progress words.
            unsafe {
                if code == 0x83 {
                    asm!("mov dword ptr [rip + {}], 7", sym address_space_build_stage,
                        options(nostack, preserves_flags));
                }
                asm!("mov [rip + {}], {:e}", sym address_space_build_owner_detail,
                    in(reg) code, options(nostack, preserves_flags));
            }
        };
        // SAFETY: the caller pins the records and callbacks as documented.
        let result = u32::from(unsafe { validate(page, owner, flags, context, check, detail) });
        // SAFETY: publish the completed result to the loader diagnostic word.
        unsafe {
            asm!("mov [rip + {}], {:e}", sym address_space_build_owner_callback_result,
                in(reg) result, options(nostack, preserves_flags));
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address<T>(v: &T) -> u64 { v as *const T as u64 }

    fn context(boot: &BootContext) -> MappingOwnerContext {
        MappingOwnerContext {
            flags: 1, allocator_info: 0x1000, boot_map_context: address(boot),
            lapic_physical_base: 0xfee0_0000, nvme_physical_base: 0xc000_0000, reserved: 0,
            xhci_physical_base: 0xc001_0000, xhci_bytes: 0x4000,
            graphics_physical_base: 0xc002_0000, graphics_bytes: 0x2000,
        }
    }

    fn run(c: &MappingOwnerContext, page: u64, owner: u32, flags: u32, check: impl FnMut(Check) -> bool) -> bool {
        // SAFETY: the fixture retains the context and all reachable rows.
        unsafe { validate(page, owner, flags, address(c), check, |_| {}) }
    }

    #[test]
    fn allocator_and_user_claims_use_separate_validators() {
        let boot = BootContext::default();
        let c = context(&boot);
        for owner in 1..=8 {
            let expected = if owner == USER_IMAGE { Check::UserImage(0x1000) } else { Check::Allocator(0x1000) };
            assert!(run(&c, 4096, owner, 2, |request| request == expected));
            assert!(!run(&c, 4096, owner, 2, |_| false));
        }
        assert!(!run(&c, 4096, 0, 2, |_| panic!()));
        assert!(!run(&c, 4097, 7, 2, |_| panic!()));
    }

    #[test]
    fn invalid_context_is_rejected_before_dispatch() {
        let boot = BootContext::default();
        let valid = context(&boot);
        for bad in [
            MappingOwnerContext { flags: 0, ..valid },
            MappingOwnerContext { reserved: 1, ..valid },
            MappingOwnerContext { allocator_info: 1, ..valid },
            MappingOwnerContext { boot_map_context: 0, ..valid },
            MappingOwnerContext { boot_map_context: u64::MAX - 7, ..valid },
        ] {
            assert!(!run(&bad, 4096, USER_IMAGE, 2, |_| panic!()));
        }
        for ptr in [0, 1, u64::MAX - 7] {
            // SAFETY: invalid spans must be rejected without reading a byte.
            assert!(!unsafe { validate(4096, 1, 0, ptr, |_| panic!(), |_| {}) });
        }
    }

    #[test]
    fn devices_require_exact_pages_and_supervisor_write_nx() {
        let boot = BootContext::default();
        let mut c = context(&boot);
        for (tag, base, pages) in [
            (LAPIC, c.lapic_physical_base, 1), (NVME, c.nvme_physical_base, 2),
            (XHCI, c.xhci_physical_base, 4), (GRAPHICS, c.graphics_physical_base, 2),
        ] {
            for n in 0..pages {
                for flags in 0..64 {
                    assert_eq!(run(&c, base + n * 4096, tag, flags, |_| panic!()), flags == DEVICE_FLAGS);
                }
            }
            assert!(!run(&c, base - 4096, tag, DEVICE_FLAGS, |_| panic!()));
            assert!(!run(&c, base + pages * 4096, tag, DEVICE_FLAGS, |_| panic!()));
        }
        c.nvme_physical_base = u64::MAX - 4095;
        assert!(!run(&c, c.nvme_physical_base, NVME, DEVICE_FLAGS, |_| panic!()));
        c.lapic_physical_base = 0;
        assert!(!run(&c, 0, LAPIC, DEVICE_FLAGS, |_| panic!()));
    }

    #[test]
    fn ledger_matches_permissions_but_boot_callback_receives_full_cache_flags() {
        let fb = 0x4652_4246;
        let full = DEVICE_FLAGS | crate::paging_flags::PAGING_MAP_FLAG_CACHE_MASK;
        let rows = [
            Range { base: 4096, length: 4096, flags: full, owner: fb },
            Range { base: 8192, length: 4096, flags: full, owner: fb },
        ];
        let ranges = address(&rows);
        let plan = Plan { ranges, count: 2, capacity: 2, flags: 3 | 32, ..Default::default() };
        let boot = BootContext { ranges, plan: address(&plan), capacity: 2, flags: 1, ..Default::default() };
        let c = context(&boot);
        let mut visited = Vec::new();
        assert!(run(&c, 8192, fb, DEVICE_FLAGS, |req| {
            visited.push(req);
            req == Check::Boot(address(&rows[1]), full)
        }));
        assert_eq!(visited, [Check::Boot(ranges, full), Check::Boot(address(&rows[1]), full)]);
        assert!(!run(&c, 8192, fb, full, |_| panic!()));
        assert!(!run(&c, 8192, fb + 1, DEVICE_FLAGS, |_| panic!()));
        assert!(!run(&c, 12288, fb, DEVICE_FLAGS, |_| false));
    }

    #[test]
    fn invalid_or_wrapping_boot_inventory_never_reaches_callback() {
        let row = Range { base: 4096, length: 4096, flags: 0, owner: 99 };
        let base = address(&row);
        for (ranges, other, count, capacity, bound, flags) in [
            (base, base + 8, 1, 1, 1, 3), (base, base, 1, 1, 1, 7),
            (base, base, 2, 1, 2, 3), (base, base, 2, 2, 1, 3),
            (base, base, 521, 521, 521, 3), (u64::MAX - 7, u64::MAX - 7, 1, 1, 1, 3),
        ] {
            let plan = Plan { ranges, count, capacity, flags, ..Default::default() };
            let boot = BootContext { ranges: other, capacity: bound, flags: 1, plan: address(&plan), ..Default::default() };
            assert!(!run(&context(&boot), 4096, 99, 0, |_| panic!()));
        }
    }
}
