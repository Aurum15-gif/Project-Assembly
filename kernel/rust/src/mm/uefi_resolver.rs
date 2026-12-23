//! The UEFI identity-map table resolver (ported from
//! `paging_resolve_uefi_identity` in `kernel/mm/paging.asm`).
//!
//! Resolves a physical page-table page to its virtual alias through the
//! inherited UEFI x64 boot-time identity map. The page must lie entirely in
//! the lower canonical half of the captured paging mode and inside one memory
//! map descriptor of an eligible RAM type (loader code/data, boot or runtime
//! services, conventional, ACPI reclaim or NVS) that supports WB and is not
//! read-protected, persistent, specific-purpose, CPU-crypto, hot-pluggable or
//! marked with ISA-specific attributes. The WB attribute is an eligibility
//! filter, not proof of the current cache type. Nothing is written except
//! the diagnostic globals the startup error path prints.

use core::mem::size_of;
use core::ptr;

use super::records::{PagingInfo, PAGING_FLAG_VALID};

const BOOTINFO_MAGIC: u64 = 0x3154_5352_2D4A_5250; // "PRJ-RST1"
const BOOTINFO_VERSION: u32 = 2;
const BOOTINFO_SIZE: u32 = 176;
const BI_MAGIC: usize = 0;
const BI_VERSION: usize = 8;
const BI_SIZE: usize = 12;
const BI_MEMORY_MAP: usize = 24;
const BI_MEMORY_MAP_SIZE: usize = 32;
const BI_MEMORY_DESCRIPTOR_SIZE: usize = 40;
const BI_MEMORY_DESCRIPTOR_VERSION: usize = 48;

const MEMORY_MAP_MAX_BYTES: u64 = 0x10_0000;
const MEMORY_MAP_DESCRIPTOR_VERSION: u32 = 1;
const MEMORY_MAP_DESCRIPTOR_MIN: u64 = 40;
const MEMORY_MAP_DESCRIPTOR_MAX: u64 = 4096;

const EFI_LOADER_CODE: u32 = 1;
const EFI_CONVENTIONAL_MEMORY: u32 = 7;
const EFI_ACPI_RECLAIM_MEMORY: u32 = 9;
const EFI_ACPI_MEMORY_NVS: u32 = 10;
const EFI_MEMORY_WB: u64 = 1 << 3;
const EFI_MEMORY_RP: u64 = 1 << 9;
const EFI_MEMORY_NV: u64 = 1 << 11;
const EFI_MEMORY_SP: u64 = 1 << 14;
const EFI_MEMORY_CPU_CRYPTO: u64 = 1 << 15;
const EFI_MEMORY_HOT_PLUGGABLE: u64 = 1 << 16;
const EFI_MEMORY_ISA_VALID: u64 = 1 << 62;
const REJECTED: u64 =
    EFI_MEMORY_RP | EFI_MEMORY_NV | EFI_MEMORY_SP | EFI_MEMORY_CPU_CRYPTO | EFI_MEMORY_HOT_PLUGGABLE | EFI_MEMORY_ISA_VALID;

/// `PAGING_UEFI_RESOLVER_CONTEXT` (16 bytes).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct ResolverContext {
    pub boot_info: u64,
    pub paging_info: u64,
}

/// What the last resolve saw, for the startup failure report.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Diagnostics {
    /// The last stage reached (1..=8), or 0 after a successful resolve.
    pub stage: u32,
    pub page: u64,
    pub descriptor_type: u32,
    pub descriptor_attributes: u64,
    pub cover_found: u32,
    pub cover_type: u32,
    pub cover_attributes: u64,
}

/// # Safety
/// `address + offset` must be readable for a `T`.
unsafe fn read<T: Copy>(address: u64, offset: usize) -> T {
    // SAFETY: caller contract.
    unsafe { ptr::read_unaligned((address as usize + offset) as *const T) }
}

fn eligible_type(kind: u32) -> bool {
    (EFI_LOADER_CODE..=EFI_CONVENTIONAL_MEMORY).contains(&kind) || kind == EFI_ACPI_RECLAIM_MEMORY || kind == EFI_ACPI_MEMORY_NVS
}

/// Exclusive end of a descriptor's range, or `None` when it is empty or overflows.
fn descriptor_end(start: u64, pages: u64) -> Option<u64> {
    if pages == 0 || pages >> 52 != 0 {
        return None;
    }
    (pages << 12).checked_add(start)
}

/// Resolve `page` through the identity map described by `context`.
/// Returns the alias (equal to `page`) or zero.
///
/// # Safety
/// A non-null, aligned context must name readable boot and paging records,
/// and the memory map they describe must be readable once validated.
pub unsafe fn resolve(page: u64, context: u64, diag: &mut Diagnostics) -> u64 {
    *diag = Diagnostics { stage: 1, page, ..Default::default() };
    if page == 0 || page & 0xFFF != 0 || context == 0 || context & 7 != 0 {
        return 0;
    }
    diag.stage = 2;
    // SAFETY: an aligned context (caller contract).
    let c: ResolverContext = unsafe { read(context, 0) };
    if c.boot_info == 0 || c.boot_info & 7 != 0 || c.paging_info == 0 || c.paging_info & 7 != 0 {
        return 0;
    }
    diag.stage = 3;
    // SAFETY: aligned boot and paging records (caller contract).
    unsafe { lookup(page, c.boot_info, &read::<PagingInfo>(c.paging_info, 0), diag) }.unwrap_or(0)
}

unsafe fn lookup(page: u64, boot: u64, paging: &PagingInfo, diag: &mut Diagnostics) -> Option<u64> {
    // SAFETY (whole body): the boot record is read at fixed offsets inside
    // its 176 bytes, and descriptors only inside the validated map buffer.
    unsafe {
        let valid_header = read::<u64>(boot, BI_MAGIC) == BOOTINFO_MAGIC
            && read::<u32>(boot, BI_VERSION) == BOOTINFO_VERSION
            && read::<u32>(boot, BI_SIZE) == BOOTINFO_SIZE;
        if !valid_header || paging.flags & PAGING_FLAG_VALID == 0 {
            return None;
        }
        // Identity aliases must be lower-canonical in the captured mode.
        diag.stage = 4;
        if paging.virtual_address_bits != 48 && paging.virtual_address_bits != 57 {
            return None;
        }
        let limit = 1u64 << (paging.virtual_address_bits - 1);
        let page_end = page.checked_add(4096)?;
        if page >= limit || page_end > limit {
            return None;
        }
        diag.stage = 5;
        let map = read::<u64>(boot, BI_MEMORY_MAP);
        let map_size = read::<u64>(boot, BI_MEMORY_MAP_SIZE);
        let stride = read::<u64>(boot, BI_MEMORY_DESCRIPTOR_SIZE);
        if map == 0 || map & 7 != 0 || map_size == 0 || map_size > MEMORY_MAP_MAX_BYTES {
            return None;
        }
        if !(MEMORY_MAP_DESCRIPTOR_MIN..=MEMORY_MAP_DESCRIPTOR_MAX).contains(&stride)
            || read::<u32>(boot, BI_MEMORY_DESCRIPTOR_VERSION) != MEMORY_MAP_DESCRIPTOR_VERSION
            || stride & 7 != 0
        {
            return None;
        }
        // The descriptor buffer itself must be identity-mapped.
        diag.stage = 6;
        let map_end = map.checked_add(map_size)?;
        if map >= limit || map_end > limit {
            return None;
        }
        // An integral, nonempty descriptor array.
        diag.stage = 7;
        if map_size % stride != 0 {
            return None;
        }
        let count = map_size / stride;
        if count == 0 {
            return None;
        }
        diag.stage = 8;
        let mut entry = map;
        for _ in 0..count {
            if entry >= map_end {
                return None;
            }
            let kind = read::<u32>(entry, 0);
            let start = read::<u64>(entry, 8);
            let pages = read::<u64>(entry, 24);
            let attributes = read::<u64>(entry, 32);
            diag.descriptor_type = kind;
            diag.descriptor_attributes = attributes;
            // Diagnostics only: note a descriptor that covers the page
            // before the eligibility filters run.
            if let Some(end) = descriptor_end(start, pages) {
                if page >= start && page_end <= end {
                    diag.cover_found = 1;
                    diag.cover_type = kind;
                    diag.cover_attributes = attributes;
                }
            }
            let eligible = eligible_type(kind) && attributes & EFI_MEMORY_WB != 0 && attributes & REJECTED == 0 && start & 0xFFF == 0;
            if eligible {
                if let Some(end) = descriptor_end(start, pages) {
                    if page >= start && page_end <= end {
                        diag.stage = 0;
                        return Some(page);
                    }
                }
            }
            entry += stride;
        }
        None
    }
}

#[cfg(not(test))]
#[allow(non_upper_case_globals)]
mod kernel {
    use super::*;

    // The startup failure path reads these by name.
    #[no_mangle]
    static mut paging_uefi_resolver_diag_stage: u32 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_descriptor_type: u32 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_cover_found: u32 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_cover_type: u32 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_page: u64 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_descriptor_attributes: u64 = 0;
    #[no_mangle]
    static mut paging_uefi_resolver_diag_cover_attributes: u64 = 0;

    /// Kernel ABI (unchanged): RDI = physical page base, RSI =
    /// `PAGING_UEFI_RESOLVER_CONTEXT*`; RAX = identity alias or zero.
    ///
    /// # Safety
    /// As for [`resolve`]; boot-time only, before the identity map is retired.
    #[no_mangle]
    pub unsafe extern "sysv64" fn paging_resolve_uefi_identity(page: u64, context: u64) -> u64 {
        let mut diag = Diagnostics::default();
        // SAFETY: forwarded caller contract.
        let alias = unsafe { resolve(page, context, &mut diag) };
        // Exported statics are addressed RIP-relatively: a plain access to a
        // `#[no_mangle]` static compiles to a GOT load, which the flat kernel
        // image does not allow.
        macro_rules! store {
            ($symbol:ident, $kind:ty, $value:expr) => {{
                let address: *mut $kind;
                // SAFETY: computes a RIP-relative address; no memory access.
                unsafe {
                    core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                        options(nomem, nostack, preserves_flags));
                }
                // SAFETY: BSP-only boot diagnostics, read only by the failure path.
                unsafe { ptr::write_volatile(address, $value) };
            }};
        }
        store!(paging_uefi_resolver_diag_stage, u32, diag.stage);
        store!(paging_uefi_resolver_diag_page, u64, diag.page);
        store!(paging_uefi_resolver_diag_descriptor_type, u32, diag.descriptor_type);
        store!(paging_uefi_resolver_diag_descriptor_attributes, u64, diag.descriptor_attributes);
        store!(paging_uefi_resolver_diag_cover_found, u32, diag.cover_found);
        store!(paging_uefi_resolver_diag_cover_type, u32, diag.cover_type);
        store!(paging_uefi_resolver_diag_cover_attributes, u64, diag.cover_attributes);
        alias
    }
}

const _: () = assert!(size_of::<ResolverContext>() == 16);

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(8))]
    struct Boot([u8; 176]);

    struct World {
        boot: Box<Boot>,
        paging: Box<PagingInfo>,
        map: Vec<u64>, // 48-byte descriptors (6 qwords)
        ctx: Box<ResolverContext>,
    }

    fn descriptor(kind: u32, start: u64, pages: u64, attributes: u64) -> [u64; 6] {
        [u64::from(kind), start, 0, pages, attributes, 0]
    }

    fn world(rows: &[[u64; 6]]) -> World {
        let mut boot = Box::new(Boot([0; 176]));
        let map: Vec<u64> = rows.iter().flatten().copied().collect();
        let mut put = |offset: usize, bytes: &[u8]| boot.0[offset..offset + bytes.len()].copy_from_slice(bytes);
        put(BI_MAGIC, &BOOTINFO_MAGIC.to_le_bytes());
        put(BI_VERSION, &BOOTINFO_VERSION.to_le_bytes());
        put(BI_SIZE, &BOOTINFO_SIZE.to_le_bytes());
        put(BI_MEMORY_MAP, &(map.as_ptr() as u64).to_le_bytes());
        put(BI_MEMORY_MAP_SIZE, &((map.len() * 8) as u64).to_le_bytes());
        put(BI_MEMORY_DESCRIPTOR_SIZE, &48u64.to_le_bytes());
        put(BI_MEMORY_DESCRIPTOR_VERSION, &1u32.to_le_bytes());
        let paging = Box::new(PagingInfo { flags: PAGING_FLAG_VALID, virtual_address_bits: 48, ..Default::default() });
        let ctx = Box::new(ResolverContext { boot_info: &*boot as *const _ as u64, paging_info: &*paging as *const _ as u64 });
        World { boot, paging, map, ctx }
    }

    fn run(w: &World, page: u64) -> (u64, Diagnostics) {
        let mut diag = Diagnostics::default();
        // SAFETY: the test world holds every record.
        let alias = unsafe { resolve(page, &*w.ctx as *const _ as u64, &mut diag) };
        (alias, diag)
    }

    #[test]
    fn resolves_pages_inside_eligible_wb_ram() {
        let w = world(&[descriptor(11, 0, 1, 0), descriptor(7, 0x10_0000, 16, EFI_MEMORY_WB)]);
        let (alias, diag) = run(&w, 0x10_F000);
        assert_eq!(alias, 0x10_F000);
        assert_eq!((diag.stage, diag.cover_found, diag.cover_type), (0, 1, 7));
        assert_eq!(run(&w, 0x11_0000).0, 0, "one page past the end");
        let (alias, diag) = run(&w, 0x20_0000);
        assert_eq!((alias, diag.stage, diag.cover_found, diag.descriptor_type), (0, 8, 0, 7));
    }

    #[test]
    fn rejects_ineligible_types_and_attributes_but_reports_the_cover() {
        for (kind, attributes) in [
            (0, EFI_MEMORY_WB),
            (8, EFI_MEMORY_WB),
            (11, EFI_MEMORY_WB),
            (7, 0),
            (7, EFI_MEMORY_WB | EFI_MEMORY_RP),
            (7, EFI_MEMORY_WB | EFI_MEMORY_HOT_PLUGGABLE),
            (7, EFI_MEMORY_WB | EFI_MEMORY_ISA_VALID),
        ] {
            let w = world(&[descriptor(kind, 0x10_0000, 1, attributes)]);
            let (alias, diag) = run(&w, 0x10_0000);
            assert_eq!(alias, 0, "type {kind} attributes {attributes:#x}");
            assert_eq!((diag.cover_found, diag.cover_type, diag.cover_attributes), (1, kind, attributes));
        }
        for kind in [1, 4, 9, 10] {
            assert_ne!(run(&world(&[descriptor(kind, 0x10_0000, 1, EFI_MEMORY_WB)]), 0x10_0000).0, 0);
        }
    }

    #[test]
    fn validates_inputs_header_width_and_map_shape() {
        let w = world(&[descriptor(7, 0x10_0000, 1, EFI_MEMORY_WB)]);
        assert_eq!(run(&w, 0x10_0001).1.stage, 1);
        let mut diag = Diagnostics::default();
        // SAFETY: a null context is rejected before any access.
        assert_eq!(unsafe { resolve(0x1000, 0, &mut diag) }, 0);
        let mut w2 = world(&[descriptor(7, 0x10_0000, 1, EFI_MEMORY_WB)]);
        w2.boot.0[BI_VERSION] = 3;
        assert_eq!(run(&w2, 0x10_0000), (0, Diagnostics { stage: 3, page: 0x10_0000, ..Default::default() }));
        let mut w3 = world(&[descriptor(7, 0x10_0000, 1, EFI_MEMORY_WB)]);
        w3.paging.virtual_address_bits = 39;
        assert_eq!(run(&w3, 0x10_0000).1.stage, 4);
        assert_eq!(run(&w, 1 << 47).1.stage, 4, "upper half is not an identity alias");
        let mut w4 = world(&[descriptor(7, 0x10_0000, 1, EFI_MEMORY_WB)]);
        w4.boot.0[BI_MEMORY_DESCRIPTOR_SIZE] = 44;
        assert_eq!(run(&w4, 0x10_0000).1.stage, 5);
        let mut w5 = world(&[descriptor(7, 0x10_0000, 1, EFI_MEMORY_WB)]);
        w5.boot.0[BI_MEMORY_MAP_SIZE] = 40;
        assert_eq!(run(&w5, 0x10_0000).1.stage, 7);
        assert!(w.map.len() == 6);
    }
}
