//! Entry points for verified, read-only PCIe ECAM configuration access
//! (ported from `kernel/bus/pcie_ecam_read.asm`, M668).
//!
//! These are access primitives, not a mapper or an enumerator: the selected
//! MCFG aperture must already have a live MMIO registry claim and a mapping.
//! Every entry requires IF=0 and the global page-table mutation lock (checked
//! by the read backend).
//!
//! Before any request field is stored, each entry proves that no caller
//! record, the resolver cookie or the registry entry array lies in the stack
//! scratch window the entry reserved below its caller's stack pointer: the
//! 216 bytes under six saved registers for `pcie_ecam_read32` and 40 bytes
//! for the two probe wrappers, as in the NASM entries. Naked shims pass the entry stack pointer in; the
//! read backend then separates the records from each other and the array.

use super::pcie_ecam_context::ReadContext;
use crate::cache_policy::CachePolicyInfo;
use crate::cpu_info::CpuInfo;
use crate::mcfg_info::McfgInfo;
use crate::memory_ownership::{aligned_record, Extent};
use core::mem::size_of;

pub const STATUS_INVALID: u32 = 1;
const REGISTRY_MAX_ENTRIES: u32 = 64;
const REGISTRY_ENTRY_BYTES: usize = 48;
/// `pcie_ecam_read32`'s exclusion window, below the 48 bytes of saved
/// registers under the entry stack pointer.
pub const READ_WINDOW: usize = 216;
pub const READ_SAVED: usize = 48;
/// The probe wrappers' exclusion window below the entry stack pointer.
pub const PROBE_WINDOW: usize = 40;

/// `MMIO_REGISTRY_INFO` (40 bytes): only capacity and the entry array are read.
#[repr(C)]
struct RegistryInfo {
    flags: u32,
    capacity: u32,
    active_count: u32,
    lock: u32,
    entries_pointer: u64,
    next_generation: u64,
    reserved0: u64,
}

const _: () = assert!(size_of::<RegistryInfo>() == 40);

/// The stack interval `[low, high)` an entry may write.
#[derive(Clone, Copy, Debug)]
pub struct Window {
    low: usize,
    high: usize,
}

impl Window {
    pub fn below(entry_rsp: usize, bytes: usize) -> Self {
        Self { low: entry_rsp.saturating_sub(bytes), high: entry_rsp }
    }

    fn excludes(self, extent: Extent) -> bool {
        extent.start >= self.high || extent.end <= self.low
    }

    fn excludes_point(self, address: usize) -> bool {
        address >= self.high || address < self.low
    }
}

fn outside<T>(address: u64, window: Window) -> Option<()> {
    let extent = aligned_record(usize::try_from(address).ok()? as *const T)?;
    window.excludes(extent).then_some(())
}

/// Checks shared by every entry: the context and its five fixed records are
/// aligned, non-wrapping and outside `window`; the cookie is set and outside
/// it; a table resolver is named; and the registry entry array (capacity
/// 1..=64) is aligned, non-wrapping and outside it. Returns the array extent.
///
/// # Safety
/// A non-null, aligned context must be readable, and so must the registry
/// record it names once that record is validated.
pub unsafe fn validate(context: *const ReadContext, window: Window) -> Option<Extent> {
    let extent = aligned_record(context)?;
    if !window.excludes(extent) {
        return None;
    }
    // SAFETY: an aligned, non-wrapping context the caller keeps readable.
    let c = unsafe { &*context };
    outside::<McfgInfo>(c.mcfg, window)?;
    outside::<CpuInfo>(c.cpu, window)?;
    outside::<CachePolicyInfo>(c.cache, window)?;
    outside::<RegistryInfo>(c.registry, window)?;
    outside::<[u64; 3]>(c.handle, window)?; // MMIO_REGISTRY_HANDLE
    let cookie = usize::try_from(c.cookie).ok()?;
    if cookie == 0 || !window.excludes_point(cookie) || c.resolver == 0 {
        return None;
    }
    // SAFETY: the registry record was validated above.
    let registry = unsafe { &*(c.registry as *const RegistryInfo) };
    if registry.capacity == 0 || registry.capacity > REGISTRY_MAX_ENTRIES {
        return None;
    }
    let entries = usize::try_from(registry.entries_pointer).ok()?;
    if entries == 0 || entries % 8 != 0 {
        return None;
    }
    let array = Extent::new(entries, registry.capacity as usize * REGISTRY_ENTRY_BYTES)?;
    window.excludes(array).then_some(array)
}

/// The read-specific request checks: reserved fields zero, a valid
/// segment/bus/device/function, a dword-aligned offset below 4 KiB and a
/// page-aligned mapping base.
pub fn request_valid(c: &ReadContext, segment: u32, bus: u32, device: u32, function: u32, offset: u32) -> bool {
    c.reserved0 == 0
        && c.reserved1 == 0
        && segment <= 0xFFFF
        && bus <= 0xFF
        && device <= 31
        && function <= 7
        && offset <= 4092
        && offset % 4 == 0
        && c.virtual_base != 0
        && c.virtual_base & 0xFFF == 0
}

#[cfg(not(test))]
mod kernel {
    use super::*;
    use crate::bus::pcie_ecam_context::{pcie_ecam_read_checked, pcie_ecam_records_disjoint, Request};
    use crate::bus::pcie_ecam_leaf::ReadResult;
    use crate::bus::pcie_ecam_probe::{ecam_probe_device, ecam_probe_header, Registers};
    use core::arch::naked_asm;

    /// Kernel ABI: RDI = `PCIE_ECAM_READ_CONTEXT*`, ESI = segment, EDX = bus,
    /// ECX = device, R8D = function, R9D = register offset. Returns EAX =
    /// status and EDX = the dword (zero on failure).
    ///
    /// # Safety
    /// IF=0 with the global paging lock held; the records stay live.
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn pcie_ecam_read32(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
        function: u32,
        offset: u32,
    ) -> ReadResult {
        // The entry stack pointer becomes the seventh (stack) argument.
        naked_asm!("mov rax, rsp", "push rax", "call {entry}", "add rsp, 8", "ret", entry = sym read32_entry)
    }

    #[allow(clippy::too_many_arguments)]
    unsafe extern "sysv64" fn read32_entry(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
        function: u32,
        offset: u32,
        entry_rsp: u64,
    ) -> ReadResult {
        let window = Window::below((entry_rsp as usize).saturating_sub(READ_SAVED), READ_WINDOW);
        // SAFETY: caller contract on the context and its records.
        let Some(array) = (unsafe { validate(context, window) }) else {
            return ReadResult::error(STATUS_INVALID.into());
        };
        // SAFETY: validated above.
        if !request_valid(unsafe { &*context }, segment, bus, device, function, offset) {
            return ReadResult::error(STATUS_INVALID.into());
        }
        // SAFETY: the context is validated; the array extent is checked.
        if unsafe { pcie_ecam_records_disjoint(context, array.start, array.end) } == 0 {
            return ReadResult::error(STATUS_INVALID.into());
        }
        let request = Request { segment, bus, device, function, offset };
        // SAFETY: the records are separated from each other, the registry
        // array and this entry's stack window; the lock contract holds.
        unsafe { pcie_ecam_read_checked(context, &request) }
    }

    /// Kernel ABI: RDI = context, ESI = segment, EDX = bus, ECX = device,
    /// R8D = function. Returns EAX = status, EDX = vendor/device, ECX =
    /// class/revision, R8D = the header dword at 0x0C (zero on failure).
    ///
    /// # Safety
    /// As for [`pcie_ecam_read32`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn pcie_ecam_read_function_header(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
        function: u32,
    ) -> u32 {
        naked_asm!(
            "mov r9, rsp",
            "sub rsp, 8",
            "call {entry}",
            "add rsp, 8",
            "mov ecx, edx",
            "mov r8, rdx",
            "shr r8, 32",
            "mov rdx, rax",
            "shr rdx, 32",
            "mov eax, eax",
            "ret",
            entry = sym header_entry,
        )
    }

    unsafe extern "sysv64" fn header_entry(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
        function: u32,
        entry_rsp: u64,
    ) -> Registers {
        // SAFETY: caller contract on the context and its records.
        if unsafe { validate(context, Window::below(entry_rsp as usize, PROBE_WINDOW)) }.is_none() {
            return Registers::error(STATUS_INVALID);
        }
        // SAFETY: validated caller storage; the lock contract holds.
        unsafe { ecam_probe_header(context as u64, segment, bus, device, function) }
    }

    /// Kernel ABI: RDI = context, ESI = segment, EDX = bus, ECX = device.
    /// Returns EAX = status and EDX = the function presence bitmap.
    ///
    /// # Safety
    /// As for [`pcie_ecam_read32`].
    #[no_mangle]
    #[unsafe(naked)]
    pub unsafe extern "sysv64" fn pcie_ecam_scan_device_functions(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
    ) -> Registers {
        naked_asm!("mov r8, rsp", "jmp {entry}", entry = sym scan_entry)
    }

    unsafe extern "sysv64" fn scan_entry(
        context: *const ReadContext,
        segment: u32,
        bus: u32,
        device: u32,
        entry_rsp: u64,
    ) -> Registers {
        // SAFETY: caller contract on the context and its records.
        if unsafe { validate(context, Window::below(entry_rsp as usize, PROBE_WINDOW)) }.is_none() {
            return Registers::error(STATUS_INVALID);
        }
        // SAFETY: validated caller storage; the lock contract holds.
        unsafe { ecam_probe_device(context as u64, segment, bus, device) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(8))]
    struct Blob<const N: usize>([u8; N]);

    #[repr(C, align(8))]
    struct Records {
        mcfg: Blob<{ size_of::<McfgInfo>() }>,
        cpu: Blob<{ size_of::<CpuInfo>() }>,
        cache: Blob<{ size_of::<CachePolicyInfo>() }>,
        registry: RegistryInfo,
        handle: [u64; 3],
        entries: [u8; 64 * REGISTRY_ENTRY_BYTES],
        cookie: u64,
    }

    fn setup() -> (Box<Records>, Box<ReadContext>) {
        // SAFETY: every field is plain integer data.
        let mut r: Box<Records> = Box::new(unsafe { core::mem::zeroed() });
        r.registry.capacity = 4;
        r.registry.entries_pointer = r.entries.as_ptr() as u64;
        let c = Box::new(ReadContext {
            mcfg: r.mcfg.0.as_ptr() as u64,
            cpu: r.cpu.0.as_ptr() as u64,
            cache: r.cache.0.as_ptr() as u64,
            registry: &r.registry as *const _ as u64,
            handle: r.handle.as_ptr() as u64,
            resolver: 1,
            cookie: &r.cookie as *const _ as u64,
            virtual_base: 0xFFFF_8000_0000_0000,
            ..Default::default()
        });
        (r, c)
    }

    fn far() -> Window {
        Window::below(0x1000, 64)
    }

    #[test]
    fn accepts_separated_records_and_returns_the_array() {
        let (r, c) = setup();
        // SAFETY: test records.
        let array = unsafe { validate(&*c, far()) }.unwrap();
        assert_eq!((array.start, array.end - array.start), (r.entries.as_ptr() as usize, 4 * 48));
        assert!(request_valid(&c, 0xFFFF, 0xFF, 31, 7, 4092));
    }

    #[test]
    fn rejects_records_cookie_or_array_in_the_stack_window() {
        let (r, c) = setup();
        let cookie = &r.cookie as *const _ as usize;
        let at = |address: usize, bytes: usize| Window::below(address + bytes, bytes);
        // SAFETY: test records.
        unsafe {
            assert!(validate(&*c, at(&*c as *const _ as usize, 1)).is_none());
            assert!(validate(&*c, at(r.cache.0.as_ptr() as usize + 8, 8)).is_none());
            assert!(validate(&*c, at(cookie, 1)).is_none());
            assert!(validate(&*c, Window::below(cookie, PROBE_WINDOW)).is_some());
            assert!(validate(&*c, at(r.entries.as_ptr() as usize + 100, 8)).is_none());
        }
    }

    #[test]
    fn rejects_missing_or_misaligned_inputs_and_bad_capacity() {
        let (mut r, mut c) = setup();
        // SAFETY: test records (and a null context, rejected first).
        unsafe {
            assert!(validate(core::ptr::null(), far()).is_none());
            c.resolver = 0;
            assert!(validate(&*c, far()).is_none());
            c.resolver = 1;
            c.handle += 4;
            assert!(validate(&*c, far()).is_none());
            c.handle -= 4;
            r.registry.capacity = 65;
            assert!(validate(&*c, far()).is_none());
            r.registry.capacity = 0;
            assert!(validate(&*c, far()).is_none());
            r.registry.capacity = 1;
            r.registry.entries_pointer |= 4;
            assert!(validate(&*c, far()).is_none());
        }
    }

    #[test]
    fn request_fields_are_bounded() {
        let (_r, mut c) = setup();
        assert!(!request_valid(&c, 0x10000, 0, 0, 0, 0));
        assert!(!request_valid(&c, 0, 0x100, 0, 0, 0));
        assert!(!request_valid(&c, 0, 0, 32, 0, 0));
        assert!(!request_valid(&c, 0, 0, 0, 8, 0));
        assert!(!request_valid(&c, 0, 0, 0, 0, 4096));
        assert!(!request_valid(&c, 0, 0, 0, 0, 2));
        c.virtual_base |= 0x800;
        assert!(!request_valid(&c, 0, 0, 0, 0, 0));
        c.virtual_base = 0x1000;
        c.reserved0 = 1;
        assert!(!request_valid(&c, 0, 0, 0, 0, 0));
    }
}
