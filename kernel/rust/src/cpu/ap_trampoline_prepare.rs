//! Single-flight AP trampoline mailbox preparation.
//!
//! `ap_trampoline_prepare(RDI=AP_TRAMPOLINE_REQUEST*) -> EAX=AP_TRAMPOLINE_STATUS_*`
//! revalidates every pointer in the request (alignment, overflow, canonical
//! form for the request's paging width, and pairwise disjointness), the
//! trampoline image header, the BSP's APIC record, the prepared INIT/SIPI
//! sequence and the MADT processor inventory it came from. It then runs both
//! provenance callbacks, rechecks that the mailbox is still EMPTY, fills the
//! mailbox, publishes READY behind a full fence, and only then stages the SIPI
//! vector in the sequence. It never sends an IPI or touches control registers.
//!
//! The caller must own the global page-table mutation lock; this serializes
//! the single mailbox.

pub const STATUS_OK: u32 = 0;
pub const STATUS_INVALID: u32 = 1;
pub const STATUS_STATE: u32 = 2;
pub const STATUS_UNSUPPORTED: u32 = 3;
pub const STATUS_RANGE: u32 = 4;
pub const STATUS_CALLBACK: u32 = 5;
pub const STATUS_BUSY: u32 = 6;

const IMAGE_SIZE: u64 = 4096;
const HEADER_OFFSET: u64 = 16;
const MAILBOX_OFFSET: u64 = 64;
const MAGIC: u32 = 0x5052_5441;
const VERSION: u16 = 1;
const HEADER_SIZE: u16 = 32;
const MAILBOX_SIZE: u32 = 80;
const HEADER_FLAGS: u32 = 0;
const STATE_EMPTY: u32 = 0;
const STATE_READY: u32 = 1;
const ERROR_NONE: u32 = 0;
const FLAG_NXE: u32 = 1;

const REQUEST_SIZE: u64 = 128;
mod request {
    pub const IMAGE_VIRTUAL: u64 = 0;
    pub const IMAGE_PHYSICAL: u64 = 8;
    pub const APIC_INFO: u64 = 16;
    pub const SEQUENCE: u64 = 24;
    pub const ROOT_PHYSICAL: u64 = 32;
    pub const STACK_TOP: u64 = 40;
    pub const ENTRY: u64 = 48;
    pub const CPU_LOCAL: u64 = 56;
    pub const LAUNCH_GENERATION: u64 = 64;
    pub const ROOT_GENERATION: u64 = 72;
    pub const VALIDATE_PAGE: u64 = 80;
    pub const VALIDATE_ROOT: u64 = 88;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 104;
    pub const FLAGS: u64 = 108;
    pub const RESERVED: u64 = 112;
    pub const RESERVED2: u64 = 120;
}

mod header {
    pub const MAGIC: u64 = 0;
    pub const VERSION: u64 = 4;
    pub const HEADER_SIZE: u64 = 6;
    pub const IMAGE_SIZE: u64 = 8;
    pub const MAILBOX_OFFSET: u64 = 12;
    pub const MAILBOX_SIZE: u64 = 16;
    pub const ENTRY_OFFSET: u64 = 20;
    pub const FLAGS: u64 = 24;
    pub const RESERVED: u64 = 28;
}

mod mailbox {
    pub const STATE: u64 = 0;
    pub const ERROR: u64 = 4;
    pub const APIC_ID: u64 = 8;
    pub const MODE: u64 = 12;
    pub const CR3_LOW: u64 = 16;
    pub const VIRTUAL_ADDRESS_BITS: u64 = 20;
    pub const FLAGS: u64 = 24;
    pub const RESERVED: u64 = 28;
    pub const STACK_TOP: u64 = 32;
    pub const ENTRY: u64 = 40;
    pub const CPU_LOCAL: u64 = 48;
    pub const LAUNCH_GENERATION: u64 = 56;
    pub const ROOT_GENERATION: u64 = 64;
    pub const LOCAL_APIC_BASE: u64 = 72;
}

const APIC_INFO_SIZE: u64 = 48;
mod apic {
    pub const FLAGS: u64 = 0;
    pub const MODE: u64 = 4;
    pub const LOCAL_APIC_BASE: u64 = 8;
    pub const BSP_APIC_ID: u64 = 16;
    pub const PROCESSOR_COUNT: u64 = 20;
    pub const AP_CANDIDATE_COUNT: u64 = 24;
    pub const ELIGIBLE_PROCESSOR_COUNT: u64 = 28;
    pub const MADT_INFO: u64 = 32;
    pub const RESERVED1: u64 = 40;
}
const APIC_FLAG_VALID: u32 = 1 << 0;
const APIC_FLAG_ENABLED: u32 = 1 << 1;
const APIC_FLAG_BSP: u32 = 1 << 2;
const APIC_FLAG_X2APIC: u32 = 1 << 3;
const APIC_FLAG_TOPOLOGY_COMPLETE: u32 = 1 << 4;
const APIC_FLAG_MASK: u32 = 0x1F;
const APIC_MODE_XAPIC: u32 = 1;
const APIC_MODE_X2APIC: u32 = 2;
const ICR_INIT_ASSERT: u32 = 0x0000_C500;
const ICR_INIT_DEASSERT: u32 = 0x0000_8500;
const ICR_STARTUP_BASE: u32 = 0x0000_0600;

const SEQUENCE_SIZE: u64 = 24;
mod sequence {
    pub const MODE: u64 = 0;
    pub const DESTINATION_ID: u64 = 4;
    pub const DESTINATION_HIGH: u64 = 8;
    pub const INIT_ASSERT_LOW: u64 = 12;
    pub const INIT_DEASSERT_LOW: u64 = 16;
    pub const STARTUP_LOW_BASE: u64 = 20;
}

const MADT_MAX_PROCESSORS: u32 = 64;
const MADT_INFO_SIZE: u64 = 40 + 64 * 16 + 16 * 16 + 32 * 16 + 64 * 16;
mod madt {
    pub const FLAGS: u64 = 0;
    pub const PROCESSOR_COUNT: u64 = 8;
    pub const LOCAL_APIC_ADDRESS: u64 = 24;
    pub const RESERVED: u64 = 36;
    pub const PROCESSORS: u64 = 40;
}
const MADT_FLAG_VALID: u32 = 1 << 0;
const MADT_FLAG_TRUNCATED: u32 = 1 << 3;

/// Provenance callback ABI: `EAX=1` accepts the request in RDI.
pub type Callback = extern "sysv64" fn(u64) -> u32;

/// Kernel services the preparer depends on.
pub trait Platform {
    /// True only when this CPU owns the global page-table mutation lock.
    fn lock_owned(&mut self) -> bool;
    /// Diagnostic copy of the mailbox state seen by the first check.
    fn record_first_state(&mut self, state: u32);
    /// Diagnostic copy of the mailbox state seen by the final recheck.
    fn record_second_state(&mut self, state: u32);
    /// Invoke a provenance callback. Its address is nonzero and canonical.
    fn call(&mut self, callback: u64, request: u64) -> u32;
}

// SAFETY (all helpers): callers pass addresses whose whole range was
// validated by `prepare` to be a live record of at least the accessed size.
unsafe fn r32(address: u64) -> u32 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u32) }
}
unsafe fn r16(address: u64) -> u16 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u16) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u64) }
}
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u64, value) }
}

/// Canonical-form check for a 48- or 57-bit virtual address space.
pub fn canonical(address: u64, bits: u32) -> bool {
    let shift = match bits {
        48 => 16,
        57 => 7,
        _ => return false,
    };
    (((address << shift) as i64) >> shift) as u64 == address
}

fn overlaps(a: u64, a_end: u64, b: u64, b_end: u64) -> bool {
    a < b_end && b < a_end
}

/// Validate `[base, base+size)`: nonzero, aligned to `align`, no overflow and
/// canonical at both ends. Returns the end on success.
fn range(base: u64, size: u64, align: u64, bits: u32) -> Result<u64, u32> {
    if base == 0 || base & (align - 1) != 0 {
        return Err(STATUS_INVALID);
    }
    let end = base.checked_add(size).ok_or(STATUS_INVALID)?;
    if !canonical(base, bits) || !canonical(end - 1, bits) {
        return Err(STATUS_INVALID);
    }
    Ok(end)
}

fn fail_if(condition: bool, status: u32) -> Result<(), u32> {
    if condition {
        Err(status)
    } else {
        Ok(())
    }
}

/// Prepare the trampoline mailbox for one AP. See the module documentation.
///
/// # Safety
/// `req`, when nonzero, 16-byte aligned and canonical, must point at a live
/// `AP_TRAMPOLINE_REQUEST`, and every nonzero pointer it holds that passes the
/// range checks must point at a live record of the named type.
pub unsafe fn prepare(req: u64, platform: &mut impl Platform) -> u32 {
    if req == 0 || req & 15 != 0 {
        return STATUS_INVALID;
    }
    // SAFETY: forwarded caller contract.
    match unsafe { prepare_checked(req, platform) } {
        Ok(()) => STATUS_OK,
        Err(status) => status,
    }
}

unsafe fn prepare_checked(req: u64, platform: &mut impl Platform) -> Result<(), u32> {
    fail_if(!platform.lock_owned(), STATUS_STATE)?;
    let req_end = req.checked_add(REQUEST_SIZE).ok_or(STATUS_INVALID)?;
    // SAFETY: `req` is the caller's live request.
    let bits = unsafe { r32(req + request::VIRTUAL_ADDRESS_BITS) };
    fail_if(bits != 48 && bits != 57, STATUS_UNSUPPORTED)?;
    fail_if(!canonical(req, bits) || !canonical(req_end - 1, bits), STATUS_INVALID)?;
    // SAFETY: request fields.
    unsafe {
        fail_if(r64(req + request::RESERVED) != 0, STATUS_INVALID)?;
        fail_if(r64(req + request::RESERVED2) != 0, STATUS_INVALID)?;
        fail_if(r32(req + request::FLAGS) != 0, STATUS_INVALID)?;
    }

    // SAFETY: request fields.
    let image = unsafe { r64(req + request::IMAGE_VIRTUAL) };
    let image_end = range(image, IMAGE_SIZE, IMAGE_SIZE, bits)?;
    // SAFETY: request field.
    let image_physical = unsafe { r64(req + request::IMAGE_PHYSICAL) };
    fail_if(image_physical == 0, STATUS_RANGE)?;
    fail_if(image_physical & (IMAGE_SIZE - 1) != 0, STATUS_INVALID)?;
    fail_if(!(0x1000..=0xF_F000).contains(&image_physical), STATUS_RANGE)?;
    fail_if(overlaps(req, req_end, image, image_end), STATUS_INVALID)?;

    // SAFETY: request field.
    let apic = unsafe { r64(req + request::APIC_INFO) };
    let apic_end = range(apic, APIC_INFO_SIZE, 8, bits)?;
    fail_if(overlaps(req, req_end, apic, apic_end), STATUS_INVALID)?;
    fail_if(overlaps(image, image_end, apic, apic_end), STATUS_INVALID)?;

    // SAFETY: request field.
    let seq = unsafe { r64(req + request::SEQUENCE) };
    let seq_end = range(seq, SEQUENCE_SIZE, 4, bits)?;
    fail_if(overlaps(req, req_end, seq, seq_end), STATUS_INVALID)?;
    fail_if(overlaps(image, image_end, seq, seq_end), STATUS_INVALID)?;
    fail_if(overlaps(apic, apic_end, seq, seq_end), STATUS_INVALID)?;

    // SAFETY: the image range is validated and disjoint from the request.
    unsafe { check_header(image + HEADER_OFFSET)? };

    let mailbox = image + MAILBOX_OFFSET;
    // SAFETY: mailbox lies inside the validated image.
    let state = unsafe { r32(mailbox + mailbox::STATE) };
    platform.record_first_state(state);
    fail_if(state != STATE_EMPTY, STATUS_BUSY)?;

    // SAFETY: APIC record and sequence ranges are validated.
    let (mode, apic_base, bsp, destination) = unsafe { check_apic(apic, seq)? };

    // SAFETY: APIC record field.
    let madt = unsafe { r64(apic + apic::MADT_INFO) };
    fail_if(madt == 0 || madt & 7 != 0, STATUS_STATE)?;
    let madt_end = madt.checked_add(MADT_INFO_SIZE).ok_or(STATUS_STATE)?;
    fail_if(!canonical(madt, bits) || !canonical(madt_end - 1, bits), STATUS_INVALID)?;
    fail_if(overlaps(madt, madt_end, req, req_end), STATUS_STATE)?;
    fail_if(overlaps(madt, madt_end, image, image_end), STATUS_STATE)?;
    fail_if(overlaps(madt, madt_end, apic, apic_end), STATUS_STATE)?;
    fail_if(overlaps(madt, madt_end, seq, seq_end), STATUS_STATE)?;
    // SAFETY: MADT range is validated.
    unsafe { check_madt(madt, apic, apic_base, bsp, destination)? };

    // SAFETY: request fields.
    let (root, stack_top, entry, cpu_local, launch_generation, root_generation) = unsafe {
        (
            r64(req + request::ROOT_PHYSICAL),
            r64(req + request::STACK_TOP),
            r64(req + request::ENTRY),
            r64(req + request::CPU_LOCAL),
            r64(req + request::LAUNCH_GENERATION),
            r64(req + request::ROOT_GENERATION),
        )
    };
    fail_if(root == 0, STATUS_RANGE)?;
    fail_if(root & 0xFFF != 0, STATUS_INVALID)?;
    // CR3 is loaded from a 32-bit register in the trampoline.
    fail_if(root > 0xFFFF_F000, STATUS_UNSUPPORTED)?;
    fail_if(root == image_physical, STATUS_RANGE)?;
    fail_if(stack_top == 0 || stack_top & 0xF != 0, STATUS_INVALID)?;
    fail_if(!canonical(stack_top, bits), STATUS_INVALID)?;
    fail_if(entry == 0 || !canonical(entry, bits), STATUS_INVALID)?;
    fail_if(cpu_local == 0 || !canonical(cpu_local, bits), STATUS_INVALID)?;
    fail_if(launch_generation == 0 || root_generation == 0, STATUS_INVALID)?;

    for field in [request::VALIDATE_PAGE, request::VALIDATE_ROOT] {
        // SAFETY: request field.
        let callback = unsafe { r64(req + field) };
        fail_if(callback == 0 || !canonical(callback, bits), STATUS_CALLBACK)?;
        fail_if(platform.call(callback, req) != 1, STATUS_CALLBACK)?;
    }

    // Recheck the single-flight state after the callbacks ran.
    // SAFETY: mailbox lies inside the validated image.
    let state = unsafe { r32(mailbox + mailbox::STATE) };
    platform.record_second_state(state);
    fail_if(state != STATE_EMPTY, STATUS_BUSY)?;

    // SAFETY: mailbox lies inside the validated image; sequence validated.
    unsafe {
        w32(mailbox + mailbox::ERROR, ERROR_NONE);
        w32(mailbox + mailbox::APIC_ID, destination);
        w32(mailbox + mailbox::MODE, mode);
        w32(mailbox + mailbox::CR3_LOW, root as u32);
        w32(mailbox + mailbox::VIRTUAL_ADDRESS_BITS, bits);
        w32(mailbox + mailbox::FLAGS, FLAG_NXE);
        w32(mailbox + mailbox::RESERVED, 0);
        w64(mailbox + mailbox::STACK_TOP, stack_top);
        w64(mailbox + mailbox::ENTRY, entry);
        w64(mailbox + mailbox::CPU_LOCAL, cpu_local);
        w64(mailbox + mailbox::LAUNCH_GENERATION, launch_generation);
        w64(mailbox + mailbox::ROOT_GENERATION, root_generation);
        w64(mailbox + mailbox::LOCAL_APIC_BASE, apic_base);
        core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
        w32(mailbox + mailbox::STATE, STATE_READY);
        // Only now stage the SIPI vector (page number of the image).
        w32(
            seq + sequence::STARTUP_LOW_BASE,
            ((image_physical >> 12) as u32) | ICR_STARTUP_BASE,
        );
    }
    Ok(())
}

unsafe fn check_header(header: u64) -> Result<(), u32> {
    // SAFETY: header lies inside the validated image.
    unsafe {
        fail_if(r32(header + header::MAGIC) != MAGIC, STATUS_STATE)?;
        fail_if(r16(header + header::VERSION) != VERSION, STATUS_STATE)?;
        fail_if(r16(header + header::HEADER_SIZE) != HEADER_SIZE, STATUS_STATE)?;
        fail_if(r32(header + header::IMAGE_SIZE) != IMAGE_SIZE as u32, STATUS_STATE)?;
        fail_if(r32(header + header::MAILBOX_OFFSET) != MAILBOX_OFFSET as u32, STATUS_STATE)?;
        fail_if(r32(header + header::MAILBOX_SIZE) != MAILBOX_SIZE, STATUS_STATE)?;
        let entry_offset = r32(header + header::ENTRY_OFFSET);
        fail_if(entry_offset != MAILBOX_OFFSET as u32 + MAILBOX_SIZE, STATUS_STATE)?;
        fail_if(entry_offset >= IMAGE_SIZE as u32, STATUS_STATE)?;
        fail_if(r32(header + header::FLAGS) != HEADER_FLAGS, STATUS_STATE)?;
        fail_if(r32(header + header::RESERVED) != 0, STATUS_STATE)?;
    }
    Ok(())
}

/// Returns (mode, local APIC base, BSP APIC ID, destination APIC ID).
unsafe fn check_apic(apic: u64, seq: u64) -> Result<(u32, u64, u32, u32), u32> {
    // SAFETY: both records are validated live ranges.
    unsafe {
        fail_if(r64(apic + apic::RESERVED1) != 0, STATUS_STATE)?;
        let base = r64(apic + apic::LOCAL_APIC_BASE);
        fail_if(base == 0 || base & 0xFFF != 0, STATUS_STATE)?;
        fail_if(base >> 36 != 0, STATUS_UNSUPPORTED)?;
        let flags = r32(apic + apic::FLAGS);
        fail_if(flags & !APIC_FLAG_MASK != 0, STATUS_STATE)?;
        let required =
            APIC_FLAG_VALID | APIC_FLAG_ENABLED | APIC_FLAG_BSP | APIC_FLAG_TOPOLOGY_COMPLETE;
        fail_if(flags & required != required, STATUS_STATE)?;
        let mode = r32(apic + apic::MODE);
        let x2apic = flags & APIC_FLAG_X2APIC != 0;
        match mode {
            APIC_MODE_XAPIC => fail_if(x2apic, STATUS_STATE)?,
            APIC_MODE_X2APIC => fail_if(!x2apic, STATUS_STATE)?,
            _ => return Err(STATUS_STATE),
        }
        fail_if(r32(seq + sequence::MODE) != mode, STATUS_STATE)?;
        let destination = r32(seq + sequence::DESTINATION_ID);
        let bsp = r32(apic + apic::BSP_APIC_ID);
        fail_if(destination == bsp, STATUS_INVALID)?;
        fail_if(r32(seq + sequence::INIT_ASSERT_LOW) != ICR_INIT_ASSERT, STATUS_STATE)?;
        fail_if(r32(seq + sequence::INIT_DEASSERT_LOW) != ICR_INIT_DEASSERT, STATUS_STATE)?;
        fail_if(r32(seq + sequence::STARTUP_LOW_BASE) != ICR_STARTUP_BASE, STATUS_STATE)?;
        let high = r32(seq + sequence::DESTINATION_HIGH);
        if mode == APIC_MODE_XAPIC {
            fail_if(destination > 0xFF, STATUS_UNSUPPORTED)?;
            fail_if(destination << 24 != high, STATUS_STATE)?;
        } else {
            fail_if(destination != high, STATUS_STATE)?;
        }
        Ok((mode, base, bsp, destination))
    }
}

/// Revalidate the MADT inventory: every enabled or online-capable APIC ID is
/// unique, the BSP and the target each appear exactly once and enabled, and
/// the counts agree with the APIC record.
unsafe fn check_madt(madt: u64, apic: u64, base: u64, bsp: u32, target: u32) -> Result<(), u32> {
    // SAFETY: both records are validated live ranges; processor slots are
    // bounded by MADT_MAX_PROCESSORS inside the MADT record.
    unsafe {
        let flags = r32(madt + madt::FLAGS);
        fail_if(flags & !0x0F != 0, STATUS_STATE)?;
        fail_if(flags & MADT_FLAG_VALID == 0, STATUS_STATE)?;
        fail_if(flags & MADT_FLAG_TRUNCATED != 0, STATUS_STATE)?;
        fail_if(r32(madt + madt::RESERVED) != 0, STATUS_STATE)?;
        let count = r32(madt + madt::PROCESSOR_COUNT);
        fail_if(count == 0 || count > MADT_MAX_PROCESSORS, STATUS_STATE)?;
        fail_if(count != r32(apic + apic::PROCESSOR_COUNT), STATUS_STATE)?;
        fail_if(r64(madt + madt::LOCAL_APIC_ADDRESS) != base, STATUS_STATE)?;

        let slot = |index: u32| madt + madt::PROCESSORS + u64::from(index) * 16;
        let (mut eligible, mut targets, mut bsps) = (0u32, 0u32, 0u32);
        for index in 0..count {
            let entry = slot(index);
            let entry_flags = r32(entry + 8);
            fail_if(entry_flags & !3 != 0, STATUS_STATE)?;
            let kind = r32(entry + 12);
            fail_if(kind != 0 && kind != 9, STATUS_STATE)?;
            if entry_flags & 3 == 0 {
                continue;
            }
            eligible += 1;
            let id = r32(entry + 4);
            for earlier in 0..index {
                let other = slot(earlier);
                fail_if(r32(other + 8) & 3 != 0 && r32(other + 4) == id, STATUS_STATE)?;
            }
            if id == bsp {
                fail_if(entry_flags & 1 == 0, STATUS_STATE)?;
                bsps += 1;
            }
            if id == target {
                fail_if(entry_flags & 1 == 0, STATUS_STATE)?;
                targets += 1;
            }
        }
        fail_if(eligible != r32(apic + apic::ELIGIBLE_PROCESSOR_COUNT), STATUS_STATE)?;
        fail_if(bsps != 1 || targets != 1, STATUS_STATE)?;
        fail_if(eligible.wrapping_sub(1) != r32(apic + apic::AP_CANDIDATE_COUNT), STATUS_STATE)?;
    }
    Ok(())
}

#[cfg(not(test))]
mod kernel {
    use super::{prepare, Callback, Platform};

    extern "C" {
        static mut ap_startup_mailbox_state_first: u32;
        static mut ap_startup_mailbox_state_second: u32;
    }

    macro_rules! address_of {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: computes a RIP-relative address; no memory access.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    struct Kernel;

    impl Platform for Kernel {
        fn lock_owned(&mut self) -> bool {
            crate::mm::paging_smp_lock::paging_global_lock_is_owned_inner() != 0
        }
        fn record_first_state(&mut self, state: u32) {
            let address = address_of!(ap_startup_mailbox_state_first);
            // SAFETY: a 4-byte diagnostic slot exported by the startup code.
            unsafe { core::ptr::write_volatile(address as *mut u32, state) }
        }
        fn record_second_state(&mut self, state: u32) {
            let address = address_of!(ap_startup_mailbox_state_second);
            // SAFETY: a 4-byte diagnostic slot exported by the startup code.
            unsafe { core::ptr::write_volatile(address as *mut u32, state) }
        }
        fn call(&mut self, callback: u64, request: u64) -> u32 {
            // SAFETY: the request names a kernel provenance callback with the
            // `Callback` ABI; the address is nonzero and canonical.
            let function: Callback = unsafe { core::mem::transmute(callback as usize) };
            function(request)
        }
    }

    /// `ap_trampoline_prepare(RDI=AP_TRAMPOLINE_REQUEST*) -> EAX=status`.
    ///
    /// # Safety
    /// See [`prepare`].
    #[no_mangle]
    pub unsafe extern "sysv64" fn ap_trampoline_prepare(request: u64) -> u32 {
        // SAFETY: forwarded caller contract.
        unsafe { prepare(request, &mut Kernel) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec::Vec;

    #[repr(C, align(4096))]
    struct Page([u8; 4096]);

    #[repr(C, align(16))]
    struct Records {
        request: [u8; 128],
        apic: [u8; 48],
        sequence: [u8; 24],
        madt: [u8; MADT_INFO_SIZE as usize],
    }

    struct Fixture {
        image: Box<Page>,
        records: Box<Records>,
    }

    fn put32(buffer: &mut [u8], offset: u64, value: u32) {
        let o = offset as usize;
        buffer[o..o + 4].copy_from_slice(&value.to_le_bytes());
    }
    fn put16(buffer: &mut [u8], offset: u64, value: u16) {
        let o = offset as usize;
        buffer[o..o + 2].copy_from_slice(&value.to_le_bytes());
    }
    fn put64(buffer: &mut [u8], offset: u64, value: u64) {
        let o = offset as usize;
        buffer[o..o + 8].copy_from_slice(&value.to_le_bytes());
    }
    fn get32(buffer: &[u8], offset: u64) -> u32 {
        let o = offset as usize;
        u32::from_le_bytes(buffer[o..o + 4].try_into().unwrap())
    }
    fn get64(buffer: &[u8], offset: u64) -> u64 {
        let o = offset as usize;
        u64::from_le_bytes(buffer[o..o + 8].try_into().unwrap())
    }

    extern "sysv64" fn accept(_: u64) -> u32 {
        1
    }
    extern "sysv64" fn reject(_: u64) -> u32 {
        0
    }

    // xAPIC topology: BSP 0, target AP 2, one disabled slot, one online-capable.
    const PROCESSORS: [(u32, u32); 4] = [(0, 1), (2, 1), (5, 0), (7, 2)];

    impl Fixture {
        fn new() -> Self {
            let mut fixture = Fixture {
                image: Box::new(Page([0; 4096])),
                records: Box::new(Records {
                    request: [0; 128],
                    apic: [0; 48],
                    sequence: [0; 24],
                    madt: [0; MADT_INFO_SIZE as usize],
                }),
            };
            let image = fixture.image();
            let apic_address = fixture.records.apic.as_ptr() as u64;
            let sequence_address = fixture.records.sequence.as_ptr() as u64;
            let madt_address = fixture.records.madt.as_ptr() as u64;

            let h = &mut fixture.image.0[HEADER_OFFSET as usize..];
            put32(h, header::MAGIC, MAGIC);
            put16(h, header::VERSION, VERSION);
            put16(h, header::HEADER_SIZE, HEADER_SIZE);
            put32(h, header::IMAGE_SIZE, 4096);
            put32(h, header::MAILBOX_OFFSET, 64);
            put32(h, header::MAILBOX_SIZE, 80);
            put32(h, header::ENTRY_OFFSET, 144);

            let r = &mut fixture.records.request;
            put64(r, request::IMAGE_VIRTUAL, image);
            put64(r, request::IMAGE_PHYSICAL, 0x8000);
            put64(r, request::APIC_INFO, apic_address);
            put64(r, request::SEQUENCE, sequence_address);
            put64(r, request::ROOT_PHYSICAL, 0x0020_0000);
            put64(r, request::STACK_TOP, 0x7000_0000_0000);
            put64(r, request::ENTRY, 0x7000_0001_0000);
            put64(r, request::CPU_LOCAL, 0x7000_0002_0000);
            put64(r, request::LAUNCH_GENERATION, 3);
            put64(r, request::ROOT_GENERATION, 4);
            put64(r, request::VALIDATE_PAGE, accept as usize as u64);
            put64(r, request::VALIDATE_ROOT, accept as usize as u64);
            put32(r, request::VIRTUAL_ADDRESS_BITS, 48);

            let a = &mut fixture.records.apic;
            put32(a, apic::FLAGS, 0x17);
            put32(a, apic::MODE, APIC_MODE_XAPIC);
            put64(a, apic::LOCAL_APIC_BASE, 0xFEE0_0000);
            put32(a, apic::BSP_APIC_ID, 0);
            put32(a, apic::PROCESSOR_COUNT, 4);
            put32(a, apic::AP_CANDIDATE_COUNT, 2);
            put32(a, apic::ELIGIBLE_PROCESSOR_COUNT, 3);
            put64(a, apic::MADT_INFO, madt_address);

            let s = &mut fixture.records.sequence;
            put32(s, sequence::MODE, APIC_MODE_XAPIC);
            put32(s, sequence::DESTINATION_ID, 2);
            put32(s, sequence::DESTINATION_HIGH, 2 << 24);
            put32(s, sequence::INIT_ASSERT_LOW, ICR_INIT_ASSERT);
            put32(s, sequence::INIT_DEASSERT_LOW, ICR_INIT_DEASSERT);
            put32(s, sequence::STARTUP_LOW_BASE, ICR_STARTUP_BASE);

            let m = &mut fixture.records.madt;
            put32(m, madt::FLAGS, MADT_FLAG_VALID);
            put32(m, madt::PROCESSOR_COUNT, 4);
            put64(m, madt::LOCAL_APIC_ADDRESS, 0xFEE0_0000);
            for (index, (id, flags)) in PROCESSORS.iter().enumerate() {
                let slot = madt::PROCESSORS + index as u64 * 16;
                put32(m, slot + 4, *id);
                put32(m, slot + 8, *flags);
            }
            fixture
        }
        fn image(&self) -> u64 {
            self.image.0.as_ptr() as u64
        }
        fn request(&self) -> u64 {
            self.records.request.as_ptr() as u64
        }
        fn mailbox(&self) -> &[u8] {
            &self.image.0[MAILBOX_OFFSET as usize..]
        }
    }

    #[derive(Default)]
    struct Fake {
        not_owned: bool,
        states: Vec<u32>,
        calls: Vec<u64>,
        busy_after_callbacks: Option<u64>,
    }

    impl Platform for Fake {
        fn lock_owned(&mut self) -> bool {
            !self.not_owned
        }
        fn record_first_state(&mut self, state: u32) {
            self.states.push(state);
        }
        fn record_second_state(&mut self, state: u32) {
            self.states.push(state);
        }
        fn call(&mut self, callback: u64, request: u64) -> u32 {
            self.calls.push(callback);
            if let Some(mailbox) = self.busy_after_callbacks {
                // SAFETY: test mailbox inside the fixture image.
                unsafe { w32(mailbox, 2) };
            }
            let function: Callback = unsafe { core::mem::transmute(callback as usize) };
            function(request)
        }
    }

    fn run(fixture: &mut Fixture, fake: &mut Fake) -> u32 {
        // SAFETY: the fixture holds live records.
        unsafe { prepare(fixture.request(), fake) }
    }

    fn status_after(edit: impl FnOnce(&mut Fixture)) -> u32 {
        let mut fixture = Fixture::new();
        edit(&mut fixture);
        run(&mut fixture, &mut Fake::default())
    }

    #[test]
    fn canonical_widths() {
        assert!(canonical(0x0000_7FFF_FFFF_FFFF, 48));
        assert!(canonical(0xFFFF_8000_0000_0000, 48));
        assert!(!canonical(0x0000_8000_0000_0000, 48));
        assert!(canonical(0x00FF_FFFF_FFFF_FFFF, 57));
        assert!(!canonical(0x0100_0000_0000_0000, 57));
        assert!(!canonical(0, 52));
    }

    #[test]
    fn valid_request_publishes_mailbox_then_stages_sipi() {
        let mut fixture = Fixture::new();
        let mut fake = Fake::default();
        assert_eq!(run(&mut fixture, &mut fake), STATUS_OK);
        assert_eq!(fake.states, [STATE_EMPTY, STATE_EMPTY]);
        assert_eq!(fake.calls.len(), 2);
        let m = fixture.mailbox();
        assert_eq!(get32(m, mailbox::STATE), STATE_READY);
        assert_eq!(get32(m, mailbox::APIC_ID), 2);
        assert_eq!(get32(m, mailbox::MODE), APIC_MODE_XAPIC);
        assert_eq!(get32(m, mailbox::CR3_LOW), 0x0020_0000);
        assert_eq!(get32(m, mailbox::VIRTUAL_ADDRESS_BITS), 48);
        assert_eq!(get32(m, mailbox::FLAGS), FLAG_NXE);
        assert_eq!(get64(m, mailbox::STACK_TOP), 0x7000_0000_0000);
        assert_eq!(get64(m, mailbox::ENTRY), 0x7000_0001_0000);
        assert_eq!(get64(m, mailbox::CPU_LOCAL), 0x7000_0002_0000);
        assert_eq!(get64(m, mailbox::LAUNCH_GENERATION), 3);
        assert_eq!(get64(m, mailbox::ROOT_GENERATION), 4);
        assert_eq!(get64(m, mailbox::LOCAL_APIC_BASE), 0xFEE0_0000);
        assert_eq!(get32(&fixture.records.sequence, sequence::STARTUP_LOW_BASE), 0x608);
    }

    #[test]
    fn x2apic_destination_must_match_high_word() {
        let status = status_after(|f| {
            put32(&mut f.records.apic, apic::FLAGS, 0x1F);
            put32(&mut f.records.apic, apic::MODE, APIC_MODE_X2APIC);
            put32(&mut f.records.sequence, sequence::MODE, APIC_MODE_X2APIC);
            put32(&mut f.records.sequence, sequence::DESTINATION_HIGH, 2);
        });
        assert_eq!(status, STATUS_OK);
        let status = status_after(|f| {
            put32(&mut f.records.apic, apic::FLAGS, 0x1F);
            put32(&mut f.records.apic, apic::MODE, APIC_MODE_X2APIC);
            put32(&mut f.records.sequence, sequence::MODE, APIC_MODE_X2APIC);
        });
        assert_eq!(status, STATUS_STATE);
    }

    #[test]
    fn rejects_bad_request_pointer_without_touching_lock() {
        let mut fake = Fake { not_owned: true, ..Fake::default() };
        // SAFETY: rejected before any access.
        assert_eq!(unsafe { prepare(0, &mut fake) }, STATUS_INVALID);
        assert_eq!(unsafe { prepare(8, &mut fake) }, STATUS_INVALID);
    }

    #[test]
    fn requires_owned_lock() {
        let mut fixture = Fixture::new();
        let mut fake = Fake { not_owned: true, ..Fake::default() };
        assert_eq!(run(&mut fixture, &mut fake), STATUS_STATE);
        assert_eq!(get32(fixture.mailbox(), mailbox::STATE), STATE_EMPTY);
    }

    #[test]
    fn request_field_failures() {
        let cases: [(u64, u64, u32); 12] = [
            (request::FLAGS, 1, STATUS_INVALID),
            (request::RESERVED, 1, STATUS_INVALID),
            (request::IMAGE_VIRTUAL, 0, STATUS_INVALID),
            (request::IMAGE_PHYSICAL, 0, STATUS_RANGE),
            (request::IMAGE_PHYSICAL, 0x8800, STATUS_INVALID),
            (request::IMAGE_PHYSICAL, 0x10_0000, STATUS_RANGE),
            (request::ROOT_PHYSICAL, 0, STATUS_RANGE),
            (request::ROOT_PHYSICAL, 0x1_0000_0000, STATUS_UNSUPPORTED),
            (request::ROOT_PHYSICAL, 0x8000, STATUS_RANGE),
            (request::STACK_TOP, 0x7000_0000_0008, STATUS_INVALID),
            (request::ENTRY, 0x0000_8000_0000_0000, STATUS_INVALID),
            (request::ROOT_GENERATION, 0, STATUS_INVALID),
        ];
        for (field, value, expected) in cases {
            let status = status_after(|f| put64(&mut f.records.request, field, value));
            assert_eq!(status, expected, "field {field} value {value:#x}");
        }
        let status = status_after(|f| put32(&mut f.records.request, request::VIRTUAL_ADDRESS_BITS, 52));
        assert_eq!(status, STATUS_UNSUPPORTED);
    }

    #[test]
    fn overlapping_records_are_rejected() {
        let status = status_after(|f| {
            let request = f.request();
            put64(&mut f.records.request, request::APIC_INFO, request + 64);
        });
        assert_eq!(status, STATUS_INVALID);
        let status = status_after(|f| {
            let apic = f.records.apic.as_ptr() as u64;
            put64(&mut f.records.request, request::SEQUENCE, apic + 8);
        });
        assert_eq!(status, STATUS_INVALID);
        let status = status_after(|f| {
            let request = f.request();
            put64(&mut f.records.apic, apic::MADT_INFO, request);
        });
        assert_eq!(status, STATUS_STATE);
    }

    #[test]
    fn header_and_busy_mailbox() {
        let status = status_after(|f| put32(&mut f.image.0, HEADER_OFFSET + header::ENTRY_OFFSET, 148));
        assert_eq!(status, STATUS_STATE);
        let mut fixture = Fixture::new();
        put32(&mut fixture.image.0, MAILBOX_OFFSET + mailbox::STATE, 3);
        let mut fake = Fake::default();
        assert_eq!(run(&mut fixture, &mut fake), STATUS_BUSY);
        assert_eq!(fake.states, [3]);
        assert!(fake.calls.is_empty());
    }

    #[test]
    fn mailbox_claimed_during_callbacks_is_busy_and_unstaged() {
        let mut fixture = Fixture::new();
        let mut fake = Fake {
            busy_after_callbacks: Some(fixture.image() + MAILBOX_OFFSET),
            ..Fake::default()
        };
        assert_eq!(run(&mut fixture, &mut fake), STATUS_BUSY);
        assert_eq!(fake.states, [STATE_EMPTY, 2]);
        assert_eq!(get32(&fixture.records.sequence, sequence::STARTUP_LOW_BASE), ICR_STARTUP_BASE);
    }

    #[test]
    fn callbacks_must_exist_and_accept() {
        let status = status_after(|f| put64(&mut f.records.request, request::VALIDATE_ROOT, 0));
        assert_eq!(status, STATUS_CALLBACK);
        let status =
            status_after(|f| put64(&mut f.records.request, request::VALIDATE_PAGE, reject as usize as u64));
        assert_eq!(status, STATUS_CALLBACK);
    }

    #[test]
    fn apic_and_sequence_failures() {
        assert_eq!(status_after(|f| put64(&mut f.records.apic, apic::LOCAL_APIC_BASE, 1 << 36)), STATUS_UNSUPPORTED);
        assert_eq!(status_after(|f| put32(&mut f.records.apic, apic::FLAGS, 0x13)), STATUS_STATE);
        assert_eq!(status_after(|f| put32(&mut f.records.apic, apic::FLAGS, 0x1F)), STATUS_STATE);
        assert_eq!(status_after(|f| put32(&mut f.records.sequence, sequence::DESTINATION_ID, 0)), STATUS_INVALID);
        assert_eq!(status_after(|f| put32(&mut f.records.sequence, sequence::DESTINATION_ID, 0x100)), STATUS_UNSUPPORTED);
        assert_eq!(status_after(|f| put32(&mut f.records.sequence, sequence::STARTUP_LOW_BASE, 0x608)), STATUS_STATE);
    }

    #[test]
    fn madt_inventory_failures() {
        // Duplicate enabled APIC ID.
        assert_eq!(status_after(|f| put32(&mut f.records.madt, madt::PROCESSORS + 3 * 16 + 4, 2)), STATUS_STATE);
        // A duplicate of a disabled slot is allowed.
        assert_eq!(status_after(|f| put32(&mut f.records.madt, madt::PROCESSORS + 3 * 16 + 4, 5)), STATUS_OK);
        // Target only online-capable.
        assert_eq!(status_after(|f| put32(&mut f.records.madt, madt::PROCESSORS + 16 + 8, 2)), STATUS_STATE);
        // Bad processor type.
        assert_eq!(status_after(|f| put32(&mut f.records.madt, madt::PROCESSORS + 12, 1)), STATUS_STATE);
        // Truncated inventory.
        assert_eq!(status_after(|f| put32(&mut f.records.madt, madt::FLAGS, 9)), STATUS_STATE);
        // Counts disagree with the APIC record.
        assert_eq!(status_after(|f| put32(&mut f.records.apic, apic::AP_CANDIDATE_COUNT, 3)), STATUS_STATE);
        assert_eq!(status_after(|f| put64(&mut f.records.madt, madt::LOCAL_APIC_ADDRESS, 0xFEC0_0000)), STATUS_STATE);
    }
}
