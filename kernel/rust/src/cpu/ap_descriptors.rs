//! `arch_init_ap_descriptors(RDI=AP_TRAMPOLINE_CPU_LOCAL*, RSI=stack top)
//! -> EAX=0|1`: install an AP's permanent descriptor state.
//!
//! The AP gets a private seven-slot GDT (ring-0 and ring-3 code and data
//! plus its own TSS) and a TSS whose RSP0 is the top of its 16-KiB bootstrap
//! stack and whose IST1-3 are the three 4-KiB slices below it, all in its
//! CPU-local record. It loads that GDT, reloads CS and the data segments
//! (FS and GS null), loads TR, then loads the shared, immutable `idt_table`.
//! Each step is read back: TR must be the busy TSS, the user descriptors
//! intact and GDTR/IDTR exactly as loaded. IF must stay clear, and the stack
//! top must match the record's. Returns 0 on success, else 1.

pub const KERNEL_CS_SELECTOR: u16 = 0x08;
pub const KERNEL_DS_SELECTOR: u16 = 0x10;
pub const TSS_SELECTOR: u16 = 0x28;
pub const GDT_BYTES: u16 = 56;
pub const IDT_BYTES: u16 = 256 * 16;
pub const GDT_CODE_DESCRIPTOR: u64 = 0x00AF_9B00_0000_FFFF;
pub const GDT_DATA_DESCRIPTOR: u64 = 0x00CF_9300_0000_FFFF;
pub const GDT_USER_CODE_DESCRIPTOR: u64 = 0x00AF_FB00_0000_FFFF;
pub const GDT_USER_DATA_DESCRIPTOR: u64 = 0x00CF_F300_0000_FFFF;
pub const TSS_ACCESS_AVAILABLE: u8 = 0x89;
pub const TSS_ACCESS_BUSY: u8 = 0x8B;
pub const TSS_SIZE: u16 = 104;
pub const TSS_STACK_BYTES: u64 = 16384;
const INTERRUPT_FLAG: u64 = 1 << 9;

/// `AP_TRAMPOLINE_CPU_LOCAL` fields.
pub mod local {
    pub const STACK_TOP: u64 = 24;
    pub const GDT: u64 = 40;
    pub const TSS: u64 = 96;
    pub const GDTR: u64 = 200;
    pub const IDTR: u64 = 210;
    pub const SIZE: u64 = 336;
}

const GDT_USER_DATA: u64 = 24;
const GDT_USER_CODE: u64 = 32;
const GDT_TSS: u64 = 40;
const TSS_RSP0: u64 = 4;
const TSS_IST1: u64 = 36;
const TSS_IO_MAP_BASE: u64 = 102;

// SAFETY (helpers): callers pass addresses inside a live CPU-local record.
unsafe fn w8(address: u64, value: u8) {
    // SAFETY: see above.
    unsafe { core::ptr::write_volatile(address as *mut u8, value) }
}
unsafe fn w16(address: u64, value: u16) {
    // SAFETY: see above.
    unsafe { core::ptr::write_unaligned(address as *mut u16, value) }
}
unsafe fn w32(address: u64, value: u32) {
    // SAFETY: see above.
    unsafe { core::ptr::write_unaligned(address as *mut u32, value) }
}
unsafe fn w64(address: u64, value: u64) {
    // SAFETY: see above.
    unsafe { core::ptr::write_unaligned(address as *mut u64, value) }
}
unsafe fn r8(address: u64) -> u8 {
    // SAFETY: see above.
    unsafe { core::ptr::read_volatile(address as *const u8) }
}
unsafe fn r16(address: u64) -> u16 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u16) }
}
unsafe fn r64(address: u64) -> u64 {
    // SAFETY: see above.
    unsafe { core::ptr::read_unaligned(address as *const u64) }
}

/// Write the private GDT, TSS and GDTR image; `false` for a zero stack top.
///
/// # Safety
/// `cpu` is a live, writable `AP_TRAMPOLINE_CPU_LOCAL`.
pub unsafe fn build_tables(cpu: u64) -> bool {
    let gdt = cpu + local::GDT;
    let tss = cpu + local::TSS;
    // SAFETY: every write is inside the record's GDT, TSS and GDTR fields.
    unsafe {
        w64(gdt, 0);
        w64(gdt + 8, GDT_CODE_DESCRIPTOR);
        w64(gdt + 16, GDT_DATA_DESCRIPTOR);
        w64(gdt + GDT_USER_DATA, GDT_USER_DATA_DESCRIPTOR);
        w64(gdt + GDT_USER_CODE, GDT_USER_CODE_DESCRIPTOR);
        // 16-byte available 64-bit TSS descriptor for this CPU's TSS.
        let descriptor = gdt + GDT_TSS;
        w16(descriptor, TSS_SIZE - 1);
        w16(descriptor + 2, tss as u16);
        w8(descriptor + 4, (tss >> 16) as u8);
        w8(descriptor + 5, TSS_ACCESS_AVAILABLE);
        w8(descriptor + 6, 0);
        w8(descriptor + 7, (tss >> 24) as u8);
        w32(descriptor + 8, (tss >> 32) as u32);
        w32(descriptor + 12, 0);

        // Zero every reserved TSS field before publishing the stacks.
        core::ptr::write_bytes(tss as *mut u8, 0, usize::from(TSS_SIZE));
        let top = r64(cpu + local::STACK_TOP);
        if top == 0 {
            return false;
        }
        w64(tss + TSS_RSP0, top);
        for slot in 0..3u64 {
            w64(tss + TSS_IST1 + slot * 8, top - (slot + 1) * (TSS_STACK_BYTES / 4));
        }
        w16(tss + TSS_IO_MAP_BASE, TSS_SIZE);
        // The GDTR image lives beside the private GDT and TSS.
        w16(cpu + local::GDTR, GDT_BYTES - 1);
        w64(cpu + local::GDTR + 2, gdt);
    }
    true
}

/// After LTR: TR is the busy TSS and the user descriptors are intact.
///
/// # Safety
/// As for [`build_tables`].
pub unsafe fn loaded_tss_valid(cpu: u64, task_register: u16) -> bool {
    let gdt = cpu + local::GDT;
    // SAFETY: fields of the live record.
    unsafe {
        task_register == TSS_SELECTOR
            && r8(gdt + GDT_TSS + 5) == TSS_ACCESS_BUSY
            && r64(gdt + GDT_USER_DATA) == GDT_USER_DATA_DESCRIPTOR
            && r64(gdt + GDT_USER_CODE) == GDT_USER_CODE_DESCRIPTOR
    }
}

/// A descriptor-table register image at `image` is `(limit, base)`.
///
/// # Safety
/// `image` holds 10 readable bytes.
pub unsafe fn register_is(image: u64, limit: u16, base: u64) -> bool {
    // SAFETY: forwarded.
    unsafe { r16(image) == limit && r64(image + 2) == base }
}

/// Write the IDTR image for `idt`.
///
/// # Safety
/// As for [`build_tables`].
pub unsafe fn write_idtr(cpu: u64, idt: u64) {
    // SAFETY: the record's IDTR field.
    unsafe {
        w16(cpu + local::IDTR, IDT_BYTES - 1);
        w64(cpu + local::IDTR + 2, idt);
    }
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "C" {
        static idt_table: u8;
    }

    /// See the module documentation.
    ///
    /// # Safety
    /// `cpu` is this AP's live CPU-local record; IF is clear.
    #[no_mangle]
    pub unsafe extern "sysv64" fn arch_init_ap_descriptors(cpu: u64, stack_top: u64) -> u32 {
        if cpu == 0 || stack_top == 0 {
            return 1;
        }
        // SAFETY: the live record's stack-top field.
        if unsafe { r64(cpu + local::STACK_TOP) } != stack_top {
            return 1;
        }
        let rflags: u64;
        // SAFETY: reads RFLAGS only.
        unsafe { core::arch::asm!("pushfq", "pop {}", out(reg) rflags, options(preserves_flags)) };
        if rflags & INTERRUPT_FLAG != 0 {
            return 1;
        }
        // SAFETY: forwarded caller contract.
        if !unsafe { build_tables(cpu) } {
            return 1;
        }
        let gdtr = cpu + local::GDTR;
        let task_register: u16;
        // SAFETY: loads this CPU's private GDT, reloads CS through a far
        // return and the data segments (FS/GS null), then loads its TSS.
        unsafe {
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push {cs}",
                "lea {scratch}, [rip + 2f]",
                "push {scratch}",
                ".byte 0x48, 0xcb", // retfq
                "2:",
                "mov {scratch:x}, {ds}",
                "mov ds, {scratch:x}",
                "mov es, {scratch:x}",
                "mov ss, {scratch:x}",
                "xor {scratch:e}, {scratch:e}",
                "mov fs, {scratch:x}",
                "mov gs, {scratch:x}",
                "mov {scratch:x}, {tss}",
                "ltr {scratch:x}",
                "str {scratch:x}",
                gdtr = in(reg) gdtr,
                cs = const KERNEL_CS_SELECTOR as u64,
                ds = const KERNEL_DS_SELECTOR,
                tss = const TSS_SELECTOR,
                scratch = out(reg) _,
            );
            core::arch::asm!("str {0:x}", out(reg) task_register, options(nomem, nostack, preserves_flags));
        }
        // SAFETY: the live record.
        if !unsafe { loaded_tss_valid(cpu, task_register) } {
            return 1;
        }
        // SAFETY: SGDT rewrites the record's 10-byte GDTR image.
        unsafe { core::arch::asm!("sgdt [{}]", in(reg) gdtr, options(nostack, preserves_flags)) };
        // SAFETY: the record's GDTR image.
        if !unsafe { register_is(gdtr, GDT_BYTES - 1, cpu + local::GDT) } {
            return 1;
        }
        let idt: u64;
        // SAFETY: LEA computes the shared IDT's PC-relative address.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) idt, sym idt_table, options(nomem, nostack, preserves_flags));
        }
        let idtr = cpu + local::IDTR;
        // SAFETY: loads the shared, immutable IDT and reads it back.
        unsafe {
            write_idtr(cpu, idt);
            core::arch::asm!("lidt [{0}]", "sidt [{0}]", in(reg) idtr, options(nostack, preserves_flags));
            if !register_is(idtr, IDT_BYTES - 1, idt) {
                return 1;
            }
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[repr(C, align(16))]
    struct Record([u8; local::SIZE as usize]);

    fn record(top: u64) -> Box<Record> {
        let mut record = Box::new(Record([0xAA; local::SIZE as usize]));
        record.0[24..32].copy_from_slice(&top.to_le_bytes());
        record
    }

    fn u64_at(bytes: &[u8], at: usize) -> u64 {
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    }

    #[test]
    fn tables_hold_the_private_gdt_tss_and_gdtr() {
        let record = record(0x7000_4000);
        let cpu = record.0.as_ptr() as u64;
        assert!(unsafe { build_tables(cpu) });
        let bytes = &record.0;
        let gdt = &bytes[40..96];
        assert_eq!(u64_at(gdt, 0), 0);
        assert_eq!(u64_at(gdt, 8), GDT_CODE_DESCRIPTOR);
        assert_eq!(u64_at(gdt, 16), GDT_DATA_DESCRIPTOR);
        assert_eq!(u64_at(gdt, 24), GDT_USER_DATA_DESCRIPTOR);
        assert_eq!(u64_at(gdt, 32), GDT_USER_CODE_DESCRIPTOR);
        let tss = cpu + local::TSS;
        let descriptor = &gdt[40..56];
        assert_eq!(u16::from_le_bytes([descriptor[0], descriptor[1]]), 103);
        let base = u64::from(u16::from_le_bytes([descriptor[2], descriptor[3]]))
            | u64::from(descriptor[4]) << 16
            | u64::from(descriptor[7]) << 24
            | u64::from(u32::from_le_bytes(descriptor[8..12].try_into().unwrap())) << 32;
        assert_eq!(base, tss);
        assert_eq!((descriptor[5], descriptor[6]), (TSS_ACCESS_AVAILABLE, 0));
        assert_eq!(&descriptor[12..16], &[0; 4]);
        let tss_bytes = &bytes[96..200];
        assert_eq!(u64_at(tss_bytes, 4), 0x7000_4000);
        assert_eq!(u64_at(tss_bytes, 36), 0x7000_3000);
        assert_eq!(u64_at(tss_bytes, 44), 0x7000_2000);
        assert_eq!(u64_at(tss_bytes, 52), 0x7000_1000);
        assert_eq!(u16::from_le_bytes([tss_bytes[102], tss_bytes[103]]), 104);
        assert!(tss_bytes[60..102].iter().all(|&b| b == 0) && tss_bytes[..4].iter().all(|&b| b == 0));
        assert!(unsafe { register_is(cpu + local::GDTR, 55, cpu + local::GDT) });
        assert_eq!(bytes[220], 0xAA, "nothing past the IDTR is written");
    }

    #[test]
    fn a_zero_stack_top_is_rejected() {
        let record = record(0);
        assert!(!unsafe { build_tables(record.0.as_ptr() as u64) });
    }

    #[test]
    fn the_loaded_tss_must_be_busy_with_intact_user_descriptors() {
        let mut record = record(0x7000_4000);
        let cpu = record.0.as_ptr() as u64;
        assert!(unsafe { build_tables(cpu) });
        assert!(!unsafe { loaded_tss_valid(cpu, TSS_SELECTOR) }, "still available");
        record.0[40 + 45] = TSS_ACCESS_BUSY;
        assert!(unsafe { loaded_tss_valid(cpu, TSS_SELECTOR) });
        assert!(!unsafe { loaded_tss_valid(cpu, 0x30) });
        record.0[40 + 29] = 0x93; // DPL0 data in the user slot
        assert!(!unsafe { loaded_tss_valid(cpu, TSS_SELECTOR) });
        unsafe { write_idtr(cpu, 0xFFFF_8000_0010_0000) };
        assert!(unsafe { register_is(cpu + local::IDTR, 4095, 0xFFFF_8000_0010_0000) });
    }
}
