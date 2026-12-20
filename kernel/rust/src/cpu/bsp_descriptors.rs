//! `arch_init_descriptors()`: install the BSP's own GDT, TSS and IDT.
//!
//! The TSS gets RSP0 at `privilege_stack_top` and three IST stacks: IST1
//! for double faults, IST2 for NMIs and IST3 for machine checks, so those
//! never depend on a damaged current stack. The 16-byte TSS descriptor and
//! the GDTR and IDTR bases are written at run time because the flat image
//! has no relocations. The whole IDT is built before any descriptor table
//! changes: every vector first gets the fatal `isr_default`, then vectors
//! 0-31 get their exception stubs, 32 the BSP timer, 33 the AP timer, 0x80
//! the one DPL3 gate (`isr_user_syscall`) and 0xF1 the TLB-shootdown IPI.
//! Only then are the GDT, CS and data segments (FS/GS null), TR and IDT
//! loaded, keeping the firmware IDT live for as short as possible.

use super::idt_gate::gate;

pub const IDT_ENTRIES: usize = 256;
pub const BSP_TIMER_VECTOR: usize = 32;
pub const AP_TIMER_VECTOR: usize = 33;
pub const USER_SYSCALL_VECTOR: usize = 0x80;
pub const TLB_IPI_VECTOR: usize = 0xF1;
pub const USER_GATE_ATTR: u8 = 0xEE;

/// The IST slot for an exception vector: 1 double fault, 2 NMI, 3 machine
/// check, else the current stack.
pub const fn ist_for(vector: usize) -> u8 {
    match vector {
        8 => 1,
        2 => 2,
        18 => 3,
        _ => 0,
    }
}

/// Entry stub addresses.
pub struct Stubs {
    pub exceptions: [u64; 32],
    pub default: u64,
    pub bsp_timer: u64,
    pub ap_timer: u64,
    pub user_syscall: u64,
    pub tlb_ipi: u64,
}

/// Fill the whole IDT.
pub fn build_idt(idt: &mut [[u8; 16]; IDT_ENTRIES], stubs: &Stubs) {
    for entry in idt.iter_mut() {
        *entry = gate(stubs.default, 0);
    }
    for (vector, (entry, &stub)) in idt.iter_mut().zip(stubs.exceptions.iter()).enumerate() {
        *entry = gate(stub, ist_for(vector));
    }
    let mut set = |vector: usize, handler: u64| {
        if let Some(entry) = idt.get_mut(vector) {
            *entry = gate(handler, 0);
        }
    };
    set(BSP_TIMER_VECTOR, stubs.bsp_timer);
    set(AP_TIMER_VECTOR, stubs.ap_timer);
    set(USER_SYSCALL_VECTOR, stubs.user_syscall);
    set(TLB_IPI_VECTOR, stubs.tlb_ipi);
    if let Some(entry) = idt.get_mut(USER_SYSCALL_VECTOR) {
        entry[5] = USER_GATE_ATTR;
    }
}

/// The 16-byte available 64-bit TSS descriptor for a TSS at `tss`.
pub const fn tss_descriptor(tss: u64) -> [u8; 16] {
    let limit = (104u16 - 1).to_le_bytes();
    let base = tss.to_le_bytes();
    [limit[0], limit[1], base[0], base[1], base[2], 0x89, 0, base[3], base[4], base[5], base[6], base[7], 0, 0, 0, 0]
}

/// The 104-byte TSS: RSP0, IST1-3 and the I/O map base past the segment.
pub fn tss(rsp0: u64, ist: [u64; 3]) -> [u8; 104] {
    let mut bytes = [0u8; 104];
    let mut put = |at: usize, value: u64| {
        if let Some(slot) = bytes.get_mut(at..at + 8) {
            slot.copy_from_slice(&value.to_le_bytes());
        }
    };
    put(4, rsp0);
    for (slot, value) in ist.iter().enumerate() {
        put(36 + slot * 8, *value);
    }
    if let Some(slot) = bytes.get_mut(102..104) {
        slot.copy_from_slice(&104u16.to_le_bytes());
    }
    bytes
}

#[cfg(target_os = "none")]
mod kernel {
    use super::*;

    extern "C" {
        static tss64: u8;
        static gdt_tss_descriptor: u8;
        static gdtr: u8;
        static idtr: u8;
        static gdt64: u8;
        static idt_table: u8;
        static privilege_stack_top: u8;
        static double_fault_stack_top: u8;
        static nmi_stack_top: u8;
        static machine_check_stack_top: u8;
    }

    extern "sysv64" {
        fn isr_0(); fn isr_1(); fn isr_2(); fn isr_3(); fn isr_4(); fn isr_5(); fn isr_6(); fn isr_7();
        fn isr_8(); fn isr_9(); fn isr_10(); fn isr_11(); fn isr_12(); fn isr_13(); fn isr_14(); fn isr_15();
        fn isr_16(); fn isr_17(); fn isr_18(); fn isr_19(); fn isr_20(); fn isr_21(); fn isr_22(); fn isr_23();
        fn isr_24(); fn isr_25(); fn isr_26(); fn isr_27(); fn isr_28(); fn isr_29(); fn isr_30(); fn isr_31();
        fn isr_default();
        fn isr_timer_irq32();
        fn isr_ap_timer_irq33();
        fn isr_user_syscall();
        fn isr_tlb_ipi();
    }

    /// A symbol's PC-relative address; the flat image allows no absolute
    /// relocations.
    macro_rules! address {
        ($symbol:path) => {{
            let address: u64;
            // SAFETY: LEA only computes the address.
            unsafe {
                core::arch::asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            address
        }};
    }

    fn stubs() -> Stubs {
        Stubs {
            exceptions: [
                address!(isr_0), address!(isr_1), address!(isr_2), address!(isr_3),
                address!(isr_4), address!(isr_5), address!(isr_6), address!(isr_7),
                address!(isr_8), address!(isr_9), address!(isr_10), address!(isr_11),
                address!(isr_12), address!(isr_13), address!(isr_14), address!(isr_15),
                address!(isr_16), address!(isr_17), address!(isr_18), address!(isr_19),
                address!(isr_20), address!(isr_21), address!(isr_22), address!(isr_23),
                address!(isr_24), address!(isr_25), address!(isr_26), address!(isr_27),
                address!(isr_28), address!(isr_29), address!(isr_30), address!(isr_31),
            ],
            default: address!(isr_default),
            bsp_timer: address!(isr_timer_irq32),
            ap_timer: address!(isr_ap_timer_irq33),
            user_syscall: address!(isr_user_syscall),
            tlb_ipi: address!(isr_tlb_ipi),
        }
    }

    /// See the module documentation.
    #[no_mangle]
    pub extern "sysv64" fn arch_init_descriptors() {
        let tss = address!(tss64);
        let gdtr_image = address!(gdtr);
        let idtr_image = address!(idtr);
        let idt = address!(idt_table);
        // SAFETY: the BSP owns these resident tables before any of them is
        // loaded; each write stays inside its resident table.
        unsafe {
            (tss as *mut [u8; 104]).write_unaligned(super::tss(
                address!(privilege_stack_top),
                [address!(double_fault_stack_top), address!(nmi_stack_top), address!(machine_check_stack_top)],
            ));
            (address!(gdt_tss_descriptor) as *mut [u8; 16]).write_unaligned(tss_descriptor(tss));
            ((gdtr_image + 2) as *mut u64).write_unaligned(address!(gdt64));
            ((idtr_image + 2) as *mut u64).write_unaligned(idt);
            build_idt(&mut *(idt as *mut [[u8; 16]; IDT_ENTRIES]), &stubs());
            core::arch::asm!(
                "lgdt [{gdtr}]",
                "push 0x08",
                "lea {scratch}, [rip + 2f]",
                "push {scratch}",
                ".byte 0x48, 0xcb", // retfq: reload CS
                "2:",
                "mov {scratch:e}, 0x10",
                "mov ds, {scratch:x}",
                "mov es, {scratch:x}",
                "mov ss, {scratch:x}",
                // Firmware FS/GS selectors may name its retired GDT.
                "xor {scratch:e}, {scratch:e}",
                "mov fs, {scratch:x}",
                "mov gs, {scratch:x}",
                "mov {scratch:e}, 0x28",
                "ltr {scratch:x}",
                "lidt [{idtr}]",
                gdtr = in(reg) gdtr_image,
                idtr = in(reg) idtr_image,
                scratch = out(reg) _,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stubs() -> Stubs {
        let mut exceptions = [0u64; 32];
        for (vector, stub) in exceptions.iter_mut().enumerate() {
            *stub = 0xFFFF_8000_0001_0000 + vector as u64 * 0x10;
        }
        Stubs {
            exceptions,
            default: 0xFFFF_8000_0002_0000,
            bsp_timer: 0xFFFF_8000_0003_0000,
            ap_timer: 0xFFFF_8000_0003_0100,
            user_syscall: 0xFFFF_8000_0004_0000,
            tlb_ipi: 0xFFFF_8000_0005_0000,
        }
    }

    #[test]
    fn every_vector_has_the_right_handler_stack_and_privilege() {
        let stubs = stubs();
        let mut idt = Box::new([[0xAAu8; 16]; IDT_ENTRIES]);
        build_idt(&mut idt, &stubs);
        for (vector, entry) in idt.iter().enumerate() {
            let (handler, ist, attr) = match vector {
                0..=31 => (stubs.exceptions[vector], ist_for(vector), 0x8E),
                BSP_TIMER_VECTOR => (stubs.bsp_timer, 0, 0x8E),
                AP_TIMER_VECTOR => (stubs.ap_timer, 0, 0x8E),
                USER_SYSCALL_VECTOR => (stubs.user_syscall, 0, USER_GATE_ATTR),
                TLB_IPI_VECTOR => (stubs.tlb_ipi, 0, 0x8E),
                _ => (stubs.default, 0, 0x8E),
            };
            let mut expected = gate(handler, ist);
            expected[5] = attr;
            assert_eq!(*entry, expected, "vector {vector}");
        }
        let ists: Vec<_> = (0..32).filter(|&v| ist_for(v) != 0).map(|v| (v, ist_for(v))).collect();
        assert_eq!(ists, [(2, 2), (8, 1), (18, 3)]);
        let dpl3 = idt.iter().filter(|entry| entry[5] == USER_GATE_ATTR).count();
        assert_eq!(dpl3, 1, "0x80 is the only user-callable gate");
    }

    #[test]
    fn tss_and_its_descriptor() {
        let bytes = tss(0x9000, [0xA000, 0xB000, 0xC000]);
        let word = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
        assert_eq!((word(4), word(36), word(44), word(52)), (0x9000, 0xA000, 0xB000, 0xC000));
        assert_eq!(u16::from_le_bytes([bytes[102], bytes[103]]), 104);
        assert!(bytes[60..102].iter().all(|&b| b == 0));
        let descriptor = tss_descriptor(0xFFFF_8000_1234_5678);
        assert_eq!(descriptor, [0x67, 0, 0x78, 0x56, 0x34, 0x89, 0, 0x12, 0x00, 0x80, 0xFF, 0xFF, 0, 0, 0, 0]);
    }
}
