//! Resident BSP tables and stack storage. The flat loader clears the BSS
//! before loading any of these addresses into the processor.

use super::ap_descriptors::{GDT_CODE_DESCRIPTOR, GDT_DATA_DESCRIPTOR, TSS_STACK_BYTES};
use super::user_descriptors::{
    GDT_BYTES, GDT_TSS_OFFSET, GDT_USER32_CODE_DESCRIPTOR, GDT_USER_CODE_DESCRIPTOR, GDT_USER_DATA_DESCRIPTOR,
    IDT_BYTES, TSS_SIZE,
};

/// The entries from 8 on are the TSS, two for Linux's LDT and those of the running thread.
const BOOT_GDT: [u64; 16] = [
    0, GDT_CODE_DESCRIPTOR, GDT_DATA_DESCRIPTOR, 0,
    GDT_USER32_CODE_DESCRIPTOR, GDT_USER_DATA_DESCRIPTOR, GDT_USER_CODE_DESCRIPTOR, 0,
    0, 0, 0, 0, 0, 0, 0, 0,
];

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct TableRegister {
    limit: u16,
    base: u64,
}

impl TableRegister {
    const fn new(bytes: u16) -> Self {
        Self { limit: bytes - 1, base: 0 }
    }
}

#[repr(C, align(16))]
pub struct Table<const N: usize>([u8; N]);

#[repr(C, align(4096))]
pub struct Stack([u8; TSS_STACK_BYTES as usize]);

const _: () = {
    assert!(core::mem::size_of_val(&BOOT_GDT) == GDT_BYTES as usize);
    assert!(GDT_TSS_OFFSET == 64);
    assert!(core::mem::size_of::<TableRegister>() == 10);
    assert!(core::mem::size_of::<Stack>() == 16384);
};

#[no_mangle]
pub static mut gdt64: [u64; 16] = BOOT_GDT;
#[no_mangle]
pub static mut gdtr: TableRegister = TableRegister::new(GDT_BYTES);
#[no_mangle]
pub static mut idtr: TableRegister = TableRegister::new(IDT_BYTES);
pub static mut IDT_TABLE: Table<{ IDT_BYTES as usize }> = Table([0; IDT_BYTES as usize]);
#[no_mangle]
pub static mut tss64: Table<{ TSS_SIZE as usize }> = Table([0; TSS_SIZE as usize]);

// The linker script names the high ends of these stacks.
#[no_mangle]
pub static mut privilege_stack_bottom: Stack = Stack([0; TSS_STACK_BYTES as usize]);
#[no_mangle]
pub static mut double_fault_stack_bottom: Stack = Stack([0; TSS_STACK_BYTES as usize]);
#[no_mangle]
pub static mut nmi_stack_bottom: Stack = Stack([0; TSS_STACK_BYTES as usize]);
#[no_mangle]
pub static mut machine_check_stack_bottom: Stack = Stack([0; TSS_STACK_BYTES as usize]);

pub static KERNEL_BREAKPOINT_COUNT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selectors_resolve_to_flat_segments_before_loading_the_tss() {
        let [null, code, data, _, user32_code, user_data, user_code, rest @ ..] = BOOT_GDT;
        assert_eq!((null, rest), (0, [0; 9]));
        assert_eq!(user32_code, 0x00CF_FB00_0000_FFFF);
        assert_eq!((code, data), (0x00AF_9B00_0000_FFFF, 0x00CF_9300_0000_FFFF));
        assert_eq!((user_data, user_code), (0x00CF_F300_0000_FFFF, 0x00AF_FB00_0000_FFFF));
        for (register, expected) in [
            (TableRegister::new(GDT_BYTES), 127), (TableRegister::new(IDT_BYTES), 4095),
        ] {
            let TableRegister { limit, base } = register;
            assert_eq!((limit, base), (expected, 0));
        }
    }

    #[test]
    fn privilege_and_emergency_stacks_are_disjoint_and_page_aligned() {
        let mut bases = [
            core::ptr::addr_of!(privilege_stack_bottom) as usize,
            core::ptr::addr_of!(double_fault_stack_bottom) as usize,
            core::ptr::addr_of!(nmi_stack_bottom) as usize,
            core::ptr::addr_of!(machine_check_stack_bottom) as usize,
        ];
        bases.sort_unstable();
        assert!(bases.iter().all(|base| base % 4096 == 0));
        assert!(bases.windows(2).all(|pair| pair[1] - pair[0] >= 16384));
    }
}
