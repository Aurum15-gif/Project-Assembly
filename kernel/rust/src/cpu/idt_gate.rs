//! `idt_set_gate(RDI=IDT entry, RSI=handler, EDX=IST index 0..7)`: write one
//! 16-byte ring-0 64-bit interrupt gate in the kernel code segment.

pub const KERNEL_CS_SELECTOR: u16 = 0x08;
/// Present, DPL0, 64-bit interrupt gate.
pub const INTERRUPT_GATE_ATTR: u8 = 0x8E;

/// The gate descriptor bytes for `handler` on IST slot `ist` (0 = current
/// stack). Only the low three bits of `ist` are meaningful to the CPU; the
/// byte is stored as given, as before.
pub const fn gate(handler: u64, ist: u8) -> [u8; 16] {
    let offset = handler.to_le_bytes();
    let selector = KERNEL_CS_SELECTOR.to_le_bytes();
    [
        offset[0], offset[1], selector[0], selector[1], ist, INTERRUPT_GATE_ATTR, offset[2], offset[3],
        offset[4], offset[5], offset[6], offset[7], 0, 0, 0, 0,
    ]
}

/// See the module documentation.
///
/// # Safety
/// `entry` is a writable 16-byte IDT slot not in use by the CPU.
#[no_mangle]
pub unsafe extern "sysv64" fn idt_set_gate(entry: *mut [u8; 16], handler: u64, ist: u32) {
    // SAFETY: forwarded caller contract.
    unsafe { entry.write_unaligned(gate(handler, ist as u8)) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_splits_the_handler_address_around_the_selector_and_attributes() {
        let bytes = gate(0xFFFF_8000_1234_5678, 2);
        assert_eq!(&bytes[0..2], &[0x78, 0x56]);
        assert_eq!(&bytes[2..4], &[0x08, 0x00]);
        assert_eq!((bytes[4], bytes[5]), (2, 0x8E));
        assert_eq!(&bytes[6..8], &[0x34, 0x12]);
        assert_eq!(&bytes[8..12], &[0x00, 0x80, 0xFF, 0xFF]);
        assert_eq!(&bytes[12..16], &[0; 4]);
    }

    #[test]
    fn export_overwrites_the_whole_slot() {
        let mut slot = [0xAAu8; 16];
        unsafe { idt_set_gate(&mut slot, 0x10_2030, 0) };
        assert_eq!(slot, gate(0x10_2030, 0));
    }
}
