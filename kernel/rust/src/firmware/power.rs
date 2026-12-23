//! Turning the computer off and starting it again.
//!
//! The firmware's tables name the ports. They are read once at start-up,
//! because the kernel's own page tables do not map them.

use super::bytes::{u32_at, u64_at, u8_at};

/// FADT flag: the reset register is there.
const RESET_REGISTER: u32 = 1 << 10;
/// FADT flag: the computer has none of the PM1 registers.
const REDUCED_HARDWARE: u32 = 1 << 20;
/// The address space of an I/O port in a generic address.
const IO_SPACE: u8 = 1;

/// The ports that the firmware's tables name, or zeros.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ports {
    /// Writing `reset_value` here restarts the computer.
    pub reset: u16,
    pub reset_value: u8,
    /// The two PM1 control registers and the two PM1 status registers.
    pub control: [u16; 2],
    pub status: [u16; 2],
    /// Writing `enable_value` here makes the firmware give up the registers.
    pub enable: u16,
    pub enable_value: u8,
    /// What "off" is called in each of the two control registers.
    pub off: Option<[u8; 2]>,
}

fn port(address: u64) -> u16 {
    u16::try_from(address).unwrap_or(0)
}

/// The I/O port in the generic address at `offset`, or zero.
fn generic_port(table: &[u8], offset: usize) -> u16 {
    match (u8_at(table, offset), u64_at(table, offset + 4)) {
        (Some(IO_SPACE), Some(address)) => port(address),
        _ => 0,
    }
}

/// Read the ports from a whole FADT whose checksum is right.
pub fn ports(fadt: &[u8]) -> Ports {
    let mut found = Ports::default();
    let flags = u32_at(fadt, 112).unwrap_or(0);
    if flags & RESET_REGISTER != 0 {
        found.reset = generic_port(fadt, 116);
        found.reset_value = u8_at(fadt, 128).unwrap_or(0);
    }
    if flags & REDUCED_HARDWARE != 0 {
        return found;
    }
    // Each register has an old field and a newer one of the other form.
    let register = |old: usize, new: usize| match u32_at(fadt, old) {
        Some(address) if address != 0 => port(address.into()),
        _ => generic_port(fadt, new),
    };
    found.status = [register(56, 148), register(60, 160)];
    found.control = [register(64, 172), register(68, 184)];
    found.enable = u32_at(fadt, 48).map_or(0, |address| port(address.into()));
    found.enable_value = u8_at(fadt, 52).unwrap_or(0);
    found
}

/// A small whole number in the firmware's bytecode, and what follows it.
fn integer(code: &[u8]) -> Option<(u64, &[u8])> {
    let (&kind, rest) = code.split_first()?;
    let (value, bytes) = match kind {
        0 | 1 => return Some((kind.into(), rest)),
        0x0A => (u8_at(rest, 0)?.into(), 1),
        0x0B => (super::bytes::u16_at(rest, 0)?.into(), 2),
        0x0C => (u32_at(rest, 0)?.into(), 4),
        _ => return None,
    };
    Some((value, rest.get(bytes..)?))
}

/// Find the object `_S5_` in a table's bytecode: what "off" is called in the
/// two control registers. It is always a plain package of numbers.
pub fn off_types(code: &[u8]) -> Option<[u8; 2]> {
    const NAME: &[u8] = b"_S5_";
    const PACKAGE: u8 = 0x12;
    code.windows(NAME.len()).enumerate().filter(|(_, name)| *name == NAME).find_map(|(at, _)| {
        // The name operator is before it, perhaps with the root's sign.
        let before = code.get(..at)?;
        if !before.strip_suffix(b"\\").unwrap_or(before).ends_with(&[8]) {
            return None;
        }
        let (&kind, rest) = code.get(at + NAME.len()..)?.split_first()?;
        // The top bits of the length say how many more bytes it has.
        let length = 1 + usize::from(rest.first()? >> 6);
        let (&count, values) = rest.get(length..)?.split_first()?;
        if kind != PACKAGE || count < 2 {
            return None;
        }
        let (first, rest) = integer(values)?;
        let (second, _) = integer(rest)?;
        (first < 8 && second < 8).then_some([first as u8, second as u8])
    })
}

#[cfg(target_os = "none")]
pub mod kernel {
    use super::*;
    use crate::acpi_info::{AcpiInfo, ACPI_FLAG_ROOT_VALID};
    use crate::fadt_info::{FadtInfo, FADT_FLAG_DSDT_VALID, FADT_FLAG_VALID};
    use crate::process::kernel::time;
    use crate::serial::hardware::arch_serial_write;
    use core::arch::asm;
    use core::ffi::CStr;

    static mut PORTS: Ports = Ports {
        reset: 0, reset_value: 0, control: [0; 2], status: [0; 2], enable: 0, enable_value: 0, off: None,
    };

    /// PM1 status: the power button, and that the computer woke up.
    const BUTTON_AND_WAKE: u16 = 1 << 8 | 1 << 15;
    /// PM1 control: the kernel has the registers.
    const TAKEN_OVER: u16 = 1;
    const TYPE: u16 = 7 << 10;
    const GO: u16 = 1 << 13;

    extern "C" {
        static kernel_tsc_hz: u64;
    }

    macro_rules! address {
        ($symbol:path) => {{
            let value: u64;
            // SAFETY: LEA only computes a resident symbol's address.
            unsafe { asm!("lea {}, [rip + {}]", out(reg) value, sym $symbol, options(nomem, nostack, preserves_flags)) };
            value
        }};
    }

    fn print(text: &'static CStr) {
        // SAFETY: the serial port is ready, and the text ends in a zero.
        unsafe { arch_serial_write(text.as_ptr().cast()) };
    }

    /// Remember the ports.
    ///
    /// # Safety
    /// Only the boot processor runs, while the firmware's page tables are live.
    /// `acpi` and `fadt` are the finished records of its tables.
    pub unsafe fn remember(acpi: &AcpiInfo, fadt: &FadtInfo) {
        if fadt.flags & FADT_FLAG_VALID == 0 {
            return;
        }
        // SAFETY: the records vouch for every table that they name.
        let table = |address: u64, name| unsafe { super::super::table_bytes(address as *const u8, name, 36) };
        let mut found = ports(table(acpi.fadt_address, b"FACP"));
        let code = |address, name| off_types(table(address, name).get(36..)?);
        if fadt.flags & FADT_FLAG_DSDT_VALID != 0 {
            found.off = code(fadt.dsdt_address, b"DSDT");
        }
        if found.off.is_none() && acpi.flags & ACPI_FLAG_ROOT_VALID != 0 {
            let more = acpi.ssdt_addresses.iter().take(acpi.ssdt_count as usize);
            found.off = more.copied().find_map(|address| code(address, b"SSDT"));
        }
        // SAFETY: nothing else runs, and nobody borrows the record.
        unsafe { (address!(PORTS) as *mut Ports).write(found) };
    }

    fn write8(port: u16, value: u8) {
        // SAFETY: the port is one that restarts or turns off the computer.
        unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nostack, preserves_flags)) };
    }

    fn write16(port: u16, value: u16) {
        // SAFETY: as above.
        unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nostack, preserves_flags)) };
    }

    fn read16(port: u16) -> u16 {
        let value;
        // SAFETY: as above.
        unsafe { asm!("in ax, dx", in("dx") port, out("ax") value, options(nostack, preserves_flags)) };
        value
    }

    /// Wait until `done`, or for this time. Says whether it was done.
    pub fn wait(milliseconds: u64, mut done: impl FnMut() -> bool) -> bool {
        // SAFETY: start-up has written this resident word.
        let second = unsafe { (address!(kernel_tsc_hz) as *const u64).read() };
        let end = time() + second / 1000 * milliseconds;
        loop {
            if done() {
                return true;
            }
            if time() >= end {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    /// Stop this processor for good.
    pub fn halt() -> ! {
        print(c"Project Rust: the computer has stopped; it can be turned off now\r\n");
        loop {
            // SAFETY: no interrupt can end this.
            unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
        }
    }

    /// Turn the computer off. If that does not work, only stop it.
    ///
    /// # Safety
    /// Nothing that the devices still have to do is of any use.
    pub unsafe fn turn_off() -> ! {
        print(c"Project Rust: turning the computer off\r\n");
        // SAFETY: the record was written at start-up and never changes.
        let ports = unsafe { (address!(PORTS) as *const Ports).read() };
        let [first, second] = ports.control;
        if let (Some([off, other_off]), true) = (ports.off, first != 0) {
            // SAFETY: no interrupt handler may get in between.
            unsafe { asm!("cli", options(nomem, nostack)) };
            if read16(first) & TAKEN_OVER == 0 && ports.enable != 0 && ports.enable_value != 0 {
                write8(ports.enable, ports.enable_value);
                wait(3000, || read16(first) & TAKEN_OVER != 0);
            }
            for status in ports.status {
                if status != 0 {
                    write16(status, BUTTON_AND_WAKE);
                }
            }
            let value = |control, off: u8| read16(control) & !(TYPE | GO) | u16::from(off) << 10;
            let registers = [(first, off), (second, other_off)];
            for go in [0, GO] {
                for (control, off) in registers {
                    if control != 0 {
                        write16(control, value(control, off) | go);
                    }
                }
            }
            wait(10_000, || false);
        }
        print(c"Project Rust: the firmware offers no way to turn the computer off\r\n");
        halt()
    }

    /// Start the computer again, in the first way that works.
    ///
    /// # Safety
    /// As for [`turn_off`].
    pub unsafe fn restart() -> ! {
        print(c"Project Rust: restarting the computer\r\n");
        // SAFETY: as in `turn_off`.
        let ports = unsafe {
            asm!("cli", options(nomem, nostack));
            (address!(PORTS) as *const Ports).read()
        };
        if ports.reset != 0 {
            write8(ports.reset, ports.reset_value);
            wait(500, || false);
        }
        // The chipset's reset register, then the keyboard controller.
        write8(0xCF9, 2);
        write8(0xCF9, 6);
        wait(500, || false);
        write8(0x64, 0xFE);
        wait(500, || false);
        // An exception without any handler resets the processor.
        let no_handlers = [0u16; 5];
        // SAFETY: this is meant to end everything.
        unsafe { asm!("lidt [{}]", "int3", in(reg) &no_handlers, options(nostack)) };
        halt()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put(table: &mut [u8], offset: usize, bytes: &[u8]) {
        table[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn generic(space: u8, address: u64) -> Vec<u8> {
        [&[space, 8, 0, 1][..], &address.to_le_bytes()].concat()
    }

    #[test]
    fn a_table_like_that_of_qemu() {
        let mut table = vec![0; 244];
        put(&mut table, 48, &0xB2u32.to_le_bytes());
        table[52] = 2;
        put(&mut table, 56, &0x600u32.to_le_bytes());
        put(&mut table, 64, &0x604u32.to_le_bytes());
        put(&mut table, 112, &RESET_REGISTER.to_le_bytes());
        put(&mut table, 116, &generic(1, 0xCF9));
        table[128] = 0xF;
        let expected = Ports {
            reset: 0xCF9, reset_value: 0xF, control: [0x604, 0], status: [0x600, 0],
            enable: 0xB2, enable_value: 2, off: None,
        };
        assert_eq!(ports(&table), expected);
        // A register in memory is not used, nor one that is not there.
        put(&mut table, 116, &generic(0, 0xCF9));
        assert_eq!(ports(&table).reset, 0);
        put(&mut table, 116, &generic(1, 0xCF9));
        put(&mut table, 112, &[0; 4]);
        assert_eq!(ports(&table).reset, 0);
        put(&mut table, 112, &(RESET_REGISTER | REDUCED_HARDWARE).to_le_bytes());
        assert_eq!(ports(&table), Ports { reset: 0xCF9, reset_value: 0xF, ..Ports::default() });
    }

    #[test]
    fn newer_fields_help_out() {
        let mut table = vec![0; 244];
        put(&mut table, 172, &generic(1, 0x1804));
        put(&mut table, 148, &generic(1, 0x1800));
        put(&mut table, 184, &generic(1, 0x1_0000));
        let found = ports(&table);
        assert_eq!((found.control, found.status), ([0x1804, 0], [0x1800, 0]));
        assert_eq!(ports(&table[..116]), Ports::default());
        assert_eq!(ports(&[]), Ports::default());
    }

    #[test]
    fn the_name_for_off() {
        // As compilers write it: all bytes, or zeros and ones as operators.
        assert_eq!(off_types(b"xx\x08_S5_\x12\x08\x04\x0A\x05\x0A\x06\x00\x00"), Some([5, 6]));
        assert_eq!(off_types(b"\x08\\_S5_\x12\x06\x04\x00\x00\x00\x00"), Some([0, 0]));
        assert_eq!(off_types(b"\x08_S5_\x12\x40\x01\x02\x0B\x07\x00\x01"), Some([7, 1]));
        // A use of the name comes before its definition.
        assert_eq!(off_types(b"p_S5_\x60\x08_S5_\x12\x06\x02\x0A\x07\x00"), Some([7, 0]));
        for wrong in [
            &b"_S5_\x12\x06\x02\x01\x01"[..], b"\x08_S5_\x11\x06\x02\x01\x01", b"\x08_S5_\x12\x06\x01\x01\x01",
            b"\x08_S5_\x12\x06\x02\x0A\x08\x01", b"\x08_S5_\x12\x06\x02\x01\x70", b"\x08_S5_\x12\x06\x02\x01",
            b"\x08_S5_\x12\xC6", b"\x08_S5_", b"\x08_S4_\x12\x06\x02\x01\x01", b"",
        ] {
            assert_eq!(off_types(wrong), None, "{wrong:x?}");
        }
    }
}
