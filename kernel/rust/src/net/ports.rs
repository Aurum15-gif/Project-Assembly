//! Reading and writing a card through its I/O ports.

use super::realtek::Registers;
use core::arch::asm;

/// The ports of one card.
#[derive(Clone, Copy)]
pub struct Ports(u16);

macro_rules! access {
    ($read:ident, $write:ident, $type:ty, $register:tt) => {
        pub fn $read(&self, register: u8) -> $type {
            let value: $type;
            // SAFETY: `new` got the ports of a card, which no one else uses.
            unsafe {
                asm!(concat!("in ", $register, ", dx"), in("dx") self.0 + u16::from(register),
                    out($register) value, options(nostack, preserves_flags));
            }
            value
        }

        pub fn $write(&self, register: u8, value: $type) {
            // SAFETY: as above.
            unsafe {
                asm!(concat!("out dx, ", $register), in("dx") self.0 + u16::from(register),
                    in($register) value, options(nostack, preserves_flags));
            }
        }
    };
}

impl Ports {
    /// # Safety
    /// The 256 ports from here on belong to a network card that only the caller
    /// uses.
    pub unsafe fn new(first: u16) -> Self {
        Self(first)
    }

    access!(read8, write8, u8, "al");
    access!(read16, write16, u16, "ax");
    access!(read32, write32, u32, "eax");
}

impl Registers for Ports {
    fn read8(&mut self, register: u8) -> u8 {
        Ports::read8(self, register)
    }

    fn read32(&mut self, register: u8) -> u32 {
        Ports::read32(self, register)
    }

    fn write8(&mut self, register: u8, value: u8) {
        Ports::write8(self, register, value);
    }

    fn write16(&mut self, register: u8, value: u16) {
        Ports::write16(self, register, value);
    }

    fn write32(&mut self, register: u8, value: u32) {
        Ports::write32(self, register, value);
    }

    fn wait(&mut self, microseconds: u32) {
        let end = super::kernel::now() + u64::from(microseconds) * 1000;
        while super::kernel::now() < end {
            core::hint::spin_loop();
        }
    }
}
