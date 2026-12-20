//! Bounded PIT channel-2 one-shots used by the BSP during timer and AP
//! startup. Only the BSP programs port B in either window.

pub(super) const POLL_LIMIT: u32 = 0x0100_0000;
pub(super) const TEN_MS: u16 = 11_932;

pub(super) trait Ports {
    fn read(&mut self, port: u16) -> u8;
    fn write(&mut self, port: u16, value: u8);
}

impl<P: super::apic_ipi::Platform> Ports for P {
    fn read(&mut self, port: u16) -> u8 { self.inb(port) }
    fn write(&mut self, port: u16, value: u8) { self.outb(port, value) }
}

/// Return the original gate/speaker settings and whether OUT2 fired.
/// AP startup restores them. The tick measurement keeps the speaker muted.
pub(super) fn one_shot(io: &mut impl Ports, ticks: u16, budget: u32) -> (u8, bool) {
    let saved = io.read(0x61);
    io.write(0x61, saved & 0xfc);
    io.write(0x43, 0xb0);
    let [low, high] = ticks.to_le_bytes();
    io.write(0x42, low);
    io.write(0x42, high);
    let gate = io.read(0x61);
    io.write(0x61, gate | 1);
    for _ in 0..budget {
        if io.read(0x61) & 0x20 != 0 {
            return (saved, true);
        }
    }
    (saved, false)
}
