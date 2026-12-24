//! The emulator's network card (virtio 1.0, "legacy interface").
//! The target PC has none; the tests use it.

/// What the card wants before each frame. All zero means nothing special.
#[cfg(target_os = "none")]
pub const HEADER: usize = 10;

#[cfg(target_os = "none")]
pub use card::Card;

#[cfg(target_os = "none")]
mod card {
    use super::HEADER;
    use crate::bus::virtio::{Queue, ENTRIES, FOR_CARD};
    use crate::net::{packet::Mac, ports::Ports};

    const FEATURES: u8 = 0;
    const WANTED: u8 = 4;
    const QUEUE_PAGE: u8 = 8;
    const QUEUE_SIZE: u8 = 12;
    const QUEUE: u8 = 14;
    const NOTICE: u8 = 16;
    const STATUS: u8 = 18;
    const HARDWARE_ADDRESS: u8 = 20;

    const RECEIVE: u16 = 0;
    const SEND: u16 = 1;

    pub struct Card {
        ports: Ports,
        receive: Queue,
        send: Queue,
        /// A bit for each buffer that the card is not sending.
        free: u64,
    }

    impl Card {
        /// Start the card and return its hardware address. `buffer` tells where
        /// each receive buffer is and how long.
        ///
        /// # Safety
        /// These ports belong to such a card that may use memory. The queues have
        /// zeroed, page-aligned memory below 16 TiB of their own, and so have the
        /// buffers.
        pub unsafe fn start(
            ports: Ports, queues: [u64; 2], buffer: impl Fn(usize) -> (u64, usize),
        ) -> Option<(Self, Mac)> {
            const HAS_ADDRESS: u32 = 1 << 5;
            /// The header and the frame may share one buffer.
            const ANY_LAYOUT: u32 = 1 << 27;
            const FOUND: u8 = 1;
            const DRIVER: u8 = 2;
            const READY: u8 = 4;
            let needed = HAS_ADDRESS | ANY_LAYOUT;
            ports.write8(STATUS, 0);
            ports.write8(STATUS, FOUND);
            ports.write8(STATUS, FOUND | DRIVER);
            if ports.read32(FEATURES) & needed != needed {
                return None;
            }
            ports.write32(WANTED, needed);
            for (number, queue) in [RECEIVE, SEND].into_iter().zip(queues) {
                ports.write16(QUEUE, number);
                if usize::from(ports.read16(QUEUE_SIZE)) != ENTRIES {
                    return None;
                }
                ports.write32(QUEUE_PAGE, u32::try_from(queue >> 12).ok()?);
            }
            // SAFETY: guaranteed by the caller.
            let [receive, send] = queues.map(|queue| unsafe { Queue::new(queue) });
            let mut card = Self { ports, receive, send, free: !0 };
            for number in 0..ENTRIES {
                let (address, length) = buffer(number);
                card.give_back(number, address, length);
            }
            let mut mac = [0; 6];
            for (register, byte) in (HARDWARE_ADDRESS..).zip(&mut mac) {
                *byte = ports.read8(register);
            }
            ports.write8(STATUS, FOUND | DRIVER | READY);
            ports.write16(NOTICE, RECEIVE);
            Some((card, mac))
        }

        /// The buffer of the next frame, and the length of the frame.
        pub fn take(&mut self) -> Option<(usize, usize)> {
            let (number, length) = self.receive.take()?;
            Some((number.into(), (length as usize).saturating_sub(HEADER)))
        }

        pub fn give_back(&mut self, number: usize, address: u64, length: usize) {
            self.receive.give(number as u16, address, length as u32, FOR_CARD);
        }

        /// After `give_back`.
        pub fn tell_about_received(&mut self) {
            if self.receive.wants_notice() {
                self.ports.write16(NOTICE, RECEIVE);
            }
        }

        /// The number of a buffer for a frame to send, one of 64.
        pub fn room(&mut self) -> Option<usize> {
            while let Some((number, _)) = self.send.take() {
                self.free |= 1 << (number % 64);
            }
            (self.free != 0).then(|| self.free.trailing_zeros() as usize)
        }

        /// Send the frame after the header in the buffer that `room` has named.
        pub fn send(&mut self, address: u64, length: usize) {
            if self.free == 0 {
                return;
            }
            let number = self.free.trailing_zeros() as u16;
            self.free &= self.free - 1;
            self.send.give(number, address, (HEADER + length) as u32, 0);
            if self.send.wants_notice() {
                self.ports.write16(NOTICE, SEND);
            }
        }
    }
}
