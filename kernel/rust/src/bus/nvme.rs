//! BSP-owned, polled NVMe queues. The controller accepts one in-flight
//! transfer on queue 1. Read completion DW3 once per poll and retain that
//! snapshot until both phase and command ID have been checked.

#[cfg(target_os = "none")]
pub(crate) mod kernel;
#[cfg(test)]
mod tests;

pub const POLL_LIMIT: u32 = 0x0400_0000;
pub const ENTRIES: u32 = 16;
pub const ADMIN_SQ: u32 = 0x1000;
pub const ADMIN_CQ: u32 = 0x1004;
pub const IO_SQ: u32 = 0x1008;
pub const IO_CQ: u32 = 0x100c;

pub type Command = [u32; 16];

pub trait Transport {
    fn invalidate(&mut self);
    fn stage(&mut self, index: u32, command: Command);
    /// Publish all command and DMA writes before ringing the SQ tail.
    fn submit(&mut self, doorbell: u32, tail: u32);
    fn completion(&mut self, index: u32) -> u32;
    fn pause(&mut self);
    fn consume(&mut self, head: u32);
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Operation { Read, Write, WriteFua }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Request {
    pub op: Operation,
    pub page: u64,
    pub lba: u64,
    /// NVMe encodes the logical block count minus one.
    pub nlb: u32,
}

impl Request {
    pub fn command(self, cid: u16) -> Option<Command> {
        // The driver maps a single aligned PRP1 and 512-byte logical blocks.
        if self.page == 0 || self.page & 4095 != 0 || self.nlb > 7 {
            return None;
        }
        self.lba.checked_add(u64::from(self.nlb))?;
        let opcode = if self.op == Operation::Read { 2 } else { 1 };
        let flags = if self.op == Operation::WriteFua { 1 << 30 } else { 0 };
        Some([
            (u32::from(cid) << 16) | opcode, 1, 0, 0, 0, 0,
            self.page as u32, (self.page >> 32) as u32, 0, 0,
            self.lba as u32, (self.lba >> 32) as u32, self.nlb | flags, 0, 0, 0,
        ])
    }
}

/// Phase ownership comes before CID and status. Even a failed completion
/// is consumed exactly once. A timeout leaves the CQ head untouched.
pub fn wait(
    io: &mut impl Transport, index: u32, phase: u32, cid: u16, budget: u32,
) -> Option<u32> {
    for _ in 0..budget {
        let word = io.completion(index);
        if word >> 16 & 1 == phase {
            return Some(if word as u16 == cid { word >> 17 } else { 1 });
        }
        io.pause();
    }
    None
}

/// The prebuilt admin and first I/O commands are all on their first pass.
/// Their caller acknowledges the CQ separately after checking the result.
pub fn submit_initial(
    io: &mut impl Transport, doorbell: u32, tail: u32, cid: u16, budget: u32,
) -> u32 {
    if !matches!(doorbell, ADMIN_SQ | IO_SQ) || tail >= ENTRIES {
        return 1;
    }
    io.submit(doorbell, tail);
    wait(io, 0, 1, cid, budget).unwrap_or(1)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queue {
    pub tail: u32,
    pub head: u32,
    pub phase: u32,
    pub next_cid: u32,
}

impl Queue {
    /// Four initial queue-1 submissions precede the ext4 reader.
    pub const fn after_superblock() -> Self {
        Self { tail: 4, head: 4, phase: 1, next_cid: 8 }
    }

    pub fn transfer(&mut self, io: &mut impl Transport, request: Request, budget: u32) -> u32 {
        if self.head >= ENTRIES || self.tail >= ENTRIES || self.phase > 1 {
            return 1;
        }
        let cid = self.next_cid as u16;
        let Some(command) = request.command(cid) else { return 1 };
        if request.op != Operation::Read {
            // A timed-out write may still have reached the media.
            io.invalidate();
        }
        io.stage(self.tail, command);
        self.next_cid = self.next_cid.wrapping_add(1);
        self.tail = (self.tail + 1) & (ENTRIES - 1);
        io.submit(IO_SQ, self.tail);
        let Some(status) = wait(io, self.head, self.phase, cid, budget) else { return 1 };
        self.head = (self.head + 1) & (ENTRIES - 1);
        if self.head == 0 {
            self.phase ^= 1;
        }
        io.consume(self.head);
        status
    }
}

/// Convert a filesystem block to its first 512-byte LBA and zero-based
/// count. Reject inconsistent geometry before touching a DMA buffer.
pub fn block_range(block: u64, count: u64, shift: u32, sectors: u32) -> Option<(u64, u32)> {
    if block >= count || !(1..=3).contains(&shift) || sectors != 1 << shift {
        return None;
    }
    Some((block.checked_mul(u64::from(sectors))?, sectors - 1))
}

/**
 * The writeback path must not publish ext4 metadata until every byte of the
 * FUA-written page has been read back unchanged.
 */
fn metadata_page_matches(expected: &[u8; 4096], actual: &[u8; 4096]) -> bool {
    expected == actual
}
