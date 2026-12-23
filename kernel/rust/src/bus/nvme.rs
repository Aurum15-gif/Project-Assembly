//! BSP-owned, polled NVMe queues. Queue 1 has at most one transfer that the
//! kernel waits for, one flush and `WRITES` writes in flight. Read completion DW3 once per poll and retain that
//! snapshot until both phase and command ID have been checked.

#[cfg(target_os = "none")]
pub(crate) mod kernel;
pub mod start;
#[cfg(test)]
mod tests;

pub const POLL_LIMIT: u32 = 0x0400_0000;
pub const ENTRIES: u32 = 16;
/// How many writes can go on while programs run.
pub const WRITES: usize = 8;
/// Doorbell registers.
pub const ADMIN_SQ: u32 = 0x1000;
pub const ADMIN_CQ: u32 = 0x1004;
pub const IO_SQ: u32 = 0x1008;
pub const IO_CQ: u32 = 0x100c;

pub type Command = [u32; 16];

pub trait Transport {
    /// Forget what was read from these sectors. The count is zero-based.
    fn invalidate(&mut self, lba: u64, nlb: u32);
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

/// The last command that makes the device store what it was given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush {
    Ended(u32),
    Going(u16),
}

/// A write that nothing waits for, and the sectors that it changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write {
    /// Its command identifier until it has ended.
    pub going: Option<u16>,
    pub lba: u64,
    pub nlb: u32,
}

impl Write {
    fn overlaps(&self, lba: u64, nlb: u32) -> bool {
        self.going.is_some() && lba <= self.lba.saturating_add(u64::from(self.nlb))
            && self.lba <= lba.saturating_add(u64::from(nlb))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Queue {
    pub tail: u32,
    pub head: u32,
    pub phase: u32,
    pub next_cid: u32,
    pub flush: Flush,
    pub writes: [Write; WRITES],
    /// The status bits of all writes that have failed. They stay.
    pub failed: u32,
}

impl Queue {
    /// Four initial queue-1 submissions precede the ext4 reader.
    pub const fn after_superblock() -> Self {
        Self {
            tail: 4, head: 4, phase: 1, next_cid: 8, flush: Flush::Ended(0),
            writes: [Write { going: None, lba: 0, nlb: 0 }; WRITES], failed: 0,
        }
    }

    pub fn transfer(&mut self, io: &mut impl Transport, request: Request, budget: u32) -> u32 {
        if !self.is_usable() {
            return 1;
        }
        let cid = self.next_cid as u16;
        let Some(command) = request.command(cid) else { return 1 };
        if request.op != Operation::Read {
            // A timed-out write may still have reached the media.
            io.invalidate(request.lba, request.nlb);
        }
        self.submit(io, command);
        for _ in 0..budget {
            match self.take(io) {
                None => io.pause(),
                Some(word) if word as u16 == cid => return word >> 17,
                Some(word) => if !self.settle(word) { return 1 },
            }
        }
        1
    }

    fn is_usable(&self) -> bool {
        self.head < ENTRIES && self.tail < ENTRIES && self.phase <= 1
    }

    fn submit(&mut self, io: &mut impl Transport, command: Command) {
        io.stage(self.tail, command);
        self.next_cid = self.next_cid.wrapping_add(1);
        self.tail = (self.tail + 1) & (ENTRIES - 1);
        io.submit(IO_SQ, self.tail);
    }

    /// Consume the next completion, if there is one.
    fn take(&mut self, io: &mut impl Transport) -> Option<u32> {
        let word = io.completion(self.head);
        if word >> 16 & 1 != self.phase {
            return None;
        }
        self.head = (self.head + 1) & (ENTRIES - 1);
        if self.head == 0 {
            self.phase ^= 1;
        }
        io.consume(self.head);
        Some(word)
    }

    /// Note the end of a flush or write that nothing waits for.
    fn settle(&mut self, word: u32) -> bool {
        let (cid, status) = (word as u16, word >> 17);
        if self.flush == Flush::Going(cid) {
            self.flush = Flush::Ended(status);
            return true;
        }
        let write = self.writes.iter_mut().find(|write| write.going == Some(cid));
        if let Some(write) = write {
            write.going = None;
            self.failed |= status;
            return true;
        }
        false
    }

    fn is_writing(&self) -> bool {
        self.writes.iter().any(|write| write.going.is_some())
    }

    /// Note everything that has ended.
    fn poll(&mut self, io: &mut impl Transport) {
        while self.is_writing() || matches!(self.flush, Flush::Going(_)) {
            let Some(word) = self.take(io) else { return };
            if !self.settle(word) {
                self.failed |= 1;
            }
        }
    }

    /// The write that puts these sectors on the disk just now. The disk may
    /// still have their old contents.
    pub fn write_of(&self, lba: u64, nlb: u32) -> Option<usize> {
        self.writes.iter().position(|write| write.overlaps(lba, nlb))
    }

    /// A free place for a write of these sectors. Writes in flight can end in
    /// any order, so this waits for one of the same sectors, and before an
    /// `ordered` write for all.
    pub fn place(&mut self, io: &mut impl Transport, lba: u64, nlb: u32, ordered: bool, budget: u32) -> Option<usize> {
        for _ in 0..budget {
            self.poll(io);
            if self.write_of(lba, nlb).is_none() && !(ordered && self.is_writing()) {
                if let Some(place) = self.writes.iter().position(|write| write.going.is_none()) {
                    return Some(place);
                }
            }
            io.pause();
        }
        None
    }

    /// Begin a write in a free place. Its page belongs to the device until the
    /// write ends. Returns zero if it began.
    pub fn start_write(&mut self, io: &mut impl Transport, place: usize, request: Request) -> u32 {
        let cid = self.next_cid as u16;
        let (true, Some(command)) = (self.is_usable(), request.command(cid)) else { return 1 };
        let Some(write) = self.writes.get_mut(place).filter(|write| write.going.is_none()) else { return 1 };
        *write = Write { going: Some(cid), lba: request.lba, nlb: request.nlb };
        io.invalidate(request.lba, request.nlb);
        self.submit(io, command);
        0
    }

    /// Zero if every write so far has succeeded, or `None` while some go on.
    pub fn written(&mut self, io: &mut impl Transport) -> Option<u32> {
        self.poll(io);
        (!self.is_writing()).then_some(self.failed)
    }

    /// Wait for the end of all writes. Returns zero if they have succeeded.
    pub fn finish_writes(&mut self, io: &mut impl Transport, budget: u32) -> u32 {
        for _ in 0..budget {
            if let Some(status) = self.written(io) {
                return status;
            }
            io.pause();
        }
        1
    }

    /// Make the device store every write that has completed so far, without
    /// waiting for it. Returns zero if it began.
    pub fn start_flush(&mut self, io: &mut impl Transport) -> u32 {
        // The flush would not cover a write that goes on.
        if !self.is_usable() || self.is_writing() || matches!(self.flush, Flush::Going(_)) {
            return 1;
        }
        let cid = self.next_cid as u16;
        let mut command = [0; 16];
        command[0] = u32::from(cid) << 16;
        command[1] = 1;
        self.flush = Flush::Going(cid);
        self.submit(io, command);
        0
    }

    /// The status of the last flush, or `None` while it goes on.
    pub fn flushed(&mut self, io: &mut impl Transport) -> Option<u32> {
        self.poll(io);
        match self.flush {
            Flush::Ended(status) => Some(status | self.failed),
            Flush::Going(_) => None,
        }
    }
}

/// Convert a filesystem block to its first 512-byte LBA and zero-based
/// count. Reject inconsistent geometry before touching a DMA buffer.
pub fn block_range(block: u64, count: u64, block_size: u32) -> Option<(u64, u32)> {
    if block >= count || !matches!(block_size, 1024 | 2048 | 4096) {
        return None;
    }
    let sectors = block_size / 512;
    Some((block.checked_mul(u64::from(sectors))?, sectors - 1))
}

/// Clear the tags of the cached blocks that a write to these sectors changes.
/// `tags` has a slot for each value of the low bits of a block's number.
pub fn forget_written(tags: &mut [u64], block_size: u32, lba: u64, nlb: u32) {
    let sectors = u64::from(block_size / 512);
    let last = lba.saturating_add(u64::from(nlb));
    let (Some(first), Some(last)) = (lba.checked_div(sectors), last.checked_div(sectors)) else {
        // The size of a block is not known yet.
        tags.fill(0);
        return;
    };
    let slots = tags.len() as u64;
    for block in first..=last {
        if let Some(tag) = tags.get_mut((block & slots.wrapping_sub(1)) as usize) {
            if *tag == block {
                *tag = 0;
            }
        }
    }
}

/**
 * The writeback path must not publish ext4 metadata until every byte of the
 * FUA-written page has been read back unchanged.
 */
fn metadata_page_matches(expected: &[u8], actual: &[u8]) -> bool {
    expected == actual
}
