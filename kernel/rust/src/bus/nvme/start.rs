//! Controller start-up: reset, enable, and the first commands of each queue.

use super::{wait, Command, Transport};

const CC: u32 = 0x14;
const CSTS: u32 = 0x1C;
const AQA: u32 = 0x24;
const ASQ: u32 = 0x28;
const ACQ: u32 = 0x30;
/// 16-byte completions, 64-byte commands, 4-KiB pages, enabled.
const CC_ENABLE: u32 = 4 << 20 | 6 << 16 | 1;
const CSTS_READY: u32 = 1;
/// Orders the device to get ready for the power to go, and its answer.
const CC_SHUTDOWN: u32 = 1 << 14;
const CSTS_SHUTDOWN: u32 = 3 << 2;
const CSTS_SHUT_DOWN: u32 = 2 << 2;
const CSTS_FATAL: u32 = 2;
/// The size fields of the queues, which are one less than their entries.
const QUEUE_SIZE: u32 = super::ENTRIES - 1;
const IO_QUEUE_SIZE: u32 = super::IO_ENTRIES - 1;

const CREATE_IO_SQ: u8 = 0x01;
const CREATE_IO_CQ: u8 = 0x05;
const IDENTIFY: u8 = 0x06;

pub trait Registers {
    fn read(&mut self, offset: u32) -> u32;
    fn write(&mut self, offset: u32, value: u32);
    fn write_wide(&mut self, offset: u32, value: u64);
    fn pause(&mut self);
}

/// A real controller reports version 1.0 or newer, and queues can be as long as
/// this driver makes them.
pub fn usable(capabilities: u64, version: u32) -> bool {
    version >= 0x0001_0000 && capabilities & 0xFFFF >= IO_QUEUE_SIZE as u64
}

/// Stop the controller, so that its queue pages can be cleared.
pub fn disable(io: &mut impl Registers, budget: u32) -> bool {
    io.write(CC, 0);
    for _ in 0..budget {
        if io.read(CSTS) & CSTS_READY == 0 {
            return true;
        }
        io.pause();
    }
    false
}

/// Tell the running controller that the power will go away.
pub fn shut_down(io: &mut impl Registers) {
    io.write(CC, CC_ENABLE | CC_SHUTDOWN);
}

/// Whether everything that the controller holds is safe now.
pub fn is_shut_down(io: &mut impl Registers) -> bool {
    io.read(CSTS) & CSTS_SHUTDOWN == CSTS_SHUT_DOWN
}

/// Publish the cleared admin queues and wait until the controller is ready.
pub fn enable(io: &mut impl Registers, submission: u64, completion: u64, budget: u32) -> bool {
    io.write(AQA, QUEUE_SIZE << 16 | QUEUE_SIZE);
    io.write_wide(ASQ, submission);
    io.write_wide(ACQ, completion);
    io.write(CC, CC_ENABLE);
    for _ in 0..budget {
        let status = io.read(CSTS);
        if status & CSTS_FATAL != 0 {
            return false;
        }
        if status & CSTS_READY != 0 {
            return true;
        }
        io.pause();
    }
    false
}

fn admin(opcode: u8, cid: u16, namespace: u32, page: u64, dw10: u32, dw11: u32) -> Command {
    [u32::from(cid) << 16 | u32::from(opcode), namespace, 0, 0, 0, 0,
     page as u32, (page >> 32) as u32, 0, 0, dw10, dw11, 0, 0, 0, 0]
}

pub fn identify_controller(cid: u16, page: u64) -> Command {
    admin(IDENTIFY, cid, 0, page, 1, 0)
}

pub fn identify_namespace(cid: u16, page: u64) -> Command {
    admin(IDENTIFY, cid, 1, page, 0, 0)
}

/// Completion queue 1, physically contiguous and without interrupts.
pub fn create_completion_queue(cid: u16, page: u64) -> Command {
    admin(CREATE_IO_CQ, cid, 0, page, IO_QUEUE_SIZE << 16 | 1, 1)
}

/// Submission queue 1, physically contiguous and paired with completion queue 1.
pub fn create_submission_queue(cid: u16, page: u64) -> Command {
    admin(CREATE_IO_SQ, cid, 0, page, IO_QUEUE_SIZE << 16 | 1, 1 << 16 | 1)
}

/// Run the command for slot `index` in the first pass over a fresh queue.
pub fn first_pass(
    io: &mut impl Transport, doorbell: u32, index: u32, command: Command, budget: u32,
) -> bool {
    let next = index + 1;
    if next >= super::ENTRIES {
        return false;
    }
    let [first, ..] = command;
    io.stage(index, command);
    io.submit(doorbell, next);
    let Some(status) = wait(io, index, 1, (first >> 16) as u16, budget) else { return false };
    io.consume(next);
    status == 0
}

/// The sector count of an active namespace with 512-byte sectors and no
/// metadata, from its Identify data.
pub fn namespace_sectors(identify: &[u8; 4096]) -> Option<u64> {
    let wide = |offset: usize| Some(u64::from_le_bytes(*identify.get(offset..)?.first_chunk()?));
    let byte = |offset: usize| identify.get(offset).copied();
    let (size, capacity, used) = (wide(0)?, wide(8)?, wide(16)?);
    if capacity == 0 || capacity > size || used > capacity {
        return None;
    }
    let features = byte(0x18)?;
    // Both optimization hints leave the format alone; 0b10 is unassigned.
    if features & 0xC0 != 0 || features & 0x30 == 0x20 {
        return None;
    }
    // Only a thin-provisioned namespace may have less capacity than size.
    if features & 1 == 0 && capacity != size {
        return None;
    }
    let (last, active) = (byte(0x19)?, byte(0x1A)?);
    if last > 15 || active & 0xF0 != 0 || active > last {
        return None;
    }
    let format = identify.get(0x80 + usize::from(active) * 4..)?.first_chunk::<3>()?;
    (*format == [0, 0, 9]).then_some(size)
}
