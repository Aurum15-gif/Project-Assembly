//! Numbers at a place in a block. A place outside the block reads as zero and
//! is not written; callers check the places that come from the disk.

fn get<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    bytes.get(at..).and_then(|rest| rest.first_chunk()).copied().unwrap_or([0; N])
}

fn put<const N: usize>(bytes: &mut [u8], at: usize, value: [u8; N]) {
    if let Some(place) = bytes.get_mut(at..).and_then(|rest| rest.first_chunk_mut()) {
        *place = value;
    }
}

pub(super) fn get16(bytes: &[u8], at: usize) -> u16 { u16::from_le_bytes(get(bytes, at)) }
pub(super) fn get32(bytes: &[u8], at: usize) -> u32 { u32::from_le_bytes(get(bytes, at)) }
pub(super) fn put16(bytes: &mut [u8], at: usize, value: u16) { put(bytes, at, value.to_le_bytes()) }
pub(super) fn put32(bytes: &mut [u8], at: usize, value: u32) { put(bytes, at, value.to_le_bytes()) }

/// The journal has its numbers the other way around.
pub(super) fn get32_be(bytes: &[u8], at: usize) -> u32 { u32::from_be_bytes(get(bytes, at)) }
pub(super) fn put32_be(bytes: &mut [u8], at: usize, value: u32) { put(bytes, at, value.to_be_bytes()) }
