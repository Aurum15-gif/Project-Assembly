//! Raw reflected CRC32C for ext4 metadata. The checksum state is chainable
//! across fields. The caller supplies the initial state and ext4 stores the
//! result without a final complement.

use core::sync::atomic::{AtomicU32, Ordering};

const POLYNOMIAL: u32 = 0x82f6_3b78;
const INODE_BYTES: usize = 256;
const GROUP_BYTES: usize = 64;
const GENERATION: usize = 0x64;
const INODE_LOW: usize = 0x7c;
const INODE_HIGH: usize = 0x82;
const GROUP_CHECKSUM: usize = 0x1e;

const fn byte_table() -> [u32; 256] {
    let mut entries = [0; 256];
    let mut index = 0;
    while index < entries.len() {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = (value >> 1) ^ if value & 1 != 0 { POLYNOMIAL } else { 0 };
            bit += 1;
        }
        entries[index] = value;
        index += 1;
    }
    entries
}

static TABLE: [u32; 256] = byte_table();

#[inline]
pub fn crc32c(mut state: u32, bytes: &[u8]) -> u32 {
    let table: *const [u32; 256];
    // SAFETY: LEA resolves the immutable table from the relocated image.
    // A compiler-generated GOT load would be invalid in the flat kernel.
    let entries = unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) table, sym TABLE,
            options(nostack, nomem, preserves_flags));
        &*table
    };
    for &byte in bytes {
        let index = (state as u8 ^ byte) as usize;
        state = (state >> 8) ^ entries.get(index).copied().unwrap_or(0);
    }
    state
}

pub fn inode_seed(seed: u32, number: u32, generation: u32) -> u32 {
    let partial = crc32c(seed, &number.to_le_bytes());
    crc32c(partial, &generation.to_le_bytes())
}

/// Feed two zero bytes at each stored checksum, keeping the disk copy intact.
pub fn inode(seed: u32, number: u32, bytes: &[u8; INODE_BYTES]) -> u32 {
    let generation = u32::from_le_bytes([
        bytes[GENERATION], bytes[GENERATION + 1], bytes[GENERATION + 2], bytes[GENERATION + 3],
    ]);
    let state = inode_seed(seed, number, generation);
    let state = crc32c(state, &bytes[..INODE_LOW]);
    let state = crc32c(state, &[0; 2]);
    let state = crc32c(state, &bytes[INODE_LOW + 2..INODE_HIGH]);
    let state = crc32c(state, &[0; 2]);
    crc32c(state, &bytes[INODE_HIGH + 2..])
}

pub fn group_zero(seed: u32, bytes: &[u8; GROUP_BYTES]) -> u32 {
    let state = crc32c(seed, &0u32.to_le_bytes());
    let state = crc32c(state, &bytes[..GROUP_CHECKSUM]);
    let state = crc32c(state, &[0; 2]);
    crc32c(state, &bytes[GROUP_CHECKSUM + 2..])
}

/// Published once the superblock's explicit or UUID-derived seed is known.
#[no_mangle]
pub static ext4_checksum_seed: AtomicU32 = AtomicU32::new(0);

pub fn filesystem_seed() -> u32 {
    let ptr: *const AtomicU32;
    // SAFETY: RIP-relative address of the resident aligned seed word.
    unsafe {
        core::arch::asm!("lea {}, [rip + {}]", out(reg) ptr, sym ext4_checksum_seed,
            options(nostack, nomem, preserves_flags));
        (*ptr).load(Ordering::Relaxed)
    }
}

/// # Safety
/// The legacy ABI supplies EAX=state, RDI=readable buffer, ECX=length.
/// In particular the superblock reader keeps a live pointer in RSI.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "sysv64" fn ext4_crc32c() -> u32 {
    core::arch::naked_asm!(
        "push rbp", "mov rbp, rsp",
        "push rsi", "push r8", "push r9", "push r10", "push r11",
        "mov esi, ecx", "mov edx, eax", "and rsp, -16",
        "call {body}",
        "lea rsp, [rbp - 40]",
        "pop r11", "pop r10", "pop r9", "pop r8", "pop rsi",
        "pop rbp", "ret",
        body = sym crc_entry,
    )
}

unsafe extern "sysv64" fn crc_entry(bytes: *const u8, len: u32, initial: u32) -> u32 {
    if len == 0 {
        return initial;
    }
    // SAFETY: the caller supplies len bytes in a validated metadata buffer.
    crc32c(initial, unsafe { core::slice::from_raw_parts(bytes, len as usize) })
}

/// # Safety
/// The caller has validated a readable 256-byte inode with extra_isize
/// large enough for both checksum halves.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_inode_checksum(ptr: *const [u8; INODE_BYTES], number: u32) -> u32 {
    // SAFETY: the validated inode remains readable throughout the call.
    inode(filesystem_seed(), number, unsafe { &*ptr })
}

/// # Safety
/// The caller supplies the validated 64-byte group zero descriptor.
#[no_mangle]
pub unsafe extern "sysv64" fn ext4_group0_checksum(ptr: *const [u8; GROUP_BYTES]) -> u32 {
    // SAFETY: the validated descriptor remains readable throughout the call.
    group_zero(filesystem_seed(), unsafe { &*ptr })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Independent bit-at-a-time implementation used by the ext4 fixtures.
    fn reference(mut state: u32, bytes: &[u8]) -> u32 {
        for &value in bytes {
            state ^= value as u32;
            for _ in 0..8 {
                state = (state >> 1) ^ ((state & 1).wrapping_neg() & 0x82f6_3b78);
            }
        }
        state
    }

    #[test]
    fn raw_crc_matches_known_vector_and_arbitrary_split_points() {
        assert_eq!(crc32c(!0, b"123456789"), 0x1cf9_6d7c);
        let bytes = core::array::from_fn::<_, 4096, _>(|i| (i ^ (i >> 4)) as u8);
        for seed in [0, 0x8aba_14d7, !0] {
            let full = reference(seed, &bytes);
            for at in [0, 1, 16, 64, 256, 1020, 4092, 4096] {
                assert_eq!(crc32c(crc32c(seed, &bytes[..at]), &bytes[at..]), full);
            }
        }
    }

    #[test]
    fn legacy_entry_consumes_eax_and_ecx_and_keeps_the_superblock_pointer() {
        let data = *b"0123456789abcdef";
        for length in [0u32, 16] {
            let ptr = if length == 0 { core::ptr::null() } else { data.as_ptr() };
            let kept: u64;
            let mut state = 0x8031_1a2bu32;
            let expected = reference(state, &data[..length as usize]);
            // SAFETY: call the actual legacy register ABI. The empty case
            // intentionally supplies no input bytes.
            unsafe {
                core::arch::asm!(
                    "call {entry}", entry = sym ext4_crc32c,
                    inout("eax") state, in("rdi") ptr, in("ecx") length,
                    inout("rsi") 0x1234_5678_90ab_cdefu64 => kept,
                    clobber_abi("sysv64"),
                );
            }
            assert_eq!(kept, 0x1234_5678_90ab_cdef);
            assert_eq!(state, expected);
        }
    }

    #[test]
    fn inode_hashes_number_generation_and_only_non_checksum_bytes() {
        let seed = 0xd641_e797;
        let number = 0x1234_5678u32;
        let mut bytes = core::array::from_fn::<_, 256, _>(|i| i as u8);
        let original = bytes;
        let mut input = number.to_le_bytes().to_vec();
        input.extend_from_slice(&bytes[100..104]);
        input.extend_from_slice(&bytes);
        for offset in [124, 125, 130, 131] { input[8 + offset] = 0; }
        let expected = reference(seed, &input);
        assert_eq!(inode(seed, number, &bytes), expected);
        assert_eq!(bytes, original);
        for offset in [124, 125, 130, 131] { bytes[offset] ^= 0xff; }
        assert_eq!(inode(seed, number, &bytes), expected);
        assert_ne!(inode(seed, number + 1, &bytes), expected);
        bytes[128] ^= 1;
        assert_ne!(inode(seed, number, &bytes), expected);
    }

    #[test]
    fn group_zero_covers_all_sixty_four_bytes_with_zeroed_checksum_word() {
        let mut bytes = [0xa5; 64];
        let mut input = [0xa5; 68];
        input[..4].fill(0);
        input[34..36].fill(0);
        let expected = reference(0x9182_c31e, &input);
        assert_eq!(group_zero(0x9182_c31e, &bytes), expected);
        assert_eq!(bytes, [0xa5; 64]);
        bytes[30..32].fill(0);
        assert_eq!(group_zero(0x9182_c31e, &bytes), expected);
        bytes[63] ^= 1;
        assert_ne!(group_zero(0x9182_c31e, &bytes), expected);
    }
}
