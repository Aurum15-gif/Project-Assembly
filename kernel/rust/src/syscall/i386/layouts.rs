//! The records that differ between the two kinds of programs, as words of 32 or 64 bits.

const EOVERFLOW: i64 = -75;

const fn low(word: u64) -> u32 {
    word as u32
}

const fn high(word: u64) -> u32 {
    (word >> 32) as u32
}

const fn join(low: u32, high: u32) -> u64 {
    (high as u64) << 32 | low as u64
}

/// `struct stat`, of which 32-bit programs have an old form and `stat64`.
pub type Stat = [u64; 18];

/// The old form. It has no room for a large file.
pub fn stat(stat: &Stat) -> Result<[u32; 16], i64> {
    let [device, inode, links, mode_user, group, special, size, block, blocks, atime, atime_rest, mtime,
        mtime_rest, ctime, ctime_rest, ..] = *stat;
    if size > i32::MAX as u64 {
        return Err(EOVERFLOW);
    }
    let halves = |one: u64, other: u64| (one as u32 & 0xffff) | (other as u32) << 16;
    Ok([
        low(device), low(inode), halves(mode_user, links), halves(mode_user >> 32, group), low(special), low(size),
        low(block), low(blocks), low(atime), low(atime_rest), low(mtime), low(mtime_rest), low(ctime),
        low(ctime_rest), 0, 0,
    ])
}

pub fn stat64(stat: &Stat) -> [u32; 24] {
    let [device, inode, links, mode_user, group, special, size, block, blocks, atime, atime_rest, mtime,
        mtime_rest, ctime, ctime_rest, ..] = *stat;
    [
        low(device), high(device), 0, low(inode), low(mode_user), low(links), high(mode_user), low(group),
        low(special), high(special), 0, low(size), high(size), low(block), low(blocks), high(blocks),
        low(atime), low(atime_rest), low(mtime), low(mtime_rest), low(ctime), low(ctime_rest), low(inode), high(inode),
    ]
}

/// `struct statfs`.
pub type FileSystem = [u64; 15];

pub fn statfs(wide: &FileSystem) -> [u32; 16] {
    let [kind, block, blocks, free, available, files, free_files, id, name, fragment, flags, ..] = *wide;
    let count = |number: u64| u32::try_from(number).unwrap_or(u32::MAX);
    [
        low(kind), low(block), count(blocks), count(free), count(available), count(files), count(free_files),
        low(id), high(id), low(name), low(fragment), low(flags), 0, 0, 0, 0,
    ]
}

pub fn statfs64(wide: &FileSystem) -> [u32; 21] {
    let [kind, block, blocks, free, available, files, free_files, id, name, fragment, flags, ..] = *wide;
    [
        low(kind), low(block), low(blocks), high(blocks), low(free), high(free), low(available), high(available),
        low(files), high(files), low(free_files), high(free_files), low(id), high(id), low(name), low(fragment),
        low(flags), 0, 0, 0, 0,
    ]
}

/// `struct sysinfo`. Its unit of memory is a page in both.
pub fn system(wide: &[u64; 14]) -> [u32; 16] {
    let mut narrow = [0; 16];
    for (place, &word) in narrow.iter_mut().zip(wide) {
        *place = low(word);
    }
    narrow
}

/// `struct flock`: the kind, the start, the length and the process.
pub fn lock_from_old([kind, start, length, process]: [u32; 4]) -> [u64; 4] {
    [kind.into(), start as i32 as u64, length as i32 as u64, process.into()]
}

pub fn old_lock([kind, start, length, process]: [u64; 4]) -> Result<[u32; 4], i64> {
    if start > i32::MAX as u64 || length > i32::MAX as u64 {
        return Err(EOVERFLOW);
    }
    Ok([low(kind), low(start), low(length), low(process)])
}

/// `struct flock64`.
pub fn lock_from_new([kind, start, start_high, length, length_high, process]: [u32; 6]) -> [u64; 4] {
    [kind.into(), join(start, start_high), join(length, length_high), process.into()]
}

pub fn new_lock([kind, start, length, process]: [u64; 4]) -> [u32; 6] {
    [low(kind), low(start), high(start), low(length), high(length), low(process)]
}

/// `struct shmid64_ds`. It starts with the key, the owner, the maker, the mode and a count.
pub fn segment(wide: &[u64; 14]) -> [u32; 21] {
    let [key_user, group_maker, group_mode, sequence, _, _, size, attached, detached, changed, processes, count, ..] = *wide;
    [
        low(key_user), high(key_user), low(group_maker), high(group_maker), low(group_mode), high(group_mode),
        low(sequence), 0, 0, low(size), low(attached), high(attached), low(detached), high(detached), low(changed),
        high(changed), low(processes), high(processes), low(count), 0, 0,
    ]
}

/// Only the owner and the mode, which can be changed.
pub fn owner_of_segment(narrow: &[u32; 21]) -> [u64; 14] {
    let [key, user, group, maker, maker_group, mode, ..] = *narrow;
    let mut wide = [0; 14];
    for (place, word) in wide.iter_mut().zip([join(key, user), join(group, maker), join(maker_group, mode)]) {
        *place = word;
    }
    wide
}

/// `siginfo_t`. Of the two halves of the first address, sender or time, both kinds have
/// 32 bits each, but 64-bit programs have a gap before them.
pub fn signal_information(wide: &[u32; 32]) -> [u32; 32] {
    const SIGSYS: u32 = 31;
    let [signal, error, code, _, one, two, three, four, ..] = *wide;
    // A fault tells one address. For the other signals, there are two numbers and a value.
    let is_fault = matches!(signal, 4 | 5 | 7 | 8 | 11) && (code as i32) > 0;
    let [one, two, three, four] = match signal {
        _ if is_fault => [one, 0, 0, 0],
        SIGSYS if matches!(code, 1 | 2) => [one, three, four, 0],
        _ => [one, two, three, four],
    };
    let mut narrow = [0; 32];
    for (place, word) in narrow.iter_mut().zip([signal, error, code, one, two, three, four]) {
        *place = word;
    }
    narrow
}

pub fn wide_signal_information(narrow: &[u32; 32]) -> [u32; 32] {
    let [signal, error, code, one, two, three, ..] = *narrow;
    let mut wide = [0; 32];
    for (place, word) in wide.iter_mut().zip([signal, error, code, 0, one, two, three]) {
        *place = word;
    }
    wide
}

/// The heads of the control messages of a socket: the length, the level and the type.
const WIDE_HEAD: usize = 16;
const NARROW_HEAD: usize = 12;

fn word_at(bytes: &[u8], at: usize) -> Option<u32> {
    let bytes = bytes.get(at..)?.get(..4)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn put(bytes: &mut [u8], at: usize, from: impl Iterator<Item = u8>) -> Option<()> {
    let mut places = bytes.get_mut(at..)?.iter_mut();
    for byte in from {
        *places.next()? = byte;
    }
    Some(())
}

/// How much room a 64-bit program would need for what fits into this much here.
pub const fn control_room(room: usize) -> usize {
    match room {
        0..NARROW_HEAD => room,
        // The sender may come first, and its message takes up 8 bytes more.
        NARROW_HEAD..36 => room + 4,
        _ => room + 12,
    }
}

/// Bring control messages into the form of 64-bit programs. The length of all, or `None`
/// if they are wrong or do not fit.
pub fn control_to_wide(narrow: &[u8], wide: &mut [u8]) -> Option<usize> {
    let (mut from, mut to) = (0, 0);
    while narrow.len().saturating_sub(from) >= NARROW_HEAD {
        let length = word_at(narrow, from)? as usize;
        let message = narrow.get(from..)?.get(..length)?;
        let data = message.get(NARROW_HEAD..)?;
        let new_length = data.len() + WIDE_HEAD;
        put(wide, to, (new_length as u64).to_le_bytes().into_iter())?;
        put(wide, to + 8, message.get(4..)?.iter().copied())?;
        from = from.checked_add(length.checked_add(3)? & !3)?;
        to += (new_length + 7) & !7;
    }
    Some(to.min(wide.len()))
}

/// Bring control messages into the form of 32-bit programs: the length of all, and where in
/// `wide` the first file is that did not fit.
pub fn control_to_narrow(wide: &[u8], narrow: &mut [u8]) -> (usize, Option<usize>) {
    let (mut from, mut to) = (0, 0);
    while let (Some(length), Some(rest)) = (word_at(wide, from), wide.get(from..)) {
        let Some(data) = rest.get(..length as usize).and_then(|message| message.get(WIDE_HEAD..)) else { break };
        let room = narrow.len().saturating_sub(to + NARROW_HEAD);
        let count = data.len().min(room & !3);
        let new_length = (count + NARROW_HEAD) as u32;
        let head = rest.get(8..WIDE_HEAD).unwrap_or(&[]);
        let bytes = new_length.to_le_bytes().into_iter().chain(head.iter().copied()).chain(data.iter().take(count).copied());
        if room == 0 || put(narrow, to, bytes).is_none() {
            return (to, Some(from + WIDE_HEAD));
        }
        to = (to + new_length as usize + 3) & !3;
        if count < data.len() {
            return (to.min(narrow.len()), Some(from + WIDE_HEAD + count));
        }
        from += (length as usize + 7) & !7;
    }
    (to.min(narrow.len()), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_described_in_both_forms() {
        // The device, inode, links, mode and user, group, special device, size, block, blocks and times.
        let wide: Stat = [
            0x801, 0x1_0000_0007, 2, 1000 << 32 | 0o100644, 100, 0x8803, 5000, 4096, 16, 11, 12, 13, 14, 15, 16, 0, 0, 0,
        ];
        let old = stat(&wide).unwrap();
        assert_eq!(old, [0x801, 7, 2 << 16 | 0o100644, 100 << 16 | 1000, 0x8803, 5000, 4096, 16, 11, 12, 13, 14, 15, 16, 0, 0]);
        let new = stat64(&wide);
        assert_eq!(new, [0x801, 0, 0, 7, 0o100644, 2, 1000, 100, 0x8803, 0, 0, 5000, 0, 4096, 16, 0, 11, 12, 13, 14, 15, 16, 7, 1]);
        let mut large = wide;
        large[6] = 0x8000_0000;
        assert_eq!(stat(&large), Err(EOVERFLOW));
        assert_eq!(stat64(&large)[11..13], [0x8000_0000, 0]);
    }

    #[test]
    fn a_file_system_is_described_in_both_forms() {
        let wide = [0xEF53, 4096, 5 << 32, 3, 2, 9, 8, 7 << 32 | 6, 255, 4096, 32, 0, 0, 0, 0];
        assert_eq!(statfs(&wide)[..12], [0xEF53, 4096, u32::MAX, 3, 2, 9, 8, 6, 7, 255, 4096, 32]);
        assert_eq!(statfs64(&wide)[..17], [0xEF53, 4096, 0, 5, 3, 0, 2, 0, 9, 0, 8, 0, 6, 7, 255, 4096, 32]);
    }

    #[test]
    fn a_segment_is_described_in_both_forms() {
        let wide = [2 << 32 | 1, 4 << 32 | 3, 0o600 << 32 | 5, 6, 0, 0, 7, 8, 9, 10, 12 << 32 | 11, 13, 0, 0];
        let narrow = segment(&wide);
        assert_eq!(narrow, [1, 2, 3, 4, 5, 0o600, 6, 0, 0, 7, 8, 0, 9, 0, 10, 0, 11, 12, 13, 0, 0]);
        assert_eq!(owner_of_segment(&narrow)[..3], wide[..3]);
    }

    #[test]
    fn locks_keep_their_range() {
        let before = [0x1_0001, u32::MAX, 5, 7];
        let lock = lock_from_old(before);
        assert_eq!(lock, [0x1_0001, u64::MAX, 5, 7]);
        assert_eq!(old_lock([1, 2, 3, 4]), Ok([1, 2, 3, 4]));
        assert_eq!(old_lock([1, 1 << 31, 3, 4]), Err(EOVERFLOW));
        let new = [1, 2, 3, 4, 5, 6];
        assert_eq!(lock_from_new(new), [1, 3 << 32 | 2, 5 << 32 | 4, 6]);
        assert_eq!(new_lock(lock_from_new(new)), new);
    }

    #[test]
    fn a_signal_tells_the_same() {
        let first = |words: &[u32]| {
            let mut all = [0; 32];
            for (place, &word) in all.iter_mut().zip(words) {
                *place = word;
            }
            all
        };
        let fault = signal_information(&first(&[11, 0, 1, 0, 0x1234, 0, 0, 0]));
        assert_eq!(fault, first(&[11, 0, 1, 0x1234]));
        let child = signal_information(&first(&[17, 0, 1, 0, 40, 1000, 3, 0]));
        assert_eq!(child, first(&[17, 0, 1, 40, 1000, 3]));
        let refused = signal_information(&first(&[31, 0, 1, 0, 0x1234, 0, 20, 0x4000_0003]));
        assert_eq!(refused, first(&[31, 0, 1, 0x1234, 20, 0x4000_0003]));
        let own = first(&[34, 0, -1i32 as u32, 40, 1000, 77]);
        assert_eq!(signal_information(&wide_signal_information(&own)), own);
    }

    fn message(wide: bool, kind: u32, data: &[u8]) -> Vec<u8> {
        let (head, size, step) = if wide { (WIDE_HEAD, 8, 8) } else { (NARROW_HEAD, 4, 4) };
        let mut bytes = ((head + data.len()) as u64).to_le_bytes()[..size].to_vec();
        bytes.extend(1u32.to_le_bytes());
        bytes.extend(kind.to_le_bytes());
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(step), 0);
        bytes
    }

    #[test]
    fn control_messages_are_the_same_in_both_forms() {
        for lists in [&[(2u32, &[7u8; 12][..]), (1, &[1, 0, 0, 0])][..], &[(1, &[9; 20])], &[]] {
            let all = |wide| lists.iter().flat_map(|&(kind, data)| message(wide, kind, data)).collect::<Vec<_>>();
            let (narrow, wide) = (all(false), all(true));
            let mut output = vec![0; wide.len()];
            assert_eq!(control_to_wide(&narrow, &mut output), Some(wide.len()));
            assert_eq!(output, wide);
            let mut output = vec![0; narrow.len()];
            assert_eq!(control_to_narrow(&wide, &mut output), (narrow.len(), None));
            assert_eq!(output, narrow);
        }
    }

    #[test]
    fn wrong_or_large_control_messages_are_refused() {
        let mut output = [0; 64];
        for length in [0u32, 11, 40, u32::MAX] {
            let mut bytes = message(false, 1, &[0; 4]);
            bytes[..4].copy_from_slice(&length.to_le_bytes());
            assert_eq!(control_to_wide(&bytes, &mut output), None, "{length}");
        }
        assert_eq!(control_to_wide(&message(false, 1, &[0; 60]), &mut output), None);
    }

    #[test]
    fn files_without_room_are_found() {
        let files = message(true, 1, &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0]);
        let mut output = [0; 20];
        assert_eq!(control_to_narrow(&files, &mut output), (20, Some(24)));
        assert_eq!(output[..], message(false, 1, &[1, 0, 0, 0, 2, 0, 0, 0])[..]);
        assert_eq!(control_to_narrow(&files, &mut [0; 11]), (0, Some(16)));
        // What a 64-bit program gets in the room that is asked for always contains as many files.
        for room in 12..80usize {
            let files = (room - 12) / 4;
            assert!((control_room(room) - 16) / 4 >= files);
            if room >= 24 + 12 + 4 {
                assert!((control_room(room) - 32 - 16) / 4 >= (room - 24 - 12) / 4);
            }
        }
    }
}
