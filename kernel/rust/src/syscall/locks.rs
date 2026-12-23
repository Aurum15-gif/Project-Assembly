//! Locks on files that programs agree on: `flock` for a whole file, and `fcntl`
//! for some of its bytes. They keep nobody from reading or writing.
//!
//! A lock of `flock`, and one of `fcntl` with an `OFD` command, belongs to the
//! open file and ends when its last descriptor is closed. The other locks of
//! `fcntl` belong to a process and end when it closes any descriptor of the file.

const LOCKS: usize = 512;
/// The end of a lock that covers whatever a file will ever hold.
const FOREVER: u64 = u64::MAX;

const EAGAIN: i64 = -11;
const EINVAL: i64 = -22;
const ENOLCK: i64 = -37;
const EOVERFLOW: i64 = -75;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Owner {
    Process(u32),
    /// The number of an open file.
    File(u32),
    /// The same for `flock`, which knows nothing about the others.
    Whole(u32),
}

impl Owner {
    fn is_whole(self) -> bool {
        matches!(self, Self::Whole(_))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lock {
    /// The file's row.
    file: u64,
    owner: Owner,
    /// Nobody else may have the bytes at the same time.
    alone: bool,
    start: u64,
    end: u64,
}

impl Lock {
    const NONE: Self = Self { file: 0, owner: Owner::Process(0), alone: false, start: 0, end: 0 };

    fn same_owner(&self, other: &Self) -> bool {
        self.file == other.file && self.owner == other.owner
    }

    fn conflicts(&self, other: &Self) -> bool {
        self.file == other.file && self.owner != other.owner
            && self.owner.is_whole() == other.owner.is_whole()
            && (self.alone || other.alone)
            && self.start < other.end && other.start < self.end
    }
}

struct Locks {
    /// In no order.
    list: [Lock; LOCKS],
    count: usize,
}

impl Locks {
    const NEW: Self = Self { list: [Lock::NONE; LOCKS], count: 0 };

    fn used(&self) -> &[Lock] {
        self.list.get(..self.count).unwrap_or(&[])
    }

    fn conflict(&self, wanted: &Lock) -> Option<Lock> {
        self.used().iter().find(|lock| lock.conflicts(wanted)).copied()
    }

    /// The caller has checked that there is room.
    fn add(&mut self, lock: Lock) {
        if let Some(slot) = self.list.get_mut(self.count) {
            *slot = lock;
            self.count += 1;
        }
    }

    fn remove(&mut self, index: usize) {
        let last = self.count.saturating_sub(1);
        let moved = self.list.get(last).copied().unwrap_or(Lock::NONE);
        if let Some(slot) = self.list.get_mut(index) {
            *slot = moved;
            self.count = last;
        }
    }

    fn remove_all(&mut self, mut ends: impl FnMut(&Lock) -> bool) {
        let mut index = 0;
        while let Some(lock) = self.used().get(index) {
            if ends(lock) {
                self.remove(index);
            } else {
                index += 1;
            }
        }
    }

    /// Free the owner's bytes in this range.
    fn unlock(&mut self, range: &Lock) -> Result<(), i64> {
        // At most one lock is around the range and becomes two.
        let splits = |lock: &Lock| lock.same_owner(range) && lock.start < range.start && lock.end > range.end;
        if self.count == LOCKS && self.used().iter().any(splits) {
            return Err(ENOLCK);
        }
        let mut index = 0;
        while let Some(&lock) = self.used().get(index) {
            if !lock.same_owner(range) || lock.start >= range.end || lock.end <= range.start {
                index += 1;
                continue;
            }
            // The last one takes this place, and is looked at next.
            self.remove(index);
            if lock.start < range.start {
                self.add(Lock { end: range.start, ..lock });
            }
            if lock.end > range.end {
                self.add(Lock { start: range.end, ..lock });
            }
        }
        Ok(())
    }

    /// Get a lock. It replaces what the owner had in the range.
    fn lock(&mut self, mut wanted: Lock) -> Result<(), i64> {
        if self.conflict(&wanted).is_some() {
            return Err(EAGAIN);
        }
        if self.count + 2 > LOCKS {
            return Err(ENOLCK);
        }
        self.unlock(&wanted)?;
        // Join it with neighbours of the same kind.
        let mut index = 0;
        while let Some(&lock) = self.used().get(index) {
            let touches = lock.end == wanted.start || lock.start == wanted.end;
            if lock.same_owner(&wanted) && lock.alone == wanted.alone && touches {
                wanted.start = wanted.start.min(lock.start);
                wanted.end = wanted.end.max(lock.end);
                self.remove(index);
            } else {
                index += 1;
            }
        }
        self.add(wanted);
        Ok(())
    }
}

/// The first byte of a range, and the one after its last. `base` is what the
/// start counts from, and length zero means everything that follows.
fn range(base: u64, start: i64, length: i64) -> Result<(u64, u64), i64> {
    let start = i64::try_from(base).ok().and_then(|base| base.checked_add(start)).ok_or(EOVERFLOW)?;
    let (start, end) = match length {
        0 => (start, None),
        1.. => (start, Some(start.checked_add(length).ok_or(EOVERFLOW)?)),
        _ => (start.checked_add(length).ok_or(EINVAL)?, Some(start)),
    };
    let start = u64::try_from(start).map_err(|_| EINVAL)?;
    Ok((start, end.map_or(FOREVER, |end| end as u64)))
}

#[cfg(target_os = "none")]
pub use kernel::{closed, fcntl, flock, reset};

#[cfg(target_os = "none")]
mod kernel {
    use super::*;
    use crate::process::kernel as processes;
    use crate::syscall::{access, fd_table, lseek};
    use crate::syscall::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

    const EBADF: i64 = -9;
    const EFAULT: i64 = -14;
    /// What a wait ends with when nobody is left who could unlock.
    const EDEADLK: i64 = -35;

    const NODE_SIZE: u64 = 20;

    const GET: u32 = 5;
    const WAIT: u32 = 7;
    const GET_OF_FILE: u32 = 36;
    const WAIT_OF_FILE: u32 = 38;

    /// `struct flock`.
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Request {
        kind: i16,
        whence: i16,
        start: i64,
        length: i64,
        process: i32,
    }

    static mut TABLE: Locks = Locks::NEW;

    fn locks() -> &'static mut Locks {
        let table: *mut Locks;
        // SAFETY: LEA only computes a resident symbol's address. System calls
        // run one at a time, and every caller finishes with this reference
        // before another one is taken.
        unsafe {
            core::arch::asm!("lea {}, [rip + {}]", out(reg) table, sym TABLE,
                options(nomem, nostack, preserves_flags));
            &mut *table
        }
    }

    /// Before the first program starts.
    pub fn reset() {
        locks().count = 0;
    }

    /// Get a lock or free the range, and wait for it if the program wants that.
    fn change(range: Lock, frees: bool, waits: bool) -> i64 {
        let result = if frees { locks().unlock(&range) } else { locks().lock(range) };
        match result {
            Err(EAGAIN) if waits => {
                processes::wait_for_others();
                EDEADLK
            }
            result => result.err().unwrap_or(0),
        }
    }

    /// `flock` with a checked operation. Only files on the disk can be shared, so
    /// the others need no lock.
    pub fn flock(state: u32, operation: u32) -> i64 {
        const ALONE: u32 = 2;
        const AT_ONCE: u32 = 4;
        const FREE: u32 = 8;
        let (Ok(file), Ok((number, _))) = (access::row_from_state(state), access::fd_row_layout(state)) else {
            return 0;
        };
        let owner = Owner::Whole(number as u32);
        let lock = Lock { file, owner, alone: operation & ALONE != 0, start: 0, end: FOREVER };
        let (frees, waits) = (operation & FREE != 0, operation & AT_ONCE == 0);
        // Another kind of lock comes after giving up the old one, as on Linux.
        if !frees && locks().conflict(&lock).is_some() {
            let _ = locks().unlock(&lock);
        }
        change(lock, frees, waits)
    }

    /// The commands of `fcntl` for locks, which include `F_SETLK` and `F_SETLKW`.
    pub fn fcntl(fd: u64, command: u32, address: u64) -> i64 {
        try_fcntl(fd, command, address).unwrap_or_else(|error| error)
    }

    fn try_fcntl(fd: u64, command: u32, address: u64) -> Result<i64, i64> {
        const READ: i16 = 0;
        const WRITE: i16 = 1;
        const FREE: i16 = 2;
        const SIZE: u64 = core::mem::size_of::<Request>() as u64;
        let state = fd_table::kernel_user_fd_state_impl(u64::from(fd as u32));
        if state == 0 {
            return Err(EBADF);
        }
        if kernel_user_range_readable(address, SIZE) == 0 {
            return Err(EFAULT);
        }
        // SAFETY: the whole record was just checked; it may be unaligned.
        let mut request = unsafe { (address as *const Request).read_unaligned() };
        let file = access::row_from_state(state).map_err(|_| EINVAL)?;
        let (number, _) = access::fd_row_layout(state)?;
        let of_file = command >= GET_OF_FILE;
        if of_file && request.process != 0 {
            return Err(EINVAL);
        }
        let base = match request.whence {
            0 => 0,
            1 => u64::try_from(lseek::kernel_user_lseek(fd, 0, 1)).map_err(|_| EINVAL)?,
            // SAFETY: the open file keeps its row, which has the size here.
            2 => u64::from(unsafe { ((file + NODE_SIZE) as *const u32).read() }),
            _ => return Err(EINVAL),
        };
        let (start, end) = range(base, request.start, request.length)?;
        let owner = if of_file { Owner::File(number as u32) } else { Owner::Process(processes::current_pid()) };
        let lock = Lock { file, owner, alone: request.kind == WRITE, start, end };
        if !matches!(request.kind, READ | WRITE) && (request.kind != FREE || matches!(command, GET | GET_OF_FILE)) {
            return Err(EINVAL);
        }
        if matches!(command, GET | GET_OF_FILE) {
            match locks().conflict(&lock) {
                None => request.kind = FREE,
                Some(other) => {
                    request = Request {
                        kind: if other.alone { WRITE } else { READ }, whence: 0, start: other.start as i64,
                        length: if other.end == FOREVER { 0 } else { (other.end - other.start) as i64 },
                        process: if let Owner::Process(process) = other.owner { process as i32 } else { -1 },
                    };
                }
            }
            if kernel_user_range_writable(address, SIZE) == 0 {
                return Err(EFAULT);
            }
            // SAFETY: as above.
            unsafe { (address as *mut Request).write_unaligned(request) };
            return Ok(0);
        }
        // A lock for reading needs a file open for reading, and so on.
        let access_mode = fd_table::get_status_flags(fd) & 3;
        if request.kind == READ && access_mode == 1 || request.kind == WRITE && access_mode == 0 {
            return Err(EBADF);
        }
        let waits = matches!(command, WAIT | WAIT_OF_FILE);
        Ok(change(lock, request.kind == FREE, waits))
    }

    /// The running process is about to close a descriptor of this kind.
    pub fn closed(state: u32) {
        if locks().count == 0 {
            return;
        }
        let (Ok(file), Ok((number, _))) = (access::row_from_state(state), access::fd_row_layout(state)) else {
            return;
        };
        let process = Owner::Process(processes::current_pid());
        let last = access::descriptors(number) == 1;
        let number = number as u32;
        locks().remove_all(|lock| {
            lock.file == file
                && (lock.owner == process || last && matches!(lock.owner, Owner::File(own) | Owner::Whole(own) if own == number))
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ONE: Owner = Owner::Process(1);
    const TWO: Owner = Owner::Process(2);

    fn lock(owner: Owner, alone: bool, start: u64, end: u64) -> Lock {
        Lock { file: 64, owner, alone, start, end }
    }

    fn all(locks: &Locks) -> Vec<(u64, u64, bool)> {
        let mut list: Vec<_> = locks.used().iter().map(|lock| (lock.start, lock.end, lock.alone)).collect();
        list.sort();
        list
    }

    #[test]
    fn many_can_read_but_only_one_can_write() {
        let mut locks = Locks::NEW;
        locks.lock(lock(ONE, false, 0, 10)).unwrap();
        locks.lock(lock(TWO, false, 5, 15)).unwrap();
        assert_eq!(locks.lock(lock(ONE, true, 0, 10)), Err(EAGAIN));
        locks.lock(lock(ONE, true, 0, 5)).unwrap();
        assert_eq!(locks.conflict(&lock(TWO, false, 0, 1)).unwrap().owner, ONE);
        assert_eq!(locks.conflict(&lock(TWO, false, 5, 10)), None);
        assert_eq!(locks.lock(lock(Owner::File(1), true, 14, 20)), Err(EAGAIN));
        // Another file, and a lock for a whole file, are something else.
        locks.lock(Lock { file: 65, ..lock(TWO, true, 0, 10) }).unwrap();
        locks.lock(lock(Owner::Whole(1), true, 0, FOREVER)).unwrap();
        assert_eq!(locks.lock(lock(Owner::Whole(2), false, 0, FOREVER)), Err(EAGAIN));
        locks.remove_all(|lock| lock.owner == TWO);
        locks.lock(lock(ONE, true, 0, 10)).unwrap();
        assert_eq!(all(&locks), [(0, 10, true), (0, FOREVER, true)]);
    }

    #[test]
    fn ranges_are_split_and_joined() {
        let mut locks = Locks::NEW;
        locks.lock(lock(ONE, false, 0, 100)).unwrap();
        locks.lock(lock(ONE, true, 40, 60)).unwrap();
        assert_eq!(all(&locks), [(0, 40, false), (40, 60, true), (60, 100, false)]);
        locks.unlock(&lock(ONE, false, 50, 70)).unwrap();
        assert_eq!(all(&locks), [(0, 40, false), (40, 50, true), (70, 100, false)]);
        locks.lock(lock(ONE, false, 40, 70)).unwrap();
        assert_eq!(all(&locks), [(0, 100, false)]);
        locks.unlock(&lock(TWO, false, 0, 100)).unwrap();
        locks.unlock(&lock(ONE, false, 0, FOREVER)).unwrap();
        assert_eq!(locks.count, 0);
    }

    #[test]
    fn a_full_table_takes_no_more() {
        let mut locks = Locks::NEW;
        let mut place = 0;
        while locks.lock(lock(ONE, true, place, place + 5)).is_ok() {
            place += 10;
        }
        assert_eq!(locks.count, LOCKS - 1);
        assert_eq!(locks.lock(lock(ONE, true, 0, 5)), Err(ENOLCK));
        locks.unlock(&lock(ONE, true, 2, 3)).unwrap();
        assert_eq!(locks.unlock(&lock(ONE, true, 12, 13)), Err(ENOLCK));
        locks.unlock(&lock(ONE, true, 10, 15)).unwrap();
        assert_eq!(locks.count, LOCKS - 1);
    }

    #[test]
    fn ranges_count_from_a_place_and_in_both_directions() {
        assert_eq!(range(0, 5, 10), Ok((5, 15)));
        assert_eq!(range(100, -10, 0), Ok((90, FOREVER)));
        assert_eq!(range(100, 0, -30), Ok((70, 100)));
        assert_eq!(range(0, 5, -6), Err(EINVAL));
        assert_eq!(range(0, -1, 5), Err(EINVAL));
        assert_eq!(range(0, i64::MAX, 2), Err(EOVERFLOW));
        assert_eq!(range(1, i64::MAX, 0), Err(EOVERFLOW));
    }
}
