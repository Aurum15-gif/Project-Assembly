//! Descriptors that tell when the card has finished some work, which Linux calls sync
//! files. A program can wait for one with `poll`, give it to another program, or join two.

use crate::syscall::drm::{self, User, CLOSE_ON_EXEC, EFAULT};

/// How much work that is not finished one descriptor can stand for.
const PARTS: usize = 8;

const ENOENT: i64 = -2;
const ENOMEM: i64 = -12;
const EINVAL: i64 = -22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence {
    /// The numbers of the requests, or zero.
    requests: [u64; PARTS],
    /// When the kernel saw that all are finished, in nanoseconds since the start, or zero.
    finished: u64,
}

/// What the descriptors need from the rest of the kernel.
pub trait Machine: User {
    /// Whether the card still works on the request with this number.
    fn is_pending(&self, request: u64) -> bool;
    /// What a descriptor stands for.
    fn find(&self, fd: u32) -> Option<Fence>;
    /// A new descriptor, or an error.
    fn make(&mut self, fence: Fence, flags: u32) -> i64;
}

impl Fence {
    pub fn new(request: u64) -> Self {
        let mut requests = [0; PARTS];
        let [first, ..] = &mut requests;
        *first = request;
        Self { requests, finished: 0 }
    }

    pub fn is_finished(&self, is_pending: impl Fn(u64) -> bool) -> bool {
        self.finished != 0 || !self.requests.iter().any(|request| *request != 0 && is_pending(*request))
    }

    /// Whether it stands for such a request.
    pub fn has(&self, what: impl Fn(u64) -> bool) -> bool {
        self.requests.iter().any(|request| what(*request))
    }

    /// Remember when it was finished.
    pub fn look(&mut self, time: u64, is_pending: impl Fn(u64) -> bool) {
        if self.finished == 0 && self.is_finished(is_pending) {
            self.finished = time.max(1);
        }
    }

    /// One that is finished when both are.
    fn join(&self, other: &Self, is_pending: impl Fn(u64) -> bool) -> Option<Self> {
        let mut joined = Self { requests: [0; PARTS], finished: 0 };
        if self.is_finished(&is_pending) && other.is_finished(&is_pending) {
            joined.finished = self.finished.max(other.finished);
        }
        let mut count = 0;
        for request in self.requests.iter().chain(&other.requests) {
            if *request != 0 && is_pending(*request) && !joined.requests.contains(request) {
                *joined.requests.get_mut(count)? = *request;
                count += 1;
            }
        }
        Some(joined)
    }

    /// An ioctl on such a descriptor.
    pub fn control(&self, request: u32, argument: u64, machine: &mut impl Machine) -> Result<(), i64> {
        drm::control(b'>', request, argument, machine, |number, args, machine| {
            match number {
                // `struct sync_merge_data`: a name, the other descriptor and the new one.
                3 => {
                    if args.long(40) != 0 {
                        return Err(EINVAL);
                    }
                    let other = machine.find(args.word(32)).ok_or(ENOENT)?;
                    let joined = self.join(&other, |request| machine.is_pending(request)).ok_or(ENOMEM)?;
                    let fd = machine.make(joined, CLOSE_ON_EXEC);
                    if fd < 0 {
                        return Err(fd);
                    }
                    args.put_words(36, &[fd as u32]);
                }
                // `struct sync_file_info`: a name, the state, and a list of the parts. All
                // that a program can learn is about the whole, so this is one part.
                4 => {
                    if args.word(36) != 0 || args.word(44) != 0 {
                        return Err(EINVAL);
                    }
                    let state = u32::from(self.is_finished(|request| machine.is_pending(request)));
                    if args.word(40) != 0 {
                        let mut part = drm::Arguments([0; drm::Arguments::BYTES]);
                        part.put(0, NAME);
                        part.put(32, NAME);
                        part.put_words(64, &[state]);
                        part.put_long(72, self.finished);
                        machine.store(args.long(48), part.0.get(..80).unwrap_or(&[])).ok_or(EFAULT)?;
                    }
                    args.put(0, &[0; 32]);
                    args.put(0, NAME);
                    args.put_words(32, &[state, 0, 1]);
                }
                _ => return Err(drm::ENOTTY),
            }
            Ok(())
        })
    }
}

const NAME: &[u8] = b"virtio_gpu";

#[cfg(test)]
mod tests {
    use super::*;

    const JOIN: u32 = 0xC030_3E03;
    const ABOUT: u32 = 0xC038_3E04;

    #[derive(Default)]
    struct Fake {
        user: Vec<u8>,
        pending: Vec<u64>,
        fences: Vec<Fence>,
    }

    impl User for Fake {
        fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
            bytes.copy_from_slice(self.user.get(address as usize..)?.get(..bytes.len())?);
            Some(())
        }
        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            self.user.get_mut(address as usize..)?.get_mut(..bytes.len())?.copy_from_slice(bytes);
            Some(())
        }
    }

    impl Machine for Fake {
        fn is_pending(&self, request: u64) -> bool {
            self.pending.contains(&request)
        }
        fn find(&self, fd: u32) -> Option<Fence> {
            self.fences.get(fd as usize).copied()
        }
        fn make(&mut self, fence: Fence, flags: u32) -> i64 {
            assert_eq!(flags, CLOSE_ON_EXEC);
            self.fences.push(fence);
            self.fences.len() as i64 - 1
        }
    }

    impl Fake {
        fn call(&mut self, fd: usize, request: u32, words: &[(usize, u32)]) -> Result<(), i64> {
            self.user[..64].fill(0);
            for (at, word) in words {
                self.user[*at..*at + 4].copy_from_slice(&word.to_le_bytes());
            }
            let fence = self.fences[fd];
            fence.control(request, 0, self)
        }
        fn word(&self, at: usize) -> u32 {
            u32::from_le_bytes(self.user[at..at + 4].try_into().unwrap())
        }
    }

    fn fake(requests: impl IntoIterator<Item = u64>) -> Fake {
        let pending: Vec<_> = requests.into_iter().collect();
        Fake { user: vec![0; 256], fences: pending.iter().copied().map(Fence::new).collect(), pending }
    }

    #[test]
    fn two_joined_descriptors_are_ready_when_both_are() {
        let mut fake = fake([5, 6]);
        fake.call(0, JOIN, &[(32, 1)]).unwrap();
        assert_eq!(fake.word(36), 2);
        // Joined with one of its parts, it stays the same.
        fake.call(2, JOIN, &[(32, 0)]).unwrap();
        assert_eq!(fake.fences[3], fake.fences[2]);
        for (pending, ready) in [(vec![5, 6], false), (vec![6], false), (vec![5], false), (vec![], true)] {
            assert_eq!(fake.fences[2].is_finished(|request| pending.contains(&request)), ready);
        }
        assert_eq!(fake.call(0, JOIN, &[(32, 9)]), Err(ENOENT));
        assert_eq!(fake.call(0, JOIN, &[(40, 1)]), Err(EINVAL));
        assert_eq!(fake.call(0, 0xC030_3E05, &[]), Err(drm::ENOTTY));
    }

    #[test]
    fn finished_work_takes_no_room() {
        let mut fake = fake(1..=PARTS as u64 + 1);
        for part in 1..PARTS {
            let joined = if part == 1 { 0 } else { fake.fences.len() - 1 };
            fake.call(joined, JOIN, &[(32, part as u32)]).unwrap();
        }
        let full = fake.fences.len() - 1;
        assert_eq!(fake.call(full, JOIN, &[(32, PARTS as u32)]), Err(ENOMEM));
        fake.pending.remove(0);
        assert_eq!(fake.call(full, JOIN, &[(32, PARTS as u32)]), Ok(()));
    }

    #[test]
    fn a_program_learns_when_the_work_was_finished() {
        let mut fake = fake([5]);
        fake.call(0, ABOUT, &[]).unwrap();
        assert_eq!((&fake.user[..10], fake.word(32), fake.word(40)), (NAME, 0, 1));
        fake.fences[0].look(70, |_| true);
        assert_eq!(fake.fences[0], Fence::new(5));
        fake.fences[0].look(80, |_| false);
        fake.fences[0].look(90, |_| false);
        fake.call(0, ABOUT, &[(40, 1), (48, 128)]).unwrap();
        assert_eq!((fake.word(32), fake.word(128 + 64), fake.word(128 + 72)), (1, 1, 80));
        assert_eq!(fake.call(0, ABOUT, &[(40, 1), (48, 4096)]), Err(EFAULT));
        assert_eq!(fake.call(0, ABOUT, &[(36, 1)]), Err(EINVAL));
    }
}
