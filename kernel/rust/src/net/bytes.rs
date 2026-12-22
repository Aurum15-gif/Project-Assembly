//! The bytes that wait in one direction of a TCP connection. Memory is taken
//! page by page when data comes and given back when it is gone.

const PAGE: u32 = 4096;
const PAGES: usize = 64;
const SPACE: u32 = PAGE * PAGES as u32;
/// The most bytes. One page stays free, so that the end never shares a page
/// with the start.
pub const MOST: u32 = SPACE - PAGE;

pub struct Bytes {
    pages: [u64; PAGES],
    /// The place of the first byte.
    start: u32,
}

impl Bytes {
    pub const EMPTY: Self = Self { pages: [0; PAGES], start: 0 };

    /// Go through `length` bytes from `offset` on, page by page.
    fn parts(&self, offset: u32, length: u32) -> impl Iterator<Item = (usize, u32, usize, usize)> {
        let start = self.start + offset;
        let mut done = 0;
        core::iter::from_fn(move || {
            (done < length).then(|| {
                let at = (start + done) % SPACE;
                let part = (PAGE - at % PAGE).min(length - done);
                let item = ((at / PAGE) as usize, at % PAGE, done as usize, part as usize);
                done += part;
                item
            })
        })
    }

    /// Store `length` bytes at `offset`. `copy` gets each place, how much came
    /// before it, and its length. False if there is not enough memory.
    pub fn write(&mut self, offset: u32, length: u32, mut copy: impl FnMut(*mut u8, usize, usize)) -> bool {
        if offset.checked_add(length).is_none_or(|end| end > MOST) {
            return false;
        }
        for (index, ..) in self.parts(offset, length) {
            if let Some(page) = self.pages.get_mut(index).filter(|page| **page == 0) {
                *page = super::memory::new_page();
                if *page == 0 {
                    return false;
                }
            }
        }
        for (index, at, done, part) in self.parts(offset, length) {
            if let Some(&page) = self.pages.get(index) {
                copy((super::memory::address(page) + u64::from(at)) as *mut u8, done, part);
            }
        }
        true
    }

    /// Look at `length` bytes from `offset` on, which must have been written.
    pub fn read(&self, offset: u32, length: u32, mut copy: impl FnMut(*const u8, usize, usize)) {
        for (index, at, done, part) in self.parts(offset, length) {
            if let Some(&page) = self.pages.get(index).filter(|&&page| page != 0) {
                copy((super::memory::address(page) + u64::from(at)) as *const u8, done, part);
            }
        }
    }

    /// Drop the first `length` bytes.
    pub fn skip(&mut self, length: u32) {
        let (first, last) = (self.start / PAGE, (self.start + length) / PAGE);
        for page in first..last {
            if let Some(page) = self.pages.get_mut(page as usize % PAGES) {
                super::memory::free_page(core::mem::take(page));
            }
        }
        self.start = (self.start + length) % SPACE;
    }

    pub fn free(&mut self) {
        for page in core::mem::replace(&mut self.pages, [0; PAGES]) {
            super::memory::free_page(page);
        }
        self.start = 0;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_come_out_as_they_went_in_and_memory_is_given_back() {
        let mut bytes = Bytes::EMPTY;
        let (mut put, mut got, mut held) = (0u32, 0u32, 0u32);
        for round in 0..2000u32 {
            let length = (round * 7919 % 9000).min(MOST - held);
            assert!(bytes.write(held, length, |place, done, part| {
                for at in 0..part {
                    // SAFETY: the place is as long as `part`.
                    unsafe { place.add(at).write(((put + (done + at) as u32) % 251) as u8) };
                }
            }));
            (put, held) = (put + length, held + length);
            let length = if round % 100 < 60 { held.min(3000) } else { held.min(20_000) };
            bytes.read(0, length, |place, done, part| {
                for at in 0..part {
                    // SAFETY: as above.
                    assert_eq!(unsafe { place.add(at).read() }, ((got + (done + at) as u32) % 251) as u8);
                }
            });
            bytes.skip(length);
            (got, held) = (got + length, held - length);
            let used = bytes.pages.iter().filter(|&&page| page != 0).count() as u32;
            assert!(used <= held / PAGE + 2);
        }
        assert!(!bytes.write(1, MOST, |_, _, _| panic!()));
        bytes.free();
        assert!(bytes.pages.iter().all(|&page| page == 0));
    }
}
