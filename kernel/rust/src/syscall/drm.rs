//! The form that requests to graphics devices have on Linux: an `ioctl` of the group
//! `d` with a number and a record, which often has pointers to more. The requests of `>` for
//! finished work are like them.

pub const EFAULT: i64 = -14;
pub const ENOTTY: i64 = -25;

/// Flags of a new descriptor for a buffer.
pub const WRITABLE: u32 = 2;
pub const CLOSE_ON_EXEC: u32 = 0x80000;

/// The memory of the program that makes a request.
pub trait User {
    fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()>;
    fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()>;
}

/// The argument of an ioctl.
pub struct Arguments(pub [u8; Self::BYTES]);

impl Arguments {
    pub const BYTES: usize = 104;

    pub fn word(&self, at: usize) -> u32 {
        self.0.get(at..).and_then(|rest| rest.first_chunk()).map_or(0, |bytes| u32::from_le_bytes(*bytes))
    }

    pub fn long(&self, at: usize) -> u64 {
        u64::from(self.word(at)) | u64::from(self.word(at + 4)) << 32
    }

    pub fn put(&mut self, at: usize, bytes: &[u8]) {
        for (slot, byte) in self.0.iter_mut().skip(at).zip(bytes) {
            *slot = *byte;
        }
    }

    pub fn put_words(&mut self, at: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            self.put(at + index * 4, &word.to_le_bytes());
        }
    }

    pub fn put_long(&mut self, at: usize, value: u64) {
        self.put(at, &value.to_le_bytes());
    }

    /// Copy as many ids as the caller has room for, and tell how many there are.
    pub fn list(
        &mut self, pointer: usize, count: usize, ids: &[u32], machine: &mut impl User,
    ) -> Result<(), i64> {
        for (index, id) in ids.iter().take(self.word(count) as usize).enumerate() {
            let address = self.long(pointer).wrapping_add(index as u64 * 4);
            machine.store(address, &id.to_le_bytes()).ok_or(EFAULT)?;
        }
        self.put_words(count, &[ids.len() as u32]);
        Ok(())
    }

    /// The same for long values, without telling how many there are.
    pub fn values(
        &self, pointer: usize, count: usize, values: &[u64], machine: &mut impl User,
    ) -> Result<(), i64> {
        for (index, value) in values.iter().take(self.word(count) as usize).enumerate() {
            let address = self.long(pointer).wrapping_add(index as u64 * 8);
            machine.store(address, &value.to_le_bytes()).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// The same for a text whose length comes before its pointer.
    pub fn text(&mut self, at: usize, text: &[u8], machine: &mut impl User) -> Result<(), i64> {
        let room = usize::try_from(self.long(at)).unwrap_or(usize::MAX);
        let part = text.get(..room).unwrap_or(text);
        if !part.is_empty() {
            machine.store(self.long(at + 8), part).ok_or(EFAULT)?;
        }
        self.put_long(at, text.len() as u64);
        Ok(())
    }

    /// The name, date and description of the driver, for request 0.
    pub fn texts(&mut self, texts: [&[u8]; 3], machine: &mut impl User) -> Result<(), i64> {
        for (index, text) in texts.into_iter().enumerate() {
            self.text(16 + index * 16, text, machine)?;
        }
        Ok(())
    }
}

/// Read the record of a request, give it to `call` with the request's number, and
/// write it back.
pub fn control<M: User>(
    group: u8, request: u32, argument: u64, machine: &mut M,
    call: impl FnOnce(u8, &mut Arguments, &mut M) -> Result<(), i64>,
) -> Result<(), i64> {
    const READ: u32 = 2 << 30;
    let [number, asked, ..] = request.to_le_bytes();
    if asked != group {
        return Err(ENOTTY);
    }
    // As on Linux, a program may know a shorter or longer record.
    let size = ((request >> 16 & 0x3FFF) as usize).min(Arguments::BYTES);
    let mut args = Arguments([0; Arguments::BYTES]);
    if let Some(bytes) = args.0.get_mut(..size).filter(|bytes| !bytes.is_empty()) {
        machine.load(argument, bytes).ok_or(EFAULT)?;
    }
    call(number, &mut args, machine)?;
    if let Some(bytes) = args.0.get(..size).filter(|bytes| request & READ != 0 && !bytes.is_empty()) {
        machine.store(argument, bytes).ok_or(EFAULT)?;
    }
    Ok(())
}

/// The functions of `User` for the program that makes the system call.
#[cfg(target_os = "none")]
macro_rules! memory_of_the_caller {
    () => {
        fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
            if crate::syscall::plan_query::kernel_user_range_readable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole source was just checked.
            unsafe {
                core::ptr::copy_nonoverlapping(address as *const u8, bytes.as_mut_ptr(), bytes.len());
            }
            Some(())
        }

        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            if crate::syscall::plan_query::kernel_user_range_writable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole destination was just checked.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
            Some(())
        }
    };
}

#[cfg(target_os = "none")]
pub(crate) use memory_of_the_caller;
