//! `/dev/dri/renderD128`: programs give drawing work to the card through it, with the
//! requests of Linux's `virtio_gpu` driver.
//!
//! The kernel passes the work on without looking at it. Each open file has a context of
//! its own on the card. A buffer is memory that the program maps, and an object on
//! the card with the same number; the card copies between the two when it is told to.
//! Vulkan's buffers are in the memory of the card instead. It shows them in a window that
//! programs map, so nothing is copied.
//! A descriptor of a buffer gives it to other files, with the same handle.

use super::fence::Fence;
use super::requests::{Requests, MOST_PAGES};
use super::virtio::{self, Offer, MOST_OFFERS};
use crate::mm::user_memory::{LARGEST_WINDOW, WINDOW_PART};
use crate::syscall::drm::{self, Arguments, User, EFAULT};

pub const PAGE: u64 = 4096;
pub const BUFFERS: usize = 1024;
/// The largest buffer. Its pages are made at once, and nothing else runs meanwhile.
const LARGEST: u64 = 128 << 20;
/// How many files can be open, as each has a context.
pub const FILES: usize = 64;
/// Programs map a buffer at its number times this.
const MAP_STEP: u64 = 1 << 32;
/// The longest description of a language.
pub const LONGEST_DESCRIPTION: usize = 4072;
/// The languages whose descriptions are kept.
pub const DESCRIPTIONS: usize = 3;
/// The kind of a buffer that is in the memory of the card.
const ON_CARD: u32 = 2;
/// How long a program waits for a buffer.
const PATIENCE: u64 = 15_000_000_000;

const ENOENT: i64 = -2;
/// The card has no room now, or the buffer is in use. The program has to ask again, which the
/// kernel does for it.
pub const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EBUSY: i64 = -16;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// How many queues a context can have.
const QUEUES: u64 = 64;

/// What the card needs from the rest of the kernel.
pub trait Machine: User {
    /// Memory of this size with all its pages, which stays until it is given back.
    fn make_memory(&mut self, bytes: u64) -> Option<u16>;
    fn free_memory(&mut self, memory: u16);
    /// The physical address of a page of such memory.
    fn page_of(&mut self, memory: u16, page: u64) -> Option<u64>;
    /// A page for data that the card reads once.
    fn make_page(&mut self) -> Option<u64>;
    fn free_page(&mut self, page: u64);
    fn write_page(&mut self, page: u64, at: usize, bytes: &[u8]);
    /// Fill the start of a page from the memory of the program.
    fn load_page(&mut self, page: u64, address: u64, bytes: usize) -> Option<()>;
    /// Tell the card about new requests.
    fn announce(&mut self);
    /// Whether the program has waited for this many nanoseconds since its request.
    fn has_waited(&mut self, time: u64) -> bool;
    /// A new descriptor that stands for a buffer, or an error.
    fn share(&mut self, buffer: usize, flags: u32) -> i64;
    /// The buffer that a descriptor stands for.
    fn shared(&self, fd: u32) -> Option<usize>;
    /// A new descriptor that is ready when the request with this number is finished.
    fn make_fence(&mut self, request: u64) -> i64;
    /// The work that a descriptor stands for.
    fn fence(&self, fd: u32) -> Option<Fence>;
    /// Whether a program maps any part of this range of the window.
    fn is_window_mapped(&self, start: u64, end: u64) -> bool;
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Free = 0,
    Used,
    /// No program can use it, but the card has not been told yet.
    Dropped,
    /// The card was told, and may use the memory until it answers.
    Leaving,
}

/// Where the bytes of a buffer are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Home {
    /// In memory of its own, which the card copies.
    Memory = 0,
    /// Only on the card.
    Card,
    /// The card was told to show it in the window.
    Coming,
    /// In the window.
    Window,
}

/// What a program can map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// A file in memory, and the place in it.
    File(u16, u64),
    /// A physical address in the window.
    Window(u64),
}

/// A buffer. Its handle and its number on the card are one more than its place.
#[derive(Clone, Copy)]
struct Buffer {
    bytes: u64,
    /// The last request that uses it.
    last: u64,
    /// The open files that have a handle for it, one bit each.
    files: u64,
    /// How many descriptors stand for it.
    shared: u32,
    memory: u16,
    state: State,
    home: Home,
    /// Its place in the window, and the request to show it there.
    place: u64,
    shown_by: u64,
}

impl Buffer {
    const FREE: Self = Self {
        bytes: 0, last: 0, files: 0, shared: 0, memory: 0, state: State::Free, home: Home::Memory, place: 0,
        shown_by: 0,
    };

    /// The end of its part of the window, or zero.
    fn end(&self) -> u64 {
        match self.home {
            Home::Coming | Home::Window => self.place + self.bytes.next_multiple_of(WINDOW_PART),
            _ => 0,
        }
    }
}

/// What a program maps a buffer through.
#[derive(Clone, Copy)]
pub enum Source {
    /// An open file, which reaches every buffer that it has a handle for.
    File(usize),
    /// The descriptor of one buffer.
    Buffer(usize),
}

/// The context of an open file.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    None = 0,
    Made,
    /// The file was closed, but the card has not been told yet.
    Dropped,
}

pub struct Render {
    requests: Requests,
    offers: [Offer; MOST_OFFERS],
    descriptions: [[u8; LONGEST_DESCRIPTION]; DESCRIPTIONS],
    /// Whether a program can choose the language of its context.
    has_languages: bool,
    is_there: bool,
    contexts: [Context; FILES],
    /// How many queues each context has.
    queues: [u8; FILES],
    /// Where the window starts, and its size, or zeros without one.
    window: (u64, u64),
    /// How many buffers are on their way into the window.
    coming: u32,
    buffers: [Buffer; BUFFERS],
    /// Requests were sent that the card may not know about.
    is_new: bool,
    /// Something was dropped.
    has_dropped: bool,
}

impl Render {
    pub const NONE: Self = Self {
        requests: Requests::NONE, offers: [Offer { language: 0, version: 0, bytes: 0 }; MOST_OFFERS],
        descriptions: [[0; LONGEST_DESCRIPTION]; DESCRIPTIONS], has_languages: false, is_there: false,
        contexts: [Context::None; FILES], queues: [0; FILES], window: (0, 0), coming: 0, buffers: [Buffer::FREE; BUFFERS], is_new: false, has_dropped: false,
    };

    pub fn is_there(&self) -> bool {
        self.is_there
    }

    /// Where the description of the offer at this place goes.
    pub fn description(&mut self, place: usize) -> Option<&mut [u8; LONGEST_DESCRIPTION]> {
        self.descriptions.get_mut(place)
    }

    /// The card has started. The requests get their queue. `window` is where the memory
    /// starts that the card shares with programs, and its size.
    pub fn begin(&mut self, offers: [Offer; MOST_OFFERS], has_languages: bool, window: (u64, u64)) -> &mut Requests {
        (self.offers, self.has_languages, self.is_there) = (offers, has_languages, true);
        self.window = (window.0, window.1.min(LARGEST_WINDOW));
        &mut self.requests
    }

    /// The offers whose descriptions are known.
    fn offers(&self) -> impl Iterator<Item = (Offer, &[u8; LONGEST_DESCRIPTION])> {
        self.offers.iter().copied().zip(&self.descriptions).filter(|(offer, _)| offer.language != 0)
    }

    fn languages(&self) -> u32 {
        self.offers().fold(0, |all, (offer, _)| all | 1u32.checked_shl(offer.language).unwrap_or(0))
    }

    fn context(file: usize) -> u32 {
        file as u32 + 1
    }

    /// See what the card has finished. Returns whether it was anything.
    pub fn poll(&mut self, machine: &mut impl Machine) -> bool {
        if !self.is_there {
            return false;
        }
        let mut any = false;
        while let Some(done) = self.requests.take(|page| machine.free_page(page)) {
            any = true;
            if let Some(buffer) = done.freed.and_then(|index| self.buffers.get_mut(index)) {
                let buffer = core::mem::replace(buffer, Buffer::FREE);
                if buffer.home == Home::Memory {
                    machine.free_memory(buffer.memory);
                }
            }
            if self.coming == 0 {
                continue;
            }
            let is_it = |buffer: &&mut Buffer| buffer.home == Home::Coming && buffer.shown_by == done.number;
            if let Some(buffer) = self.buffers.iter_mut().find(is_it) {
                buffer.home = if virtio::is_mapped(&done.answer) { Home::Window } else { Home::Card };
                self.coming -= 1;
            }
        }
        self.tidy(machine);
        self.announce(machine);
        any
    }

    fn announce(&mut self, machine: &mut impl Machine) {
        if core::mem::take(&mut self.is_new) && self.requests.wants_notice() {
            machine.announce();
        }
    }

    /// Tell the card about what was dropped, as far as there is room.
    fn tidy(&mut self, machine: &impl Machine) {
        if !self.has_dropped {
            return;
        }
        for file in 0..FILES {
            if self.contexts.get(file) == Some(&Context::Dropped) {
                if !self.send(&virtio::end_context(Self::context(file)), &[], 0, None) {
                    return;
                }
                if let Some(context) = self.contexts.get_mut(file) {
                    *context = Context::None;
                }
            }
        }
        let mut is_left = false;
        for index in 0..BUFFERS {
            let Some(buffer) = self.buffers.get(index).filter(|buffer| buffer.state == State::Dropped) else { continue };
            let start = self.window.0 + buffer.place;
            let is_shown = buffer.home == Home::Window;
            if buffer.home == Home::Coming || is_shown && machine.is_window_mapped(start, start + buffer.bytes) {
                is_left = true;
                continue;
            }
            if !self.requests.has_room(2, 0) {
                return;
            }
            if is_shown {
                self.send(&virtio::unmap(index as u32 + 1), &[], 0, None);
            }
            self.send(&virtio::end_buffer(index as u32 + 1), &[], 0, Some(index));
            if let Some(buffer) = self.buffers.get_mut(index) {
                buffer.state = State::Leaving;
            }
        }
        self.has_dropped = is_left;
    }

    fn send(&mut self, message: &virtio::Message, pages: &[u64], data: usize, frees: Option<usize>) -> bool {
        let sent = self.requests.send(message, pages, data, frees).is_some();
        self.is_new |= sent;
        sent
    }

    /// The last descriptor of an open file is gone.
    pub fn close(&mut self, file: usize, machine: &mut impl Machine) {
        if let Some(context) = self.contexts.get_mut(file).filter(|context| **context == Context::Made) {
            *context = Context::Dropped;
            self.has_dropped = true;
        }
        for index in 0..BUFFERS {
            if self.find(file, index as u32 + 1).is_some() {
                self.leave(index, |buffer| buffer.files &= !Self::bit(file));
            }
        }
        self.poll(machine);
    }

    /// The last copy of a descriptor for a buffer is gone.
    pub fn unshare(&mut self, index: usize, machine: &mut impl Machine) {
        self.leave(index, |buffer| buffer.shared = buffer.shared.saturating_sub(1));
        self.poll(machine);
    }

    /// Take away a use of a buffer. After the last one it is dropped.
    fn leave(&mut self, index: usize, change: impl FnOnce(&mut Buffer)) {
        let Some(buffer) = self.buffers.get_mut(index) else { return };
        change(buffer);
        if buffer.files == 0 && buffer.shared == 0 {
            buffer.state = State::Dropped;
            self.has_dropped = true;
        }
    }

    pub fn buffer_size(&self, index: usize) -> u64 {
        self.buffers.get(index).map_or(0, |buffer| buffer.bytes)
    }

    /// Whether the card still works on a request.
    pub fn is_pending(&self, request: u64) -> bool {
        self.requests.is_pending(request)
    }

    /// Whether the card still works on a buffer.
    pub fn is_busy(&self, index: usize) -> bool {
        self.buffers.get(index).is_some_and(|buffer| self.requests.is_pending(buffer.last))
    }

    fn bit(file: usize) -> u64 {
        1u64.checked_shl(file as u32).unwrap_or(0)
    }

    fn find(&self, file: usize, handle: u32) -> Option<usize> {
        let index = (handle as usize).checked_sub(1)?;
        self.buffers.get(index)
            .is_some_and(|buffer| buffer.state == State::Used && buffer.files & Self::bit(file) != 0)
            .then_some(index)
    }

    fn buffer(&mut self, file: usize, handle: u32) -> Result<(usize, &mut Buffer), i64> {
        let index = self.find(file, handle).ok_or(ENOENT)?;
        self.buffers.get_mut(index).map(|buffer| (index, buffer)).ok_or(ENOENT)
    }

    /// The memory that a program wants to map, and the place in it.
    pub fn mapping(&self, source: Source, offset: u64, bytes: u64) -> Option<Place> {
        let (index, from) = match source {
            Source::File(file) => (self.find(file, (offset / MAP_STEP) as u32)?, offset % MAP_STEP),
            Source::Buffer(index) => (index, offset),
        };
        let buffer = self.buffers.get(index)?;
        if from.checked_add(bytes)? > buffer.bytes {
            return None;
        }
        match buffer.home {
            Home::Memory => Some(Place::File(buffer.memory, from)),
            Home::Window => Some(Place::Window(self.window.0 + buffer.place + from)),
            Home::Card | Home::Coming => None,
        }
    }

    /// Make sure that the file has a context, which understands this language or, without
    /// one, what the card chooses. Without room for `requests` more with `pages` in all,
    /// nothing changes.
    fn begin_context(&mut self, file: usize, language: u32, requests: usize, pages: usize) -> Result<(), i64> {
        let context = *self.contexts.get(file).ok_or(EINVAL)?;
        let is_missing = context != Context::Made;
        if context == Context::Dropped || !self.requests.has_room(requests + usize::from(is_missing), pages) {
            return Err(EAGAIN);
        }
        if is_missing {
            self.send(&virtio::begin_context(Self::context(file), language), &[], 0, None);
            if let Some(context) = self.contexts.get_mut(file) {
                *context = Context::Made;
            }
            if let Some(queues) = self.queues.get_mut(file) {
                *queues = 0;
            }
        }
        Ok(())
    }

    /// An ioctl.
    pub fn control(
        &mut self, file: usize, request: u32, argument: u64, machine: &mut impl Machine,
    ) -> Result<(), i64> {
        self.poll(machine);
        let result = drm::control(b'd', request, argument, machine, |number, args, machine| {
            self.call(file, number, args, machine)
        });
        self.announce(machine);
        result
    }

    fn call(
        &mut self, file: usize, number: u8, args: &mut Arguments, machine: &mut impl Machine,
    ) -> Result<(), i64> {
        match number {
            // Since version 0.1 the driver has descriptors for finished work.
            0x00 => {
                args.put_words(0, &[0, 1, 0]);
                args.texts([b"virtio_gpu", b"0", b"virtio GPU"], machine)?;
            }
            0x09 => {
                let index = self.find(file, args.word(0)).ok_or(EINVAL)?;
                let is_last = self.buffers.get(index).is_some_and(|buffer| {
                    buffer.files == Self::bit(file) && buffer.shared == 0
                });
                // Without the buffer itself, its number must not lead there any more.
                let is_used = !is_last && self.contexts.get(file) == Some(&Context::Made);
                if is_used && !self.send(&virtio::leave_buffer(Self::context(file), index as u32 + 1), &[], 0, None) {
                    return Err(EAGAIN);
                }
                self.leave(index, |buffer| buffer.files &= !Self::bit(file));
                self.tidy(machine);
            }
            // Buffers can become descriptors and the other way round, and nothing else.
            0x0C => {
                const DESCRIPTORS: u64 = 5;
                args.put_long(8, if args.long(0) == DESCRIPTORS { 3 } else { 0 });
            }
            0x2D => {
                let (index, _) = self.buffer(file, args.word(0))?;
                let flags = args.word(4);
                if flags & !(drm::WRITABLE | drm::CLOSE_ON_EXEC) != 0 {
                    return Err(EINVAL);
                }
                let fd = machine.share(index, flags & drm::CLOSE_ON_EXEC);
                if fd < 0 {
                    return Err(fd);
                }
                if let Some(buffer) = self.buffers.get_mut(index) {
                    buffer.shared += 1;
                }
                args.put_words(8, &[fd as u32]);
            }
            0x2E => {
                let index = machine.shared(args.word(8)).ok_or(EINVAL)?;
                let number = index as u32 + 1;
                if self.find(file, number).is_none() {
                    self.begin_context(file, 0, 1, 0)?;
                    self.send(&virtio::use_buffer(Self::context(file), number), &[], 0, None);
                    if let Some(buffer) = self.buffers.get_mut(index) {
                        buffer.files |= Self::bit(file);
                    }
                }
                args.put_words(0, &[number]);
            }
            0x41 => {
                let (index, buffer) = self.buffer(file, args.word(8))?;
                match buffer.home {
                    Home::Memory | Home::Window => {}
                    Home::Coming => return Err(EAGAIN),
                    Home::Card => return Err(EINVAL),
                }
                args.put_long(0, (index as u64 + 1) * MAP_STEP);
            }
            0x42 => self.draw(file, args, machine)?,
            0x43 => {
                let value = match args.long(0) {
                    // It draws, and tells the size of a description.
                    1 | 2 => 1,
                    // Buffers in the memory of the card, and a window to it.
                    3 | 4 => u32::from(self.window.1 != 0),
                    // Buffers for other devices, and names for contexts.
                    5 | 8 => 0,
                    6 => u32::from(self.has_languages),
                    7 => self.languages(),
                    _ => return Err(EINVAL),
                };
                machine.store(args.long(8), &value.to_le_bytes()).ok_or(EFAULT)?;
            }
            0x44 => self.create(file, args, machine)?,
            0x45 => {
                let (index, buffer) = self.buffer(file, args.word(0))?;
                let kind = if buffer.home == Home::Memory { 0 } else { ON_CARD };
                let bytes = buffer.bytes as u32;
                args.put_words(4, &[index as u32 + 1, bytes, kind]);
            }
            0x46 | 0x47 => {
                let (index, _) = self.buffer(file, args.word(0))?;
                self.begin_context(file, 0, 1, 0)?;
                let words = core::array::from_fn(|word| args.word(4 + word * 4));
                let copy = virtio::copy(Self::context(file), index as u32 + 1, number == 0x47, words);
                self.send(&copy, &[], 0, None);
                self.note_use(index);
            }
            0x48 => {
                const ONLY_ASK: u32 = 1;
                let last = self.buffer(file, args.word(0))?.1.last;
                if self.requests.is_pending(last) {
                    let gives_up = args.word(4) & ONLY_ASK != 0 || machine.has_waited(PATIENCE);
                    return Err(if gives_up { EBUSY } else { EAGAIN });
                }
            }
            0x49 => {
                let (offer, description) = self.offers()
                    .find(|(offer, _)| offer.language == args.word(0) && offer.version >= args.word(4))
                    .ok_or(EINVAL)?;
                let bytes = (offer.bytes as usize).min(args.word(16) as usize);
                machine.store(args.long(8), description.get(..bytes).unwrap_or(description)).ok_or(EFAULT)?;
            }
            0x4A if self.window.1 != 0 => self.create_on_card(file, args, machine)?,
            0x4B if self.has_languages => self.choose_context(file, args, machine)?,
            _ => return Err(EINVAL),
        }
        Ok(())
    }

    /// Begin a context with what the program wants to have.
    fn choose_context(&mut self, file: usize, args: &Arguments, machine: &impl Machine) -> Result<(), i64> {
        const PARAMETER: u64 = 16;
        let (mut language, mut queues) = (0, 0);
        let count = args.word(0);
        if count > 3 {
            return Err(EINVAL);
        }
        for index in 0..u64::from(count) {
            let mut parameter = [0; PARAMETER as usize];
            machine.load(args.long(8).wrapping_add(index * PARAMETER), &mut parameter).ok_or(EFAULT)?;
            let [what, value] = [0, 8].map(|at| {
                parameter.get(at..).and_then(|rest| rest.first_chunk()).map_or(0, |bytes| u64::from_le_bytes(*bytes))
            });
            match what {
                1 if value < 32 && self.languages() & 1 << value != 0 => language = value as u32,
                2 if value <= QUEUES => queues = value as u8,
                // The queues that send events to the file, of which there are none.
                3 if value == 0 => {}
                _ => return Err(EINVAL),
            }
        }
        if self.contexts.get(file) == Some(&Context::Made) {
            return Err(EEXIST);
        }
        self.begin_context(file, language, 0, 0)?;
        if let Some(slot) = self.queues.get_mut(file) {
            *slot = queues;
        }
        Ok(())
    }

    /// The lowest free part of the window that is this large.
    fn find_room(&self, bytes: u64) -> Option<u64> {
        let mut start = 0;
        loop {
            let end = bytes.checked_add(start).filter(|end| *end <= self.window.1)?;
            match self.buffers.iter().find(|buffer| buffer.end() > start && buffer.place < end) {
                Some(other) => start = other.end(),
                None => return Some(start),
            }
        }
    }

    /// Make a buffer in the memory of the card, and show it if a program wants to map it.
    fn create_on_card(&mut self, file: usize, args: &mut Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const SHOWN: u32 = 1;
        const SHARED: u32 = 2;
        let [kind, uses] = [0, 4].map(|at| args.word(at));
        let [bytes, name] = [16, 40].map(|at| args.long(at));
        let work = args.word(28) as usize;
        if kind != ON_CARD || uses & !(SHOWN | SHARED) != 0 || bytes == 0 || bytes % PAGE != 0 {
            return Err(EINVAL);
        }
        let index = self.buffers.iter().position(|buffer| buffer.state == State::Free).ok_or(ENOMEM)?;
        let place = if uses & SHOWN != 0 { Some(self.find_room(bytes).ok_or(ENOSPC)?) } else { None };
        let pages = Pages::needed(work)?;
        self.begin_context(file, 0, 4, pages)?;
        let (context, number) = (Self::context(file), index as u32 + 1);
        if work != 0 {
            let list = Pages::load(args.long(32), work, machine)?;
            self.send(&virtio::draw(context, work as u32, None), list.used(), work, None);
        }
        self.send(&virtio::create_on_card(context, number, [kind, uses], name, bytes), &[], 0, None);
        let mut buffer = Buffer { bytes, files: Self::bit(file), state: State::Used, home: Home::Card, ..Buffer::FREE };
        if let Some(place) = place {
            self.send(&virtio::map(number, place), &[], 0, None);
            (buffer.home, buffer.place, buffer.shown_by) = (Home::Coming, place, self.requests.last());
            self.coming += 1;
        }
        self.send(&virtio::use_buffer(context, number), &[], 0, None);
        if let Some(slot) = self.buffers.get_mut(index) {
            *slot = buffer;
        }
        args.put_words(8, &[number, number]);
        Ok(())
    }

    /// The last request that was sent uses this buffer.
    fn note_use(&mut self, index: usize) {
        let last = self.requests.last();
        if let Some(buffer) = self.buffers.get_mut(index) {
            buffer.last = last;
        }
    }

    /// Make a buffer with its memory.
    fn create(&mut self, file: usize, args: &mut Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const ENTRY: u64 = 16;
        let bytes = u64::from(args.word(48)).max(1).next_multiple_of(PAGE);
        if bytes > LARGEST {
            return Err(ENOMEM);
        }
        let index = self.buffers.iter().position(|buffer| buffer.state == State::Free).ok_or(ENOMEM)?;
        let entries = bytes / PAGE;
        let data = (entries * ENTRY) as usize;
        // One request more than are needed, to take everything back.
        self.begin_context(file, 0, 4, data.div_ceil(PAGE as usize))?;
        let memory = machine.make_memory(bytes).ok_or(ENOMEM)?;
        let mut list = Pages::NONE;
        let is_complete = (0..entries).all(|entry| {
            let at = (entry * ENTRY % PAGE) as usize;
            let (true, Some(page)) = (at != 0 || list.add(machine), machine.page_of(memory, entry)) else { return false };
            let mut record = [0; ENTRY as usize];
            for (slot, byte) in record.iter_mut().zip(page.to_le_bytes().into_iter().chain((PAGE as u32).to_le_bytes())) {
                *slot = byte;
            }
            list.last().map(|list| machine.write_page(list, at, &record)).is_some()
        });
        if !is_complete {
            list.free(machine);
            machine.free_memory(memory);
            return Err(ENOMEM);
        }
        let number = index as u32 + 1;
        let words = core::array::from_fn(|word| args.word(word * 4));
        self.send(&virtio::create(number, words), &[], 0, None);
        self.send(&virtio::give_memory(number, entries as u32), list.used(), data, None);
        self.send(&virtio::use_buffer(Self::context(file), number), &[], 0, None);
        if let Some(buffer) = self.buffers.get_mut(index) {
            *buffer = Buffer { bytes, files: Self::bit(file), memory, state: State::Used, ..Buffer::FREE };
        }
        args.put_words(40, &[number, number]);
        Ok(())
    }

    /// Pass on work, in the language of the context.
    fn draw(&mut self, file: usize, args: &mut Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        let [flags, bytes, count] = [0, 4, 24].map(|at| args.word(at) as usize);
        const AFTER: usize = 1;
        const TELL: usize = 2;
        const QUEUE: usize = 4;
        let has_others = args.word(40) != 0 || args.word(44) != 0;
        if flags & !(AFTER | TELL | QUEUE) != 0 || has_others || count > BUFFERS {
            return Err(EINVAL);
        }
        let queue = if flags & QUEUE != 0 {
            let count = self.queues.get(file).copied().unwrap_or(0);
            Some(u8::try_from(args.word(32)).ok().filter(|queue| *queue < count).ok_or(EINVAL)?)
        } else {
            None
        };
        if flags & AFTER != 0 {
            let fence = machine.fence(args.word(28)).ok_or(EINVAL)?;
            // Outside of queues the card does its work in the order in which it was sent.
            if fence.has(|request| self.requests.is_apart(request) || queue.is_some() && self.is_pending(request)) {
                return Err(EAGAIN);
            }
        }
        let pages = Pages::needed(bytes)?;
        let list = args.long(16);
        let handle = |machine: &mut _, index: usize| {
            let mut handle = [0; 4];
            User::load(machine, list.wrapping_add(index as u64 * 4), &mut handle).ok_or(EFAULT)?;
            Ok::<_, i64>(u32::from_le_bytes(handle))
        };
        for index in 0..count {
            let handle = handle(machine, index)?;
            self.find(file, handle).ok_or(ENOENT)?;
        }
        self.begin_context(file, 0, 1, pages)?;
        let work = Pages::load(args.long(8), bytes, machine)?;
        if flags & TELL != 0 {
            let fd = machine.make_fence(self.requests.last() + 1);
            if fd < 0 {
                work.free(machine);
                return Err(fd);
            }
            args.put_words(28, &[fd as u32]);
        }
        self.send(&virtio::draw(Self::context(file), bytes as u32, queue), work.used(), bytes, None);
        for index in 0..count {
            // Another thread may have changed the list, which is its own fault.
            if let Some(index) = handle(machine, index).ok().and_then(|handle| self.find(file, handle)) {
                self.note_use(index);
            }
        }
        Ok(())
    }
}

/// Pages with data for one request.
struct Pages {
    list: [u64; MOST_PAGES],
    count: usize,
}

impl Pages {
    const NONE: Self = Self { list: [0; MOST_PAGES], count: 0 };

    /// How many pages this many bytes have.
    fn needed(bytes: usize) -> Result<usize, i64> {
        if bytes > MOST_PAGES * PAGE as usize { Err(ENOMEM) } else { Ok(bytes.div_ceil(PAGE as usize)) }
    }

    /// Bytes from the memory of the program.
    fn load(address: u64, bytes: usize, machine: &mut impl Machine) -> Result<Self, i64> {
        let mut pages = Self::NONE;
        let mut done = 0;
        while done < bytes {
            let part = (bytes - done).min(PAGE as usize);
            let result = if !pages.add(machine) {
                Err(ENOMEM)
            } else {
                let from = address.wrapping_add(done as u64);
                pages.last().and_then(|page| machine.load_page(page, from, part)).ok_or(EFAULT)
            };
            if let Err(error) = result {
                pages.free(machine);
                return Err(error);
            }
            done += part;
        }
        Ok(pages)
    }

    fn add(&mut self, machine: &mut impl Machine) -> bool {
        let Some(slot) = self.list.get_mut(self.count) else { return false };
        let Some(page) = machine.make_page() else { return false };
        *slot = page;
        self.count += 1;
        true
    }

    fn used(&self) -> &[u64] {
        self.list.get(..self.count).unwrap_or(&[])
    }

    fn last(&self) -> Option<u64> {
        self.used().last().copied()
    }

    fn free(&self, machine: &mut impl Machine) {
        for page in self.used() {
            machine.free_page(*page);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bus::virtio::ENTRIES;
    use crate::gpu::requests::tests::{begin, Card};
    use crate::gpu::virtio::LONGEST;
    use std::collections::HashMap;

    const FILE: usize = 4;
    const OTHER: usize = 5;
    const VERSION: u32 = 0xC040_6400;
    const CLOSE: u32 = 0x4008_6409;
    const MAP: u32 = 0xC010_6441;
    const CAN: u32 = 0xC010_640C;
    const SHARE: u32 = 0xC00C_642D;
    const RECEIVE: u32 = 0xC00C_642E;
    const DRAW: u32 = 0xC040_6442;
    const ASK: u32 = 0xC010_6443;
    const CREATE: u32 = 0xC038_6444;
    const ABOUT: u32 = 0xC010_6445;
    const FROM_CARD: u32 = 0xC02C_6446;
    const TO_CARD: u32 = 0xC02C_6447;
    const WAIT: u32 = 0xC008_6448;
    const DESCRIBE: u32 = 0xC018_6449;
    const BEGIN: u32 = 0xC010_644B;
    const CREATE_ON_CARD: u32 = 0xC030_644A;
    const WINDOW: u64 = 0x80_0000_0000;

    type Block = Box<[u64; 512]>;

    /// Addresses of the program are places in `user`. A page is where its block is.
    #[derive(Default)]
    struct Fake {
        user: Vec<u8>,
        pages: HashMap<u64, Block>,
        memories: HashMap<u16, u64>,
        /// How many more pages there are.
        left: Option<usize>,
        announced: u32,
        shared: Vec<usize>,
        fences: Vec<u64>,
        /// Whether a program maps the window.
        is_mapped: bool,
        is_impatient: bool,
    }

    impl User for Fake {
        fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
            let start = address as usize;
            bytes.copy_from_slice(self.user.get(start..start.checked_add(bytes.len())?)?);
            Some(())
        }
        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            let start = address as usize;
            self.user.get_mut(start..start.checked_add(bytes.len())?)?.copy_from_slice(bytes);
            Some(())
        }
    }

    impl Machine for Fake {
        fn make_memory(&mut self, bytes: u64) -> Option<u16> {
            let memory = 2048 + self.memories.len() as u16;
            self.memories.insert(memory, bytes);
            Some(memory)
        }
        fn free_memory(&mut self, memory: u16) {
            self.memories.remove(&memory).unwrap();
        }
        fn page_of(&mut self, memory: u16, page: u64) -> Option<u64> {
            Some((u64::from(memory) << 32) + page * PAGE)
        }
        fn make_page(&mut self) -> Option<u64> {
            if let Some(left) = &mut self.left {
                *left = left.checked_sub(1)?;
            }
            let block: Block = Box::new([0; 512]);
            let address = block.as_ptr() as u64;
            self.pages.insert(address, block);
            Some(address)
        }
        fn free_page(&mut self, page: u64) {
            self.pages.remove(&page).unwrap();
        }
        fn write_page(&mut self, page: u64, at: usize, bytes: &[u8]) {
            let block = self.pages.get_mut(&page).unwrap();
            assert!(at % 8 == 0 && bytes.len() % 8 == 0);
            for (slot, word) in block[at / 8..].iter_mut().zip(bytes.chunks(8)) {
                *slot = u64::from_le_bytes(word.try_into().unwrap());
            }
        }
        fn load_page(&mut self, page: u64, address: u64, bytes: usize) -> Option<()> {
            let mut all = vec![0; 4096];
            self.load(address, &mut all[..bytes])?;
            self.write_page(page, 0, &all);
            Some(())
        }
        fn announce(&mut self) {
            self.announced += 1;
        }
        fn has_waited(&mut self, _: u64) -> bool {
            self.is_impatient
        }
        fn share(&mut self, buffer: usize, _: u32) -> i64 {
            self.shared.push(buffer);
            9 + self.shared.len() as i64
        }
        fn shared(&self, fd: u32) -> Option<usize> {
            self.shared.get((fd as usize).checked_sub(10)?).copied()
        }
        fn make_fence(&mut self, request: u64) -> i64 {
            self.fences.push(request);
            99 + self.fences.len() as i64
        }
        fn fence(&self, fd: u32) -> Option<Fence> {
            self.fences.get((fd as usize).checked_sub(100)?).map(|request| Fence::new(*request))
        }
        fn is_window_mapped(&self, start: u64, end: u64) -> bool {
            assert!(start >= WINDOW && start < end);
            self.is_mapped
        }
    }

    /// A program, the kernel and the card.
    struct Scene {
        render: Box<Render>,
        fake: Fake,
        card: Card,
    }

    /// A request as the card sees it.
    struct Seen {
        first: u16,
        words: Vec<u32>,
        data: Vec<(u64, u32)>,
        answer: (u64, u32),
    }

    impl Scene {
        fn new() -> Self {
            let mut render = Box::new(Render::NONE);
            assert!(!render.is_there());
            let mut offers = [Offer::default(); MOST_OFFERS];
            offers[0] = Offer { language: 1, version: 1, bytes: 300 };
            offers[1] = Offer { language: 2, version: 2, bytes: 1500 };
            render.description(1).unwrap()[..2].copy_from_slice(&[7, 9]);
            let card = begin(render.begin(offers, true, (WINDOW, 16 * WINDOW_PART)));
            assert!(render.is_there());
            Self { render, fake: Fake { user: vec![0; 64 << 10], ..Fake::default() }, card }
        }

        /// Call with these words as the argument, and return them afterwards.
        fn call(&mut self, file: usize, request: u32, words: &[u32]) -> Result<Vec<u32>, i64> {
            let size = (request >> 16 & 0x3FFF) as usize;
            let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            bytes.resize(size, 0);
            self.fake.user[..size].copy_from_slice(&bytes);
            self.render.control(file, request, 0, &mut self.fake)?;
            Ok(self.words(0, size / 4))
        }

        fn words(&self, at: usize, count: usize) -> Vec<u32> {
            self.fake.user[at..][..count * 4].chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect()
        }

        fn put(&mut self, at: usize, words: &[u32]) {
            let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            self.fake.user[at..][..bytes.len()].copy_from_slice(&bytes);
        }

        fn seen(&mut self) -> Vec<Seen> {
            std::iter::from_fn(|| self.card.next()).map(|(first, mut parts)| {
                let answer = parts.pop().unwrap();
                assert_eq!(answer.1, LONGEST as u32);
                let (place, bytes) = parts.remove(0);
                // SAFETY: the letters stay.
                let words = unsafe { core::slice::from_raw_parts(place as *const u32, bytes as usize / 4) };
                Seen { first, words: words.to_vec(), data: parts, answer }
            }).collect()
        }

        /// Let the card do everything. Returns the kinds of the requests.
        fn work(&mut self) -> Vec<u32> {
            let seen = self.seen();
            seen.iter().for_each(|request| self.card.finish(request.first, request.answer));
            self.render.poll(&mut self.fake);
            seen.iter().map(|request| request.words[0]).collect()
        }

        /// Create a buffer of this size, and return its handle.
        fn buffer(&mut self, bytes: u32) -> Result<u32, i64> {
            let made = self.call(FILE, CREATE, &[2, 1, 10, 64, 32, 1, 1, 0, 0, 0, 0, 0, bytes])?;
            assert_eq!(made[10], made[11]);
            Ok(made[10])
        }
    }

    #[test]
    fn a_program_learns_what_the_card_can_do() {
        let mut scene = Scene::new();
        let version = scene.call(FILE, VERSION, &[9, 9, 9, 0, 64, 0, 1024]).unwrap();
        assert_eq!((&version[..3], version[4]), (&[0, 1, 0][..], 10));
        assert_eq!(&scene.fake.user[1024..1034], b"virtio_gpu");
        let mut ask = |what| scene.call(FILE, ASK, &[what, 0, 2048, 0]).map(|_| scene.words(2048, 1)[0]);
        assert_eq!([1, 2, 5, 6, 7, 99].map(&mut ask), [Ok(1), Ok(1), Ok(0), Ok(1), Ok(6), Err(EINVAL)]);
        assert_eq!([3, 4].map(&mut ask), [Ok(1); 2]);
        scene.render.window = (0, 0);
        let mut ask = |what| scene.call(FILE, ASK, &[what, 0, 2048, 0]).map(|_| scene.words(2048, 1)[0]);
        assert_eq!([3, 4].map(&mut ask), [Ok(0); 2]);
        scene.call(FILE, DESCRIBE, &[2, 1, 4096, 0, 9000]).unwrap();
        assert_eq!(scene.fake.user[4096..4099], [7, 9, 0]);
        for wrong in [[4, 0, 4096, 0, 100], [2, 3, 4096, 0, 100]] {
            assert_eq!(scene.call(FILE, DESCRIBE, &wrong), Err(EINVAL));
        }
        assert_eq!(scene.fake.announced, 0);
        assert_eq!(scene.work(), []);
    }

    #[test]
    fn a_buffer_has_memory_until_the_card_has_let_go_of_it() {
        let mut scene = Scene::new();
        // More pages than one page of the list has.
        let handle = scene.buffer(300 * 4096 - 5).unwrap();
        assert_eq!((handle, scene.fake.announced), (1, 1));
        let seen = scene.seen();
        assert_eq!(seen.iter().map(|request| request.words[0]).collect::<Vec<_>>(), [0x200, 0x204, 0x106, 0x202]);
        assert_eq!((seen[0].words[4], seen[0].words[7], seen[0].words.len()), (5, 0, 24));
        assert_eq!(seen[1].words[6..], [1, 2, 1, 10, 64, 32, 1, 1, 0, 0, 0, 0]);
        assert_eq!(seen[2].words[6..], [1, 300]);
        assert_eq!((seen[3].words[4], seen[3].words[6]), (5, 1));
        assert_eq!(seen[2].data.iter().map(|part| part.1).collect::<Vec<_>>(), [4096, 300 * 16 - 4096]);
        let last = &scene.fake.pages[&seen[2].data[1].0];
        assert_eq!(last[43 * 2..][..3], [(2048 << 32) + 299 * 4096, 4096, 0]);
        seen.iter().for_each(|request| scene.card.finish(request.first, request.answer));

        assert_eq!(scene.call(FILE, ABOUT, &[handle]).unwrap(), [1, 1, 300 * 4096, 0]);
        assert!(scene.fake.pages.is_empty());
        let place = scene.call(FILE, MAP, &[0, 0, handle]).unwrap();
        let place = u64::from(place[0]) | u64::from(place[1]) << 32;
        let mapping = |scene: &Scene, file, offset, bytes| scene.render.mapping(Source::File(file), offset, bytes);
        assert_eq!(mapping(&scene, FILE, place, 300 * 4096), Some(Place::File(2048, 0)));
        assert_eq!(mapping(&scene, FILE, place + 8192, 4096), Some(Place::File(2048, 8192)));
        for (file, offset, bytes) in [(OTHER, place, 4096), (FILE, place + 4096, 300 * 4096), (FILE, 0, 4096), (FILE, place * 2, 1)] {
            assert_eq!(mapping(&scene, file, offset, bytes), None);
        }
        for request in [CLOSE, ABOUT, TO_CARD, WAIT] {
            assert!(scene.call(OTHER, request, &[handle]).is_err());
        }
        scene.call(FILE, CLOSE, &[handle]).unwrap();
        assert_eq!(scene.call(FILE, CLOSE, &[handle]), Err(EINVAL));
        assert_eq!((mapping(&scene, FILE, place, 4096), scene.fake.memories.len()), (None, 1));
        assert_eq!(scene.buffer(4096), Ok(2), "the first number is still in use");
        assert_eq!(scene.work(), [0x102, 0x204, 0x106, 0x202]);
        assert_eq!(scene.fake.memories.len(), 1);
        assert_eq!(scene.buffer(4096), Ok(1));
    }

    #[test]
    fn work_goes_to_the_card_and_can_be_waited_for() {
        let mut scene = Scene::new();
        let [first, second] = [4096, 4096].map(|bytes| scene.buffer(bytes).unwrap());
        scene.work();
        scene.put(1024, &[first]);
        scene.put(8192, &core::array::from_fn::<_, 1500, _>(|word| word as u32));
        let work = [0, 6000, 8192, 0, 1024, 0, 1];
        scene.call(FILE, DRAW, &work).unwrap();
        scene.call(FILE, FROM_CARD, &[second, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]).unwrap();
        let seen = scene.seen();
        assert_eq!((seen[0].words[0], seen[0].words[1], seen[0].words[4], seen[0].words[6]), (0x207, 1, 5, 6000));
        assert_eq!(seen[0].data.iter().map(|part| part.1).collect::<Vec<_>>(), [4096, 1904]);
        assert_eq!(scene.fake.pages[&seen[0].data[1].0][0], 1025 << 32 | 1024);
        assert_eq!(seen[1].words[6..], [1, 2, 3, 4, 5, 6, 8, 0, second, 7, 9, 10]);
        assert_eq!((seen[1].words[0], seen[1].words[1]), (0x206, 1));
        // Numbers of finished work go up, also for what the card does itself.
        assert_eq!(seen[1].words[2], seen[0].words[2] + 1);

        assert_eq!(scene.call(FILE, WAIT, &[first, 0]), Err(EAGAIN));
        assert_eq!(scene.call(FILE, WAIT, &[first, 1]), Err(EBUSY));
        scene.fake.is_impatient = true;
        assert_eq!(scene.call(FILE, WAIT, &[first, 0]), Err(EBUSY));
        scene.card.finish(seen[0].first, seen[0].answer);
        assert_eq!(scene.call(FILE, WAIT, &[first, 1]), Ok(vec![first, 1]));
        assert_eq!(scene.call(FILE, WAIT, &[second, 1]), Err(EBUSY));
        assert!(scene.fake.pages.is_empty());
        scene.card.finish(seen[1].first, seen[1].answer);
        assert!(scene.call(FILE, WAIT, &[second, 0]).is_ok());

        scene.put(1024, &[9]);
        assert_eq!(scene.call(FILE, DRAW, &work), Err(ENOENT));
        let wrong = |at: usize, value| {
            let mut words = work;
            words[at] = value;
            words
        };
        scene.put(1024, &[first]);
        for (at, value, error) in [(0, 1, EINVAL), (0, 4, EINVAL), (1, 1 << 20, ENOMEM), (2, 65_000, EFAULT), (4, 1 << 20, EFAULT)] {
            assert_eq!(scene.call(FILE, DRAW, &wrong(at, value)), Err(error));
        }
        assert!(scene.fake.pages.is_empty() && scene.seen().is_empty());
    }

    #[test]
    fn a_descriptor_tells_when_work_is_finished() {
        let mut scene = Scene::new();
        scene.buffer(4096).unwrap();
        scene.work();
        let work = |flags, fd| [flags, 8, 8192, 0, 0, 0, 0, fd];
        assert_eq!(scene.call(FILE, DRAW, &work(1, 100)), Err(EINVAL));
        assert_eq!(scene.call(FILE, DRAW, &work(2, 0)).unwrap()[7], 100);
        assert_eq!(scene.call(FILE, DRAW, &work(3, 100)).unwrap()[7], 101);
        let [first, second] = scene.fake.fences[..] else { panic!() };
        let seen = scene.seen();
        assert_eq!([seen[0].words[2], seen[1].words[2]].map(u64::from), [first, second]);
        scene.card.finish(seen[0].first, seen[0].answer);
        scene.render.poll(&mut scene.fake);
        assert_eq!([first, second].map(|number| scene.render.is_pending(number)), [false, true]);
    }

    #[test]
    fn a_descriptor_gives_a_buffer_to_another_file() {
        let mut scene = Scene::new();
        assert_eq!(scene.call(FILE, CAN, &[5]).unwrap()[2], 3);
        assert_eq!(scene.call(FILE, CAN, &[0x13]).unwrap()[2], 0);
        let handle = scene.buffer(8192).unwrap();
        scene.work();
        assert_eq!(scene.call(OTHER, SHARE, &[handle]), Err(ENOENT));
        assert_eq!(scene.call(FILE, SHARE, &[handle, 1]), Err(EINVAL));
        assert_eq!(scene.call(OTHER, RECEIVE, &[0, 0, 3]), Err(EINVAL));
        let fd = scene.call(FILE, SHARE, &[handle, 0x80002]).unwrap()[2];
        assert_eq!(fd, 10);
        // A second time changes nothing.
        for expected in [&[0x200, 0x202][..], &[]] {
            assert_eq!(scene.call(OTHER, RECEIVE, &[0, 0, fd]).unwrap()[0], handle);
            assert_eq!(scene.work(), expected);
        }
        assert_eq!((scene.render.buffer_size(0), scene.render.is_busy(0)), (8192, false));
        assert_eq!(scene.render.mapping(Source::Buffer(0), 4096, 4096), Some(Place::File(2048, 4096)));
        assert_eq!(scene.render.mapping(Source::Buffer(0), 4096, 8192), None);
        // Work of one file keeps the other one waiting.
        scene.call(FILE, TO_CARD, &[handle]).unwrap();
        assert_eq!(scene.call(OTHER, WAIT, &[handle, 1]), Err(EBUSY));
        assert!(scene.render.is_busy(0));
        scene.work();

        scene.call(FILE, CLOSE, &[handle]).unwrap();
        let seen = scene.seen();
        assert_eq!((seen.len(), seen[0].words[0], seen[0].words[4], seen[0].words[6]), (1, 0x203, 5, handle));
        assert!(scene.call(FILE, ABOUT, &[handle]).is_err() && scene.call(OTHER, ABOUT, &[handle]).is_ok());
        scene.render.close(OTHER, &mut scene.fake);
        assert_eq!((scene.work(), scene.fake.memories.len()), (vec![0x201], 1));
        // The descriptor is the last that keeps it.
        scene.render.unshare(0, &mut scene.fake);
        assert_eq!((scene.work(), scene.fake.memories.len()), (vec![0x102], 0));
    }

    #[test]
    fn nothing_changes_without_room_or_memory() {
        let mut scene = Scene::new();
        scene.fake.left = Some(0);
        assert_eq!(scene.buffer(4096), Err(ENOMEM));
        scene.fake.left = Some(1);
        assert_eq!(scene.buffer(300 * 4096), Err(ENOMEM));
        assert_eq!(scene.buffer(LARGEST as u32 + 1), Err(ENOMEM));
        scene.fake.left = None;
        assert!(scene.fake.memories.is_empty() && scene.fake.pages.is_empty());
        let handle = scene.buffer(4096).unwrap();
        scene.work();
        let copies = (0..ENTRIES).take_while(|_| scene.call(FILE, TO_CARD, &[handle]).is_ok()).count();
        assert_eq!(copies, ENTRIES / 2);
        assert_eq!(scene.buffer(4096), Err(EAGAIN));
        assert_eq!(scene.fake.memories.len(), 1);
        assert_eq!(scene.work().len(), copies);
        assert_eq!(scene.buffer(4096), Ok(2));
    }

    #[test]
    fn a_closed_file_leaves_nothing_behind() {
        let mut scene = Scene::new();
        let handles: Vec<_> = (0..500).map(|_| {
            let handle = scene.buffer(4096).unwrap();
            scene.work();
            handle
        }).collect();
        let other = scene.call(OTHER, CREATE, &[2, 1, 10, 64, 32]).unwrap()[10];
        scene.work();
        assert!(scene.call(FILE, TO_CARD, &[handles[3]]).is_ok());
        scene.render.close(FILE, &mut scene.fake);
        assert_eq!(scene.render.mapping(Source::File(FILE), MAP_STEP, 4096), None);
        // The next file with this number waits until the old context is gone.
        let mut ended = Vec::new();
        while scene.fake.memories.len() > 1 {
            ended.extend(scene.work());
        }
        assert_eq!((ended[..2].to_vec(), ended.len()), (vec![0x205, 0x201], 502));
        assert!(scene.call(OTHER, ABOUT, &[other]).is_ok());
        assert_eq!(scene.buffer(4096), Ok(1));
        assert_eq!(scene.work(), [0x200, 0x204, 0x106, 0x202]);
    }

    #[test]
    fn a_program_can_choose_the_language_of_its_context_once() {
        let mut scene = Scene::new();
        let parameters = [1, 0, 1024, 0];
        for wrong in [[1, 0, 4, 0], [2, 0, 65, 0], [3, 0, 1, 0], [1, 0, 40, 0]] {
            scene.put(1024, &wrong);
            assert_eq!(scene.call(FILE, BEGIN, &parameters), Err(EINVAL));
        }
        scene.put(1024, &[1, 0, 2, 0]);
        scene.call(FILE, BEGIN, &parameters).unwrap();
        assert_eq!(scene.call(FILE, BEGIN, &parameters), Err(EEXIST));
        let seen = scene.seen();
        assert_eq!((seen.len(), seen[0].words[0], seen[0].words[7]), (1, 0x200, 2));
    }

    #[test]
    fn work_in_queues_waits_only_for_descriptors() {
        let mut scene = Scene::new();
        scene.put(1024, &[1, 0, 2, 0, 2, 0, 3, 0, 3, 0, 0, 0]);
        scene.call(FILE, BEGIN, &[3, 0, 1024, 0]).unwrap();
        scene.work();
        let work = |flags, fd, queue| [flags, 0, 0, 0, 0, 0, 0, fd, queue];
        assert_eq!(scene.call(FILE, DRAW, &work(6, 0, 3)), Err(EINVAL));
        assert_eq!(scene.call(OTHER, DRAW, &work(6, 0, 0)), Err(EINVAL));
        assert_eq!(scene.call(FILE, DRAW, &work(6, 0, 2)).unwrap()[7], 100);
        let slow = scene.seen().remove(0);
        assert_eq!((slow.words[1], slow.words[4], slow.words[5], slow.words.len()), (3, 5, 2, 8));
        for (file, flags) in [(FILE, 5), (OTHER, 1)] {
            assert_eq!(scene.call(file, DRAW, &work(flags, 100, 1)), Err(EAGAIN));
        }
        scene.call(OTHER, DRAW, &work(0, 0, 0)).unwrap();
        assert_eq!(scene.work(), [0x200, 0x207]);
        scene.card.finish(slow.first, slow.answer);
        for (file, flags) in [(FILE, 5), (OTHER, 1)] {
            assert!(scene.call(file, DRAW, &work(flags, 100, 1)).is_ok());
        }
    }

    #[test]
    fn a_buffer_of_the_card_is_in_the_window_until_nobody_maps_it() {
        let mut scene = Scene::new();
        let make = |scene: &mut Scene, uses, pages: u64| {
            let bytes = (pages * PAGE) as u32;
            scene.call(FILE, CREATE_ON_CARD, &[2, uses, 0, 0, bytes, 0, 0, 8, 2048, 0, 7, 1]).map(|made| made[2])
        };
        assert_eq!(make(&mut scene, 3, 17), Ok(1));
        let seen = scene.seen();
        assert_eq!(seen.iter().map(|request| request.words[0]).collect::<Vec<_>>(), [0x200, 0x207, 0x10C, 0x208, 0x202]);
        assert_eq!((seen[2].words[4], &seen[2].words[6..]), (5, &[1, 2, 3, 0, 7, 1, 17 * 4096, 0][..]));
        assert_eq!(seen[3].words[6..], [1, 0, 0, 0]);
        assert_eq!(scene.call(FILE, MAP, &[0, 0, 1]), Err(EAGAIN));
        for request in &seen {
            let answer = if request.words[0] == 0x208 { 0x1106 } else { 0x1100 };
            scene.card.finish_with(request.first, request.answer, answer);
        }
        let place = scene.call(FILE, MAP, &[0, 0, 1]).unwrap()[1];
        let mapping = |scene: &Scene| scene.render.mapping(Source::File(FILE), (u64::from(place) << 32) + PAGE, 16 * PAGE);
        assert_eq!(mapping(&scene), Some(Place::Window(WINDOW + PAGE)));
        assert_eq!(scene.call(FILE, ABOUT, &[1]).unwrap()[3], 2);

        // The next one starts after two parts. The card does not show it.
        assert_eq!(make(&mut scene, 1, 1), Ok(2));
        let seen = scene.seen();
        assert_eq!(seen[2].words[8], 2 << 16);
        seen.iter().for_each(|request| scene.card.finish(request.first, request.answer));
        assert_eq!(scene.call(FILE, MAP, &[0, 0, 2]), Err(EINVAL));
        // One that nobody maps needs no place.
        assert_eq!(make(&mut scene, 2, 1 << 18), Ok(3));
        assert_eq!(scene.work(), [0x207, 0x10C, 0x202]);
        assert_eq!(make(&mut scene, 1, 15 * 16), Err(ENOSPC));
        for wrong in [[1, 1, 0, 0, 4096], [2, 4, 0, 0, 4096], [2, 1, 0, 0, 4095], [2, 1, 0, 0, 0]] {
            assert_eq!(scene.call(FILE, CREATE_ON_CARD, &wrong), Err(EINVAL));
        }

        scene.fake.is_mapped = true;
        scene.call(FILE, CLOSE, &[1]).unwrap();
        assert_eq!(scene.work(), []);
        assert_eq!(make(&mut scene, 1, 1), Ok(4));
        assert_eq!(scene.seen()[2].words[8], 2 << 16, "the place is still in use");
        scene.fake.is_mapped = false;
        scene.render.poll(&mut scene.fake);
        assert_eq!(scene.work(), [0x209, 0x102]);
        assert_eq!(make(&mut scene, 1, 1), Ok(1));
        assert_eq!(scene.seen()[2].words[8], 0);
    }
}
