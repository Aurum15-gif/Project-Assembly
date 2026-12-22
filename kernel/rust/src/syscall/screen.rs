//! `/dev/dri/card0`: programs put pictures on the screen through it.
//!
//! The firmware set the one mode that the screen has. Programs draw into
//! buffers in normal memory, and a picture is copied to the firmware's frame
//! buffer at once when a program asks for it. Nothing tells the kernel when the
//! screen is refreshed, so a page flip is complete as soon as it is copied:
//! that never holds a picture back, but it can tear.

use super::fd_table::FD_EVENT_FILE;

/// The descriptor state of the device file. Input devices have lower numbers.
pub const NODE: u32 = FD_EVENT_FILE | super::input::DEVICES as u32;

const PAGE: u64 = 4096;
const BUFFERS: usize = 16;
const FRAMES: usize = 16;
const EVENTS: usize = 8;
const LARGEST_SIDE: u32 = 8192;
/// The size of `struct drm_event_vblank`.
pub const EVENT_BYTES: usize = 32;
/// Programs map a buffer at this offset plus its place in the memory.
const MAP_BASE: u64 = 1 << 32;

const CRTC: u32 = 1;
const ENCODER: u32 = 2;
const CONNECTOR: u32 = 3;
/// The layer of the screen that shows pictures. There is no other.
const PLANE: u32 = 4;
/// The property that tells what a plane is for, and the one that switches the
/// screen off.
const PLANE_TYPE: u32 = 5;
const POWER: u32 = 6;
const FIRST_FRAME: u32 = 16;

const ENOENT: i64 = -2;
const ENXIO: i64 = -6;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const ENOTTY: i64 = -25;
const ENOSPC: i64 = -28;
const EOPNOTSUPP: i64 = -95;

/// "XR24" and "AR24": blue in the lowest byte, then green and red.
const FORMATS: [u32; 2] = [0x3432_5258, 0x3432_5241];

/// The values of the two properties, with their names. Pointers to the names
/// would need relocations, which the kernel image cannot have.
const PLANE_TYPES: [(u64, [u8; 8]); 3] = [(0, *b"Overlay\0"), (PRIMARY, *b"Primary\0"), (2, *b"Cursor\0\0")];
const PRIMARY: u64 = 1;
const POWER_STATES: [(u64, [u8; 8]); 4] =
    [(ON, *b"On\0\0\0\0\0\0"), (1, *b"Standby\0"), (2, *b"Suspend\0"), (OFF, *b"Off\0\0\0\0\0")];
const ON: u64 = 0;
const OFF: u64 = 3;

/// A part of a picture that goes to the screen, all in pixels but `from`, the
/// place of its first byte in the memory for buffers, and `pitch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part {
    pub from: u64,
    pub pitch: u32,
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// What a program maps pictures through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// An open file of the card, which reaches every buffer it has a handle for.
    Card(usize),
    /// The descriptor of one buffer.
    Buffer(usize),
}

/// What the card needs from the rest of the kernel.
pub trait Machine {
    fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()>;
    fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()>;
    /// Fill a range of the memory for buffers with zeros.
    fn clear(&mut self, start: u64, bytes: u64);
    /// Whether a process maps any of this range.
    fn is_mapped(&self, start: u64, bytes: u64) -> bool;
    fn show(&mut self, part: Part);
    /// Make the whole screen black.
    fn blank(&mut self);
    /// Nanoseconds since the start.
    fn time(&self) -> u64;
    /// A new descriptor that stands for a buffer, or an error.
    fn share(&mut self, buffer: usize, close_on_exec: bool) -> i64;
    /// The buffer that a descriptor stands for.
    fn shared(&self, fd: u32) -> Option<usize>;
}

/// The argument of an ioctl.
struct Arguments([u8; Self::BYTES]);

impl Arguments {
    const BYTES: usize = 104;

    fn word(&self, at: usize) -> u32 {
        self.0.get(at..).and_then(|rest| rest.first_chunk()).map_or(0, |bytes| u32::from_le_bytes(*bytes))
    }

    fn long(&self, at: usize) -> u64 {
        u64::from(self.word(at)) | u64::from(self.word(at + 4)) << 32
    }

    fn put(&mut self, at: usize, bytes: &[u8]) {
        for (slot, byte) in self.0.iter_mut().skip(at).zip(bytes) {
            *slot = *byte;
        }
    }

    fn put_words(&mut self, at: usize, words: &[u32]) {
        for (index, word) in words.iter().enumerate() {
            self.put(at + index * 4, &word.to_le_bytes());
        }
    }

    fn put_long(&mut self, at: usize, value: u64) {
        self.put(at, &value.to_le_bytes());
    }

    /// Copy as many ids as the caller has room for, and tell how many there are.
    fn list(
        &mut self, pointer: usize, count: usize, ids: &[u32], machine: &mut impl Machine,
    ) -> Result<(), i64> {
        for (index, id) in ids.iter().take(self.word(count) as usize).enumerate() {
            let address = self.long(pointer).wrapping_add(index as u64 * 4);
            machine.store(address, &id.to_le_bytes()).ok_or(EFAULT)?;
        }
        self.put_words(count, &[ids.len() as u32]);
        Ok(())
    }

    /// The same for long values, without telling how many there are.
    fn values(
        &self, pointer: usize, count: usize, values: &[u64], machine: &mut impl Machine,
    ) -> Result<(), i64> {
        for (index, value) in values.iter().take(self.word(count) as usize).enumerate() {
            let address = self.long(pointer).wrapping_add(index as u64 * 8);
            machine.store(address, &value.to_le_bytes()).ok_or(EFAULT)?;
        }
        Ok(())
    }

    /// The same for a text whose length comes before its pointer.
    fn text(&mut self, at: usize, text: &[u8], machine: &mut impl Machine) -> Result<(), i64> {
        let room = usize::try_from(self.long(at)).unwrap_or(usize::MAX);
        let part = text.get(..room).unwrap_or(text);
        if !part.is_empty() {
            machine.store(self.long(at + 8), part).ok_or(EFAULT)?;
        }
        self.put_long(at, text.len() as u64);
        Ok(())
    }
}

/// Memory for a picture. `files` are the open files that have a handle for it,
/// one bit each, and `shared` counts the descriptors that stand for it.
#[derive(Clone, Copy)]
struct Buffer {
    start: u64,
    /// Zero if there is no buffer.
    bytes: u64,
    files: u32,
    shared: u32,
}

/// A buffer with the description of the picture in it.
#[derive(Clone, Copy)]
struct Frame {
    file: usize,
    buffer: usize,
    width: u32,
    height: u32,
    pitch: u32,
    offset: u32,
}

/// The picture on the screen, and the pixel of it that is in the corner.
#[derive(Clone, Copy)]
struct Shown {
    frame: usize,
    x: u32,
    y: u32,
}

#[derive(Clone, Copy)]
struct Event {
    file: usize,
    record: [u8; EVENT_BYTES],
}

pub struct Card {
    width: u32,
    height: u32,
    /// The size of the memory for buffers.
    memory: u64,
    buffers: [Buffer; BUFFERS],
    frames: [Option<Frame>; FRAMES],
    shown: Option<Shown>,
    /// The open file that may change what is on the screen.
    master: Option<usize>,
    /// Finished page flips, the oldest first.
    events: [Option<Event>; EVENTS],
    flips: u32,
    /// Whether a program switched the screen off: 0 is on.
    power: u64,
    /// The open files that asked to see every plane, one bit each.
    all_planes: u32,
}

impl Card {
    pub const NONE: Self = Self {
        width: 0, height: 0, memory: 0,
        buffers: [Buffer { start: 0, bytes: 0, files: 0, shared: 0 }; BUFFERS],
        frames: [None; FRAMES], shown: None, master: None, events: [None; EVENTS], flips: 0,
        power: ON, all_planes: 0,
    };

    pub fn set_screen(&mut self, width: u32, height: u32) {
        (self.width, self.height) = (width, height);
    }

    pub fn set_memory(&mut self, bytes: u64) {
        self.memory = bytes;
    }

    pub fn is_there(&self) -> bool {
        self.width != 0 && self.height != 0 && self.memory != 0
    }

    /// The first file to open the card may use the screen.
    pub fn open(&mut self, file: usize) {
        self.master.get_or_insert(file);
    }

    /// The last descriptor of an open file is gone.
    pub fn close(&mut self, file: usize, machine: &mut impl Machine) {
        if self.master == Some(file) {
            self.master = None;
        }
        self.all_planes &= !Self::bit(file);
        for buffer in &mut self.buffers {
            buffer.files &= !Self::bit(file);
        }
        for index in 0..FRAMES {
            if self.frames.get(index).copied().flatten().is_some_and(|frame| frame.file == file) {
                self.remove_frame(index, machine);
            }
        }
        let mut kept = [None; EVENTS];
        for (slot, event) in kept.iter_mut().zip(self.events.iter().flatten().filter(|event| event.file != file)) {
            *slot = Some(*event);
        }
        self.events = kept;
    }

    fn bit(file: usize) -> u32 {
        1u32.checked_shl(file as u32).unwrap_or(0)
    }

    pub fn has_event(&self, file: usize) -> bool {
        self.events.iter().flatten().any(|event| event.file == file)
    }

    /// Take the oldest event of a file.
    pub fn take_event(&mut self, file: usize) -> Option<[u8; EVENT_BYTES]> {
        let place = self.events.iter().position(|event| event.is_some_and(|event| event.file == file))?;
        let event = self.events.get_mut(place)?.take();
        // Keep the rest in order, with the free places last.
        self.events.get_mut(place..)?.rotate_left(1);
        event.map(|event| event.record)
    }

    /// Where the memory lies that a program wants to map.
    pub fn mapping(&self, source: Source, offset: u64, bytes: u64) -> Option<u64> {
        let file = match source {
            Source::Card(file) => file,
            Source::Buffer(index) => {
                let buffer = self.buffers.get(index)?;
                return (offset.checked_add(bytes)? <= buffer.bytes).then_some(buffer.start + offset);
            }
        };
        let start = offset.checked_sub(MAP_BASE)?;
        let end = start.checked_add(bytes)?;
        self.buffers.iter()
            .any(|buffer| {
                buffer.files & Self::bit(file) != 0 && buffer.start <= start && end <= buffer.start + buffer.bytes
            })
            .then_some(start)
    }

    pub fn buffer_size(&self, index: usize) -> u64 {
        self.buffers.get(index).map_or(0, |buffer| buffer.bytes)
    }

    /// The last descriptor for a buffer that `share` made at once is gone.
    pub fn unshare(&mut self, index: usize) {
        if let Some(buffer) = self.buffers.get_mut(index) {
            buffer.shared = buffer.shared.saturating_sub(1);
        }
    }

    fn handle(&self, file: usize, handle: u32) -> Result<usize, i64> {
        let index = (handle as usize).checked_sub(1).ok_or(ENOENT)?;
        let buffer = self.buffers.get(index).ok_or(ENOENT)?;
        if buffer.bytes != 0 && buffer.files & Self::bit(file) != 0 { Ok(index) } else { Err(ENOENT) }
    }

    fn frame(&self, id: u32) -> Result<(usize, Frame), i64> {
        let index = id.checked_sub(FIRST_FRAME).ok_or(ENOENT)? as usize;
        let frame = self.frames.get(index).copied().flatten().ok_or(ENOENT)?;
        Ok((index, frame))
    }

    /// Give back the memory of buffers that nothing uses any more.
    fn sweep(&mut self, machine: &impl Machine) {
        for (index, buffer) in self.buffers.iter_mut().enumerate() {
            let framed = self.frames.iter().flatten().any(|frame| frame.buffer == index);
            if buffer.bytes != 0 && buffer.files == 0 && buffer.shared == 0 && !framed
                && !machine.is_mapped(buffer.start, buffer.bytes)
            {
                buffer.bytes = 0;
            }
        }
    }

    /// The lowest free place for a new buffer.
    fn place(&self, bytes: u64) -> Option<u64> {
        let live = || self.buffers.iter().filter(|buffer| buffer.bytes != 0);
        live().map(|buffer| buffer.start + buffer.bytes).chain([0])
            .filter(|&start| {
                let end = start.saturating_add(bytes);
                end <= self.memory
                    && live().all(|buffer| end <= buffer.start || buffer.start + buffer.bytes <= start)
            })
            .min()
    }

    fn create_buffer(&mut self, file: usize, args: &mut Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        let (height, width, bits) = (args.word(0), args.word(4), args.word(8));
        let sides = 1..=LARGEST_SIDE;
        if !sides.contains(&height) || !sides.contains(&width) || bits != 32 {
            return Err(EINVAL);
        }
        let pitch = (width * 4).next_multiple_of(64);
        let bytes = (u64::from(pitch) * u64::from(height)).next_multiple_of(PAGE);
        self.sweep(machine);
        let start = self.place(bytes).ok_or(ENOMEM)?;
        let index = self.buffers.iter().position(|buffer| buffer.bytes == 0).ok_or(ENOMEM)?;
        // Nobody may see what another program drew.
        machine.clear(start, bytes);
        if let Some(buffer) = self.buffers.get_mut(index) {
            *buffer = Buffer { start, bytes, files: Self::bit(file), shared: 0 };
        }
        args.put_words(16, &[index as u32 + 1, pitch]);
        args.put_long(24, bytes);
        Ok(())
    }

    /// Describe the picture in a buffer. Returns the id of the description.
    fn add_frame(&mut self, file: usize, handle: u32, frame: Frame) -> Result<u32, i64> {
        let buffer = self.handle(file, handle)?;
        let bytes = self.buffers.get(buffer).map_or(0, |buffer| buffer.bytes);
        let sides = 1..=LARGEST_SIDE;
        if !sides.contains(&frame.width) || !sides.contains(&frame.height)
            || frame.pitch % 4 != 0 || frame.offset % 4 != 0 || frame.pitch < frame.width * 4
            || u64::from(frame.offset) + u64::from(frame.pitch) * u64::from(frame.height) > bytes
        {
            return Err(EINVAL);
        }
        let index = self.frames.iter().position(Option::is_none).ok_or(ENOMEM)?;
        if let Some(slot) = self.frames.get_mut(index) {
            *slot = Some(Frame { file, buffer, ..frame });
        }
        Ok(FIRST_FRAME + index as u32)
    }

    /// Forget a description. The screen goes black if it showed that picture.
    fn remove_frame(&mut self, index: usize, machine: &mut impl Machine) {
        if let Some(frame) = self.frames.get_mut(index) {
            *frame = None;
        }
        if self.shown.is_some_and(|shown| shown.frame == index) {
            self.shown = None;
            machine.blank();
        }
    }

    /// Copy a rectangle of the current picture, in pixels of the screen.
    fn copy(&self, [left, top, right, bottom]: [u32; 4], machine: &mut impl Machine) {
        let Some(shown) = self.shown.filter(|_| self.power == ON) else { return };
        let Some(frame) = self.frames.get(shown.frame).copied().flatten() else { return };
        let Some(buffer) = self.buffers.get(frame.buffer) else { return };
        let (right, bottom) = (right.min(self.width), bottom.min(self.height));
        if left >= right || top >= bottom {
            return;
        }
        let from = buffer.start + u64::from(frame.offset)
            + u64::from(shown.y + top) * u64::from(frame.pitch) + u64::from(shown.x + left) * 4;
        machine.show(Part {
            from, pitch: frame.pitch, x: left, y: top, width: right - left, height: bottom - top,
        });
    }

    /// Put a picture on the screen, which it has to cover.
    fn present(&mut self, id: u32, x: u32, y: u32, machine: &mut impl Machine) -> Result<(), i64> {
        let (index, frame) = self.frame(id)?;
        let fits = |start: u32, screen: u32, picture: u32| {
            start.checked_add(screen).is_some_and(|end| end <= picture)
        };
        if !fits(x, self.width, frame.width) || !fits(y, self.height, frame.height) {
            return Err(ENOSPC);
        }
        self.shown = Some(Shown { frame: index, x, y });
        self.copy([0, 0, self.width, self.height], machine);
        Ok(())
    }

    /// `struct drm_mode_modeinfo` of the only mode. The firmware does not tell
    /// the refresh rate, so the usual one is claimed.
    fn mode(&self) -> [u8; 68] {
        const REFRESH: u32 = 60;
        const DRIVER_PREFERRED: u32 = 0x48;
        let (total_width, total_height) = (self.width + 160, self.height + 30);
        let clock = (u64::from(total_width) * u64::from(total_height) * u64::from(REFRESH) / 1000) as u32;
        let mut mode = Arguments([0; Arguments::BYTES]);
        mode.put_words(0, &[clock]);
        let sides = [
            self.width, self.width + 48, self.width + 80, total_width, 0,
            self.height, self.height + 3, self.height + 8, total_height, 0,
        ];
        for (index, side) in sides.into_iter().enumerate() {
            mode.put(4 + index * 2, &(side as u16).to_le_bytes());
        }
        mode.put_words(24, &[REFRESH, 0, DRIVER_PREFERRED]);
        // Its name, like "1920x1080".
        let mut at = 36;
        for side in [self.width, self.height] {
            if at != 36 {
                mode.put(at, b"x");
                at += 1;
            }
            let mut unit = 1000;
            while unit != 0 {
                if side >= unit {
                    mode.put(at, &[b'0' + (side / unit % 10) as u8]);
                    at += 1;
                }
                unit /= 10;
            }
        }
        let mut bytes = [0; 68];
        for (slot, byte) in bytes.iter_mut().zip(mode.0) {
            *slot = byte;
        }
        bytes
    }

    fn set_mode(&mut self, args: &Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const CURRENT: u32 = u32::MAX;
        if args.word(12) != CRTC {
            return Err(ENOENT);
        }
        let (connectors, id, valid) = (args.word(8), args.word(16), args.word(32) != 0);
        if !valid {
            if connectors != 0 {
                return Err(EINVAL);
            }
            self.shown = None;
            machine.blank();
            return Ok(());
        }
        let mut connector = [0; 4];
        if connectors != 1 {
            return Err(EINVAL);
        }
        machine.load(args.long(0), &mut connector).ok_or(EFAULT)?;
        if u32::from_le_bytes(connector) != CONNECTOR {
            return Err(ENOENT);
        }
        // The width and height in the mode.
        if (args.word(40) & 0xFFFF, args.word(48) >> 16) != (self.width, self.height) {
            return Err(EINVAL);
        }
        let id = match (id, self.shown) {
            (CURRENT, Some(shown)) => FIRST_FRAME + shown.frame as u32,
            (CURRENT, None) => return Err(EINVAL),
            _ => id,
        };
        // As on Linux, this also switches the screen on.
        let before = core::mem::replace(&mut self.power, ON);
        self.present(id, args.word(20), args.word(24), machine).inspect_err(|_| self.power = before)
    }

    /// `DRM_IOCTL_MODE_SETPLANE`: the plane always covers the whole screen, and
    /// nothing scales a picture.
    fn set_plane(&mut self, args: &Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        if args.word(0) != PLANE || args.word(4) != CRTC {
            return Err(ENOENT);
        }
        let [x, y, height, width] = [32, 36, 40, 44].map(|at| args.word(at));
        let whole = [16, 20, 24, 28].map(|at| args.word(at)) == [0, 0, self.width, self.height];
        if !whole || self.shown.is_none() || (x | y) & 0xFFFF != 0
            || (width, height) != (self.width << 16, self.height << 16)
        {
            return Err(EINVAL);
        }
        self.present(args.word(8), x >> 16, y >> 16, machine)
    }

    /// The only property of a part of the card, with its value.
    fn property(&self, object: u32) -> Option<(u32, u64)> {
        match object {
            PLANE => Some((PLANE_TYPE, PRIMARY)),
            CONNECTOR => Some((POWER, self.power)),
            _ => None,
        }
    }

    fn set_property(&mut self, object: u32, id: u32, value: u64, machine: &mut impl Machine) -> Result<(), i64> {
        if self.property(object).is_none_or(|(property, _)| property != id) {
            return Err(ENOENT);
        }
        // What a plane is for never changes.
        if id != POWER || value > OFF {
            return Err(EINVAL);
        }
        let was_on = self.power == ON;
        self.power = value;
        match (was_on, value == ON) {
            (true, false) => machine.blank(),
            (false, true) => self.copy([0, 0, self.width, self.height], machine),
            _ => {}
        }
        Ok(())
    }

    /// `struct drm_mode_get_property`: the name and the possible values.
    fn describe_property(args: &mut Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const IMMUTABLE: u32 = 4;
        const CHOICE: u32 = 8;
        const NAME: usize = 32;
        let (flags, name, choices): (u32, &[u8], &[(u64, [u8; 8])]) = match args.word(16) {
            PLANE_TYPE => (CHOICE | IMMUTABLE, b"type", &PLANE_TYPES),
            POWER => (CHOICE, b"DPMS", &POWER_STATES),
            _ => return Err(ENOENT),
        };
        for (index, (value, name)) in choices.iter().enumerate() {
            if index < args.word(56) as usize {
                let address = args.long(0).wrapping_add(index as u64 * 8);
                machine.store(address, &value.to_le_bytes()).ok_or(EFAULT)?;
            }
            if index < args.word(60) as usize {
                let mut record = Arguments([0; Arguments::BYTES]);
                record.put_long(0, *value);
                record.put(8, name);
                let address = args.long(8).wrapping_add((index * (8 + NAME)) as u64);
                machine.store(address, record.0.get(..8 + NAME).unwrap_or(&[])).ok_or(EFAULT)?;
            }
        }
        args.put_words(20, &[flags]);
        args.put(24, &[0; NAME]);
        args.put(24, name);
        args.put_words(56, &[choices.len() as u32; 2]);
        Ok(())
    }

    fn flip(&mut self, file: usize, args: &Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const WITH_EVENT: u32 = 1;
        const FLIP_COMPLETE: u32 = 2;
        let (crtc, id, flags) = (args.word(0), args.word(4), args.word(8));
        if flags & !WITH_EVENT != 0 || args.word(12) != 0 {
            return Err(EINVAL);
        }
        if crtc != CRTC {
            return Err(ENOENT);
        }
        let shown = self.shown.ok_or(EBUSY)?;
        if self.power != ON {
            return Err(EINVAL);
        }
        let place = self.events.iter().position(Option::is_none);
        if flags & WITH_EVENT != 0 && place.is_none() {
            return Err(ENOMEM);
        }
        self.present(id, shown.x, shown.y, machine)?;
        self.flips = self.flips.wrapping_add(1);
        if let Some(slot) = place.filter(|_| flags & WITH_EVENT != 0).and_then(|at| self.events.get_mut(at)) {
            let time = machine.time() / 1000;
            let mut event = Arguments([0; Arguments::BYTES]);
            event.put_words(0, &[FLIP_COMPLETE, EVENT_BYTES as u32]);
            event.put_long(8, args.long(16));
            event.put_words(16, &[(time / 1_000_000) as u32, (time % 1_000_000) as u32, self.flips, CRTC]);
            let mut record = [0; EVENT_BYTES];
            for (slot, byte) in record.iter_mut().zip(event.0) {
                *slot = byte;
            }
            *slot = Some(Event { file, record });
        }
        Ok(())
    }

    /// `DRM_IOCTL_MODE_DIRTYFB`: a program drew into the picture on the screen.
    fn redraw(&self, args: &Arguments, machine: &mut impl Machine) -> Result<(), i64> {
        const MOST: u32 = 256;
        let (index, _) = self.frame(args.word(0))?;
        let (flags, count, clips) = (args.word(4), args.word(12), args.long(16));
        if flags != 0 || count > MOST || (count == 0) != (clips == 0) {
            return Err(EINVAL);
        }
        let Some(shown) = self.shown.filter(|shown| shown.frame == index) else { return Ok(()) };
        if count == 0 {
            self.copy([0, 0, self.width, self.height], machine);
        }
        for clip in 0..count {
            let mut bytes = [0; 8];
            machine.load(clips.wrapping_add(u64::from(clip) * 8), &mut bytes).ok_or(EFAULT)?;
            let [a, b, c, d, e, f, g, h] = bytes;
            let side = |low, high, start| u32::from(u16::from_le_bytes([low, high])).saturating_sub(start);
            self.copy([side(a, b, shown.x), side(c, d, shown.y), side(e, f, shown.x), side(g, h, shown.y)], machine);
        }
        Ok(())
    }

    /// An ioctl on an open file of the card.
    pub fn control(
        &mut self, file: usize, request: u32, argument: u64, machine: &mut impl Machine,
    ) -> Result<(), i64> {
        const READ: u32 = 2 << 30;
        let [number, group, ..] = request.to_le_bytes();
        if group != b'd' {
            return Err(ENOTTY);
        }
        // As on Linux, a program may know a shorter or longer record.
        let size = ((request >> 16 & 0x3FFF) as usize).min(Arguments::BYTES);
        let mut args = Arguments([0; Arguments::BYTES]);
        if let Some(bytes) = args.0.get_mut(..size).filter(|bytes| !bytes.is_empty()) {
            machine.load(argument, bytes).ok_or(EFAULT)?;
        }
        // Only one program at a time changes the screen.
        if matches!(number, 0xA2 | 0xAB | 0xB0 | 0xB1 | 0xB7 | 0xBA | 0x11) && self.master != Some(file) {
            return Err(EACCES);
        }
        self.call(file, number, &mut args, machine)?;
        if let Some(bytes) = args.0.get(..size).filter(|bytes| request & READ != 0 && !bytes.is_empty()) {
            machine.store(argument, bytes).ok_or(EFAULT)?;
        }
        Ok(())
    }

    fn call(
        &mut self, file: usize, number: u8, args: &mut Arguments, machine: &mut impl Machine,
    ) -> Result<(), i64> {
        match number {
            // The version and name of the driver. This is what Linux calls its
            // driver for the frame buffer of the firmware.
            0x00 => {
                args.put_words(0, &[1, 0, 0]);
                args.text(16, b"simpledrm", machine)?;
                args.text(32, b"0", machine)?;
                args.text(48, b"Firmware frame buffer", machine)?;
            }
            // Proving to be allowed to draw: one number for everybody, as only
            // the device file decides who may.
            0x02 => args.put_words(0, &[1]),
            0x11 if args.word(0) == 1 => {}
            // What the card can do: buffers for drawing without the processor
            // of the card, times since the start, the size of a pointer, and the
            // screen in each event. Buffers are normal memory, so programs need
            // not draw elsewhere first.
            0x0C => {
                let value = match args.long(0) {
                    0x01 | 0x02 | 0x06 | 0x12 => 1,
                    0x03 => 24,
                    0x08 | 0x09 => 64,
                    // Buffers can become descriptors and the other way round.
                    0x05 => 3,
                    0x04 | 0x07 | 0x10 | 0x11 | 0x13 | 0x14 => 0,
                    _ => return Err(EINVAL),
                };
                args.put_long(8, value);
            }
            // What the program knows about: stereo modes and aspect ratios, which
            // the mode does not have, and planes that are not overlays.
            0x0D => match (args.long(0), args.long(8)) {
                (1 | 4, 0 | 1) => {}
                (2, 0) => self.all_planes &= !Self::bit(file),
                (2, 1) => self.all_planes |= Self::bit(file),
                (3, _) => return Err(EOPNOTSUPP),
                _ => return Err(EINVAL),
            },
            // A descriptor for a buffer, and a handle for a descriptor.
            0x2D => {
                const WRITABLE: u32 = 2;
                const CLOSE_ON_EXEC: u32 = 0x80000;
                let flags = args.word(4);
                if flags & !(WRITABLE | CLOSE_ON_EXEC) != 0 {
                    return Err(EINVAL);
                }
                let index = self.handle(file, args.word(0))?;
                let fd = machine.share(index, flags & CLOSE_ON_EXEC != 0);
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
                let buffer = self.buffers.get_mut(index).ok_or(EINVAL)?;
                buffer.files |= Self::bit(file);
                args.put_words(0, &[index as u32 + 1]);
            }
            0x1E => match self.master {
                Some(master) if master != file => return Err(EBUSY),
                _ => self.master = Some(file),
            },
            0x1F if self.master == Some(file) => self.master = None,
            0xA0 => {
                let mut ids = [0; FRAMES];
                let mut count = 0;
                for (index, frame) in self.frames.iter().enumerate() {
                    if let Some(slot) = ids.get_mut(count).filter(|_| frame.is_some_and(|frame| frame.file == file)) {
                        *slot = FIRST_FRAME + index as u32;
                        count += 1;
                    }
                }
                args.list(0, 32, ids.get(..count).unwrap_or(&[]), machine)?;
                args.list(8, 36, &[CRTC], machine)?;
                args.list(16, 40, &[CONNECTOR], machine)?;
                args.list(24, 44, &[ENCODER], machine)?;
                args.put_words(48, &[1, LARGEST_SIDE, 1, LARGEST_SIDE]);
            }
            0xA1 => {
                if args.word(12) != CRTC {
                    return Err(ENOENT);
                }
                let (id, x, y) =
                    self.shown.map_or((0, 0, 0), |shown| (FIRST_FRAME + shown.frame as u32, shown.x, shown.y));
                args.put_words(16, &[id, x, y, 0, 1]);
                args.put(36, &self.mode());
            }
            0xA2 => self.set_mode(args, machine)?,
            // A pointer of its own that the screen adds to the picture.
            0xA3 | 0xBB => return Err(ENXIO),
            0xA6 => {
                if args.word(0) != ENCODER {
                    return Err(ENOENT);
                }
                args.put_words(4, &[0, CRTC, 1, 0]);
            }
            0xA7 => {
                if args.word(48) != CONNECTOR {
                    return Err(ENOENT);
                }
                args.list(0, 40, &[ENCODER], machine)?;
                if args.word(32) != 0 {
                    machine.store(args.long(8), &self.mode()).ok_or(EFAULT)?;
                }
                const VIRTUAL: u32 = 15;
                const CONNECTED: u32 = 1;
                const UNKNOWN_ORDER: u32 = 1;
                args.values(24, 36, &[self.power], machine)?;
                args.list(16, 36, &[POWER], machine)?;
                // One mode; the size in millimeters is unknown.
                args.put_words(32, &[1]);
                args.put_words(44, &[ENCODER, CONNECTOR, VIRTUAL, 1, CONNECTED, 0, 0, UNKNOWN_ORDER]);
            }
            0xAA => Self::describe_property(args, machine)?,
            0xAB | 0xBA => self.set_property(args.word(12), args.word(8), args.long(0), machine)?,
            0xAE => {
                let [width, height, pitch, bits, depth, handle] =
                    [4, 8, 12, 16, 20, 24].map(|at| args.word(at));
                if bits != 32 || !matches!(depth, 24 | 32) {
                    return Err(EINVAL);
                }
                let frame = Frame { file, buffer: 0, width, height, pitch, offset: 0 };
                let id = self.add_frame(file, handle, frame)?;
                args.put_words(0, &[id]);
            }
            0xB8 => {
                let [width, height, format, flags, handle] = [4, 8, 12, 16, 20].map(|at| args.word(at));
                let more = [24, 28, 32].into_iter().any(|at| args.word(at) != 0);
                if !FORMATS.contains(&format) || flags != 0 || more {
                    return Err(EINVAL);
                }
                let frame = Frame { file, buffer: 0, width, height, pitch: args.word(36), offset: args.word(52) };
                let id = self.add_frame(file, handle, frame)?;
                args.put_words(0, &[id]);
            }
            0xAF => {
                let (index, frame) = self.frame(args.word(0))?;
                if frame.file != file {
                    return Err(ENOENT);
                }
                self.remove_frame(index, machine);
            }
            0xB0 => self.flip(file, args, machine)?,
            0xB1 => self.redraw(args, machine)?,
            0xB2 => self.create_buffer(file, args, machine)?,
            0xB3 => {
                let index = self.handle(file, args.word(0))?;
                let start = self.buffers.get(index).map_or(0, |buffer| buffer.start);
                args.put_long(8, MAP_BASE + start);
            }
            0xB4 => {
                let index = self.handle(file, args.word(0))?;
                if let Some(buffer) = self.buffers.get_mut(index) {
                    buffer.files &= !Self::bit(file);
                }
            }
            0xB5 => {
                let planes: &[u32] = if self.all_planes & Self::bit(file) != 0 { &[PLANE] } else { &[] };
                args.list(0, 8, planes, machine)?;
            }
            0xB6 => {
                if args.word(0) != PLANE {
                    return Err(ENOENT);
                }
                args.list(24, 20, &FORMATS, machine)?;
                let (crtc, frame) = self.shown.map_or((0, 0), |shown| (CRTC, FIRST_FRAME + shown.frame as u32));
                args.put_words(4, &[crtc, frame, 1, 0]);
            }
            0xB7 => self.set_plane(args, machine)?,
            0xB9 => match self.property(args.word(20)) {
                Some((id, value)) => {
                    args.values(8, 16, &[value], machine)?;
                    args.list(0, 16, &[id], machine)?;
                }
                None if matches!(args.word(20), CRTC | ENCODER) => args.put_words(16, &[0]),
                None => return Err(ENOENT),
            },
            _ => return Err(EINVAL),
        }
        Ok(())
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    //! The one card, its memory and the frame buffer of the firmware.

    use super::*;
    use crate::boot_info::BootInfo;
    use crate::mm::user_memory::kernel::{current_root, set_root};
    use crate::syscall::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
    use core::arch::asm;

    struct Screen {
        /// The frame buffer, which the kernel's page tables map at its own
        /// physical address, with its bytes per row.
        address: u64,
        pitch: u64,
        width: u32,
        height: u32,
        /// Red in the lowest byte, instead of blue.
        red_first: bool,
        /// The memory for buffers: physical, and as the kernel sees it.
        memory: u64,
        alias: u64,
        /// The kernel's own page tables. Those of programs need not map the
        /// frame buffer.
        root: u64,
    }

    static mut SCREEN: Screen = Screen {
        address: 0, pitch: 0, width: 0, height: 0, red_first: false, memory: 0, alias: 0, root: 0,
    };
    static mut CARD: Card = Card::NONE;

    macro_rules! resident {
        ($symbol:ident, $kind:ty) => {{
            let address: *mut $kind;
            // SAFETY: LEA only computes a resident symbol's address.
            unsafe {
                asm!("lea {}, [rip + {}]", out(reg) address, sym $symbol,
                    options(nomem, nostack, preserves_flags));
            }
            // SAFETY: the start-up code and system calls run one at a time, and
            // no caller keeps the reference while it takes another one.
            unsafe { &mut *address }
        }};
    }

    pub fn card() -> &'static mut Card {
        resident!(CARD, Card)
    }

    /// Remember the frame buffer that the boot screen was drawn in, which
    /// checked it.
    pub fn found(info: &BootInfo) {
        let screen = resident!(SCREEN, Screen);
        screen.address = info.framebuffer;
        screen.pitch = u64::from(info.pixels_per_row) * 4;
        (screen.width, screen.height) = (info.width, info.height);
        screen.red_first = info.pixel_format == 0;
        if info.width <= LARGEST_SIDE && info.height <= LARGEST_SIDE {
            card().set_screen(info.width, info.height);
        }
    }

    /// Use this memory for buffers. Called on the kernel's page tables.
    pub fn give_memory(physical: u64, alias: u64, bytes: u64) {
        let screen = resident!(SCREEN, Screen);
        (screen.memory, screen.alias, screen.root) = (physical, alias, current_root());
        card().set_memory(bytes);
    }

    /// The physical address of what a program wants to map.
    pub fn mapping(source: Source, offset: u64, bytes: u64) -> Option<u64> {
        Some(resident!(SCREEN, Screen).memory + card().mapping(source, offset, bytes)?)
    }

    pub struct Hardware;

    impl Hardware {
        /// Draw on the kernel's page tables.
        fn draw(&self, operation: impl FnOnce(&Screen)) {
            let screen = resident!(SCREEN, Screen);
            let own = current_root();
            // SAFETY: the kernel's root maps this code, its stack, its data and
            // all memory at the same addresses, and `operation` uses nothing
            // of the program. The program's root is put back unchanged.
            unsafe {
                set_root(screen.root);
                operation(screen);
                // Combined writes would otherwise wait for more of them.
                asm!("sfence", options(nostack, preserves_flags));
                set_root(own);
            }
        }
    }

    impl Machine for Hardware {
        fn load(&self, address: u64, bytes: &mut [u8]) -> Option<()> {
            if kernel_user_range_readable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole source was just checked.
            unsafe {
                core::ptr::copy_nonoverlapping(address as *const u8, bytes.as_mut_ptr(), bytes.len());
            }
            Some(())
        }

        fn store(&mut self, address: u64, bytes: &[u8]) -> Option<()> {
            if kernel_user_range_writable(address, bytes.len() as u64) == 0 {
                return None;
            }
            // SAFETY: the whole destination was just checked.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), address as *mut u8, bytes.len());
            }
            Some(())
        }

        fn clear(&mut self, start: u64, bytes: u64) {
            let to = resident!(SCREEN, Screen).alias + start;
            // SAFETY: a free part of the memory for buffers, which every root
            // maps like all other memory.
            unsafe { (to as *mut u8).write_bytes(0, bytes as usize) };
        }

        fn is_mapped(&self, start: u64, bytes: u64) -> bool {
            let start = resident!(SCREEN, Screen).memory + start;
            crate::process::kernel::maps_file(start, start + bytes)
        }

        fn show(&mut self, part: Part) {
            self.draw(|screen| {
                for row in 0..u64::from(part.height) {
                    let from = screen.alias + part.from + row * u64::from(part.pitch);
                    let to = screen.address + (u64::from(part.y) + row) * screen.pitch + u64::from(part.x) * 4;
                    let words = u64::from(part.width);
                    if screen.red_first {
                        for index in 0..words {
                            // SAFETY: as for the copy below.
                            unsafe {
                                let color = ((from + index * 4) as *const u32).read_volatile();
                                ((to + index * 4) as *mut u32).write_volatile(color.swap_bytes() >> 8);
                            }
                        }
                        continue;
                    }
                    // SAFETY: the card checked that the row lies in its buffer
                    // and on the screen, whose frame buffer was checked at the
                    // start. The direction flag is clear in the kernel.
                    unsafe {
                        asm!("rep movsd", inout("rsi") from => _, inout("rdi") to => _,
                            inout("rcx") words => _, options(nostack, preserves_flags));
                    }
                }
            });
        }

        fn blank(&mut self) {
            self.draw(|screen| {
                for row in 0..u64::from(screen.height) {
                    // SAFETY: one row of the checked frame buffer.
                    unsafe {
                        asm!("rep stosd", inout("rdi") screen.address + row * screen.pitch => _,
                            inout("rcx") u64::from(screen.width) => _, in("eax") 0,
                            options(nostack, preserves_flags));
                    }
                }
            });
        }

        fn time(&self) -> u64 {
            let (base, hz, _) = crate::syscall::clock_entry::clock_snapshot();
            crate::syscall::adjtimex::elapsed_nanoseconds(base, hz)
        }

        fn share(&mut self, buffer: usize, close_on_exec: bool) -> i64 {
            crate::syscall::event_files::share_buffer(buffer, close_on_exec)
        }

        fn shared(&self, fd: u32) -> Option<usize> {
            let state = crate::syscall::fd_table::kernel_user_fd_state_impl(u64::from(fd));
            crate::syscall::event_files::buffer(state)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: usize = 4;
    const OTHER: usize = 5;
    const VERSION: u32 = 0xC040_6400;
    const SET_MASTER: u32 = 0x641E;
    const RESOURCES: u32 = 0xC040_64A0;
    const SET_MODE: u32 = 0xC068_64A2;
    const CONNECTOR_INFO: u32 = 0xC050_64A7;
    const ADD_FRAME: u32 = 0xC01C_64AE;
    const REMOVE_FRAME: u32 = 0xC004_64AF;
    const FLIP: u32 = 0xC018_64B0;
    const REDRAW: u32 = 0xC018_64B1;
    const CREATE: u32 = 0xC020_64B2;
    const MAP: u32 = 0xC010_64B3;
    const DESTROY: u32 = 0xC004_64B4;

    /// Addresses are places in `user`.
    #[derive(Default)]
    struct Fake {
        user: Vec<u8>,
        shown: Vec<Part>,
        blanked: u32,
        cleared: Vec<(u64, u64)>,
        mapped: bool,
        /// The buffers of the descriptors from 10 on.
        shared: Vec<usize>,
    }

    impl Machine for Fake {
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
        fn clear(&mut self, start: u64, bytes: u64) {
            self.cleared.push((start, bytes));
        }
        fn is_mapped(&self, _: u64, _: u64) -> bool {
            self.mapped
        }
        fn show(&mut self, part: Part) {
            self.shown.push(part);
        }
        fn blank(&mut self) {
            self.blanked += 1;
        }
        fn time(&self) -> u64 {
            3_000_005_000
        }
        fn share(&mut self, buffer: usize, _: bool) -> i64 {
            self.shared.push(buffer);
            9 + self.shared.len() as i64
        }
        fn shared(&self, fd: u32) -> Option<usize> {
            self.shared.get((fd as usize).checked_sub(10)?).copied()
        }
    }

    /// A screen of 100 by 50 pixels and room for three pictures of that size.
    fn card() -> (Card, Fake) {
        let mut card = Card::NONE;
        assert!(!card.is_there());
        card.set_screen(100, 50);
        card.set_memory(3 * 6 * PAGE);
        assert!(card.is_there());
        card.open(FILE);
        card.open(OTHER);
        (card, Fake { user: vec![0; 1024], ..Fake::default() })
    }

    /// Call with these words as the argument, and return them afterwards.
    fn call(
        card: &mut Card, fake: &mut Fake, file: usize, request: u32, words: &[u32],
    ) -> Result<Vec<u32>, i64> {
        let size = (request >> 16 & 0x3FFF) as usize;
        let mut bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.resize(size, 0);
        fake.user[..size].copy_from_slice(&bytes);
        card.control(file, request, 0, fake)?;
        Ok(fake.user[..size].chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect())
    }

    /// Create a buffer of the size of the screen and describe it.
    fn picture(card: &mut Card, fake: &mut Fake) -> (u32, u32) {
        let made = call(card, fake, FILE, CREATE, &[50, 100, 32]).unwrap();
        assert_eq!((made[5], made[6], made[7]), (448, 6 * PAGE as u32, 0));
        let frame = call(card, fake, FILE, ADD_FRAME, &[0, 100, 50, 448, 32, 24, made[4]]).unwrap();
        (made[4], frame[0])
    }

    /// The argument that puts a picture on the screen. The connector's id is at
    /// address 512.
    fn mode(card: &Card, frame: u32) -> Vec<u32> {
        let mut words = vec![512, 0, 1, CRTC, frame, 0, 0, 0, 1];
        words.extend(card.mode().chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())));
        words
    }

    fn show(card: &mut Card, fake: &mut Fake, frame: u32) -> Result<Vec<u32>, i64> {
        fake.user[512..516].copy_from_slice(&CONNECTOR.to_le_bytes());
        let words = mode(card, frame);
        call(card, fake, FILE, SET_MODE, &words)
    }

    #[test]
    fn programs_learn_the_parts_and_the_mode() {
        let (mut card, mut fake) = card();
        let counts = call(&mut card, &mut fake, FILE, RESOURCES, &[]).unwrap();
        assert_eq!(counts[8..], [0, 1, 1, 1, 1, 8192, 1, 8192]);
        let words = [0, 0, 600, 0, 604, 0, 608, 0, 0, 1, 1, 1];
        call(&mut card, &mut fake, FILE, RESOURCES, &words).unwrap();
        assert_eq!(fake.user[600..612], [1, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0, 0]);

        let mut words = [0; 14];
        (words[2], words[8], words[12]) = (700, 1, CONNECTOR);
        let answer = call(&mut card, &mut fake, FILE, CONNECTOR_INFO, &words).unwrap();
        assert_eq!((answer[8], answer[9], answer[10], answer[11], answer[15]), (1, 1, 1, ENCODER, 1));
        let sizes = [&fake.user[704..706], &fake.user[714..716]].map(|side| u16::from_le_bytes([side[0], side[1]]));
        assert_eq!(sizes, [100, 50]);
        assert_eq!(&fake.user[736..743], b"100x50\0");

        let answer = call(&mut card, &mut fake, FILE, VERSION, &[0, 0, 0, 0, 4, 0, 800, 0]).unwrap();
        assert_eq!((answer[0], answer[4], &fake.user[800..805]), (1, 9, &b"simp\0"[..]));
        assert_eq!(call(&mut card, &mut fake, FILE, 0x5401, &[]), Err(ENOTTY));
        assert_eq!(card.control(FILE, RESOURCES, 5000, &mut fake), Err(EFAULT));
    }

    #[test]
    fn pictures_reach_the_screen_and_flips_are_reported() {
        let (mut card, mut fake) = card();
        let (_, first) = picture(&mut card, &mut fake);
        let (_, second) = picture(&mut card, &mut fake);
        let whole = Part { from: 0, pitch: 448, x: 0, y: 0, width: 100, height: 50 };
        assert_eq!(call(&mut card, &mut fake, FILE, FLIP, &[CRTC, first]), Err(EBUSY));
        show(&mut card, &mut fake, first).unwrap();
        assert_eq!(fake.shown, [whole]);
        assert!(!card.has_event(FILE));
        call(&mut card, &mut fake, FILE, FLIP, &[CRTC, second, 1, 0, 7, 8]).unwrap();
        assert_eq!(fake.shown[1..], [Part { from: 6 * PAGE, ..whole }]);
        assert!(card.has_event(FILE) && !card.has_event(OTHER));
        let event = card.take_event(FILE).unwrap();
        let words: Vec<u32> = event.chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap())).collect();
        assert_eq!(words, [2, 32, 7, 8, 3, 5, 1, CRTC]);
        assert_eq!(card.take_event(FILE), None);

        // Only the picture on the screen is copied again, and only its part.
        call(&mut card, &mut fake, FILE, REDRAW, &[first]).unwrap();
        fake.user[600..608].copy_from_slice(&[10, 0, 20, 0, 30, 0, 0, 1]);
        call(&mut card, &mut fake, FILE, REDRAW, &[second, 0, 0, 1, 600]).unwrap();
        let part = Part { from: 6 * PAGE + 20 * 448 + 40, pitch: 448, x: 10, y: 20, width: 20, height: 30 };
        assert_eq!(fake.shown[2..], [part]);

        call(&mut card, &mut fake, FILE, REMOVE_FRAME, &[first]).unwrap();
        assert_eq!(fake.blanked, 0);
        call(&mut card, &mut fake, FILE, REMOVE_FRAME, &[second]).unwrap();
        assert_eq!(fake.blanked, 1);
    }

    #[test]
    fn programs_find_the_plane_and_its_kind() {
        const CLIENT: u32 = 0x4010_640D;
        const PLANES: u32 = 0xC010_64B5;
        const PLANE_INFO: u32 = 0xC020_64B6;
        const SET_PLANE: u32 = 0xC030_64B7;
        const PROPERTIES: u32 = 0xC020_64B9;
        const PROPERTY: u32 = 0xC040_64AA;
        let (mut card, mut fake) = card();
        assert_eq!(call(&mut card, &mut fake, FILE, PLANES, &[600, 0, 1]).unwrap()[2], 0);
        assert_eq!(call(&mut card, &mut fake, FILE, CLIENT, &[3, 0, 1]), Err(EOPNOTSUPP));
        call(&mut card, &mut fake, FILE, CLIENT, &[2, 0, 1]).unwrap();
        assert_eq!(call(&mut card, &mut fake, FILE, PLANES, &[600, 0, 1]).unwrap()[2], 1);
        assert_eq!(fake.user[600], PLANE as u8);
        assert_eq!(call(&mut card, &mut fake, OTHER, PLANES, &[]).unwrap()[2], 0);

        let (_, first) = picture(&mut card, &mut fake);
        let (_, second) = picture(&mut card, &mut fake);
        let screen = [PLANE, CRTC, second, 0, 0, 0, 100, 50, 0, 0, 50 << 16, 100 << 16];
        assert_eq!(call(&mut card, &mut fake, FILE, SET_PLANE, &screen), Err(EINVAL));
        show(&mut card, &mut fake, first).unwrap();
        call(&mut card, &mut fake, FILE, SET_PLANE, &screen).unwrap();
        let answer = call(&mut card, &mut fake, FILE, PLANE_INFO, &[PLANE, 0, 0, 0, 0, 2, 608, 0]).unwrap();
        assert_eq!(answer[1..6], [CRTC, second, 1, 0, 2]);
        assert_eq!(&fake.user[608..616], b"XR24AR24");
        let mut half = screen;
        half[6] = 50;
        assert_eq!(call(&mut card, &mut fake, FILE, SET_PLANE, &half), Err(EINVAL));

        call(&mut card, &mut fake, FILE, PROPERTIES, &[600, 0, 608, 0, 1, PLANE]).unwrap();
        assert_eq!((fake.user[600], fake.user[608]), (PLANE_TYPE as u8, PRIMARY as u8));
        let mut words = [0; 16];
        [words[0], words[2], words[4], words[14], words[15]] = [600, 700, PLANE_TYPE, 3, 2];
        let answer = call(&mut card, &mut fake, FILE, PROPERTY, &words).unwrap();
        assert_eq!((answer[5], answer[6], answer[14], answer[15]), (12, u32::from_le_bytes(*b"type"), 3, 3));
        assert_eq!((fake.user[608], fake.user[616]), (1, 2));
        assert_eq!((fake.user[740], &fake.user[748..756]), (1, &b"Primary\0"[..]));
        assert_eq!(fake.user[780], 0, "only two names were asked for");
    }

    #[test]
    fn a_program_switches_the_screen_off_and_on() {
        const SET_PROPERTY: u32 = 0xC010_64AB;
        let (mut card, mut fake) = card();
        let (_, frame) = picture(&mut card, &mut fake);
        show(&mut card, &mut fake, frame).unwrap();
        let off = [OFF as u32, 0, POWER, CONNECTOR];
        assert_eq!(call(&mut card, &mut fake, OTHER, SET_PROPERTY, &off), Err(EACCES));
        assert_eq!(call(&mut card, &mut fake, FILE, SET_PROPERTY, &[4, 0, POWER, CONNECTOR]), Err(EINVAL));
        assert_eq!(call(&mut card, &mut fake, FILE, SET_PROPERTY, &[0, 0, PLANE_TYPE, PLANE]), Err(EINVAL));
        call(&mut card, &mut fake, FILE, SET_PROPERTY, &off).unwrap();
        call(&mut card, &mut fake, FILE, SET_PROPERTY, &off).unwrap();
        call(&mut card, &mut fake, FILE, REDRAW, &[frame]).unwrap();
        assert_eq!(call(&mut card, &mut fake, FILE, FLIP, &[CRTC, frame]), Err(EINVAL));
        assert_eq!((fake.blanked, fake.shown.len()), (1, 1));
        call(&mut card, &mut fake, FILE, SET_PROPERTY, &[ON as u32, 0, POWER, CONNECTOR]).unwrap();
        assert_eq!(fake.shown.len(), 2);
        call(&mut card, &mut fake, FILE, SET_PROPERTY, &off).unwrap();
        show(&mut card, &mut fake, frame).unwrap();
        assert_eq!((card.power, fake.shown.len()), (ON, 3));
    }

    #[test]
    fn events_stay_in_order_and_do_not_overflow() {
        let (mut card, mut fake) = card();
        let (_, frame) = picture(&mut card, &mut fake);
        show(&mut card, &mut fake, frame).unwrap();
        for data in 0..EVENTS as u32 {
            call(&mut card, &mut fake, FILE, FLIP, &[CRTC, frame, 1, 0, data]).unwrap();
        }
        assert_eq!(call(&mut card, &mut fake, FILE, FLIP, &[CRTC, frame, 1]), Err(ENOMEM));
        assert_eq!(card.take_event(FILE).unwrap()[8], 0);
        call(&mut card, &mut fake, FILE, FLIP, &[CRTC, frame, 1, 0, 99]).unwrap();
        let rest: Vec<u8> = core::iter::from_fn(|| card.take_event(FILE)).map(|event| event[8]).collect();
        assert_eq!(rest, [1, 2, 3, 4, 5, 6, 7, 99]);
    }

    #[test]
    fn wrong_pictures_are_refused() {
        let (mut card, mut fake) = card();
        let (handle, frame) = picture(&mut card, &mut fake);
        for words in [
            [0, 100, 50, 448, 32, 24, handle + 1],
            [0, 100, 51 + 4, 448, 32, 24, handle],
            [0, 113, 50, 448, 32, 24, handle],
            [0, 100, 50, 448, 16, 16, handle],
            [0, 0, 50, 448, 32, 24, handle],
        ] {
            assert!(call(&mut card, &mut fake, FILE, ADD_FRAME, &words).is_err(), "{words:?}");
        }
        for words in [[0, 100, 32], [50, 0, 32], [50, 100, 8], [9000, 100, 32]] {
            assert_eq!(call(&mut card, &mut fake, FILE, CREATE, &words), Err(EINVAL));
        }
        let small = call(&mut card, &mut fake, FILE, ADD_FRAME, &[0, 99, 50, 448, 32, 24, handle]).unwrap()[0];
        assert_eq!(show(&mut card, &mut fake, small), Err(ENOSPC));
        assert_eq!(show(&mut card, &mut fake, 99), Err(ENOENT));
        let mut words = mode(&card, frame);
        words[10] += 1;
        assert_eq!(call(&mut card, &mut fake, FILE, SET_MODE, &words), Err(EINVAL));
        assert!(fake.shown.is_empty());
    }

    #[test]
    fn a_buffer_keeps_its_memory_while_anything_uses_it() {
        let (mut card, mut fake) = card();
        let (handle, frame) = picture(&mut card, &mut fake);
        let offset = call(&mut card, &mut fake, FILE, MAP, &[handle]).unwrap();
        assert_eq!((offset[2], offset[3]), (0, 1));
        assert_eq!(card.mapping(Source::Card(FILE), MAP_BASE, 6 * PAGE), Some(0));
        assert_eq!(card.mapping(Source::Card(FILE), MAP_BASE + PAGE, 6 * PAGE), None);
        assert_eq!(card.mapping(Source::Card(FILE), 0, PAGE), None);
        assert_eq!(card.mapping(Source::Card(OTHER), MAP_BASE, PAGE), None);
        assert_eq!(call(&mut card, &mut fake, OTHER, DESTROY, &[handle]), Err(ENOENT));
        call(&mut card, &mut fake, FILE, DESTROY, &[handle]).unwrap();
        let place = |card: &mut Card, fake: &mut Fake| {
            let made = call(card, fake, FILE, CREATE, &[50, 100, 32]).unwrap();
            let place = fake.cleared.last().unwrap().0;
            call(card, fake, FILE, DESTROY, &[made[4]]).unwrap();
            place
        };
        assert_eq!(place(&mut card, &mut fake), 6 * PAGE);
        call(&mut card, &mut fake, FILE, REMOVE_FRAME, &[frame]).unwrap();
        fake.mapped = true;
        assert_eq!(place(&mut card, &mut fake), 12 * PAGE);
        assert_eq!(call(&mut card, &mut fake, FILE, CREATE, &[50, 100, 32]), Err(ENOMEM));
        fake.mapped = false;
        assert_eq!(place(&mut card, &mut fake), 0);
    }

    #[test]
    fn programs_share_buffers_through_descriptors() {
        const EXPORT: u32 = 0xC00C_642D;
        const IMPORT: u32 = 0xC00C_642E;
        let (mut card, mut fake) = card();
        let create = [50, 100, 32];
        let first = call(&mut card, &mut fake, FILE, CREATE, &create).unwrap()[4];
        let handle = call(&mut card, &mut fake, FILE, CREATE, &create).unwrap()[4];
        call(&mut card, &mut fake, FILE, DESTROY, &[first]).unwrap();
        assert_eq!(call(&mut card, &mut fake, OTHER, EXPORT, &[handle]), Err(ENOENT));
        assert_eq!(call(&mut card, &mut fake, FILE, EXPORT, &[handle, 1]), Err(EINVAL));
        let fd = call(&mut card, &mut fake, FILE, EXPORT, &[handle, 0x80002]).unwrap()[2];
        assert_eq!(call(&mut card, &mut fake, OTHER, IMPORT, &[0, 0, fd + 1]), Err(EINVAL));
        for file in [FILE, OTHER] {
            assert_eq!(call(&mut card, &mut fake, file, IMPORT, &[0, 0, fd]).unwrap()[0], handle);
        }
        let index = handle as usize - 1;
        assert_eq!(card.mapping(Source::Buffer(index), PAGE, 5 * PAGE), Some(7 * PAGE));
        assert_eq!(card.mapping(Source::Buffer(index), PAGE, 6 * PAGE), None);
        assert_eq!(card.mapping(Source::Card(OTHER), MAP_BASE + 6 * PAGE, PAGE), Some(6 * PAGE));

        // Each kind of user keeps the memory, which has room for three.
        let free = |card: &mut Card, fake: &mut Fake| {
            let made: Vec<u32> =
                core::iter::from_fn(|| Some(call(card, fake, FILE, CREATE, &create).ok()?[4])).collect();
            for handle in &made {
                call(card, fake, FILE, DESTROY, &[*handle]).unwrap();
            }
            made.len()
        };
        call(&mut card, &mut fake, FILE, DESTROY, &[handle]).unwrap();
        assert_eq!(free(&mut card, &mut fake), 2);
        card.close(OTHER, &mut fake);
        assert_eq!(free(&mut card, &mut fake), 2);
        card.unshare(index);
        assert_eq!(free(&mut card, &mut fake), 3);
    }

    #[test]
    fn one_program_at_a_time_has_the_screen() {
        let (mut card, mut fake) = card();
        let (_, frame) = picture(&mut card, &mut fake);
        show(&mut card, &mut fake, frame).unwrap();
        assert_eq!(call(&mut card, &mut fake, OTHER, FLIP, &[CRTC, frame]), Err(EACCES));
        assert_eq!(call(&mut card, &mut fake, OTHER, SET_MASTER, &[]), Err(EBUSY));
        call(&mut card, &mut fake, FILE, FLIP, &[CRTC, frame, 1]).unwrap();
        card.close(FILE, &mut fake);
        assert_eq!((fake.blanked, card.has_event(FILE)), (1, false));
        call(&mut card, &mut fake, OTHER, SET_MASTER, &[]).unwrap();
        assert_eq!(call(&mut card, &mut fake, OTHER, FLIP, &[CRTC, frame]), Err(EBUSY));
    }
}
