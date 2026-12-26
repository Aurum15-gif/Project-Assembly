//! Linux `timerfd`, `signalfd`, input devices, the screen and sound: timers, waiting
//! signals, key presses, finished page flips and room for more sound, for which a
//! program can wait together with other descriptors.

use super::fd_table::{self, FD_EVENTFD, FD_EVENT_FILE};
use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};

use super::input::{self, Device, Queue};
use crate::gpu::fence::Fence;
use super::sound::Way;

const FILES: usize = 256;
/// The first rows are for devices that remember something for each open file: keyboards,
/// mice, the screen and the graphics card.
const DEVICE_FILES: usize = 64;
const _: () = assert!(DEVICE_FILES == crate::gpu::render::FILES);
const SECOND: u64 = 1_000_000_000;
/// Later times count as this one, about 290 years after 1970.
const LAST_SECOND: u64 = i64::MAX as u64 / SECOND;

const EBADF: i64 = -9;
const EAGAIN: i64 = -11;
const EFAULT: i64 = -14;
const ENODEV: i64 = -19;
const EISDIR: i64 = -21;
const EINVAL: i64 = -22;
const ENFILE: i64 = -23;
const EMFILE: i64 = -24;
const ECANCELED: i64 = -125;

/// Nanoseconds since the start, and the second of the wall clock then.
#[derive(Clone, Copy)]
pub(super) struct Now {
    pub elapsed: u64,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
pub(super) struct Timer {
    /// Whether it follows the wall clock when someone sets that.
    wall: bool,
    /// Whether setting the wall clock is reported to the reader.
    cancel: bool,
    /// The second of the wall clock at the start, when it was last looked at.
    epoch: u64,
    /// The next expiry on the timer's clock, or zero, and the time between
    /// expiries, or zero.
    next: u64,
    interval: u64,
    /// The expiries that waiting programs were woken for.
    noticed: u64,
}

impl Timer {
    pub const STOPPED: Self =
        Self { wall: false, cancel: false, epoch: 0, next: 0, interval: 0, noticed: 0 };

    /// Nanoseconds since the start until the next expiry, if there is one.
    pub fn end(&self, epoch: u64) -> Option<u64> {
        let start = if self.wall { epoch.saturating_mul(SECOND) } else { 0 };
        (self.next != 0).then_some(self.next.saturating_sub(start))
    }

    fn time(&self, now: Now) -> u64 {
        let start = if self.wall { now.epoch.saturating_mul(SECOND) } else { 0 };
        now.elapsed.saturating_add(start)
    }

    /// The expiries that nobody has read yet.
    pub fn expiries(&self, now: Now) -> u64 {
        let time = self.time(now);
        if self.next == 0 || time < self.next {
            return 0;
        }
        (time - self.next).checked_div(self.interval).map_or(1, |more| more + 1)
    }

    /// The expiry after `count` more of them.
    fn after(&self, count: u64) -> u64 {
        self.next.saturating_add(count.saturating_mul(self.interval))
    }

    fn is_canceled(&self, now: Now) -> bool {
        self.cancel && self.epoch != now.epoch
    }

    pub fn read(&mut self, now: Now) -> Result<u64, i64> {
        if self.is_canceled(now) {
            self.epoch = now.epoch;
            return Err(ECANCELED);
        }
        let count = self.expiries(now);
        if count != 0 {
            self.next = if self.interval == 0 { 0 } else { self.after(count) };
            self.noticed = 0;
        }
        Ok(count)
    }

    /// The interval and the time that is left.
    pub fn left(&self, now: Now) -> [u64; 2] {
        let next = match (self.expiries(now), self.interval) {
            (0, _) => self.next,
            (_, 0) => 0,
            (count, _) => self.after(count),
        };
        [self.interval, if next == 0 { 0 } else { next - self.time(now) }]
    }

    /// Set it to expire at or after `first`, which is zero to stop it.
    pub fn set(first: u64, interval: u64, absolute: bool, wall_clock: bool, cancel: bool, now: Now) -> Self {
        let wall = absolute && wall_clock;
        let mut timer =
            Self { wall, cancel: cancel && wall, epoch: now.epoch, interval, ..Self::STOPPED };
        timer.next = match (first, absolute) {
            (0, _) => 0,
            (_, true) => first,
            (_, false) => timer.time(now).saturating_add(first),
        };
        timer
    }
}

#[derive(Clone, Copy)]
struct System {
    row: usize,
    position: u64,
    /// Opened with `O_PATH`, only to name it.
    only_path: bool,
    /// `O_RDONLY`, `O_WRONLY` or `O_RDWR`.
    access: u32,
}

#[derive(Clone, Copy)]
enum Kind {
    Free,
    /// A timer, and whether it was made for the wall clock.
    Timer(Timer, bool),
    /// Waits for these signals.
    Signals(u64),
    /// The keyboard or mouse with this number.
    Input(usize),
    /// The screen, which reports finished page flips.
    Screen,
    /// The graphics card, which draws for programs.
    Render,
    /// A device file of the graphics card's driver, by the driver's name for it, and the
    /// number of the device.
    Driver(DriverFile),
    /// The sound card, its speaker or its microphone, by its state among the devices.
    Sound(u32),
    /// The computer's own disk.
    Disk(super::disk_device::Disk),
    /// The buffer for a picture with this number.
    Buffer(usize),
    /// The same for a buffer of the graphics card.
    Drawing(usize),
    /// Work of the graphics card.
    Fence(Fence),
    /// A directory of device files, by its state there, and the position in it.
    Directory(u32, u64),
    /// A file, directory or link of `/sys`.
    System(System),
    /// The instance of `inotify` with this number.
    Watcher(usize),
    /// A process.
    Process(super::pidfd::Handle),
    /// A device file, opened with `O_PATH` only to name it.
    Named(usize),
}

#[derive(Clone, Copy)]
struct File {
    users: u32,
    nonblocking: bool,
    /// Grows with everything that happens to a timer.
    changes: u32,
    /// The mount through which it was opened, if it has a path. See `view`.
    mount: u32,
    kind: Kind,
}

/// What the open files of keyboards and mice still have to read, by the row of
/// the file, and the devices themselves.
struct Inputs {
    queues: [Queue; DEVICE_FILES],
    devices: [Device; input::DEVICES],
}

static mut INPUTS: Inputs =
    Inputs { queues: [Queue::EMPTY; DEVICE_FILES], devices: [Device::IDLE; input::DEVICES] };

fn inputs() -> &'static mut Inputs {
    let address = address!(INPUTS, *mut Inputs);
    // SAFETY: as for `table`.
    unsafe { &mut *address }
}

/// Whether the keyboard or mouse with this number is there, and if so, whether
/// it is a keyboard.
pub(super) fn is_keyboard(device: usize) -> Option<bool> {
    #[cfg(target_os = "none")]
    return crate::bus::xhci::kernel::is_keyboard(device);
    #[cfg(not(target_os = "none"))]
    {
        let _ = device;
        None
    }
}

/// The keyboard or mouse that a descriptor stands for.
pub(super) fn input_device(state: u32) -> Option<usize> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Input(device) => Some(device),
        _ => None,
    }
}

/// The directory of device files that a descriptor stands for.
pub(super) fn directory(state: u32) -> Option<u32> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Directory(node, _) => Some(node),
        _ => None,
    }
}

/// Where the next entry of such a directory or the next byte of a file in `/sys`
/// comes from.
pub(super) fn directory_position(state: u32) -> Option<&'static mut u64> {
    if state & FD_EVENT_FILE == 0 {
        return None;
    }
    match &mut file(state)?.kind {
        Kind::Directory(_, position) => Some(position),
        Kind::System(file) if !file.only_path => Some(&mut file.position),
        _ => None,
    }
}

/// The row of `/sys` that a descriptor stands for, and whether it only names it.
pub(super) fn system_file(state: u32) -> Option<(usize, bool)> {
    if state & FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::System(file) => Some((file.row, file.only_path)),
        _ => None,
    }
}

/// Open something in `/sys`.
pub(super) fn open_system_file(row: usize, only_path: bool, access: u32, flags: u32) -> i64 {
    create(Kind::System(System { row, position: 0, only_path, access }), flags)
}

/// `pread64` on something in `/sys` or `/proc`. `None` for other files.
pub(super) fn read_system_file_at(state: u32, mut position: u64, buffer: u64, room: u64) -> Option<i64> {
    const EBADF: i64 = -9;
    if state & FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::System(file) if file.only_path || file.access == 1 => Some(EBADF),
        Kind::System(file) => Some(super::system_files::read(file.row, &mut position, buffer, room)),
        _ => None,
    }
}

/// What such a file is, as `/proc` tells it.
#[cfg(target_os = "none")]
pub(super) fn push_kind(state: u32, line: &mut super::system_files::Line) {
    line.push(b"anon_inode:");
    match file(state).map(|file| file.kind) {
        Some(Kind::Timer(..)) => line.push(b"[timerfd]"),
        Some(Kind::Signals(_)) => line.push(b"[signalfd]"),
        Some(Kind::Watcher(_)) => line.push(b"inotify"),
        Some(Kind::Process(_)) => line.push(b"[pidfd]"),
        Some(Kind::Fence(_)) => line.push(b"sync_file"),
        _ => line.push(b"dmabuf"),
    }
}

/// How a file was opened, for `fcntl`.
pub(super) fn access_mode(state: u32) -> u32 {
    match file(state).map(|file| file.kind) {
        Some(Kind::System(file)) => file.access,
        Some(Kind::Disk(disk)) => disk.access,
        Some(Kind::Watcher(_)) => 0,
        Some(Kind::Named(_)) => super::open::O_PATH,
        _ => 2,
    }
}

/// `write` and `writev` on something in `/sys`. `vectors` is where the checked
/// `iovec` records are.
pub(super) fn write_system_file(state: u32, vectors: u64, count: u64) -> i64 {
    /// More than any request that makes sense.
    const MOST: usize = 512;
    let row = match file(state).map(|file| file.kind) {
        Some(Kind::System(file)) if !file.only_path && file.access != 0 => file.row,
        _ => return EBADF,
    };
    let mut bytes = [0u8; MOST];
    let mut used = 0;
    for index in 0..count {
        // SAFETY: the caller vouches for the records.
        let Some(vector) = (unsafe { super::writev::read_iovec(vectors, index) }) else { return EFAULT };
        let Some(place) = usize::try_from(vector.len).ok()
            .and_then(|length| bytes.get_mut(used..)?.get_mut(..length)) else { return EINVAL };
        if !place.is_empty() && kernel_user_range_readable(vector.base, vector.len) == 0 {
            return EFAULT;
        }
        // SAFETY: the whole source was just checked, and the place is as long.
        unsafe { core::ptr::copy_nonoverlapping(vector.base as *const u8, place.as_mut_ptr(), place.len()) };
        used += place.len();
    }
    if used == 0 {
        return 0;
    }
    super::system_files::write(row, bytes.get(..used).unwrap_or(&[]))
}

pub(super) fn open_process(process: super::pidfd::Handle, flags: u32) -> i64 {
    create(Kind::Process(process), flags)
}

/// The process that a descriptor stands for.
pub(super) fn process(state: u32) -> Option<super::pidfd::Handle> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Process(process) => Some(process),
        _ => None,
    }
}

/// Name a device file, by its number among them, without opening the device.
pub(super) fn name_device(number: usize, flags: u32) -> i64 {
    create(Kind::Named(number), flags)
}

/// The number of the device file that a descriptor only names.
pub(super) fn named_device(state: u32) -> Option<usize> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Named(number) => Some(number),
        _ => None,
    }
}

/// Open an instance of `inotify`.
pub(super) fn open_watcher(index: usize, flags: u32) -> i64 {
    create(Kind::Watcher(index), flags)
}

/// The instance of `inotify` that a descriptor stands for.
pub(super) fn watcher(state: u32) -> Option<usize> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Watcher(index) => Some(index),
        _ => None,
    }
}

/// Open a directory of device files.
pub(super) fn open_directory(node: u32, flags: u32) -> i64 {
    create(Kind::Directory(node, 0), flags)
}

/// Whether a descriptor stands for the screen.
pub(super) fn is_screen(state: u32) -> bool {
    state & super::fd_table::FD_EVENT_FILE != 0
        && file(state).is_some_and(|file| matches!(file.kind, Kind::Screen))
}

/// Whether a descriptor stands for the graphics card.
pub(super) fn is_render(state: u32) -> bool {
    state & super::fd_table::FD_EVENT_FILE != 0
        && file(state).is_some_and(|file| matches!(file.kind, Kind::Render))
}

#[derive(Clone, Copy)]
struct DriverFile {
    name: u64,
    number: u32,
    /// There is news until all of it is read, or until a program has heard of it.
    has_news: bool,
    has_news_once: bool,
}

/// The driver has news for those who wait for its file, or all of it was read.
#[cfg(target_os = "none")]
pub(crate) fn tell_driver_file(name: u64, news: u32) {
    for file in table() {
        let Kind::Driver(driver) = &mut file.kind else { continue };
        if driver.name != name || file.users == 0 {
            continue;
        }
        match news {
            0 => driver.has_news = false,
            1 => driver.has_news = true,
            _ => driver.has_news_once = true,
        }
        if news != 0 {
            file.changes = file.changes.wrapping_add(1);
            crate::process::kernel::note_change();
        }
    }
}

/// A program has heard that this file is ready.
pub(super) fn was_reported(state: u32) {
    if state & super::fd_table::FD_EVENT_FILE != 0 {
        if let Some(Kind::Driver(driver)) = file(state).map(|file| &mut file.kind) {
            driver.has_news_once = false;
        }
    }
}

/// What the graphics card's driver calls its open file behind a descriptor.
pub(crate) fn driver_file(state: u32) -> Option<u64> {
    driver_device(state).map(|file| file.name)
}

/// The number of the driver's device behind a descriptor.
pub(super) fn driver_number(state: u32) -> Option<u32> {
    driver_device(state).map(|file| file.number)
}

fn driver_device(state: u32) -> Option<DriverFile> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Driver(file) => Some(file),
        _ => None,
    }
}

/// The sound card, its speaker or its microphone, if a descriptor stands for one.
pub(super) fn sound(state: u32) -> Option<u32> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Sound(node) => Some(node),
        _ => None,
    }
}

/// The computer's own disk, if a descriptor stands for it.
pub(super) fn disk(state: u32) -> Option<&'static mut super::disk_device::Disk> {
    if state & FD_EVENT_FILE == 0 {
        return None;
    }
    match &mut file(state)?.kind {
        Kind::Disk(disk) => Some(disk),
        _ => None,
    }
}

pub(super) fn open_disk(disk: super::disk_device::Disk, flags: u32) -> i64 {
    create(Kind::Disk(disk), flags)
}

/// The way of sound of the speaker or the microphone.
pub(super) fn way(node: u32) -> Option<Way> {
    match node {
        super::devices::SPEAKER => Some(Way::Play),
        super::devices::MICROPHONE => Some(Way::Record),
        _ => None,
    }
}

/// Whether the computer can do this with sound, or anything at all.
pub(super) fn has_sound(way: Option<Way>) -> bool {
    #[cfg(target_os = "none")]
    return match way {
        Some(way) => super::sound::kernel::has(way),
        None => has_sound(Some(Way::Play)) || has_sound(Some(Way::Record)),
    };
    #[cfg(not(target_os = "none"))]
    {
        let _ = way;
        false
    }
}

/// Open the sound card, or its speaker or microphone, which only one file can have.
pub(super) fn open_sound(node: u32, flags: u32) -> i64 {
    #[cfg(target_os = "none")]
    if let Some(way) = way(node) {
        const EBUSY: i64 = -16;
        let stream = super::sound::kernel::stream(way);
        if stream.owner.is_some() {
            return EBUSY;
        }
        let fd = create(Kind::Sound(node), flags);
        if fd >= 0 {
            stream.open(fd_table::object_index(fd_table::kernel_user_fd_state_impl(fd as u64)));
        }
        return fd;
    }
    create(Kind::Sound(node), flags)
}

/// An ioctl on the sound card, its speaker or its microphone.
pub(super) fn control_sound(fd: u64, node: u32, request: u32, argument: u64) -> i64 {
    #[cfg(target_os = "none")]
    {
        use super::sound::{control_card, kernel::{stream, Hardware}, Machine, WAITING};
        /// `struct snd_xferi`: the result, the sound and its length.
        const WRITE: u32 = 0x4018_4150;
        const READ: u32 = 0x8018_4151;
        const DRAIN: u32 = 0x4144;
        let Some(way) = way(node) else {
            let has = [Way::Play, Way::Record].map(|way| has_sound(Some(way)));
            return control_card(request, argument, &mut Hardware(Way::Play), has).err().unwrap_or(0);
        };
        let mut hardware = Hardware(way);
        if request != (if way == Way::Play { WRITE } else { READ }) {
            let result = stream(way).control(request, argument, &mut hardware).err().unwrap_or(0);
            if result == EAGAIN && WAITING.contains(&request) {
                // The device stops soon, also for who does not want to wait for sound.
                crate::process::kernel::call_again();
            }
            return if request == DRAIN { fd_table::wait_if_blocking(fd, result) } else { result };
        }
        let mut words = [[0; 8]; 3];
        for (index, word) in words.iter_mut().enumerate() {
            if hardware.load(argument.wrapping_add(index as u64 * 8), word).is_none() {
                return EFAULT;
            }
        }
        let [_, from, frames] = words.map(u64::from_le_bytes);
        let before = fd_table::written_before();
        let left = frames.saturating_sub(before);
        let from = from.wrapping_add(before.wrapping_mul(crate::bus::xhci::audio::FRAME_BYTES));
        let result = match stream(way).transfer(from, left, &mut hardware) {
            Ok(written) => written as i64,
            Err(error) => error,
        };
        let done = fd_table::finish_write(fd, before, left, result, true);
        if hardware.store(argument, &done.to_le_bytes()).is_none() {
            return EFAULT;
        }
        return done.min(0);
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (fd, node, request, argument);
        ENODEV
    }
}

/// Whether the speaker has room for more sound or the microphone has recorded some,
/// and whether something is wrong with it.
pub(super) fn sound_readiness(state: u32) -> Option<(Way, [bool; 2])> {
    let way = way(sound(state)?)?;
    #[cfg(target_os = "none")]
    return Some((way, super::sound::kernel::stream(way).readiness()));
    #[cfg(not(target_os = "none"))]
    Some((way, [false; 2]))
}

/// The buffer for a picture that a descriptor stands for.
pub(super) fn buffer(state: u32) -> Option<usize> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Buffer(index) => Some(index),
        _ => None,
    }
}

/// What a descriptor of the screen or of a buffer lets a program map.
#[cfg(target_os = "none")]
pub(super) fn pictures(state: u32) -> Option<super::screen::Source> {
    use super::screen::Source;
    if is_screen(state) {
        return Some(Source::Card(fd_table::object_index(state)));
    }
    buffer(state).map(Source::Buffer)
}

/// Make a descriptor for a buffer. The card counts it until its last copy is
/// closed.
#[cfg(target_os = "none")]
pub(super) fn share_buffer(index: usize, flags: u32) -> i64 {
    create(Kind::Buffer(index), flags)
}

/// The buffer of the graphics card that a descriptor stands for.
pub(crate) fn drawing(state: u32) -> Option<usize> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Drawing(index) => Some(index),
        _ => None,
    }
}

/// Make a descriptor for a buffer of the graphics card, which counts it like the screen.
#[cfg(target_os = "none")]
pub(crate) fn share_drawing(index: usize, flags: u32) -> i64 {
    create(Kind::Drawing(index), flags)
}

/// The work of the graphics card that a descriptor stands for.
pub(crate) fn fence(state: u32) -> Option<Fence> {
    if state & super::fd_table::FD_EVENT_FILE == 0 {
        return None;
    }
    match file(state)?.kind {
        Kind::Fence(fence) => Some(fence),
        _ => None,
    }
}

/// Make a descriptor that is ready when the card has finished some work.
#[cfg(target_os = "none")]
pub(crate) fn open_fence(fence: Fence, flags: u32) -> i64 {
    create(Kind::Fence(fence), flags)
}

/// An ioctl on such a descriptor.
pub(super) fn control_fence(fence: Fence, request: u32, argument: u64) -> i64 {
    #[cfg(target_os = "none")]
    return fence.control(request, argument, &mut crate::gpu::kernel::Hardware).err().unwrap_or(0);
    #[cfg(not(target_os = "none"))]
    {
        let _ = (fence, request, argument);
        ENODEV
    }
}

/// The size of the buffer that a descriptor stands for.
pub(super) fn buffer_size(state: u32) -> Option<u64> {
    #[cfg(target_os = "none")]
    if let Some(index) = drawing(state) {
        return Some(crate::gpu::kernel::render().buffer_size(index));
    }
    let index = buffer(state)?;
    #[cfg(target_os = "none")]
    return Some(super::screen::kernel::card().buffer_size(index));
    #[cfg(not(target_os = "none"))]
    {
        let _ = index;
        None
    }
}

/// An ioctl on the descriptor of a buffer. Programs announce when they start
/// and stop drawing; the memory is the same for everybody, so nothing has to be
/// done for that.
pub(super) fn control_buffer(request: u32, argument: u64) -> i64 {
    const SYNC: u32 = 0x4008_6200;
    const READ_OR_WRITE: u64 = 3;
    const END: u64 = 4;
    const ENOTTY: i64 = -25;
    if request != SYNC {
        return ENOTTY;
    }
    if kernel_user_range_readable(argument, 8) == 0 {
        return EFAULT;
    }
    // SAFETY: the whole word was just checked; it may be unaligned.
    let flags = unsafe { (argument as *const u64).read_unaligned() };
    if flags & !(READ_OR_WRITE | END) != 0 || flags & READ_OR_WRITE == 0 { EINVAL } else { 0 }
}

/// Whether the computer has a screen that programs can use.
pub(super) fn has_screen() -> bool {
    #[cfg(target_os = "none")]
    return super::screen::kernel::card().is_there();
    #[cfg(not(target_os = "none"))]
    false
}

/// Open the screen.
pub(super) fn open_screen(flags: u32) -> i64 {
    let fd = create(Kind::Screen, flags);
    #[cfg(target_os = "none")]
    if fd >= 0 {
        let row = fd_table::object_index(fd_table::kernel_user_fd_state_impl(fd as u64));
        super::screen::kernel::card().open(row);
    }
    fd
}

/// An ioctl on the screen.
pub(super) fn control_screen(state: u32, request: u32, argument: u64) -> i64 {
    #[cfg(target_os = "none")]
    {
        use super::screen::kernel::{card, Hardware};
        let row = fd_table::object_index(state);
        let result = card().control(row, request, argument, &mut Hardware);
        if let Some(file) = file(state).filter(|_| card().has_event(row)) {
            file.changes = file.changes.wrapping_add(1);
        }
        return result.err().unwrap_or(0);
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (state, request, argument);
        ENODEV
    }
}

/// Whether there is a graphics card that draws for programs.
pub(super) fn has_render() -> bool {
    #[cfg(target_os = "none")]
    return crate::gpu::kernel::render().is_there();
    #[cfg(not(target_os = "none"))]
    false
}

/// Open the graphics card.
pub(super) fn open_render(flags: u32) -> i64 {
    create(Kind::Render, flags)
}

/// An ioctl on the graphics card.
pub(super) fn control_render(state: u32, request: u32, argument: u64) -> i64 {
    #[cfg(target_os = "none")]
    return crate::gpu::kernel::control(fd_table::object_index(state), request, argument);
    #[cfg(not(target_os = "none"))]
    {
        let _ = (state, request, argument);
        ENODEV
    }
}

/// Whether the driver of an NVIDIA card is loaded and has the device file with this number.
pub(super) fn has_driver(number: u32) -> bool {
    #[cfg(target_os = "none")]
    return crate::driver::kernel::has(number);
    #[cfg(not(target_os = "none"))]
    false
}

/// Open the driver's device file with this number.
pub(super) fn open_driver(number: u32, flags: u32) -> i64 {
    #[cfg(target_os = "none")]
    {
        let file = match crate::driver::kernel::open(number) {
            Ok(file) => file,
            Err(error) => return error,
        };
        let fd = create(Kind::Driver(DriverFile { name: file, number, has_news: false, has_news_once: false }), flags);
        if fd < 0 {
            crate::driver::kernel::close(file);
        }
        return fd;
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (number, flags);
        ENODEV
    }
}

/// An ioctl on such a file.
pub(super) fn control_driver(file: u64, request: u32, argument: u64) -> i64 {
    #[cfg(target_os = "none")]
    return crate::driver::kernel::control(file, request, argument);
    #[cfg(not(target_os = "none"))]
    {
        let _ = (file, request, argument);
        ENODEV
    }
}

/// The memory of the graphics card that a program wants to map.
/// `None` if the descriptor does not stand for the card or one of its buffers.
#[cfg(target_os = "none")]
pub(super) fn render_memory(state: u32, offset: u64, bytes: u64) -> Option<Result<crate::gpu::render::Place, i64>> {
    use crate::gpu::render::Source;
    let source = if is_render(state) {
        Source::File(fd_table::object_index(state))
    } else {
        Source::Buffer(drawing(state)?)
    };
    Some(crate::gpu::kernel::render().mapping(source, offset, bytes).ok_or(EINVAL))
}

/// Read whole events of the screen until the buffer is full.
fn read_screen(row: usize, buffer: u64, length: u64) -> i64 {
    #[cfg(target_os = "none")]
    {
        use super::screen::{kernel::card, EVENT_BYTES};
        let size = EVENT_BYTES as u64;
        if !card().has_event(row) {
            return EAGAIN;
        }
        let mut stored = 0;
        while length - stored >= size && card().has_event(row) {
            let address = buffer.wrapping_add(stored);
            if kernel_user_range_writable(address, size) == 0 {
                return if stored == 0 { EFAULT } else { stored as i64 };
            }
            let Some(event) = card().take_event(row) else { break };
            // SAFETY: the whole record was just checked; it may be unaligned.
            unsafe { (address as *mut [u8; EVENT_BYTES]).write_unaligned(event) };
            stored += size;
        }
        return stored as i64;
    }
    #[cfg(not(target_os = "none"))]
    {
        let _ = (row, buffer, length);
        ENODEV
    }
}

/// Open a keyboard or mouse.
pub(super) fn open_input(device: usize, flags: u32) -> i64 {
    let fd = create(Kind::Input(device), flags);
    if fd >= 0 {
        let row = fd_table::object_index(fd_table::kernel_user_fd_state_impl(fd as u64));
        if let Some(queue) = inputs().queues.get_mut(row) {
            queue.reset();
        }
    }
    fd
}

/// An ioctl on a keyboard or mouse.
pub(super) fn control_input(state: u32, device: usize, request: u32, argument: u64) -> i64 {
    struct Caller;
    impl input::User for Caller {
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
        fn load(&mut self, address: u64) -> Option<u32> {
            // SAFETY: read only after the whole word was checked.
            (kernel_user_range_readable(address, 4) != 0)
                .then(|| unsafe { (address as *const u32).read_unaligned() })
        }
    }
    /// Take the device away from this file, as a session does when it ends.
    const EVIOCREVOKE: u32 = 0x4004_4591;
    let Some(keyboard) = is_keyboard(device) else { return ENODEV };
    let row = fd_table::object_index(state);
    if request == EVIOCREVOKE {
        if argument != 0 {
            return EINVAL;
        }
        if let (Some(file), Some(device)) = (file(state), inputs().devices.get_mut(device)) {
            lose_input(row, file, device);
        }
        return 0;
    }
    let Inputs { queues, devices } = inputs();
    let (Some(queue), Some(device)) = (queues.get_mut(row), devices.get_mut(device)) else {
        return ENODEV;
    };
    match input::control(request, argument, keyboard, row, device, queue, &mut Caller) {
        Ok(result) => result as i64,
        Err(error) => error,
    }
}

/// Read whole events until the buffer is full.
fn read_input(row: usize, device: usize, buffer: u64, length: u64) -> i64 {
    use input::EVENT_BYTES;
    if is_keyboard(device).is_none() {
        return ENODEV;
    }
    if length == 0 {
        return 0;
    }
    if length < EVENT_BYTES {
        return EINVAL;
    }
    let Some(queue) = inputs().queues.get_mut(row) else { return EBADF };
    let mut stored = 0;
    while length - stored >= EVENT_BYTES && queue.is_ready() {
        let address = buffer.wrapping_add(stored);
        if kernel_user_range_writable(address, EVENT_BYTES) == 0 {
            return if stored == 0 { EFAULT } else { stored as i64 };
        }
        let Some(event) = queue.take() else { break };
        // SAFETY: the whole record was just checked; it may be unaligned.
        unsafe { (address as *mut [u64; 3]).write_unaligned(input::record(event)) };
        stored += EVENT_BYTES;
    }
    if stored == 0 { EAGAIN } else { stored as i64 }
}

/// The number of a device that a file lost: it was unplugged, or the file may
/// no longer use it.
const LOST: usize = usize::MAX;

/// Let a file no longer use its keyboard or mouse. Reads then fail.
fn lose_input(row: usize, file: &mut File, device: &mut Device) {
    device.owner = device.owner.filter(|&owner| owner != row);
    file.kind = Kind::Input(LOST);
    file.changes = file.changes.wrapping_add(1);
}

/// Hand the input that has arrived to the files that are open for it, and tell
/// about devices that were plugged in or out. True if anything happened.
#[cfg(target_os = "none")]
fn poll_input(now: Now) -> bool {
    use crate::bus::xhci::kernel::News;
    let mut any = false;
    // Devices that came or went, in this order, and whether each is a keyboard.
    let mut changes = [None; 2 * input::DEVICES];
    let mut count = 0;
    let mut note = |change: (usize, bool, bool)| {
        if let Some(place) = changes.get_mut(count) {
            *place = Some(change);
            count += 1;
        }
    };
    crate::bus::xhci::kernel::poll(now.elapsed, |news| {
        let Inputs { queues, devices } = inputs();
        let (News::Input(number, _) | News::Added(number) | News::Removed(number, _)) = news;
        let Some(device) = devices.get_mut(number) else { return };
        let files = table().iter_mut().zip(queues).enumerate()
            .filter(|(_, (file, _))| matches!(file.kind, Kind::Input(device) if device == number));
        match news {
            News::Input(_, event) => {
                device.note(event);
                let wall = now.elapsed.saturating_add(now.epoch.saturating_mul(SECOND));
                for (row, (file, queue)) in files {
                    if device.owner.is_none_or(|owner| owner == row) {
                        queue.push(event, now.elapsed, wall);
                        file.changes = file.changes.wrapping_add(1);
                        any = true;
                    }
                }
            }
            News::Added(_) => {
                *device = Device::IDLE;
                note((number, true, false));
            }
            News::Removed(_, keyboard) => {
                for (row, (file, _)) in files {
                    lose_input(row, file, device);
                }
                note((number, false, keyboard));
            }
        }
    });
    for (number, is_new, was_keyboard) in changes.into_iter().flatten() {
        let keyboard = if is_new { is_keyboard(number).unwrap_or(false) } else { was_keyboard };
        super::system_files::tell_about_input(number, is_new, keyboard);
        any = true;
    }
    any
}

static mut TABLE: [File; FILES] =
    [File { users: 0, nonblocking: false, changes: 0, mount: 0, kind: Kind::Free }; FILES];

fn table() -> &'static mut [File; FILES] {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

fn file(state: u32) -> Option<&'static mut File> {
    table().get_mut(super::fd_table::object_index(state))
}

pub(super) fn now() -> Now {
    let (base, hz, epoch) = super::clock_entry::clock_snapshot();
    Now { elapsed: super::adjtimex::elapsed_nanoseconds(base, hz), epoch }
}

/// The signals that wait for the running thread.
fn waiting_signals() -> u64 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::pending_signals();
    #[cfg(not(target_os = "none"))]
    0
}

/// How many signals were ever sent.
fn sent_signals() -> u32 {
    #[cfg(target_os = "none")]
    return crate::process::kernel::sent_signals();
    #[cfg(not(target_os = "none"))]
    0
}

/// Whether this is a `signalfd`, whose content depends on who reads.
pub(super) fn is_about_signals(state: u32) -> bool {
    state & super::fd_table::FD_EVENT_FILE != 0 && matches!(file(state).map(|file| file.kind), Some(Kind::Signals(_)))
}

/// Whether there is something to read.
pub(super) fn is_ready(state: u32) -> bool {
    match file(state).map(|file| file.kind) {
        Some(Kind::Timer(timer, _)) => {
            let now = now();
            timer.is_canceled(now) || timer.expiries(now) != 0
        }
        Some(Kind::Signals(wanted)) => waiting_signals() & wanted != 0,
        // A read of a device that is gone reports that at once.
        Some(Kind::Input(device)) => {
            let row = super::fd_table::object_index(state);
            is_keyboard(device).is_none() || inputs().queues.get(row).is_some_and(Queue::is_ready)
        }
        #[cfg(target_os = "none")]
        Some(Kind::Screen) => {
            super::screen::kernel::card().has_event(super::fd_table::object_index(state))
        }
        Some(Kind::Driver(driver)) => driver.has_news || driver.has_news_once,
        Some(Kind::Watcher(index)) => super::inotify::is_ready(index),
        Some(Kind::Process(process)) => process.has_ended(),
        // The card has finished all work on it.
        #[cfg(target_os = "none")]
        Some(Kind::Drawing(index)) => !crate::gpu::kernel::render().is_busy(index),
        #[cfg(target_os = "none")]
        Some(Kind::Fence(fence)) => fence.is_finished(|request| crate::gpu::kernel::render().is_pending(request)),
        // They do not change on their own, so there is nothing to wait for.
        Some(Kind::Buffer(_) | Kind::System(_) | Kind::Disk(_)) => true,
        _ => false,
    }
}

/// A number that changes whenever something new arrives.
pub(super) fn activity(state: u32) -> u32 {
    let Some(file) = file(state) else { return 0 };
    match file.kind {
        Kind::Timer(timer, _) => file.changes.wrapping_add(timer.expiries(now()) as u32),
        #[cfg(target_os = "none")]
        Kind::Sound(node) if way(node).is_some() => {
            way(node).map_or(0, |way| super::sound::kernel::stream(way).activity())
        }
        Kind::Input(_) | Kind::Screen | Kind::Render | Kind::Driver(..) | Kind::Sound(_) | Kind::Buffer(_) | Kind::Directory(..) | Kind::System(_)
        | Kind::Disk(_) => {
            file.changes
        }
        Kind::Watcher(index) => super::inotify::changes(index),
        Kind::Drawing(_) | Kind::Fence(_) => u32::from(is_ready(state)),
        Kind::Process(process) => u32::from(process.has_ended()),
        _ => file.changes.wrapping_add(sent_signals()),
    }
}

/// Whether a timer has expired, or input or a message has arrived since the last
/// look, so that programs that wait have to look again.
#[cfg(target_os = "none")]
pub(crate) fn poll() -> bool {
    let now = now();
    let mut any = poll_input(now);
    any |= crate::net::kernel::poll(now.elapsed, super::sockets::arrive);
    any |= super::sockets::tell_about_network();
    any |= crate::driver::kernel::work(now.elapsed);
    any |= crate::gpu::kernel::render().poll(&mut crate::gpu::kernel::Hardware);
    // Whether programs were told that the speaker and the microphone are there.
    static mut HAD_SOUND: [bool; 2] = [false; 2];
    // SAFETY: only this function uses it, and it does not run twice at once.
    let had_sound = unsafe { &mut *address!(HAD_SOUND, *mut [bool; 2]) };
    let has = [Way::Play, Way::Record].map(|way| has_sound(Some(way)));
    if *had_sound != has {
        super::system_files::tell_about_sound(core::mem::replace(had_sound, has), has);
        any = true;
    }
    for way in [Way::Play, Way::Record] {
        any |= super::sound::kernel::stream(way).advance(&mut super::sound::kernel::Hardware(way));
    }
    for file in table() {
        match &mut file.kind {
            Kind::Timer(timer, _) => {
                let count = timer.expiries(now);
                any |= count > timer.noticed;
                timer.noticed = count;
            }
            Kind::Fence(fence) => {
                fence.look(now.elapsed, |request| crate::gpu::kernel::render().is_pending(request));
            }
            _ => {}
        }
    }
    any
}

pub(super) fn acquire(state: u32) {
    if let Some(file) = file(state) {
        file.users += 1;
    }
}

pub(super) fn release(state: u32) {
    let Some(file) = file(state) else { return };
    file.users = file.users.saturating_sub(1);
    if file.users == 0 {
        if let Kind::Input(device) = file.kind {
            let row = super::fd_table::object_index(state);
            if let Some(device) = inputs().devices.get_mut(device) {
                device.owner = device.owner.filter(|&owner| owner != row);
            }
        }
        if let Kind::Watcher(index) = file.kind {
            super::inotify::close(index);
        }
        #[cfg(target_os = "none")]
        if matches!(file.kind, Kind::Screen) {
            use super::screen::kernel::{card, Hardware};
            card().close(super::fd_table::object_index(state), &mut Hardware);
        }
        #[cfg(target_os = "none")]
        if matches!(file.kind, Kind::Render) {
            use crate::gpu::kernel::{render, Hardware};
            render().close(super::fd_table::object_index(state), &mut Hardware);
        }
        #[cfg(target_os = "none")]
        if let Kind::Driver(file) = file.kind {
            crate::driver::kernel::close(file.name);
        }
        #[cfg(target_os = "none")]
        if let Kind::Sound(node) = file.kind {
            use super::sound::kernel::{stream, Hardware};
            if let Some(way) = way(node) {
                stream(way).close(super::fd_table::object_index(state), &mut Hardware(way));
            }
        }
        #[cfg(target_os = "none")]
        if let Kind::Buffer(index) = file.kind {
            super::screen::kernel::card().unshare(index);
        }
        #[cfg(target_os = "none")]
        if let Kind::Drawing(index) = file.kind {
            crate::gpu::kernel::render().unshare(index, &mut crate::gpu::kernel::Hardware);
        }
        file.kind = Kind::Free;
        super::epoll::forget(state);
    }
}

pub(super) fn is_nonblocking(state: u32) -> bool {
    file(state).is_some_and(|file| file.nonblocking)
}

pub(super) fn set_nonblocking(state: u32, nonblocking: bool) {
    if let Some(file) = file(state) {
        file.nonblocking = nonblocking;
    }
}

/// The mount through which a file was opened, or zero.
pub(super) fn mount(state: u32) -> u32 {
    if state & FD_EVENT_FILE == 0 { 0 } else { file(state).map_or(0, |file| file.mount) }
}

fn create(kind: Kind, flags: u32) -> i64 {
    let mount = match kind {
        Kind::System(_) | Kind::Directory(..) | Kind::Named(_) => super::view::last_mount(None),
        _ => 0,
    };
    const O_NONBLOCK: u32 = 0x800;
    const O_CLOEXEC: u32 = 0x80000;
    if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
        return EINVAL;
    }
    let fd = fd_table::kernel_user_fd_lowest_free_impl(0);
    if fd >= fd_table::NOFILE_LIMIT as u64 {
        return EMFILE;
    }
    let mut rows = match kind {
        Kind::Input(_) | Kind::Screen | Kind::Render => 0..DEVICE_FILES,
        _ => DEVICE_FILES..FILES,
    };
    let is_free = |&index: &usize| table().get(index).is_some_and(|file| file.users == 0);
    let Some(index) = rows.find(is_free) else { return ENFILE };
    let state = FD_EVENT_FILE | FD_EVENTFD | fd_table::object_bits(index);
    if let Some(file) = file(state) {
        *file = File { users: 1, nonblocking: flags & O_NONBLOCK != 0, changes: 0, mount, kind };
    }
    let close = if flags & O_CLOEXEC != 0 { !fd_table::FD_TYPE_MASK & 0xff } else { 0 };
    fd_table::kernel_user_fd_store_impl(fd, state | close);
    fd as i64
}

/// The file behind a descriptor.
fn open_file(fd: u64) -> Result<&'static mut File, i64> {
    match fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)) {
        0 => Err(EBADF),
        state if state & FD_EVENT_FILE != 0 => file(state).ok_or(EBADF),
        _ => Err(EINVAL),
    }
}

/// `timerfd_create`. The clocks that wake a sleeping computer are missing.
pub(super) fn create_timer(clock: u32, flags: u32) -> i64 {
    const REALTIME: u32 = 0;
    const MONOTONIC: u32 = 1;
    const BOOTTIME: u32 = 7;
    if !matches!(clock, REALTIME | MONOTONIC | BOOTTIME) {
        return EINVAL;
    }
    create(Kind::Timer(Timer::STOPPED, clock == REALTIME), flags)
}

/// The nanoseconds of a `timespec`.
pub(super) fn nanoseconds([seconds, fraction]: [i64; 2]) -> Result<u64, i64> {
    match (u64::try_from(seconds), u64::try_from(fraction)) {
        (Ok(seconds), Ok(fraction)) if fraction < SECOND => {
            Ok(seconds.min(LAST_SECOND - 1) * SECOND + fraction)
        }
        _ => Err(EINVAL),
    }
}

/// Store an `itimerspec`.
pub(super) fn store_left(address: u64, [interval, left]: [u64; 2]) -> i64 {
    if kernel_user_range_writable(address, 32) == 0 {
        return EFAULT;
    }
    let words = [interval / SECOND, interval % SECOND, left / SECOND, left % SECOND];
    // SAFETY: the whole record was just checked; it may be unaligned.
    unsafe { (address as *mut [u64; 4]).write_unaligned(words) };
    0
}

/// `timerfd_settime(fd, flags, new, old)`.
pub(super) fn set_timer(fd: u64, flags: u32, new: u64, old: u64) -> i64 {
    const ABSOLUTE: u32 = 1;
    const CANCEL_ON_SET: u32 = 2;
    if kernel_user_range_readable(new, 32) == 0 {
        return EFAULT;
    }
    // SAFETY: the whole record was just checked; it may be unaligned.
    let [interval, first] = unsafe { (new as *const [[i64; 2]; 2]).read_unaligned() };
    let result = nanoseconds(interval).and_then(|interval| {
        let first = nanoseconds(first)?;
        if flags & !(ABSOLUTE | CANCEL_ON_SET) != 0 {
            return Err(EINVAL);
        }
        let file = open_file(fd)?;
        let Kind::Timer(timer, wall_clock) = &mut file.kind else { return Err(EINVAL) };
        let now = now();
        let left = timer.left(now);
        file.changes = file.changes.wrapping_add(timer.expiries(now) as u32).wrapping_add(1);
        let (absolute, cancel) = (flags & ABSOLUTE != 0, flags & CANCEL_ON_SET != 0);
        *timer = Timer::set(first, interval, absolute, *wall_clock, cancel, now);
        Ok(left)
    });
    match result {
        Ok(left) if old != 0 => store_left(old, left),
        Ok(_) => 0,
        Err(error) => error,
    }
}

/// `timerfd_gettime`.
pub(super) fn get_timer(fd: u64, current: u64) -> i64 {
    match open_file(fd).map(|file| file.kind) {
        Ok(Kind::Timer(timer, _)) => store_left(current, timer.left(now())),
        Ok(_) => EINVAL,
        Err(error) => error,
    }
}

/// `signalfd4(fd, mask, size, flags)`, where -1 asks for a new descriptor.
pub(super) fn signals(fd: u64, mask: u64, size: u64, flags: u32) -> i64 {
    /// `SIGKILL` and `SIGSTOP` cannot be waited for.
    const NEVER: u64 = 1 << 8 | 1 << 18;
    if size != 8 {
        return EINVAL;
    }
    if kernel_user_range_readable(mask, 8) == 0 {
        return EFAULT;
    }
    // SAFETY: the whole word was just checked; it may be unaligned.
    let wanted = unsafe { (mask as *const u64).read_unaligned() } & !NEVER;
    if fd as i32 == -1 {
        return create(Kind::Signals(wanted), flags);
    }
    if flags & !0x80800 != 0 {
        return EINVAL;
    }
    match open_file(fd) {
        Ok(File { kind: Kind::Signals(old), changes, .. }) => {
            *old = wanted;
            *changes = changes.wrapping_add(1);
            i64::from(fd as i32)
        }
        Ok(_) => EINVAL,
        Err(error) => error,
    }
}

/// The size of `struct signalfd_siginfo`.
const SIGNAL_BYTES: u64 = 128;

/// Take waiting signals until the buffer is full.
fn read_signals(wanted: u64, buffer: u64, length: u64) -> i64 {
    if length < SIGNAL_BYTES {
        return EINVAL;
    }
    let mut stored = 0;
    while length - stored >= SIGNAL_BYTES && waiting_signals() & wanted != 0 {
        let address = buffer.wrapping_add(stored);
        if kernel_user_range_writable(address, SIGNAL_BYTES) == 0 {
            return if stored == 0 { EFAULT } else { stored as i64 };
        }
        #[cfg(target_os = "none")]
        if let Some((_, info)) = crate::process::kernel::take_signal(wanted) {
            // SAFETY: the whole record was just checked; it may be unaligned.
            unsafe { (address as *mut [u32; 32]).write_unaligned(signal_record(info)) };
        }
        stored += SIGNAL_BYTES;
    }
    if stored == 0 { EAGAIN } else { stored as i64 }
}

/// A `siginfo_t` as a `struct signalfd_siginfo`.
#[cfg(any(test, target_os = "none"))]
fn signal_record(info: [u32; 32]) -> [u32; 32] {
    let [signal, errno, code, _, pid, user, status, high, ..] = info;
    let mut record = [0; 32];
    let first = [signal, errno, code, pid, user, 0, 0, 0, 0, 0, status];
    for (slot, word) in record.iter_mut().zip(first) {
        *slot = word;
    }
    // A program sent it and may have sent a value along.
    if (code as i32) < 0 {
        [record[11], record[12], record[13]] = [status, status, high];
    }
    // A timer tells its number, and how often it has ended since.
    const SI_TIMER: i32 = -2;
    if code as i32 == SI_TIMER {
        [record[3], record[4], record[6], record[8]] = [0, 0, pid, user];
    }
    record
}

/// `read`.
pub(super) fn read(fd: u64, buffer: u64, length: u64) -> i64 {
    let file = match open_file(fd) {
        Ok(file) => file,
        Err(error) => return error,
    };
    let result = match &mut file.kind {
        Kind::Signals(wanted) => read_signals(*wanted, buffer, length),
        Kind::Timer(..) if length < 8 => EINVAL,
        Kind::Timer(timer, _) => match timer.read(now()) {
            Ok(0) => EAGAIN,
            Ok(_) if kernel_user_range_writable(buffer, 8) == 0 => EFAULT,
            Ok(count) => {
                file.changes = file.changes.wrapping_add(count as u32);
                // SAFETY: the whole word was just checked; it may be unaligned.
                unsafe { (buffer as *mut u64).write_unaligned(count) };
                8
            }
            Err(error) => error,
        },
        Kind::Input(device) => {
            let row = fd_table::object_index(fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)));
            read_input(row, *device, buffer, length)
        }
        Kind::Screen => {
            let row = fd_table::object_index(fd_table::kernel_user_fd_state_impl(u64::from(fd as u32)));
            read_screen(row, buffer, length)
        }
        Kind::Directory(..) => EISDIR,
        // News about the card. There are none.
        Kind::Render | Kind::Sound(super::devices::SOUND_CARD) => EAGAIN,
        Kind::Sound(_) => EINVAL,
        Kind::Driver(..) | Kind::Buffer(_) | Kind::Drawing(_) | Kind::Fence(_) | Kind::Process(_) => return EINVAL,
        Kind::System(file) if file.only_path || file.access == 1 => EBADF,
        Kind::System(file) => super::system_files::read(file.row, &mut file.position, buffer, length),
        Kind::Watcher(index) => super::inotify::read(*index, buffer, length),
        // `disk_device` reads the disk.
        Kind::Named(_) | Kind::Disk(_) | Kind::Free => EBADF,
    };
    fd_table::wait_to_read(fd, result)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(elapsed: u64) -> Now {
        Now { elapsed, epoch: 1000 }
    }

    #[test]
    fn a_timer_expires_once_or_again_and_again() {
        let mut once = Timer::set(50, 0, false, false, false, at(100));
        assert_eq!((once.expiries(at(149)), once.left(at(149))), (0, [0, 1]));
        assert_eq!((once.expiries(at(150)), once.left(at(150))), (1, [0, 0]));
        assert_eq!(once.read(at(900)), Ok(1));
        assert_eq!(once.read(at(900)), Ok(0));

        let mut again = Timer::set(50, 20, false, false, false, at(100));
        assert_eq!(again.read(at(149)), Ok(0));
        assert_eq!(again.left(at(195)), [20, 15]);
        assert_eq!(again.read(at(195)), Ok(3));
        assert_eq!(again.read(at(209)), Ok(0));
        assert_eq!(again.read(at(210)), Ok(1));

        let stopped = Timer::set(0, 20, true, false, false, at(100));
        assert_eq!((stopped.expiries(at(900)), stopped.left(at(900))), (0, [20, 0]));
    }

    #[test]
    fn only_times_of_the_wall_clock_follow_it() {
        let first = 1010 * SECOND;
        let mut timer = Timer::set(first, 0, true, true, true, at(0));
        assert_eq!(timer.left(at(0)), [0, 10 * SECOND]);
        let set = Now { elapsed: 0, epoch: 1010 };
        assert_eq!(timer.read(set), Err(ECANCELED));
        assert_eq!(timer.read(set), Ok(1));
        let relative = Timer::set(5, 0, false, true, true, at(0));
        assert!(!relative.is_canceled(set));
        assert_eq!(relative.expiries(set), 0);
        // A time that has passed counts at once.
        assert_eq!(Timer::set(1, 0, true, false, false, at(7)).expiries(at(7)), 1);
    }

    #[test]
    fn times_are_checked_and_do_not_overflow() {
        assert_eq!(nanoseconds([2, 5]), Ok(2 * SECOND + 5));
        for wrong in [[-1, 0], [0, -1], [0, SECOND as i64]] {
            assert_eq!(nanoseconds(wrong), Err(EINVAL));
        }
        let longest = nanoseconds([i64::MAX, 999_999_999]).unwrap();
        let mut timer = Timer::set(longest, longest, false, true, false, at(u64::MAX / 4));
        assert_eq!(timer.read(at(u64::MAX / 4)), Ok(0));
        assert_eq!(timer.read(at(u64::MAX)), Ok(1));
    }

    #[test]
    fn signal_records_have_the_layout_of_linux() {
        let mut info = [0; 32];
        info[..7].copy_from_slice(&[17, 0, 1, 0, 42, 1000, 3]);
        let record = signal_record(info);
        assert_eq!(record[..5], [17, 0, 1, 42, 1000]);
        assert_eq!(record[10], 3);
    }
}
