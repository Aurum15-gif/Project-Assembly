//! `/sys`: what programs can learn about the screen, the sound card, keyboards and
//! mice. Also `/proc/net`, which tells what the network lets this computer use, and
//! `/proc/sys`, which has the kernel's limits.
//!
//! Every directory, file and link is a row of one table. A link holds the row
//! that it leads to, and its text is made from that, so the two always agree.
//! All links lead to directories that are not links themselves.
//!
//! The rest of `/proc` has rows as well, which `proc_files` makes up.

pub(super) mod processors;

use super::input::{self, DEVICES};
use super::inotify;
use super::proc_files;
use super::places::{self, Place};
use super::sockets::lists::{self, List};
use super::sound::Way;
use super::getrandom::kernel_word;
use super::{event_files, own_files, plan_query, utsname};
use crate::namespaces::{self, Network, NOBODY};
use crate::elf64::plan::USER_MIN_ADDRESS;
use crate::process::processors::MOST;
use crate::user_capabilities::ALL_CAPABILITIES;
use crate::pci_info::{PciGraphics, PciIdentity, PciRegisters};

const ENOENT: i64 = -2;
const ENOTDIR: i64 = -20;
const EFAULT: i64 = -14;
const EACCES: i64 = -13;
const EISDIR: i64 = -21;

pub(super) const NAME_BYTES: usize = 24;
/// The longest path that is recognized, with its NUL.
const LONGEST: usize = 256;
/// Links and files are at most this long.
const LINE_BYTES: usize = 512;
/// The longest announcement.
const NEWS_BYTES: usize = 1024;
/// More than the directories above any entry.
const DEEPEST: usize = 8;
/// Inode numbers that neither a small disk nor `/dev` has.
const FIRST_INODE: u32 = 0xFFFE_0000;
/// Linux gives every file this size, because it is made when it is read.
const FILE_BYTES: u64 = 4096;

/// What a file tells. The number is that of a keyboard or mouse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Text {
    /// The settings from the network, as Linux writes them.
    Network,
    FrameBuffer,
    Card,
    CardNumber,
    Input(u8),
    InputName(u8),
    Event(u8),
    EventNumber(u8),
    /// The codes of one event kind that it can send.
    Ability(u8, u8),
    /// Special abilities, such as being a touchpad.
    Properties(u8),
    /// What the sound card is called.
    CardName,
    SoundCard,
    SoundDevice(u8),
    SoundNumber(u8),
    SoundKind,
    Zero,
    /// About the graphics card that draws for programs.
    Graphics(Fact),
    Render,
    RenderNumber,
    /// The numbers of the processors.
    Processors,
    /// One of the files that each of them has.
    Processor(u8, processors::Told),
    /// One of the kernel's limits.
    Limit(u32),
    /// A random number as a UUID: the same until the computer restarts, or a new one each time.
    Uuid { is_kept: bool },
    /// One of the names that `uname` tells.
    KernelName(u8),
    Sockets(List),
    /// A file of `proc_files`.
    Process,
}

/// What a file tells about the graphics card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Fact {
    All,
    Vendor,
    Device,
    BoardVendor,
    Board,
    Revision,
    Class,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Body {
    Directory,
    /// Leads to this row.
    Link(usize),
    /// A link of `/proc` that leads to a file which is open.
    Opened,
    File(Text),
}

#[derive(Clone, Copy)]
struct Item {
    /// The row of the directory that has it.
    parent: u16,
    /// Padded with NULs. A pointer here would need an absolute relocation.
    name: [u8; NAME_BYTES],
    body: Body,
}

const fn item(parent: usize, short: &[u8], body: Body) -> Item {
    let mut name = [0; NAME_BYTES];
    let mut index = 0;
    while index < short.len() {
        name[index] = short[index];
        index += 1;
    }
    Item { parent: parent as u16, name, body }
}

/// As `item`, with a number below 100 at the end of the name.
const fn numbered(parent: usize, short: &[u8], number: usize, body: Body) -> Item {
    let mut item = item(parent, short, body);
    let mut length = short.len();
    if number >= 10 {
        item.name[length] = b'0' + (number / 10) as u8;
        length += 1;
    }
    item.name[length] = b'0' + (number % 10) as u8;
    item
}

const fn link(row: usize) -> Body {
    Body::Link(row)
}

// The rows that other rows name.
pub(super) const ROOT: usize = 0;
const BUS: usize = 1;
const BUS_PLATFORM: usize = 2;
const BUS_PLATFORM_DEVICES: usize = 3;
const CLASS: usize = 4;
const CLASS_DRM: usize = 5;
const CLASS_INPUT: usize = 6;
const DEV: usize = 7;
const DEV_CHAR: usize = 8;
const ALL_DEVICES: usize = 9;
const PLATFORM: usize = 10;
const VIRTUAL: usize = 11;
const VIRTUAL_INPUT: usize = 12;
/// The first row that is there only with a screen.
const FRAME_BUFFER: usize = 13;
const DRM: usize = 14;
const CARD: usize = 15;
/// The first row of the first keyboard or mouse.
const INPUTS: usize = 27;
/// `/proc/net`, which `/sys` does not show.
const PROC_NET: usize = 25;
const NETWORK: usize = 26;
const PER_INPUT: usize = 14 + ABILITIES.len();
/// The kinds of events that Linux tells about, by their numbers.
const ABILITIES: [(&[u8], u8); 9] = [
    (b"ev", 0), (b"key", 1), (b"rel", 2), (b"abs", 3), (b"msc", 4), (b"led", 0x11), (b"snd", 0x12),
    (b"ff", 0x15), (b"sw", 5),
];
/// The rows of sound. The first two are always there.
const CLASS_SOUND: usize = INPUTS + DEVICES * PER_INPUT;
const VIRTUAL_SOUND: usize = CLASS_SOUND + 1;
const SOUND_CARD: usize = CLASS_SOUND + 2;
const SOUND_CONTROL: usize = SOUND_CARD + 1;
const SPEAKER: usize = SOUND_CARD + 2;
const CONTROL_MINOR: u8 = 0;
const SPEAKER_MINOR: u8 = 16;
const MICROPHONE: usize = SPEAKER + 19;
const MICROPHONE_MINOR: u8 = 24;
/// `/proc/sys`.
const PROC_SYS: usize = MICROPHONE + 8;
/// The rows of the graphics card that draws for programs. All are there only with it.
const BUS_PCI: usize = PROC_SYS + 31;
const PCI: usize = BUS_PCI + 2;
const GRAPHICS: usize = BUS_PCI + 3;
const RENDER: usize = BUS_PCI + 5;
/// The link to the card that is named like it.
const GRAPHICS_LINK: usize = BUS_PCI + 6;
/// What `/proc/net` tells about sockets.
const SOCKETS: usize = BUS_PCI + 21;
/// What programs count the processors with.
const PROCESSORS: usize = SOCKETS + 3;
const ITEMS: usize = processors::FIRST + MOST;

const fn table() -> [Item; ITEMS] {
    use Body::{Directory, File};
    let mut items = [item(ROOT, b"", Directory); ITEMS];
    items[BUS] = item(ROOT, b"bus", Directory);
    items[BUS_PLATFORM] = item(BUS, b"platform", Directory);
    items[BUS_PLATFORM_DEVICES] = item(BUS_PLATFORM, b"devices", Directory);
    items[CLASS] = item(ROOT, b"class", Directory);
    items[CLASS_DRM] = item(CLASS, b"drm", Directory);
    items[CLASS_INPUT] = item(CLASS, b"input", Directory);
    items[DEV] = item(ROOT, b"dev", Directory);
    items[DEV_CHAR] = item(DEV, b"char", Directory);
    items[ALL_DEVICES] = item(ROOT, b"devices", Directory);
    items[PLATFORM] = item(ALL_DEVICES, b"platform", Directory);
    items[VIRTUAL] = item(ALL_DEVICES, b"virtual", Directory);
    items[VIRTUAL_INPUT] = item(VIRTUAL, b"input", Directory);

    items[FRAME_BUFFER] = item(PLATFORM, b"simple-framebuffer.0", Directory);
    items[DRM] = item(FRAME_BUFFER, b"drm", Directory);
    items[CARD] = item(DRM, b"card0", Directory);
    items[16] = item(FRAME_BUFFER, b"uevent", File(Text::FrameBuffer));
    items[17] = item(FRAME_BUFFER, b"subsystem", link(BUS_PLATFORM));
    items[18] = item(CARD, b"uevent", File(Text::Card));
    items[19] = item(CARD, b"dev", File(Text::CardNumber));
    items[20] = item(CARD, b"subsystem", link(CLASS_DRM));
    items[21] = item(CARD, b"device", link(FRAME_BUFFER));
    items[22] = item(BUS_PLATFORM_DEVICES, b"simple-framebuffer.0", link(FRAME_BUFFER));
    items[23] = item(CLASS_DRM, b"card0", link(CARD));
    items[24] = item(DEV_CHAR, b"226:0", link(CARD));

    // No directory has itself for a parent, except these tops and `ROOT`.
    items[PROC_NET] = item(PROC_NET, b"net", Directory);
    items[NETWORK] = item(PROC_NET, b"pnp", File(Text::Network));

    let mut number = 0;
    while number < DEVICES {
        let device = INPUTS + number * PER_INPUT;
        let event = device + 1;
        let own = number as u8;
        items[device] = numbered(VIRTUAL_INPUT, b"input", number, Directory);
        items[event] = numbered(device, b"event", number, Directory);
        items[device + 2] = item(device, b"uevent", File(Text::Input(own)));
        items[device + 3] = item(device, b"name", File(Text::InputName(own)));
        items[device + 4] = item(device, b"subsystem", link(CLASS_INPUT));
        items[device + 5] = item(event, b"uevent", File(Text::Event(own)));
        items[device + 6] = item(event, b"dev", File(Text::EventNumber(own)));
        items[device + 7] = item(event, b"subsystem", link(CLASS_INPUT));
        items[device + 8] = item(event, b"device", link(device));
        items[device + 9] = numbered(CLASS_INPUT, b"input", number, link(device));
        items[device + 10] = numbered(CLASS_INPUT, b"event", number, link(event));
        items[device + 11] = numbered(DEV_CHAR, b"13:", 64 + number, link(event));
        items[device + 12] = item(device, b"properties", File(Text::Properties(own)));
        let abilities = device + 13;
        items[abilities] = item(device, b"capabilities", Directory);
        let mut index = 0;
        while index < ABILITIES.len() {
            let (name, kind) = ABILITIES[index];
            items[abilities + 1 + index] = item(abilities, name, File(Text::Ability(own, kind)));
            index += 1;
        }
        number += 1;
    }

    items[CLASS_SOUND] = item(CLASS, b"sound", Directory);
    items[VIRTUAL_SOUND] = item(VIRTUAL, b"sound", Directory);
    items[SOUND_CARD] = item(VIRTUAL_SOUND, b"card0", Directory);
    items[SOUND_CONTROL] = item(SOUND_CARD, b"controlC0", Directory);
    items[SPEAKER] = item(SOUND_CARD, b"pcmC0D0p", Directory);
    let next = SPEAKER + 1;
    items[next] = item(SOUND_CARD, b"uevent", File(Text::SoundCard));
    items[next + 1] = item(SOUND_CONTROL, b"uevent", File(Text::SoundDevice(CONTROL_MINOR)));
    items[next + 2] = item(SPEAKER, b"uevent", File(Text::SoundDevice(SPEAKER_MINOR)));
    items[next + 3] = item(SOUND_CARD, b"id", File(Text::CardName));
    items[next + 4] = item(SOUND_CARD, b"number", File(Text::Zero));
    items[next + 5] = item(SOUND_CARD, b"subsystem", link(CLASS_SOUND));
    items[next + 6] = item(SOUND_CONTROL, b"dev", File(Text::SoundNumber(CONTROL_MINOR)));
    items[next + 7] = item(SOUND_CONTROL, b"subsystem", link(CLASS_SOUND));
    items[next + 8] = item(SOUND_CONTROL, b"device", link(SOUND_CARD));
    items[next + 9] = item(SPEAKER, b"dev", File(Text::SoundNumber(SPEAKER_MINOR)));
    items[next + 10] = item(SPEAKER, b"subsystem", link(CLASS_SOUND));
    items[next + 11] = item(SPEAKER, b"device", link(SOUND_CARD));
    items[next + 12] = item(SPEAKER, b"pcm_class", File(Text::SoundKind));
    items[next + 13] = item(CLASS_SOUND, b"card0", link(SOUND_CARD));
    items[next + 14] = item(CLASS_SOUND, b"controlC0", link(SOUND_CONTROL));
    items[next + 15] = item(CLASS_SOUND, b"pcmC0D0p", link(SPEAKER));
    items[next + 16] = item(DEV_CHAR, b"116:0", link(SOUND_CONTROL));
    items[next + 17] = item(DEV_CHAR, b"116:16", link(SPEAKER));
    items[MICROPHONE] = item(SOUND_CARD, b"pcmC0D0c", Directory);
    items[MICROPHONE + 1] = item(MICROPHONE, b"uevent", File(Text::SoundDevice(MICROPHONE_MINOR)));
    items[MICROPHONE + 2] = item(MICROPHONE, b"dev", File(Text::SoundNumber(MICROPHONE_MINOR)));
    items[MICROPHONE + 3] = item(MICROPHONE, b"subsystem", link(CLASS_SOUND));
    items[MICROPHONE + 4] = item(MICROPHONE, b"device", link(SOUND_CARD));
    items[MICROPHONE + 5] = item(MICROPHONE, b"pcm_class", File(Text::SoundKind));
    items[MICROPHONE + 6] = item(CLASS_SOUND, b"pcmC0D0c", link(MICROPHONE));
    items[MICROPHONE + 7] = item(DEV_CHAR, b"116:24", link(MICROPHONE));

    let next = PROC_SYS + 1;
    items[PROC_SYS] = item(PROC_SYS, b"sys", Directory);
    items[next] = item(PROC_SYS, b"fs", Directory);
    items[next + 1] = item(next, b"inotify", Directory);
    items[next + 2] = item(next + 1, b"max_user_watches", File(Text::Limit(inotify::WATCHES as u32)));
    items[next + 3] = item(next + 1, b"max_user_instances", File(Text::Limit(inotify::INSTANCES as u32)));
    items[next + 4] = item(next + 1, b"max_queued_events", File(Text::Limit(inotify::MOST_EVENTS as u32)));
    // Who has the files whose owners have no number in a namespace.
    items[next + 5] = item(PROC_SYS, b"kernel", Directory);
    items[next + 6] = item(next + 5, b"overflowuid", File(Text::Limit(NOBODY)));
    items[next + 7] = item(next + 5, b"overflowgid", File(Text::Limit(NOBODY)));
    items[next + 8] = item(next + 5, b"ostype", File(Text::KernelName(0)));
    items[next + 9] = item(next + 5, b"hostname", File(Text::KernelName(1)));
    items[next + 10] = item(next + 5, b"osrelease", File(Text::KernelName(2)));
    items[next + 11] = item(next + 5, b"version", File(Text::KernelName(3)));
    items[next + 12] = item(next + 5, b"domainname", File(Text::KernelName(5)));
    items[next + 13] = item(next + 5, b"pid_max", File(Text::Limit(crate::process::LAST_PID + 1)));
    items[next + 14] = item(next + 5, b"threads-max", File(Text::Limit(crate::process::PROCESSES as u32)));
    items[next + 15] = item(next + 5, b"ngroups_max", File(Text::Limit(super::groups::NGROUPS_MAX)));
    items[next + 16] = item(next + 5, b"cap_last_cap", File(Text::Limit(ALL_CAPABILITIES.ilog2())));
    // Programs are always at the same addresses.
    items[next + 17] = item(next + 5, b"randomize_va_space", File(Text::Zero));
    items[next + 18] = item(next + 5, b"random", Directory);
    items[next + 19] = item(next + 18, b"boot_id", File(Text::Uuid { is_kept: true }));
    items[next + 20] = item(next + 18, b"uuid", File(Text::Uuid { is_kept: false }));
    items[next + 21] = item(next, b"nr_open", File(Text::Limit(super::fd_table::NOFILE_LIMIT as u32)));
    items[next + 22] = item(PROC_SYS, b"vm", Directory);
    // Mappings are not counted, and memory is given out when it is used, whatever was promised.
    items[next + 23] = item(next + 22, b"max_map_count", File(Text::Limit(i32::MAX as u32)));
    items[next + 24] = item(next + 22, b"overcommit_memory", File(Text::Limit(1)));
    items[next + 25] = item(next + 22, b"mmap_min_addr", File(Text::Limit(USER_MIN_ADDRESS as u32)));
    items[next + 26] = item(PROC_SYS, b"user", Directory);
    items[next + 27] = item(next + 26, b"max_user_namespaces", File(Text::Limit(namespaces::SPACES as u32)));
    items[next + 28] = item(next, b"pipe-max-size", File(Text::Limit(super::fd_table::PIPE_CAPACITY)));
    // Only what each process may open is limited. Proton does not start without this file.
    let descriptors = crate::process::PROCESSES * super::fd_table::NOFILE_LIMIT;
    items[next + 29] = item(next, b"file-max", File(Text::Limit(descriptors as u32)));

    // The name of the card is its place on the bus, which only the running computer knows.
    items[BUS_PCI] = item(BUS, b"pci", Directory);
    items[BUS_PCI + 1] = item(BUS_PCI, b"devices", Directory);
    items[PCI] = item(ALL_DEVICES, b"pci0000:00", Directory);
    items[GRAPHICS] = item(PCI, b"0000:00:00.0", Directory);
    items[GRAPHICS + 1] = item(GRAPHICS, b"drm", Directory);
    items[RENDER] = item(GRAPHICS + 1, b"renderD128", Directory);
    items[GRAPHICS_LINK] = item(BUS_PCI + 1, b"0000:00:00.0", link(GRAPHICS));
    let next = GRAPHICS_LINK + 1;
    items[next] = item(GRAPHICS, b"uevent", File(Text::Graphics(Fact::All)));
    items[next + 1] = item(GRAPHICS, b"vendor", File(Text::Graphics(Fact::Vendor)));
    items[next + 2] = item(GRAPHICS, b"device", File(Text::Graphics(Fact::Device)));
    items[next + 3] = item(GRAPHICS, b"subsystem_vendor", File(Text::Graphics(Fact::BoardVendor)));
    items[next + 4] = item(GRAPHICS, b"subsystem_device", File(Text::Graphics(Fact::Board)));
    items[next + 5] = item(GRAPHICS, b"revision", File(Text::Graphics(Fact::Revision)));
    items[next + 6] = item(GRAPHICS, b"class", File(Text::Graphics(Fact::Class)));
    items[next + 7] = item(GRAPHICS, b"subsystem", link(BUS_PCI));
    items[next + 8] = item(RENDER, b"uevent", File(Text::Render));
    items[next + 9] = item(RENDER, b"dev", File(Text::RenderNumber));
    items[next + 10] = item(RENDER, b"subsystem", link(CLASS_DRM));
    items[next + 11] = item(RENDER, b"device", link(GRAPHICS));
    items[next + 12] = item(CLASS_DRM, b"renderD128", link(RENDER));
    items[next + 13] = item(DEV_CHAR, b"226:128", link(RENDER));

    items[SOCKETS] = item(PROC_NET, b"tcp", File(Text::Sockets(List::Tcp)));
    items[SOCKETS + 1] = item(PROC_NET, b"udp", File(Text::Sockets(List::Udp)));
    items[SOCKETS + 2] = item(PROC_NET, b"unix", File(Text::Sockets(List::Unix)));

    items[PROCESSORS] = item(ALL_DEVICES, b"system", Directory);
    items[PROCESSORS + 1] = item(PROCESSORS, b"cpu", Directory);
    items[PROCESSORS + 2] = item(PROCESSORS + 1, b"online", File(Text::Processors));
    items[PROCESSORS + 3] = item(PROCESSORS + 1, b"possible", File(Text::Processors));
    items[PROCESSORS + 4] = item(PROCESSORS + 1, b"present", File(Text::Processors));
    let mut number = 0;
    while number < MOST {
        items[processors::FIRST + number] = numbered(PROCESSORS + 1, b"cpu", number, Directory);
        number += 1;
    }
    items
}

/// What the running computer's graphics card is.
#[derive(Clone, Copy)]
struct Graphics {
    /// Its place on the bus.
    name: [u8; NAME_BYTES],
    identity: PciIdentity,
}

static mut CARD_FACTS: Graphics = Graphics {
    name: [0; NAME_BYTES], identity: PciIdentity { vendor_device: 0, class_revision: 0, subsystem: 0 },
};

/// Tell about the graphics card, which has started.
pub fn set_graphics(card: &PciGraphics) {
    let PciRegisters { bus, device, function, .. } = card.registers;
    let mut line = Line::<NAME_BYTES>::EMPTY;
    line.push(b"0000:");
    line.push_padded(bus.into(), 16, 2);
    line.push(b":");
    line.push_padded(device.into(), 16, 2);
    line.push(b".");
    line.push_number(function.into(), 16);
    let facts = Graphics { name: line.bytes, identity: card.identity };
    // SAFETY: the start-up code runs alone.
    unsafe { (address!(CARD_FACTS, *mut Graphics)).write(facts) }
}

fn graphics() -> &'static Graphics {
    // SAFETY: only the start-up code changes it.
    unsafe { &*address!(CARD_FACTS, *const Graphics) }
}

static TABLE: [Item; ITEMS] = table();

/// Whether the row is a directory of the table that is right below `/proc`.
fn is_in_proc(row: usize) -> bool {
    matches!(row, PROC_NET | PROC_SYS)
}

fn body(row: usize) -> Option<Body> {
    if proc_files::owns(row) {
        return Some(proc_files::body(row));
    }
    TABLE.get(row).map(|item| item.body).or_else(|| processors::body(row))
}

fn parent(row: usize) -> usize {
    if proc_files::owns(row) {
        return proc_files::parent(row);
    }
    if is_in_proc(row) {
        return proc_files::TOP;
    }
    TABLE.get(row).map_or_else(|| processors::parent(row), |item| usize::from(item.parent))
}

fn name(row: usize) -> &'static [u8] {
    let name = match row {
        GRAPHICS | GRAPHICS_LINK if graphics().name != [0; NAME_BYTES] => Some(&graphics().name),
        _ => TABLE.get(row).map(|item| &item.name).or_else(|| processors::name(row)),
    };
    name.and_then(|name| name.split(|&byte| byte == 0).next()).unwrap_or(&[])
}

/// The name of an entry in a directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name {
    bytes: [u8; NAME_BYTES],
    length: usize,
}

impl Name {
    /// Names are not longer than this has room for.
    pub(super) fn new(text: &[u8]) -> Self {
        let mut bytes = [0; NAME_BYTES];
        for (slot, byte) in bytes.iter_mut().zip(text) {
            *slot = *byte;
        }
        Self { bytes, length: text.len().min(NAME_BYTES) }
    }

    pub(super) fn number(number: u32) -> Self {
        let mut line = Line::<NAME_BYTES>::EMPTY;
        line.push_number(number.into(), 10);
        Self::new(line.text())
    }
}

impl AsRef<[u8]> for Name {
    fn as_ref(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }
}

/// Takes a text from its start, and gives a program the part that it reads.
pub(super) struct Output {
    position: u64,
    /// The length of what was pushed so far.
    told: u64,
    buffer: u64,
    room: u64,
    given: u64,
    failed: bool,
}

impl Output {
    pub fn new(position: u64, buffer: u64, room: u64) -> Self {
        Self { position, told: 0, buffer, room, given: 0, failed: false }
    }

    pub fn position(&self) -> u64 {
        self.position
    }

    pub fn told(&self) -> u64 {
        self.told
    }

    /// Whether nothing more is needed.
    pub fn is_full(&self) -> bool {
        self.failed || self.given == self.room
    }

    /// Leave out up to this many bytes, as far as the program does not read
    /// them. Returns their number.
    pub fn pass(&mut self, bytes: u64) -> u64 {
        let passed = self.position.saturating_sub(self.told).min(bytes);
        self.told += passed;
        passed
    }

    pub fn push(&mut self, text: &[u8]) {
        let passed = self.pass(text.len() as u64) as usize;
        let text = text.get(passed..).unwrap_or(&[]);
        self.told += text.len() as u64;
        match give(text, self.buffer.wrapping_add(self.given), self.room - self.given) {
            count @ 0.. => self.given += count as u64,
            _ => self.failed = true,
        }
    }

    pub fn finish(&self) -> Result<u64, i64> {
        if self.failed && self.given == 0 { Err(EFAULT) } else { Ok(self.given) }
    }
}

/// The text of a file or link.
pub(super) struct Line<const MOST: usize = LINE_BYTES> {
    bytes: [u8; MOST],
    length: usize,
}

impl<const MOST: usize> Line<MOST> {
    pub const EMPTY: Self = Self { bytes: [0; MOST], length: 0 };

    pub fn text(&self) -> &[u8] {
        self.bytes.get(..self.length).unwrap_or(&[])
    }

    pub fn push(&mut self, text: &[u8]) {
        for &byte in text {
            if let Some(slot) = self.bytes.get_mut(self.length) {
                *slot = byte;
                self.length += 1;
            }
        }
    }

    pub fn push_number(&mut self, number: u64, base: u64) {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        if number >= base {
            self.push_number(number / base, base);
        }
        if let Some(&digit) = DIGITS.get((number % base) as usize) {
            self.push(&[digit]);
        }
    }

    /// Add a number with zeros in front to at least this many digits.
    pub fn push_padded(&mut self, number: u64, base: u64, digits: u32) {
        if digits > 1 && number < base.saturating_pow(digits - 1) {
            self.push(b"0");
            self.push_padded(number, base, digits - 1);
        } else {
            self.push_number(number, base);
        }
    }

    /// Add a set of bits the way Linux writes them: words, the highest first.
    fn push_bits(&mut self, bits: &[u64]) {
        let used = bits.iter().rposition(|&word| word != 0).unwrap_or(0);
        for (index, &word) in bits.iter().enumerate().take(used + 1).rev() {
            self.push_number(word, 16);
            if index != 0 {
                self.push(b" ");
            }
        }
    }

    /// Add the numbers of the bits that are set, such as "0-3,5".
    pub fn push_ranges(&mut self, mask: u64) {
        let has = |bit: u32| mask.checked_shr(bit).unwrap_or(0) & 1 != 0;
        let mut is_first = true;
        for bit in (0..u64::BITS).filter(|&bit| has(bit) && (bit == 0 || !has(bit - 1))) {
            if !is_first {
                self.push(b",");
            }
            is_first = false;
            self.push_number(bit.into(), 10);
            let last = (bit..u64::BITS).take_while(|&bit| has(bit)).last().unwrap_or(bit);
            if last != bit {
                self.push(b"-");
                self.push_number(last.into(), 10);
            }
        }
    }

    /// Add one digit.
    fn push_digit(&mut self, digit: u8) {
        self.push(&[b'0' + digit]);
    }
}

/// What a file tells. `keyboard` is whether its device is one.
fn file_text(text: Text, keyboard: bool) -> Line {
    let mut line = Line::EMPTY;
    let name = input::name(keyboard);
    let name = name.strip_suffix(b"\0").unwrap_or(name);
    match text {
        Text::Network => push_network(&mut line),
        Text::Process | Text::Sockets(_) => {}
        Text::FrameBuffer => {
            line.push(b"DRIVER=simple-framebuffer\nMODALIAS=platform:simple-framebuffer\n");
        }
        Text::Card => line.push(b"MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n"),
        Text::CardNumber => line.push(b"226:0\n"),
        Text::Render => line.push(b"MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n"),
        Text::RenderNumber => line.push(b"226:128\n"),
        Text::Graphics(fact) => push_graphics(&mut line, fact, graphics()),
        Text::Input(_) => {
            // The bus and identity that EVIOCGID reports.
            line.push(b"PRODUCT=3/0/0/0\nNAME=\"");
            line.push(name);
            line.push(b"\"\nPROP=0\nEV=");
            line.push_bits(&input::abilities(keyboard, 0));
            line.push(b"\nKEY=");
            line.push_bits(&input::abilities(keyboard, 1));
            if !keyboard {
                line.push(b"\nREL=");
                line.push_bits(&input::abilities(keyboard, 2));
            }
            line.push(b"\n");
        }
        Text::Ability(_, kind) => {
            line.push_bits(&input::abilities(keyboard, kind.into()));
            line.push(b"\n");
        }
        Text::Properties(_) => line.push(b"0\n"),
        Text::InputName(_) => {
            line.push(name);
            line.push(b"\n");
        }
        Text::Event(number) => {
            line.push(b"MAJOR=13\nMINOR=");
            push_minor(&mut line, number);
            line.push(b"\nDEVNAME=input/event");
            line.push_digit(number);
            line.push(b"\n");
        }
        // Linux tells nothing about the card itself.
        Text::SoundCard => {}
        Text::CardName => {
            line.push(super::sound::ID);
            line.push(b"\n");
        }
        Text::Zero => line.push(b"0\n"),
        Text::Processors => {
            line.push_ranges(super::affinity::active());
            line.push(b"\n");
        }
        Text::Processor(index, told) => processors::push(&mut line, index, told),
        Text::Limit(number) => {
            line.push_number(number.into(), 10);
            line.push(b"\n");
        }
        Text::Uuid { is_kept } => {
            push_uuid(&mut line, if is_kept { boot_id() } else { [kernel_word(), kernel_word()] });
            line.push(b"\n");
        }
        Text::KernelName(index) => {
            line.push(utsname::field(index.into()));
            line.push(b"\n");
        }
        Text::SoundKind => line.push(b"generic\n"),
        Text::SoundDevice(minor) => {
            line.push(b"MAJOR=116\nMINOR=");
            line.push_number(minor.into(), 10);
            line.push(match minor {
                CONTROL_MINOR => b"\nDEVNAME=snd/controlC0\n",
                SPEAKER_MINOR => b"\nDEVNAME=snd/pcmC0D0p\n",
                _ => b"\nDEVNAME=snd/pcmC0D0c\n",
            });
        }
        Text::SoundNumber(minor) => {
            line.push(b"116:");
            line.push_number(minor.into(), 10);
            line.push(b"\n");
        }
        Text::EventNumber(number) => {
            line.push(b"13:");
            push_minor(&mut line, number);
            line.push(b"\n");
        }
    }
    line
}

/// The random number of this start of the computer.
fn boot_id() -> [u64; 2] {
    static mut KEPT: [u64; 2] = [0; 2];
    let kept = address!(KEPT, *mut [u64; 2]);
    // SAFETY: system calls run one at a time.
    unsafe {
        if kept.read() == [0; 2] {
            kept.write([kernel_word(), kernel_word()]);
        }
        kept.read()
    }
}

/// Add a UUID made of random bits, which says that it is one.
fn push_uuid(line: &mut Line, [first, last]: [u64; 2]) {
    let first = first & !0xF000 | 0x4000;
    let last = last & !(3 << 62) | 2 << 62;
    for (number, digits) in [
        (first >> 32, 8), (first >> 16 & 0xFFFF, 4), (first & 0xFFFF, 4), (last >> 48, 4), (last & 0xFFFF_FFFF_FFFF, 12),
    ] {
        line.push(if digits == 8 { b"" } else { b"-" });
        line.push_padded(number, 16, digits);
    }
}

fn push_graphics(line: &mut Line, fact: Fact, card: &Graphics) {
    let PciIdentity { vendor_device, class_revision, subsystem } = card.identity;
    let halves = |word: u32| [word & 0xFFFF, word >> 16].map(u64::from);
    let ([vendor, device], [board_vendor, board]) = (halves(vendor_device), halves(subsystem));
    let (value, digits) = match fact {
        Fact::Vendor => (vendor, 4),
        Fact::Device => (device, 4),
        Fact::BoardVendor => (board_vendor, 4),
        Fact::Board => (board, 4),
        Fact::Revision => (u64::from(class_revision & 0xFF), 2),
        Fact::Class => (u64::from(class_revision >> 8), 6),
        Fact::All => {
            line.push(b"PCI_CLASS=");
            line.push_number(u64::from(class_revision >> 8), 16);
            for (text, vendor, device) in [
                (&b"\nPCI_ID="[..], vendor, device), (b"\nPCI_SUBSYS_ID=", board_vendor, board),
            ] {
                line.push(text);
                line.push_padded(vendor, 16, 4);
                line.push(b":");
                line.push_padded(device, 16, 4);
            }
            line.push(b"\nPCI_SLOT_NAME=");
            line.push(card.name.split(|&byte| byte == 0).next().unwrap_or(&[]));
            line.push(b"\n");
            return;
        }
    };
    line.push(b"0x");
    line.push_padded(value, 16, digits);
    line.push(b"\n");
}

fn push_network(line: &mut Line) {
    #[cfg(target_os = "none")]
    let names = crate::net::kernel::lease().map(|lease| lease.name_servers);
    #[cfg(not(target_os = "none"))]
    let names = Some([0x0A00_0203u32, 0]);
    let Some(names) = names else { return };
    line.push(b"#PROTO: DHCP\n");
    for name in names.into_iter().filter(|&name| name != 0) {
        line.push(b"nameserver ");
        for (place, part) in name.to_be_bytes().into_iter().enumerate() {
            line.push(if place == 0 { b"" } else { b"." });
            line.push_number(part.into(), 10);
        }
        line.push(b"\n");
    }
}

/// Event devices count from 64.
fn push_minor(line: &mut Line, number: u8) {
    let minor = 64 + number;
    line.push_digit(minor / 10);
    line.push_digit(minor % 10);
}

/// The text of a link in `directory` that leads to `target`: up to the top and
/// down again.
fn link_text(directory: usize, target: usize) -> Line {
    let mut line = Line::EMPTY;
    let mut above = directory;
    while above != ROOT {
        line.push(b"../");
        above = parent(above);
    }
    push_way(&mut line, target);
    line
}

/// Add the way from `/sys` or `/proc` down to `target`, without a slash before it.
fn push_way<const MOST: usize>(line: &mut Line<MOST>, target: usize) {
    let mut way = [ROOT; DEEPEST];
    let mut below = target;
    for slot in way.iter_mut().rev() {
        *slot = below;
        below = if is_in_proc(below) { ROOT } else { parent(below) };
    }
    let mut first = true;
    for row in way.into_iter().filter(|&row| row != ROOT) {
        if !first {
            line.push(b"/");
        }
        first = false;
        line.push(name(row));
    }
}

/// Whether a file describes a whole device. Writing to it announces the device.
fn is_description(row: usize) -> bool {
    matches!(
        body(row),
        Some(Body::File(Text::FrameBuffer | Text::Card | Text::Graphics(Fact::All) | Text::Render | Text::Input(_) | Text::Event(_)
            | Text::SoundCard | Text::SoundDevice(_)))
    )
}

/// Take the first word off a text.
fn word<'a>(text: &mut &'a [u8]) -> &'a [u8] {
    let end = text.iter().position(|&byte| byte == b' ').unwrap_or(text.len());
    let (word, rest) = text.split_at(end);
    *text = rest.get(1..).unwrap_or(&[]);
    word
}

/// The message about something that happened to a device, whose description is in
/// `row`. A program that asks for one (`by_program`) says what to tell, and
/// optionally a UUID and further facts to pass on.
fn news(row: usize, asked: &[u8], by_program: bool, number: u64, description: &[u8])
    -> Result<Line<NEWS_BYTES>, i64> {
    const EINVAL: i64 = -22;
    const ENOMEM: i64 = -12;
    let mut asked = asked.strip_suffix(b"\n").unwrap_or(asked);
    let action = word(&mut asked);
    if !matches!(
        action, b"add" | b"remove" | b"change" | b"move" | b"online" | b"offline" | b"bind" | b"unbind"
    ) {
        return Err(EINVAL);
    }
    let device = parent(row);
    let subsystem = (0..ITEMS).find_map(|row| match body(row) {
        Some(Body::Link(target)) if parent(row) == device && name(row) == b"subsystem" => {
            Some(target)
        }
        _ => None,
    });
    let mut line = Line::EMPTY;
    line.push(action);
    line.push(b"@/");
    push_way(&mut line, device);
    line.push(b"\0ACTION=");
    line.push(action);
    line.push(b"\0DEVPATH=/");
    push_way(&mut line, device);
    line.push(b"\0SUBSYSTEM=");
    line.push(name(subsystem.unwrap_or(ROOT)));
    if by_program {
        line.push(b"\0SYNTH_UUID=");
    }
    if by_program && asked.is_empty() {
        line.push(b"0");
    } else if by_program {
        let uuid = word(&mut asked);
        let is_right = |(place, byte): (usize, &u8)| match place {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        };
        if uuid.len() != 36 || !uuid.iter().enumerate().all(is_right) {
            return Err(EINVAL);
        }
        line.push(uuid);
    }
    line.push(b"\0");
    while !asked.is_empty() {
        let fact = word(&mut asked);
        let place = fact.iter().position(|&byte| byte == b'=').ok_or(EINVAL)?;
        let is_word = |text: &[u8]| !text.is_empty() && text.iter().all(u8::is_ascii_alphanumeric);
        let (key, value) = fact.split_at(place);
        if !is_word(key) || !value.strip_prefix(b"=").is_some_and(is_word) {
            return Err(EINVAL);
        }
        line.push(b"SYNTH_ARG_");
        line.push(fact);
        line.push(b"\0");
    }
    for part in description.split(|&byte| byte == b'\n').filter(|part| !part.is_empty()) {
        line.push(part);
        line.push(b"\0");
    }
    line.push(b"SEQNUM=");
    line.push_number(number, 10);
    line.push(b"\0");
    // A full line may have lost its end.
    if line.length == NEWS_BYTES { Err(ENOMEM) } else { Ok(line) }
}

/// Whether a row of the table is shown in `/proc`.
fn is_below_proc(row: usize) -> bool {
    let mut above = row;
    while above != ROOT && !is_in_proc(above) {
        above = parent(above);
    }
    above != ROOT
}

/// Add the absolute path of a row.
pub(super) fn push_path(line: &mut Line, row: usize) {
    if proc_files::owns(row) {
        return proc_files::push_way(line, row);
    }
    line.push(if is_below_proc(row) { b"/proc" } else { b"/sys" });
    if row != ROOT {
        line.push(b"/");
        push_way(line, row);
    }
}

/// Follow a path from a row. `None` if it leads out of `/sys` and `/proc`, as those
/// do that go on behind a link to an open file.
fn walk(
    start: usize, path: &[u8], follow: bool, there: impl Fn(usize) -> bool,
) -> Option<Result<usize, i64>> {
    walk_below(None, start, path, follow, there)
}

/// The same for a process whose root is the row `top`, which `..` does not leave.
fn walk_below(
    top: Option<usize>, start: usize, path: &[u8], follow: bool, there: impl Fn(usize) -> bool,
) -> Option<Result<usize, i64>> {
    let mut parts = path.split(|&byte| byte == b'/').filter(|part| !matches!(*part, b"" | b"."));
    // Only a directory can have a slash after its name.
    let slash = matches!(path, [.., b'/'] | [.., b'/', b'.']);
    let mut row = start;
    let mut next = parts.next();
    while let Some(part) = next {
        next = parts.next();
        if body(row) != Some(Body::Directory) {
            return Some(Err(ENOTDIR));
        }
        if part == b".." {
            if top == Some(row) {
                continue;
            }
            if row == ROOT || row == proc_files::TOP {
                return None;
            }
            row = parent(row);
            continue;
        }
        let is_child = |&child: &usize| {
            child != ROOT && !is_in_proc(child) && parent(child) == row && name(child) == part && there(child)
        };
        let child = if !proc_files::owns(row) {
            processors::below(row).find(is_child)
        } else {
            let in_table = [PROC_NET, PROC_SYS].into_iter().find(|&child| row == proc_files::TOP && name(child) == part);
            in_table.or_else(|| proc_files::child(row, part))
        };
        let Some(child) = child else { return Some(Err(ENOENT)) };
        row = match body(child) {
            Some(Body::Link(target)) if follow || slash || next.is_some() => target,
            Some(Body::Opened) if slash || next.is_some() => return None,
            _ => child,
        };
    }
    if slash && body(row) != Some(Body::Directory) {
        return Some(Err(ENOTDIR));
    }
    Some(Ok(row))
}

/// What has this name in a directory, for `view`.
pub fn step(directory: usize, name: &[u8], follow: bool) -> Result<usize, i64> {
    walk(directory, name, follow, is_there).unwrap_or(Err(ENOENT))
}

/// The directory that a row is in, unless it is `/sys` or `/proc`.
pub fn above(row: usize) -> Option<usize> {
    (row != ROOT && row != proc_files::TOP).then(|| parent(row))
}

/// The row where a path starts that begins with `sys` or `proc`, and the rest of
/// the path.
fn start(mut path: &[u8]) -> Option<(usize, &[u8])> {
    loop {
        while let [b'/', rest @ ..] = path {
            path = rest;
        }
        let end = path.iter().position(|&byte| byte == b'/').unwrap_or(path.len());
        let rest = path.get(end..)?;
        match path.get(..end)? {
            b"." => path = rest,
            b"sys" => return Some((ROOT, rest)),
            b"proc" => return Some((proc_files::TOP, rest)),
            _ => return None,
        }
    }
}

/// Whether a path with this byte here can still lead to such a row. Repeated
/// slashes and dots move the letters of absolute paths.
fn may_lead_here(absolute: bool, offset: usize, byte: u8) -> bool {
    match (absolute, offset) {
        (true, 0) => byte == b'/',
        (true, 1..=3) => matches!(byte, b's' | b'y' | b'p' | b'r' | b'o' | b'/' | b'.'),
        (false, 0) => matches!(byte, b's' | b'p'),
        (false, 1) => matches!(byte, b'y' | b'r'),
        (false, 2) => matches!(byte, b's' | b'o'),
        (false, 3) => matches!(byte, b'/' | b'c' | 0),
        _ => true,
    }
}

/// The way of sound that a row of the sound card is about, if it is one of them.
fn way(row: usize) -> Option<Way> {
    // Its directory, what is in there, and the links to it.
    let is_of = |device| row == device || parent(row) == device || body(row) == Some(Body::Link(device));
    if is_of(SPEAKER) { Some(Way::Play) } else { is_of(MICROPHONE).then_some(Way::Record) }
}

/// Whether the computer has what this row is about.
fn is_there(row: usize) -> bool {
    if proc_files::owns(row) {
        return true;
    }
    match row.checked_sub(INPUTS) {
        // Another network has nothing to tell.
        None if row == NETWORK => namespaces::own().network == Network::FIRST,
        Some(_) if row >= processors::FIRST => processors::is_there(row),
        Some(_) if row >= SOCKETS => true,
        Some(_) if row >= BUS_PCI => event_files::has_render(),
        Some(_) if row >= PROC_SYS => true,
        Some(place) if row < CLASS_SOUND => event_files::is_keyboard(place / PER_INPUT).is_some(),
        Some(_) => row < SOUND_CARD || event_files::has_sound(way(row)),
        None => row < FRAME_BUFFER || row >= PROC_NET || event_files::has_screen(),
    }
}

/// The row that is the caller's root.
fn own_top() -> Option<usize> {
    match places::root() {
        Place::System(row) => Some(row),
        _ => None,
    }
}

/// The row of the disk to which the first part of a path leads from a directory in
/// `/sys` or `/proc`, and the length of that part. The row is zero for the root.
pub fn way_out(row: usize, path: &[u8]) -> Option<(u64, usize)> {
    let mut end = 0;
    for part in path.split(|&byte| byte == b'/') {
        end += part.len();
        match walk_below(own_top(), row, path.get(..end)?, true, is_there) {
            None => return Some((0, end)),
            Some(Err(_)) => return None,
            Some(Ok(row)) if is_opened(row) && end < path.len() => {
                return match proc_files::link_target(row) {
                    Ok(own_files::Target::Disk(row)) => Some((row, end)),
                    _ => None,
                };
            }
            Some(Ok(_)) => end += 1,
        }
    }
    None
}

/// The same for an absolute path that begins in one of the two.
pub fn way_out_of_top(path: &[u8]) -> Option<(u64, usize)> {
    if places::root() != Place::TOP || !matches!(path, [b'/', b'p' | b's' | b'/' | b'.', ..]) {
        return None;
    }
    let (top, rest) = start(path)?;
    let (row, length) = way_out(top, rest)?;
    Some((row, path.len() - rest.len() + length))
}

/// The row that an absolute path names, as for `lookup`.
pub fn named(path: &[u8]) -> Option<Result<usize, i64>> {
    if places::root() != Place::TOP {
        return None;
    }
    let (top, rest) = start(path)?;
    walk(top, rest, true, is_there)
}

/// The row that a path of the caller names. `None` if the path does not lead to
/// `/sys` or `/proc`, so that the disk has to look for it.
pub fn lookup(dirfd: i32, path: u64, follow: bool) -> Option<Result<usize, i64>> {
    if super::view::is_private() {
        return match super::view::lookup(dirfd, path, u32::from(follow)) {
            Ok(Place::System(row)) => Some(Ok(row)),
            _ => None,
        };
    }
    let mut bytes = [0u8; LONGEST];
    let mut readable = 0;
    let mut start = None;
    let mut absolute = false;
    for (offset, slot) in bytes.iter_mut().enumerate() {
        let address = path.checked_add(offset as u64)?;
        if readable == 0 {
            readable = plan_query::user_readable_span(address);
            if readable == 0 {
                return None;
            }
        }
        readable -= 1;
        // SAFETY: this byte was just checked, and system calls run one at a time.
        *slot = unsafe { (address as *const u8).read_volatile() };
        if *slot == 0 {
            if offset == 0 {
                return None;
            }
            let path = bytes.get(..offset)?;
            if start.is_some() {
                return walk_below(own_top(), start?, path, follow, is_there);
            }
            let (top, rest) = self::start(path)?;
            if !absolute && !places::is_top(dirfd) {
                return None;
            }
            return walk(top, rest, follow, is_there);
        }
        if offset == 0 {
            absolute = *slot == b'/';
            start = match if absolute { Some(places::root()) } else { places::made_up(dirfd) } {
                Some(Place::System(row)) => Some(row),
                Some(place) if absolute && place != Place::TOP => return None,
                _ => None,
            };
        }
        // Nearly every path is an ordinary one, so stop at its first letters.
        if start.is_none() && !may_lead_here(absolute, offset, *slot) {
            return None;
        }
    }
    None
}

/// `open`.
pub fn open(row: usize, flags: u32) -> i64 {
    use super::open::{O_ACCMODE, O_CLOEXEC, O_CREAT_EXCL, O_DIRECTORY, O_NONBLOCK, O_PATH, O_TRUNC};
    const EEXIST: i64 = -17;
    const ELOOP: i64 = -40;
    let only_path = flags & O_PATH != 0;
    let changes = flags & (O_ACCMODE | O_TRUNC) != 0 && !(is_description(row) && is_root() || proc_files::may_write(row));
    match body(row) {
        _ if !only_path && flags & O_CREAT_EXCL == O_CREAT_EXCL => return EEXIST,
        Some(Body::Directory) if !only_path && flags & (O_ACCMODE | O_TRUNC) != 0 => return EISDIR,
        Some(Body::Directory) => {}
        _ if flags & O_DIRECTORY != 0 => return ENOTDIR,
        Some(Body::Link(_) | Body::Opened) if !only_path => return ELOOP,
        Some(Body::File(_)) if !only_path && changes => return EACCES,
        _ => {}
    }
    if proc_files::owns(row) && !only_path {
        let denied = proc_files::permission(row);
        if denied != 0 {
            return denied;
        }
    }
    let kept = if only_path { O_CLOEXEC } else { O_CLOEXEC | O_NONBLOCK };
    event_files::open_system_file(row, only_path, flags & O_ACCMODE, flags & kept)
}

pub fn is_directory(row: usize) -> bool {
    matches!(body(row), Some(Body::Directory))
}

fn is_root() -> bool {
    #[cfg(target_os = "none")]
    return matches!(super::credentials::effective(), [0, _]);
    #[cfg(not(target_os = "none"))]
    true
}

/// Copy a text to the caller, or the start of it.
fn give(text: &[u8], buffer: u64, room: u64) -> i64 {
    let length = (text.len() as u64).min(room);
    if length == 0 {
        return 0;
    }
    if plan_query::kernel_user_range_writable(buffer, length) == 0 {
        return EFAULT;
    }
    // SAFETY: the whole destination was just checked, and it is not larger than
    // the text.
    unsafe { core::ptr::copy_nonoverlapping(text.as_ptr(), buffer as *mut u8, length as usize) };
    length as i64
}

/// `read`.
pub fn read(row: usize, position: &mut u64, buffer: u64, room: u64) -> i64 {
    const EBADF: i64 = -9;
    let text = match body(row) {
        Some(Body::File(Text::Process)) => return proc_files::read(row, position, buffer, room),
        Some(Body::File(Text::Sockets(list))) => {
            let mut output = Output::new(*position, buffer, room);
            lists::push(list, &mut output);
            return output.finish().map_or_else(|error| error, |count| {
                *position += count;
                count as i64
            });
        }
        Some(Body::File(text)) => text,
        Some(Body::Directory) => return EISDIR,
        _ => return EBADF,
    };
    let line = current_text(text);
    let rest = usize::try_from(*position).ok().and_then(|start| line.text().get(start..));
    let count = give(rest.unwrap_or(&[]), buffer, room);
    if count > 0 {
        *position += count as u64;
    }
    count
}

fn current_text(text: Text) -> Line {
    let keyboard = match text {
        Text::Input(device) | Text::InputName(device) | Text::Ability(device, _) => {
            event_files::is_keyboard(usize::from(device)).unwrap_or(false)
        }
        _ => false,
    };
    file_text(text, keyboard)
}

/// `write`: announce the device again, or set up a namespace. Only the files for
/// that can be opened for writing.
pub fn write(row: usize, asked: &[u8]) -> i64 {
    if proc_files::owns(row) {
        return proc_files::write(row, asked);
    }
    let Some(Body::File(text)) = body(row) else { return EACCES };
    match tell(row, asked, true, current_text(text).text()) {
        Ok(()) => asked.len() as i64,
        Err(error) => error,
    }
}

/// Tell all listeners that a keyboard or mouse came or went, as Linux does: the
/// device first when it comes, and last when it goes.
#[cfg(target_os = "none")]
pub fn tell_about_input(number: usize, is_new: bool, keyboard: bool) {
    const DEVICE_FILE: usize = 2;
    const EVENT_FILE: usize = 5;
    let device = INPUTS + number * PER_INPUT;
    let (action, files) = if is_new {
        (&b"add"[..], [DEVICE_FILE, EVENT_FILE])
    } else {
        (&b"remove"[..], [EVENT_FILE, DEVICE_FILE])
    };
    for row in files.map(|file| device + file) {
        if let Some(Body::File(text)) = body(row) {
            // The action is known, so this cannot fail.
            let _ = tell(row, action, false, file_text(text, keyboard).text());
        }
    }
}

/// The same for the sound card, whose speaker and microphone were or were not there,
/// and are or are not now.
#[cfg(target_os = "none")]
pub fn tell_about_sound(before: [bool; 2], now: [bool; 2]) {
    for (row, is_new) in sound_news(before, now).into_iter().flatten() {
        if let Some(Body::File(text)) = body(row) {
            let action = if is_new { &b"add"[..] } else { b"remove" };
            let _ = tell(row, action, false, file_text(text, false).text());
        }
    }
}

/// The descriptions of what has come (true) or gone, in their order. The file that
/// controls the card comes last, which says that the others are there.
#[cfg(any(test, target_os = "none"))]
fn sound_news(before: [bool; 2], now: [bool; 2]) -> [Option<(usize, bool)>; 8] {
    const CARD_FILE: usize = SPEAKER + 1;
    const CONTROL_FILE: usize = SPEAKER + 2;
    let ([played, recorded], [plays, records]) = (before, now);
    let (was_there, is_there) = (played || recorded, plays || records);
    let gone = |was: bool, is: bool, row: usize| (was && !is).then_some((row, false));
    let new = |was: bool, is: bool, row: usize| (is && !was).then_some((row, true));
    [
        gone(was_there, is_there, CONTROL_FILE), gone(recorded, records, MICROPHONE + 1),
        gone(played, plays, SPEAKER + 3), gone(was_there, is_there, CARD_FILE),
        new(was_there, is_there, CARD_FILE), new(played, plays, SPEAKER + 3),
        new(recorded, records, MICROPHONE + 1), new(was_there, is_there, CONTROL_FILE),
    ]
}

fn tell(row: usize, asked: &[u8], by_program: bool, description: &[u8]) -> Result<(), i64> {
    static mut NUMBER: u64 = 0;
    // SAFETY: system calls run one at a time.
    let number = unsafe {
        let next = core::ptr::addr_of!(NUMBER).read() + 1;
        core::ptr::addr_of_mut!(NUMBER).write(next);
        next
    };
    super::sockets::announce(news(row, asked, by_program, number, description)?.text());
    Ok(())
}

/// `readlink`.
pub fn read_link(row: usize, buffer: u64, room: u64) -> i64 {
    const EINVAL: i64 = -22;
    match body(row) {
        Some(Body::Link(_)) if proc_files::owns(row) => {
            let mut line = Line::EMPTY;
            proc_files::push_link(row, &mut line);
            give(line.text(), buffer, room)
        }
        Some(Body::Link(target)) => give(link_text(parent(row), target).text(), buffer, room),
        Some(Body::Opened) => {
            let mut output = Output::new(0, buffer, room);
            let result = proc_files::push_opened(row, &mut output);
            result.and(output.finish()).map_or_else(|error| error, |length| length as i64)
        }
        _ => EINVAL,
    }
}

/// Everyone can read everything. Only root can announce devices, and few other
/// files can be written.
pub fn permission(row: usize, requested: u32) -> i64 {
    if proc_files::owns(row) {
        let denied = proc_files::permission(row);
        if denied != 0 {
            return denied;
        }
        // The owner can use what only the owner can.
        let allowed = mode(row) >> 6 & if proc_files::may_write(row) { 7 } else { 5 };
        return if requested & !allowed != 0 { EACCES } else { 0 };
    }
    let allowed = mode(row) & 7 | if is_description(row) && is_root() { 2 } else { 0 };
    if requested & !allowed != 0 { EACCES } else { 0 }
}

pub fn mode(row: usize) -> u32 {
    if proc_files::owns(row) {
        return proc_files::mode(row);
    }
    match body(row) {
        Some(Body::Link(_)) => 0o120777,
        Some(Body::File(_)) if is_description(row) => 0o100644,
        Some(Body::File(_)) => 0o100444,
        _ => 0o040555,
    }
}

pub fn size(row: usize) -> u64 {
    if !proc_files::owns(row) && matches!(body(row), Some(Body::File(_))) { FILE_BYTES } else { 0 }
}

/// The user and the group.
pub fn owner(row: usize) -> (u32, u32) {
    if proc_files::owns(row) { proc_files::owner(row) } else { (0, 0) }
}

/// The number of the file system.
pub fn file_system(row: usize) -> u64 {
    if proc_files::owns(row) || is_below_proc(row) { 2 } else { 1 }
}

pub fn links(row: usize) -> u64 {
    if proc_files::owns(row) { proc_files::links(row) } else { 1 }
}

/// Whether the row is a link that leads to an open file.
pub fn is_opened(row: usize) -> bool {
    matches!(body(row), Some(Body::Opened))
}

pub fn inode(row: usize) -> u32 {
    if proc_files::owns(row) { proc_files::inode(row) } else { FIRST_INODE + row as u32 }
}

/// The entry of a directory at this position: its row and name, or nothing that
/// the directory shows. `None` after the last one.
pub fn entry(directory: usize, position: u64) -> Option<Option<(usize, Name)>> {
    if directory == proc_files::TOP {
        // `net` and `sys` come after the others.
        const LAST: u64 = 1 << 20;
        return match proc_files::entry(directory, position) {
            None if position < LAST => Some(None),
            None if position == LAST => Some(Some((PROC_NET, Name::new(name(PROC_NET))))),
            None if position == LAST + 1 => Some(Some((PROC_SYS, Name::new(name(PROC_SYS))))),
            entry => entry,
        };
    }
    if proc_files::owns(directory) {
        return proc_files::entry(directory, position);
    }
    match position {
        0 => Some(Some((directory, Name::new(b".")))),
        1 => Some(Some((parent(directory), Name::new(b"..")))),
        _ => {
            let row = processors::below(directory).nth(usize::try_from(position - 2).ok()?)?;
            let shown = row != ROOT && !is_in_proc(row) && parent(row) == directory && is_there(row);
            Some(shown.then(|| (row, Name::new(name(row)))))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST_EVENT: usize = INPUTS + 1;

    fn all(path: &[u8], follow: bool) -> Option<Result<usize, i64>> {
        walk(ROOT, path, follow, |_| true)
    }

    #[test]
    fn numbers_of_processors_are_ranges() {
        for (mask, text) in [(1, "0"), (0xF, "0-3"), (0b1011_0110, "1-2,4-5,7"), (u64::MAX, "0-63"), (0, "")] {
            let mut line = <Line>::EMPTY;
            line.push_ranges(mask);
            assert_eq!(line.text(), text.as_bytes());
        }
    }

    #[test]
    fn every_way_to_a_device_ends_at_the_same_directory() {
        for path in [
            &b"/class/drm/card0"[..], b"/dev/char/226:0", b"/class/drm/card0/device/drm/card0/",
            b"/bus/platform/devices/simple-framebuffer.0/drm/card0", b"/class/../class//drm/./card0",
        ] {
            assert_eq!(all(path, true), Some(Ok(CARD)));
        }
        assert_eq!(all(b"/dev/char/13:64", true), Some(Ok(FIRST_EVENT)));
        assert_eq!(all(b"/class/input/event0/device", true), Some(Ok(INPUTS)));
        assert_eq!(all(b"/dev/char/13:71/../../input7", true), Some(Ok(INPUTS + 7 * PER_INPUT)));
        assert_eq!(all(b"", true), Some(Ok(ROOT)));
    }

    #[test]
    fn what_proc_has_from_the_table_knows_its_way() {
        for path in [&b"/net"[..], b"/net/pnp", b"/sys", b"/sys/fs/inotify", b"/sys/fs/inotify/max_user_instances"] {
            let row = walk(proc_files::TOP, path, true, |_| true).unwrap().unwrap();
            let mut line = <Line>::EMPTY;
            push_path(&mut line, row);
            assert_eq!(line.text(), [b"/proc", path].concat());
            assert_eq!(file_system(row), 2);
        }
        let shown: Vec<_> = [0, 1].into_iter().filter_map(|last| entry(proc_files::TOP, (1 << 20) + last)?).collect();
        assert_eq!(shown.iter().map(|(_, name)| name.as_ref()).collect::<Vec<_>>(), [&b"net"[..], b"sys"]);
        assert_eq!(entry(proc_files::TOP, (1 << 20) + 2), None);
        // `/sys` shows neither.
        assert!((0..).map_while(|position| entry(ROOT, position)).flatten().all(|(row, _)| !is_below_proc(row)));
    }

    #[test]
    fn a_random_number_is_written_as_a_uuid() {
        let text = |numbers| {
            let mut line = <Line>::EMPTY;
            push_uuid(&mut line, numbers);
            String::from_utf8(line.text().to_vec()).unwrap()
        };
        assert_eq!(text([0; 2]), "00000000-0000-4000-8000-000000000000");
        assert_eq!(text([u64::MAX; 2]), "ffffffff-ffff-4fff-bfff-ffffffffffff");
        assert_eq!(text([0x0123_4567_89AB_CDEF, 0x0123_4567_89AB_CDEF]), "01234567-89ab-4def-8123-456789abcdef");
        let read = |path: &[u8]| match body(walk(proc_files::TOP, path, true, |_| true).unwrap().unwrap()) {
            Some(Body::File(kind)) => file_text(kind, false).text().to_vec(),
            _ => panic!(),
        };
        assert_eq!(read(b"/sys/kernel/random/boot_id"), read(b"/sys/kernel/random/boot_id"));
        assert_ne!(read(b"/sys/kernel/random/uuid"), read(b"/sys/kernel/random/uuid"));
        assert_eq!(read(b"/sys/kernel/cap_last_cap"), b"40\n");
    }

    #[test]
    fn the_sound_card_is_told() {
        for path in [&b"/class/sound/pcmC0D0p"[..], b"/dev/char/116:16", b"/class/sound/card0/pcmC0D0p",
            b"/class/sound/controlC0/device/../card0/pcmC0D0p", b"/devices/virtual/sound/card0/pcmC0D0p"]
        {
            assert_eq!(all(path, true), Some(Ok(SPEAKER)));
        }
        let text = |path: &[u8]| match body(all(path, true).unwrap().unwrap()) {
            Some(Body::File(text)) => file_text(text, false).text().to_vec(),
            _ => panic!(),
        };
        assert_eq!(text(b"/class/sound/pcmC0D0p/uevent"), b"MAJOR=116\nMINOR=16\nDEVNAME=snd/pcmC0D0p\n");
        assert_eq!(text(b"/class/sound/controlC0/dev"), b"116:0\n");
        assert_eq!(text(b"/dev/char/116:24/uevent"), b"MAJOR=116\nMINOR=24\nDEVNAME=snd/pcmC0D0c\n");
        for (path, expected) in [
            (&b"/class/sound/pcmC0D0p"[..], Some(Way::Play)), (b"/class/sound/pcmC0D0p/dev", Some(Way::Play)),
            (b"/dev/char/116:24", Some(Way::Record)), (b"/class/sound/pcmC0D0c/device", Some(Way::Record)),
            (b"/class/sound/controlC0/dev", None), (b"/class/sound/controlC0", None),
        ] {
            assert_eq!(way(all(path, false).unwrap().unwrap()), expected);
        }
        let told = |before, now| sound_news(before, now).into_iter().flatten().collect::<Vec<_>>();
        let (card, control, speaker, microphone) = (SPEAKER + 1, SPEAKER + 2, SPEAKER + 3, MICROPHONE + 1);
        assert_eq!(told([false; 2], [true; 2]), [(card, true), (speaker, true), (microphone, true), (control, true)]);
        assert_eq!(told([true, false], [true; 2]), [(microphone, true)]);
        assert_eq!(told([false, true], [false; 2]), [(control, false), (microphone, false), (card, false)]);
        assert_eq!(text(b"/class/sound/card0/id"), b"Headset\n");
        let row = all(b"/class/sound/card0/uevent", true).unwrap().unwrap();
        assert_eq!(row, SPEAKER + 1);
        assert_eq!(news(row, b"change", false, 7, b"").unwrap().text(),
            &b"change@/devices/virtual/sound/card0\0ACTION=change\0DEVPATH=/devices/virtual/sound/card0\0SUBSYSTEM=sound\0SEQNUM=7\0"[..]);
        assert_eq!(TABLE.iter().skip(1).filter(|item| item.name[0] == 0).count(), 0);
    }

    #[test]
    fn the_graphics_card_is_told() {
        for path in [&b"/dev/char/226:128"[..], b"/class/drm/renderD128", b"/devices/pci0000:00/0000:00:00.0/drm/renderD128",
            b"/bus/pci/devices/0000:00:00.0/drm/renderD128", b"/dev/char/226:128/device/drm/renderD128"]
        {
            assert_eq!(all(path, true), Some(Ok(RENDER)));
        }
        assert_eq!(all(b"/dev/char/226:128/device/subsystem", true), Some(Ok(BUS_PCI)));
        let mut card = Graphics {
            name: [0; NAME_BYTES],
            identity: PciIdentity { vendor_device: 0x1050_1AF4, class_revision: 0x0300_0001, subsystem: 0x1100_1AF4 },
        };
        card.name[..12].copy_from_slice(b"0000:00:02.0");
        let text = |fact| {
            let mut line = Line::EMPTY;
            push_graphics(&mut line, fact, &card);
            line.text().to_vec()
        };
        assert_eq!([Fact::Vendor, Fact::Device, Fact::BoardVendor, Fact::Board].map(text),
            [b"0x1af4\n", b"0x1050\n", b"0x1af4\n", b"0x1100\n"]);
        assert_eq!((text(Fact::Revision), text(Fact::Class)), (b"0x01\n".to_vec(), b"0x030000\n".to_vec()));
        assert_eq!(text(Fact::All),
            b"PCI_CLASS=30000\nPCI_ID=1af4:1050\nPCI_SUBSYS_ID=1af4:1100\nPCI_SLOT_NAME=0000:00:02.0\n");
    }

    #[test]
    fn the_network_is_told_in_proc() {
        for path in [&b"/proc/net/pnp"[..], b"proc//./net/pnp"] {
            let (top, rest) = start(path).unwrap();
            let row = walk(top, rest, true, |_| true).unwrap().unwrap();
            assert_eq!(body(row), Some(Body::File(Text::Network)));
        }
        for (path, list) in [(&b"/proc/net/tcp"[..], List::Tcp), (b"/proc/net/udp", List::Udp), (b"/proc/net/unix", List::Unix)] {
            let (top, rest) = start(path).unwrap();
            let row = walk(top, rest, true, |_| true).unwrap().unwrap();
            assert_eq!(body(row), Some(Body::File(Text::Sockets(list))));
        }
        for path in [&b"/net/pnp"[..], b"/procs", b"/", b"/process/net"] {
            assert_eq!(start(path), None);
        }
        assert_eq!(all(b"/proc", true), Some(Err(ENOENT)));
        assert_eq!(start(b"/sys/class"), Some((ROOT, &b"/class"[..])));
        assert_eq!(all(b"/net", true), Some(Err(ENOENT)));
        assert_eq!(file_text(Text::Network, false).text(), b"#PROTO: DHCP\nnameserver 10.0.2.3\n");
    }

    #[test]
    fn processes_are_reached_through_proc() {
        let find = |path: &[u8], follow| {
            let (top, rest) = start(path).unwrap();
            walk(top, rest, follow, |_| true)
        };
        let own = find(b"/proc/1", true);
        assert_eq!(find(b"/proc/self", true), own);
        assert_eq!(find(b"/proc/self/", false), own);
        assert_ne!(find(b"/proc/self", false), own);
        assert_eq!(find(b"/proc/net/../self/task/../maps", true), find(b"/proc/1/maps", true));
        assert_eq!(find(b"/proc/thread-self/fd/3/", true), None);
        assert_eq!(find(b"/proc/thread-self/fd/4/", true), Some(Err(ENOENT)));
        assert_eq!(find(b"/proc/self/comm/", true), Some(Err(ENOTDIR)));
        assert_eq!(find(b"/proc/../sys", true), None);
        assert_eq!(body(find(b"/proc/self/exe", true).unwrap().unwrap()), Some(Body::Opened));
    }

    #[test]
    fn numbers_get_zeros_in_front() {
        let mut line = Line::<20>::EMPTY;
        for (number, digits) in [(0, 3), (0x7f, 2), (0x123, 2), (5, 1)] {
            line.push_padded(number, 16, digits);
            line.push(b" ");
        }
        assert_eq!(line.text(), b"000 7f 123 5 ");
        assert_eq!(Name::number(1023).as_ref(), b"1023");
    }

    #[test]
    fn the_last_link_is_only_followed_when_asked() {
        let link = all(b"/class/drm/card0", false).unwrap().unwrap();
        assert_eq!(body(link), Some(Body::Link(CARD)));
        assert_eq!(all(b"/class/drm/card0/", false), Some(Ok(CARD)));
    }

    #[test]
    fn wrong_paths_are_refused() {
        assert_eq!(all(b"/class/net", true), Some(Err(ENOENT)));
        assert_eq!(all(b"/class/drm/card0/dev/x", true), Some(Err(ENOTDIR)));
        assert_eq!(all(b"/class/drm/card0/dev/", true), Some(Err(ENOTDIR)));
        assert_eq!(all(b"/class/../..", true), None);
        assert_eq!(walk(ROOT, b"/class/drm/card0", true, |row| row < FRAME_BUFFER), Some(Err(ENOENT)));
    }

    #[test]
    fn the_text_of_every_link_leads_to_its_target() {
        for row in 0..ITEMS {
            if let Some(Body::Link(target)) = body(row) {
                assert_eq!(body(target), Some(Body::Directory));
                let line = link_text(parent(row), target);
                assert_eq!(walk(parent(row), line.text(), false, |_| true), Some(Ok(target)));
            }
        }
        assert_eq!(
            link_text(CLASS_DRM, CARD).text(), b"../../devices/platform/simple-framebuffer.0/drm/card0"
        );
    }

    #[test]
    fn files_describe_their_device() {
        assert_eq!(file_text(Text::EventNumber(7), true).text(), b"13:71\n");
        assert_eq!(
            file_text(Text::Event(3), true).text(), b"MAJOR=13\nMINOR=67\nDEVNAME=input/event3\n"
        );
        assert_eq!(
            file_text(Text::Input(0), false).text(),
            b"PRODUCT=3/0/0/0\nNAME=\"USB mouse\"\nPROP=0\nEV=7\nKEY=70000 0 0 0 0\nREL=103\n"
        );
        // A keyboard has the escape key, whose number is 1, and no wheel.
        let keys = file_text(Text::Ability(0, 1), true);
        assert!(keys.text().ends_with(b"e\n"));
        assert!(file_text(Text::Input(0), true).length < LINE_BYTES);
        assert_eq!(file_text(Text::Ability(0, 2), true).text(), b"0\n");
        assert_eq!(all(b"/class/input/event7/device/capabilities/sw", true), Some(Ok(CLASS_SOUND - 1)));
        assert_eq!(file_text(Text::InputName(0), false).text(), b"USB mouse\n");
    }

    #[test]
    fn a_device_is_announced_like_linux_does() {
        let row = all(b"/class/input/event0/uevent", true).unwrap().unwrap();
        let ask = |asked: &[u8]| news(row, asked, true, 12, b"MAJOR=13\nMINOR=64\n").map(|line| line.text().to_vec());
        assert_eq!(ask(b"add\n").unwrap(), b"add@/devices/virtual/input/input0/event0\0ACTION=add\0\
            DEVPATH=/devices/virtual/input/input0/event0\0SUBSYSTEM=input\0SYNTH_UUID=0\0\
            MAJOR=13\0MINOR=64\0SEQNUM=12\0");
        let long = ask(b"change 01234567-89ab-cdef-0123-456789ABCDEF A=1 B=x2").unwrap();
        let facts = b"\0SYNTH_UUID=01234567-89ab-cdef-0123-456789ABCDEF\0SYNTH_ARG_A=1\0SYNTH_ARG_B=x2\0MAJOR";
        assert!(long.windows(facts.len()).any(|part| part == facts));
        for wrong in [&b""[..], b"added", b"add x", b"add 01234567-89ab-cdef-0123-456789ABCDEF A", b"\n"] {
            assert_eq!(ask(wrong), Err(-22));
        }
        let card = all(b"/class/drm/card0/uevent", true).unwrap().unwrap();
        let card = news(card, b"remove", true, 1, b"").unwrap();
        assert!(card.text().windows(15).any(|part| part == b"\0SUBSYSTEM=drm\0"));
        assert!(is_description(row) && !is_description(row + 1));
        let own = news(row, b"remove", false, 3, b"MAJOR=13\n").unwrap();
        assert!(own.text().ends_with(b"\0SUBSYSTEM=input\0MAJOR=13\0SEQNUM=3\0"));
    }
}
