//! Keyboards and mice, read directly from the kernel. They can come and go at any time.

use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::rc::Rc;

use desktop::Desktop;
use smithay::reexports::calloop::generic::Generic;
use smithay::reexports::calloop::{Interest, LoopHandle, Mode, PostAction};

/// How many devices there can be.
const DEVICES: u32 = 32;

const SYN: u16 = 0;
const KEY: u16 = 1;
const REL: u16 = 2;
const DROPPED: u16 = 3;
/// The numbers of a mouse's buttons are within those of the keys.
const BUTTONS: std::ops::Range<u16> = 0x110..0x120;

/// The kernel's `struct input_event`, without its time.
#[derive(Clone, Copy)]
struct Event {
    kind: u16,
    code: u16,
    value: i32,
}

/// What a device tells at once.
#[derive(Clone, Debug, Default, PartialEq)]
struct Report {
    by: (i32, i32),
    /// Down and to the right, in 120ths of a step.
    wheel: (i32, i32),
    keys: Vec<(u16, bool)>,
}

#[derive(Default)]
struct Reports {
    current: Report,
    /// Whether this report has fine steps of the wheel. The coarse ones then repeat them.
    fine: bool,
    /// Some events are missing until the next report.
    broken: bool,
    held: BTreeSet<u16>,
}

impl Reports {
    /// The whole report, if this event ends it.
    fn add(&mut self, event: Event) -> Option<Report> {
        let Event { kind, code, value } = event;
        match (kind, code) {
            (SYN, 0) => {
                self.fine = false;
                let mut report = std::mem::take(&mut self.current);
                if std::mem::take(&mut self.broken) {
                    report.keys.extend(self.release().keys);
                }
                return Some(report);
            }
            (SYN, DROPPED) => self.broken = true,
            _ if self.broken => {}
            (REL, 0) => self.current.by.0 += value,
            (REL, 1) => self.current.by.1 += value,
            (REL, 0x0B | 0x0C) => {
                if !std::mem::replace(&mut self.fine, true) {
                    self.current.wheel = (0, 0);
                }
                let wheel = &mut self.current.wheel;
                if code == 0x0B { wheel.0 -= value } else { wheel.1 += value }
            }
            (REL, 8) if !self.fine => self.current.wheel.0 -= value * 120,
            (REL, 6) if !self.fine => self.current.wheel.1 += value * 120,
            // The value 2 is a repetition, which apps make themselves.
            (KEY, _) if value < 2 => {
                let changed = if value == 1 { self.held.insert(code) } else { self.held.remove(&code) };
                if changed {
                    self.current.keys.push((code, value == 1));
                }
            }
            _ => {}
        }
        None
    }

    /// Let go of every key.
    fn release(&mut self) -> Report {
        Report { keys: std::mem::take(&mut self.held).into_iter().map(|key| (key, false)).collect(), ..Report::default() }
    }
}

fn pass(desktop: &mut Desktop, report: Report, time: u64) {
    if report.by != (0, 0) {
        desktop.mouse_moved((report.by.0.into(), report.by.1.into()), time);
    }
    for (key, pressed) in report.keys {
        if BUTTONS.contains(&key) {
            desktop.mouse_button(key.into(), pressed, time);
        } else {
            desktop.key(key.into(), pressed, time);
        }
    }
    if report.wheel != (0, 0) {
        desktop.wheel(report.wheel.0, report.wheel.1, time);
    }
}

struct Device {
    file: File,
    number: u32,
    reports: Reports,
}

impl Device {
    fn open(number: u32) -> Option<Device> {
        let file = OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK).open(format!("/dev/input/event{number}")).ok()?;
        // EVIOCSCLOCKID: the time since the start, which does not jump. The apps get it, too.
        let clock = libc::CLOCK_MONOTONIC;
        // EVIOCGBIT: which kinds of events there are.
        let mut kinds = 0_u64;
        // SAFETY: the calls read and write only these two variables, which have the sizes in the numbers.
        let good = unsafe { libc::ioctl(file.as_raw_fd(), 0x4004_45A0, &clock) >= 0 && libc::ioctl(file.as_raw_fd(), 0x8008_4520, &mut kinds) >= 0 };
        if !good {
            return None;
        }
        println!("event{number} is a {}", if kinds >> REL & 1 == 1 { "pointer" } else { "keyboard" });
        Some(Device { file, number, reports: Reports::default() })
    }

    /// Pass on everything that is there. The end of the device is an error.
    fn read(&mut self, desktop: &mut Desktop) -> std::io::Result<()> {
        let mut bytes = [0; 24 * 64];
        loop {
            let length = match self.file.read(&mut bytes) {
                Ok(length) => length,
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            };
            for record in bytes[..length].as_chunks::<24>().0 {
                let number = |place: usize| u64::from_ne_bytes(std::array::from_fn(|byte| record[place + byte]));
                let last = number(16);
                let event = Event { kind: last as u16, code: (last >> 16) as u16, value: (last >> 32) as i32 };
                if let Some(report) = self.reports.add(event) {
                    pass(desktop, report, number(0) * 1_000_000 + number(8));
                }
            }
            if length < bytes.len() {
                return Ok(());
            }
        }
    }
}

/// The devices in use, by their numbers.
pub struct Devices {
    open: Rc<RefCell<BTreeSet<u32>>>,
    /// The kernel has news, so there may be more devices.
    news: Rc<Cell<bool>>,
}

/// Listen to the news of the kernel, and to those of the service that gives this user the right to use
/// a new device.
fn listen() -> std::io::Result<File> {
    // SAFETY: the calls get complete records, and the new descriptor belongs to nobody else.
    unsafe {
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        let socket = libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_KOBJECT_UEVENT);
        if socket < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let socket = OwnedFd::from_raw_fd(socket);
        let mut address: libc::sockaddr_nl = std::mem::zeroed();
        address.nl_family = libc::AF_NETLINK as u16;
        address.nl_groups = 1 | 2;
        let length = size_of::<libc::sockaddr_nl>() as u32;
        if libc::bind(socket.as_raw_fd(), (&raw const address).cast(), length) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(File::from(socket))
    }
}

impl Devices {
    pub fn start(events: &LoopHandle<'static, Desktop>) -> Result<Devices, Box<dyn std::error::Error>> {
        let devices = Devices { open: Rc::default(), news: Rc::new(Cell::new(true)) };
        let news = devices.news.clone();
        events.insert_source(Generic::new(listen()?, Interest::READ, Mode::Level), move |_, socket, _| {
            // Any news are a reason to look. If some were lost, reading says so, and that is one, too.
            let mut bytes = [0; 8192];
            while (&**socket).read(&mut bytes).is_ok_and(|length| length > 0) {}
            news.set(true);
            Ok(PostAction::Continue)
        }).map_err(|error| error.error)?;
        devices.look(events);
        Ok(devices)
    }

    /// Use new devices, if there may be any.
    pub fn look(&self, events: &LoopHandle<'static, Desktop>) {
        if !self.news.replace(false) {
            return;
        }
        for number in 0..DEVICES {
            if self.open.borrow().contains(&number) {
                continue;
            }
            let Some(mut device) = Device::open(number) else { continue };
            let Ok(file) = device.file.try_clone() else { continue };
            let open = self.open.clone();
            let source = Generic::new(file, Interest::READ, Mode::Level);
            let added = events.insert_source(source, move |_, _, desktop| {
                if device.read(desktop).is_ok() {
                    return Ok(PostAction::Continue);
                }
                println!("event{} device removed", device.number);
                let report = device.reports.release();
                pass(desktop, report, crate::now().as_micros() as u64);
                open.borrow_mut().remove(&device.number);
                Ok(PostAction::Remove)
            });
            if added.is_ok() {
                self.open.borrow_mut().insert(number);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last(reports: &mut Reports, events: &[(u16, u16, i32)]) -> Report {
        events.iter().filter_map(|(kind, code, value)| reports.add(Event { kind: *kind, code: *code, value: *value })).last().unwrap()
    }

    #[test]
    fn a_report_is_passed_on_as_a_whole() {
        let mut reports = Reports::default();
        let report = last(&mut reports, &[(KEY, 0x110, 1), (REL, 0, 3), (REL, 1, -4), (REL, 8, -1), (SYN, 0, 0)]);
        assert_eq!(report, Report { by: (3, -4), wheel: (120, 0), keys: vec![(0x110, true)] });
        // Fine steps are not counted twice, in any order.
        for events in [[(REL, 8, 1), (REL, 0x0B, 60), (REL, 0x0B, 60), (SYN, 0, 0)], [(REL, 0x0B, 60), (REL, 8, 1), (REL, 0x0B, 60), (SYN, 0, 0)]] {
            assert_eq!(last(&mut reports, &events).wheel, (-120, 0));
        }
    }

    #[test]
    fn no_key_stays_down_after_lost_events() {
        let mut reports = Reports::default();
        last(&mut reports, &[(KEY, 30, 1), (KEY, 30, 2), (KEY, 31, 1), (SYN, 0, 0)]);
        let report = last(&mut reports, &[(REL, 0, 9), (SYN, DROPPED, 0), (KEY, 30, 0), (REL, 0, 5), (SYN, 0, 0)]);
        assert_eq!(report, Report { by: (9, 0), keys: vec![(30, false), (31, false)], ..Report::default() });
        assert_eq!(last(&mut reports, &[(KEY, 31, 0), (KEY, 30, 1), (SYN, 0, 0)]).keys, [(30, true)]);
    }
}
