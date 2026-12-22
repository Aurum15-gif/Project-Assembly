//! Turns the simple reports of keyboards and mice into Linux input events.

/// A Linux input event without its time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Event {
    pub kind: u16,
    pub code: u16,
    pub value: i32,
}

pub const EV_SYN: u16 = 0;
pub const EV_KEY: u16 = 1;
pub const EV_REL: u16 = 2;
pub const REL_X: u16 = 0;
pub const REL_Y: u16 = 1;
pub const REL_WHEEL: u16 = 8;
/// Left, right and middle follow each other.
pub const BTN_LEFT: u16 = 0x110;
const END: Event = Event { kind: EV_SYN, code: 0, value: 0 };

/// The Linux key for each USB key code, or zero.
const KEYS: [u8; 0x66] = [
    0, 0, 0, 0, // no key, and three error codes
    30, 48, 46, 32, 18, 33, 34, 35, 23, 36, 37, 38, 50, // A to M
    49, 24, 25, 16, 19, 31, 20, 22, 47, 17, 45, 21, 44, // N to Z
    2, 3, 4, 5, 6, 7, 8, 9, 10, 11, // 1 to 0
    28, 1, 14, 15, 57, // Enter, Escape, Backspace, Tab, Space
    12, 13, 26, 27, 43, 43, 39, 40, 41, 51, 52, 53, 58, // punctuation, Caps Lock
    59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 87, 88, // F1 to F12
    99, 70, 119, // Print Screen, Scroll Lock, Pause
    110, 102, 104, 111, 107, 109, // Insert, Home, Page Up, Delete, End, Page Down
    106, 105, 108, 103, // Right, Left, Down, Up
    69, 98, 55, 74, 78, 96, // Num Lock, keypad / * - + Enter
    79, 80, 81, 75, 76, 77, 71, 72, 73, 82, 83, // keypad 1 to 0 and point
    86, 127, // the key beside the left Shift, and Menu
];
/// Control, Shift, Alt and Super on the left, then on the right.
const MODIFIERS: [u8; 8] = [29, 42, 56, 125, 97, 54, 100, 126];

/// Every key that a keyboard can report.
pub fn keys() -> impl Iterator<Item = u16> {
    KEYS.into_iter().chain(MODIFIERS).filter(|&key| key != 0).map(u16::from)
}

/// The keys that a keyboard holds down: modifier bits, a reserved byte and
/// up to six key codes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Keyboard([u8; 8]);

impl Keyboard {
    /// Compare a report with the one before it and pass on the changes.
    pub fn report(&mut self, report: &[u8], mut emit: impl FnMut(Event)) {
        let Some(&new) = report.first_chunk::<8>() else { return };
        let [now, _, now_keys @ ..] = new;
        // Too many keys at once: the keyboard does not know which.
        if now_keys.contains(&1) {
            return;
        }
        let [before, _, before_keys @ ..] = self.0;
        self.0 = new;
        let mut changed = false;
        let mut key = |code: u8, value| {
            if code != 0 {
                changed = true;
                emit(Event { kind: EV_KEY, code: code.into(), value });
            }
        };
        for (bit, code) in MODIFIERS.into_iter().enumerate() {
            let (old, new) = (before >> bit & 1, now >> bit & 1);
            if old != new {
                key(code, new.into());
            }
        }
        let linux = |code: u8| KEYS.get(usize::from(code)).copied().unwrap_or(0);
        for code in before_keys.into_iter().filter(|code| !now_keys.contains(code)) {
            key(linux(code), 0);
        }
        for code in now_keys.into_iter().filter(|code| !before_keys.contains(code)) {
            key(linux(code), 1);
        }
        if changed {
            emit(END);
        }
    }
}

/// The buttons that a mouse holds down.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mouse(u8);

impl Mouse {
    /// Pass on button changes and movement. Some mice add their wheel to the
    /// three bytes that all of them send.
    pub fn report(&mut self, report: &[u8], mut emit: impl FnMut(Event)) {
        let [buttons, x, y, rest @ ..] = report else { return };
        let mut changed = false;
        let mut send = |kind, code, value| {
            changed = true;
            emit(Event { kind, code, value });
        };
        for button in 0..3u8 {
            let (old, new) = (self.0 >> button & 1, buttons >> button & 1);
            if old != new {
                send(EV_KEY, BTN_LEFT + u16::from(button), new.into());
            }
        }
        self.0 = *buttons;
        let wheel = rest.first().copied().unwrap_or(0);
        for (code, moved) in [(REL_X, *x), (REL_Y, *y), (REL_WHEEL, wheel)] {
            if moved != 0 {
                send(EV_REL, code, (moved as i8).into());
            }
        }
        if changed {
            emit(END);
        }
    }
}
