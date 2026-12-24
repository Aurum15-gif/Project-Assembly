//! The kernel's messages as text on the screen, while Project Rust runs from a disk in memory.
//!
//! The target PC has no serial port, and such a start is there to try something, so this shows
//! how far it came. Text goes into the firmware's frame buffer at once. At the end of the
//! screen it goes on at the top, with an empty line before the older text. It ends when
//! a program puts a picture on the screen.

use super::{fill, Gop};

const WIDTH: u32 = 8;
/// Each row of a letter is two pixels high.
const HEIGHT: u32 = 16;
const PAPER: u32 = 0x001f_140c;
const INK: u32 = 0x00f0_e8d0;

struct Log {
    screen: Gop,
    column: u32,
    line: u32,
}

impl Log {
    const NONE: Log = Log {
        screen: Gop { base: 0, size: 0, width: 0, height: 0, stride: 0, format: 0 }, column: 0, line: 0,
    };

    /// Clear the screen. `None` if it is unusable or has no room for text.
    ///
    /// # Safety
    /// The described frame buffer can be written as long as the log is in use.
    unsafe fn new(screen: Gop) -> Option<Log> {
        let words = screen.pixels()?;
        if screen.width < WIDTH || screen.height < 3 * HEIGHT {
            return None;
        }
        // SAFETY: all of the checked frame buffer.
        unsafe { fill(screen.base, words, screen.color(PAPER)) };
        Some(Log { screen, column: 0, line: 0 })
    }

    /// Set pixels of one row, which lie on the screen.
    fn row(&self, x: u32, y: u32, count: u32, color: u32) {
        let place = u64::from(y) * u64::from(self.screen.stride) + u64::from(x);
        // SAFETY: `new` checked the frame buffer, and columns and lines stay inside of it.
        unsafe { fill(self.screen.base + place * 4, u64::from(count), self.screen.color(color)) };
    }

    fn clear(&self, line: u32) {
        for y in 0..HEIGHT {
            self.row(0, line * HEIGHT + y, self.screen.width, PAPER);
        }
    }

    fn after(&self, line: u32) -> u32 {
        if (line + 2) * HEIGHT <= self.screen.height { line + 1 } else { 0 }
    }

    fn end_line(&mut self) {
        self.column = 0;
        self.line = self.after(self.line);
        self.clear(self.line);
        self.clear(self.after(self.line));
    }

    fn write(&mut self, text: &[u8]) {
        for &byte in text {
            match byte {
                b'\n' => self.end_line(),
                b'\r' => self.column = 0,
                b'\t' => self.column = (self.column | 7) + 1,
                0..=0x1F | 0x7F => {}
                _ => self.letter(byte),
            }
        }
    }

    fn letter(&mut self, byte: u8) {
        if (self.column + 1) * WIDTH > self.screen.width {
            self.end_line();
        }
        let Some(rows) = FONT.get(usize::from(byte).wrapping_sub(0x20)).or(FONT.get(usize::from(b'?' - 0x20))) else {
            return;
        };
        let (left, top) = (self.column * WIDTH, self.line * HEIGHT);
        for (y, &bits) in (top..).step_by(2).zip(rows) {
            for x in 0..WIDTH {
                let color = if bits >> x & 1 != 0 { INK } else { PAPER };
                self.row(left + x, y, 1, color);
                self.row(left + x, y + 1, 1, color);
            }
        }
        self.column += 1;
    }
}

#[cfg(target_os = "none")]
pub mod kernel {
    use super::*;
    use crate::boot_info::BootInfo;
    use core::arch::naked_asm;
    use core::sync::atomic::{AtomicBool, AtomicU64, Ordering::{AcqRel, Acquire, Release}};

    /// How much text is drawn at once.
    const PART: usize = 256;

    static IS_ON: AtomicBool = AtomicBool::new(false);
    /// Text is being drawn. Text from an interrupt or a fault meanwhile is left out.
    static IS_BUSY: AtomicBool = AtomicBool::new(false);
    /// The page tables that map the frame buffer, once others are in use too.
    static ROOT: AtomicU64 = AtomicU64::new(0);
    static mut LOG: Log = Log::NONE;
    static mut TEXT: [u8; PART] = [0; PART];
    /// Drivers have a stack that the kernel's page tables do not map.
    #[repr(align(16))]
    struct Stack(#[allow(dead_code)] [u8; 4096]);
    static mut STACK: Stack = Stack([0; 4096]);

    macro_rules! flag {
        ($symbol:ident, $kind:ty) => {
            // SAFETY: a permanent, aligned static.
            unsafe { &*address!($symbol, *const $kind) }
        };
    }

    /// Show the messages from now on, if the kernel runs from a disk in memory.
    ///
    /// # Safety
    /// The firmware's page tables are in use, and `info` is valid.
    pub unsafe fn start(info: &BootInfo) {
        if info.disk_bytes == 0 {
            return;
        }
        let screen = Gop {
            base: info.framebuffer, size: info.framebuffer_bytes, width: info.width, height: info.height,
            stride: info.pixels_per_row, format: info.pixel_format,
        };
        // SAFETY: the loader took these from the firmware, whose page tables map the screen.
        if let Some(log) = unsafe { Log::new(screen) } {
            // SAFETY: nothing draws yet.
            unsafe { address!(LOG, *mut Log).write(log) };
            flag!(IS_ON, AtomicBool).store(true, Release);
        }
    }

    pub fn is_on() -> bool {
        flag!(IS_ON, AtomicBool).load(Acquire)
    }

    /// A program shows a picture.
    pub fn stop() {
        flag!(IS_ON, AtomicBool).store(false, Release);
    }

    /// The kernel's page tables are in use. From now on programs and drivers bring their own.
    pub fn keep_root(root: u64) {
        flag!(ROOT, AtomicU64).store(root, Release);
    }

    /// Show this many bytes, or those before the first zero.
    ///
    /// # Safety
    /// The text is readable.
    pub unsafe fn show(mut text: *const u8, mut count: Option<usize>) {
        if !is_on() || flag!(IS_BUSY, AtomicBool).swap(true, AcqRel) {
            return;
        }
        let part = address!(TEXT, *mut u8);
        let root = flag!(ROOT, AtomicU64).load(Acquire);
        loop {
            let mut used = 0;
            while used < PART && count != Some(0) {
                // SAFETY: guaranteed by the caller, and `used` is below the size of the part.
                unsafe {
                    let byte = text.read();
                    if count.is_none() && byte == 0 {
                        break;
                    }
                    part.add(used).write(byte);
                }
                text = text.wrapping_add(1);
                count = count.map(|left| left - 1);
                used += 1;
            }
            if used == 0 {
                break;
            }
            // SAFETY: this processor has the log, its text and its stack for itself.
            unsafe { draw_outside(used, root, address!(STACK) + 4096) };
        }
        flag!(IS_BUSY, AtomicBool).store(false, Release);
    }

    /// Draw on the log's own stack, with interrupts off and on these page tables unless 0.
    #[unsafe(naked)]
    unsafe extern "sysv64" fn draw_outside(used: usize, root: u64, stack: u64) {
        naked_asm!(
            "push rbx",
            "push r12",
            "pushfq",
            "cli",
            "mov rbx, rsp",
            "mov r12, cr3",
            "mov rsp, rdx",
            "test rsi, rsi",
            "jz 2f",
            "mov cr3, rsi",
            "2:",
            "call {draw}",
            "mov cr3, r12",
            "mov rsp, rbx",
            "popfq",
            "pop r12",
            "pop rbx",
            "ret",
            draw = sym draw,
        )
    }

    unsafe extern "sysv64" fn draw(used: usize) {
        // SAFETY: `show` has the log and the text for itself and wrote this many bytes. Combined
        // writes would otherwise wait for more of them.
        unsafe {
            let text = core::slice::from_raw_parts(address!(TEXT, *const u8), used);
            (*address!(LOG, *mut Log)).write(text);
            core::arch::asm!("sfence", options(nostack, preserves_flags));
        }
    }
}

/// The letters from the space on, a byte for each row with the leftmost pixel in the lowest bit.
/// From the public domain (font8x8 by Daniel Hepper, after IBM's VGA fonts).
static FONT: [[u8; 8]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // space
    [0x18, 0x3c, 0x3c, 0x18, 0x18, 0x00, 0x18, 0x00], // !
    [0x36, 0x36, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // "
    [0x36, 0x36, 0x7f, 0x36, 0x7f, 0x36, 0x36, 0x00], // #
    [0x0c, 0x3e, 0x03, 0x1e, 0x30, 0x1f, 0x0c, 0x00], // $
    [0x00, 0x63, 0x33, 0x18, 0x0c, 0x66, 0x63, 0x00], // %
    [0x1c, 0x36, 0x1c, 0x6e, 0x3b, 0x33, 0x6e, 0x00], // &
    [0x06, 0x06, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00], // '
    [0x18, 0x0c, 0x06, 0x06, 0x06, 0x0c, 0x18, 0x00], // (
    [0x06, 0x0c, 0x18, 0x18, 0x18, 0x0c, 0x06, 0x00], // )
    [0x00, 0x66, 0x3c, 0xff, 0x3c, 0x66, 0x00, 0x00], // *
    [0x00, 0x0c, 0x0c, 0x3f, 0x0c, 0x0c, 0x00, 0x00], // +
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c, 0x06], // ,
    [0x00, 0x00, 0x00, 0x3f, 0x00, 0x00, 0x00, 0x00], // -
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x0c, 0x0c, 0x00], // .
    [0x60, 0x30, 0x18, 0x0c, 0x06, 0x03, 0x01, 0x00], // /
    [0x3e, 0x63, 0x73, 0x7b, 0x6f, 0x67, 0x3e, 0x00], // 0
    [0x0c, 0x0e, 0x0c, 0x0c, 0x0c, 0x0c, 0x3f, 0x00], // 1
    [0x1e, 0x33, 0x30, 0x1c, 0x06, 0x33, 0x3f, 0x00], // 2
    [0x1e, 0x33, 0x30, 0x1c, 0x30, 0x33, 0x1e, 0x00], // 3
    [0x38, 0x3c, 0x36, 0x33, 0x7f, 0x30, 0x78, 0x00], // 4
    [0x3f, 0x03, 0x1f, 0x30, 0x30, 0x33, 0x1e, 0x00], // 5
    [0x1c, 0x06, 0x03, 0x1f, 0x33, 0x33, 0x1e, 0x00], // 6
    [0x3f, 0x33, 0x30, 0x18, 0x0c, 0x0c, 0x0c, 0x00], // 7
    [0x1e, 0x33, 0x33, 0x1e, 0x33, 0x33, 0x1e, 0x00], // 8
    [0x1e, 0x33, 0x33, 0x3e, 0x30, 0x18, 0x0e, 0x00], // 9
    [0x00, 0x0c, 0x0c, 0x00, 0x00, 0x0c, 0x0c, 0x00], // :
    [0x00, 0x0c, 0x0c, 0x00, 0x00, 0x0c, 0x0c, 0x06], // ;
    [0x18, 0x0c, 0x06, 0x03, 0x06, 0x0c, 0x18, 0x00], // <
    [0x00, 0x00, 0x3f, 0x00, 0x00, 0x3f, 0x00, 0x00], // =
    [0x06, 0x0c, 0x18, 0x30, 0x18, 0x0c, 0x06, 0x00], // >
    [0x1e, 0x33, 0x30, 0x18, 0x0c, 0x00, 0x0c, 0x00], // ?
    [0x3e, 0x63, 0x7b, 0x7b, 0x7b, 0x03, 0x1e, 0x00], // @
    [0x0c, 0x1e, 0x33, 0x33, 0x3f, 0x33, 0x33, 0x00], // A
    [0x3f, 0x66, 0x66, 0x3e, 0x66, 0x66, 0x3f, 0x00], // B
    [0x3c, 0x66, 0x03, 0x03, 0x03, 0x66, 0x3c, 0x00], // C
    [0x1f, 0x36, 0x66, 0x66, 0x66, 0x36, 0x1f, 0x00], // D
    [0x7f, 0x46, 0x16, 0x1e, 0x16, 0x46, 0x7f, 0x00], // E
    [0x7f, 0x46, 0x16, 0x1e, 0x16, 0x06, 0x0f, 0x00], // F
    [0x3c, 0x66, 0x03, 0x03, 0x73, 0x66, 0x7c, 0x00], // G
    [0x33, 0x33, 0x33, 0x3f, 0x33, 0x33, 0x33, 0x00], // H
    [0x1e, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // I
    [0x78, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1e, 0x00], // J
    [0x67, 0x66, 0x36, 0x1e, 0x36, 0x66, 0x67, 0x00], // K
    [0x0f, 0x06, 0x06, 0x06, 0x46, 0x66, 0x7f, 0x00], // L
    [0x63, 0x77, 0x7f, 0x7f, 0x6b, 0x63, 0x63, 0x00], // M
    [0x63, 0x67, 0x6f, 0x7b, 0x73, 0x63, 0x63, 0x00], // N
    [0x1c, 0x36, 0x63, 0x63, 0x63, 0x36, 0x1c, 0x00], // O
    [0x3f, 0x66, 0x66, 0x3e, 0x06, 0x06, 0x0f, 0x00], // P
    [0x1e, 0x33, 0x33, 0x33, 0x3b, 0x1e, 0x38, 0x00], // Q
    [0x3f, 0x66, 0x66, 0x3e, 0x36, 0x66, 0x67, 0x00], // R
    [0x1e, 0x33, 0x07, 0x0e, 0x38, 0x33, 0x1e, 0x00], // S
    [0x3f, 0x2d, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // T
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x33, 0x3f, 0x00], // U
    [0x33, 0x33, 0x33, 0x33, 0x33, 0x1e, 0x0c, 0x00], // V
    [0x63, 0x63, 0x63, 0x6b, 0x7f, 0x77, 0x63, 0x00], // W
    [0x63, 0x63, 0x36, 0x1c, 0x1c, 0x36, 0x63, 0x00], // X
    [0x33, 0x33, 0x33, 0x1e, 0x0c, 0x0c, 0x1e, 0x00], // Y
    [0x7f, 0x63, 0x31, 0x18, 0x4c, 0x66, 0x7f, 0x00], // Z
    [0x1e, 0x06, 0x06, 0x06, 0x06, 0x06, 0x1e, 0x00], // [
    [0x03, 0x06, 0x0c, 0x18, 0x30, 0x60, 0x40, 0x00], // backslash
    [0x1e, 0x18, 0x18, 0x18, 0x18, 0x18, 0x1e, 0x00], // ]
    [0x08, 0x1c, 0x36, 0x63, 0x00, 0x00, 0x00, 0x00], // ^
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff], // _
    [0x0c, 0x0c, 0x18, 0x00, 0x00, 0x00, 0x00, 0x00], // `
    [0x00, 0x00, 0x1e, 0x30, 0x3e, 0x33, 0x6e, 0x00], // a
    [0x07, 0x06, 0x06, 0x3e, 0x66, 0x66, 0x3b, 0x00], // b
    [0x00, 0x00, 0x1e, 0x33, 0x03, 0x33, 0x1e, 0x00], // c
    [0x38, 0x30, 0x30, 0x3e, 0x33, 0x33, 0x6e, 0x00], // d
    [0x00, 0x00, 0x1e, 0x33, 0x3f, 0x03, 0x1e, 0x00], // e
    [0x1c, 0x36, 0x06, 0x0f, 0x06, 0x06, 0x0f, 0x00], // f
    [0x00, 0x00, 0x6e, 0x33, 0x33, 0x3e, 0x30, 0x1f], // g
    [0x07, 0x06, 0x36, 0x6e, 0x66, 0x66, 0x67, 0x00], // h
    [0x0c, 0x00, 0x0e, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // i
    [0x30, 0x00, 0x30, 0x30, 0x30, 0x33, 0x33, 0x1e], // j
    [0x07, 0x06, 0x66, 0x36, 0x1e, 0x36, 0x67, 0x00], // k
    [0x0e, 0x0c, 0x0c, 0x0c, 0x0c, 0x0c, 0x1e, 0x00], // l
    [0x00, 0x00, 0x33, 0x7f, 0x7f, 0x6b, 0x63, 0x00], // m
    [0x00, 0x00, 0x1f, 0x33, 0x33, 0x33, 0x33, 0x00], // n
    [0x00, 0x00, 0x1e, 0x33, 0x33, 0x33, 0x1e, 0x00], // o
    [0x00, 0x00, 0x3b, 0x66, 0x66, 0x3e, 0x06, 0x0f], // p
    [0x00, 0x00, 0x6e, 0x33, 0x33, 0x3e, 0x30, 0x78], // q
    [0x00, 0x00, 0x3b, 0x6e, 0x66, 0x06, 0x0f, 0x00], // r
    [0x00, 0x00, 0x3e, 0x03, 0x1e, 0x30, 0x1f, 0x00], // s
    [0x08, 0x0c, 0x3e, 0x0c, 0x0c, 0x2c, 0x18, 0x00], // t
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x33, 0x6e, 0x00], // u
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x1e, 0x0c, 0x00], // v
    [0x00, 0x00, 0x63, 0x6b, 0x7f, 0x7f, 0x36, 0x00], // w
    [0x00, 0x00, 0x63, 0x36, 0x1c, 0x36, 0x63, 0x00], // x
    [0x00, 0x00, 0x33, 0x33, 0x33, 0x3e, 0x30, 0x1f], // y
    [0x00, 0x00, 0x3f, 0x19, 0x0c, 0x26, 0x3f, 0x00], // z
    [0x38, 0x0c, 0x0c, 0x07, 0x0c, 0x0c, 0x38, 0x00], // {
    [0x18, 0x18, 0x18, 0x00, 0x18, 0x18, 0x18, 0x00], // |
    [0x07, 0x0c, 0x0c, 0x38, 0x0c, 0x0c, 0x07, 0x00], // }
    [0x6e, 0x3b, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // ~
];

#[cfg(test)]
mod tests {
    use super::*;

    const STRIDE: u32 = 50;

    /// Three lines of five letters, with two pixels at the right and three rows below.
    fn show(text: &[u8], format: u32) -> Vec<Vec<u32>> {
        let (width, height) = (5 * WIDTH + 2, 3 * HEIGHT + 3);
        let mut memory = vec![7; (STRIDE * height) as usize + 2];
        let screen = Gop {
            base: memory[1..].as_mut_ptr() as u64, size: u64::from(STRIDE * height) * 4,
            width, height, stride: STRIDE, format,
        };
        // SAFETY: the memory lives until the end of this function.
        unsafe { Log::new(screen) }.unwrap().write(text);
        assert_eq!((memory[0], memory[memory.len() - 1]), (7, 7));
        memory[1..memory.len() - 1].chunks(STRIDE as usize).map(<[u32]>::to_vec).collect()
    }

    /// The letters on the screen.
    fn read(rows: &[Vec<u32>]) -> [String; 3] {
        [0, 1, 2].map(|line| (0..5).map(|column| {
            let shape: [u8; 8] = std::array::from_fn(|y| {
                (0..8).filter(|x| rows[line * 16 + y * 2][column * 8 + x] == INK).map(|x| 1 << x).sum()
            });
            char::from(0x20 + FONT.iter().position(|letter| *letter == shape).unwrap() as u8)
        }).collect())
    }

    #[test]
    fn text_fills_the_lines_and_goes_on_at_the_top() {
        // The tab goes past the end of the second line.
        assert_eq!(read(&show(b"One\r\n\ttwo\x07\x80", 0)), ["     ", "     ", "two? "]);
        assert_eq!(read(&show(b"One\ntwo", 0)), ["One  ", "two  ", "     "]);
        assert_eq!(read(&show(b"long line\r+", 0)), ["long ", "+ine ", "     "]);
        // An empty line separates new text from old text.
        assert_eq!(read(&show(b"a\nb\nc\nd", 0)), ["d    ", "     ", "c    "]);
        assert_eq!(read(&show(b"a\nb\nc\nd\ne", 0)), ["d    ", "e    ", "     "]);
    }

    #[test]
    fn letters_have_the_colors_and_the_height_of_the_screen() {
        let rows = show(b"\n\n!", 1);
        let ink = INK.swap_bytes() >> 8;
        let bright = |y: usize| rows[y].iter().filter(|&&pixel| pixel == ink).count();
        assert_eq!((32..48).map(bright).collect::<Vec<_>>(), [2, 2, 4, 4, 4, 4, 2, 2, 2, 2, 0, 0, 2, 2, 0, 0]);
        assert!(rows.iter().flatten().all(|&pixel| pixel == ink || pixel == PAPER.swap_bytes() >> 8));
    }

    #[test]
    fn a_screen_without_room_for_text_is_left_alone() {
        let mut memory = [7; 8 * 47];
        let mut screen = Gop { base: memory.as_mut_ptr() as u64, size: 8 * 47 * 4, width: 8, height: 47, stride: 8, format: 0 };
        // SAFETY: the memory is not touched.
        assert!(unsafe { Log::new(screen) }.is_none());
        screen.format = 2;
        // SAFETY: as above.
        assert!(unsafe { Log::new(screen) }.is_none());
        assert_eq!(memory, [7; 8 * 47]);
    }
}
