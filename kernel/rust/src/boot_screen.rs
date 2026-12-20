//! Fixed startup banner in the borrowed UEFI GOP framebuffer, before the
//! root handoff. The framebuffer's stride includes any per-row padding.

/// The contiguous BootInfo fields at bytes 56..88.
#[repr(C)]
#[derive(Clone, Copy)]
struct Gop {
    base: u64,
    size: u64,
    width: u32,
    height: u32,
    stride: u32,
    format: u32,
}

const _: () = assert!(core::mem::size_of::<Gop>() == 32);
const TITLE: &[u8] = b"PROJECT ASSEMBLY";
const STATUS: &[u8] = b"KERNEL ONLINE";
const LAYOUT_WIDTH: u32 = 704;
const LAYOUT_HEIGHT: u32 = 147;

impl Gop {
    /// Check the entire clear, including padding, before touching MMIO.
    fn pixels(self) -> Option<u64> {
        if self.base == 0 || self.width == 0 || self.height == 0
            || self.stride < self.width || self.format > 1
        {
            return None;
        }
        let words = u64::from(self.stride) * u64::from(self.height);
        let bytes = words.checked_mul(4)?;
        self.base.checked_add(bytes)?;
        (bytes <= self.size).then_some(words)
    }

    #[inline]
    fn color(self, rgb: u32) -> u32 {
        // Little endian: format zero puts red in the low byte.
        if self.format == 0 { rgb } else { rgb.swap_bytes() >> 8 }
    }
}

/// Only constructed after validating the framebuffer and the fixed layout.
struct Banner(Gop);

impl Banner {
    #[inline]
    fn row(&self, x: u32, y: u32, count: u32, color: u32) {
        let fb = self.0;
        if y >= fb.height || x > fb.width || count > fb.width - x {
            return;
        }
        let offset = u64::from(y) * u64::from(fb.stride) + u64::from(x);
        // SAFETY: this span fits one visible row of the checked GOP extent.
        unsafe { fill(fb.base + offset * 4, u64::from(count), color) }
    }

    fn text(&self, y: u32, text: &[u8], color: u32) {
        let mut x = 64;
        for &byte in text {
            if byte == b' ' {
                x += 12;
                continue;
            }
            if let Some(glyph) = FONT.get(byte.wrapping_sub(b'A') as usize) {
                for (row, &bits) in glyph.iter().enumerate() {
                    let top = y + 2 * row as u32;
                    for column in 0..8 {
                        if bits & (0x80 >> column) != 0 {
                            self.row(x + 2 * column, top, 2, color);
                            self.row(x + 2 * column, top + 1, 2, color);
                        }
                    }
                }
            }
            x += 20;
        }
    }
}

#[inline(always)]
unsafe fn fill(base: u64, words: u64, color: u32) {
    // SAFETY: callers validate the full write range. SysV guarantees DF=0.
    // Keep the single repeated store for the full-screen clear.
    unsafe {
        core::arch::asm!("rep stosd", inout("rdi") base => _, inout("rcx") words => _,
            in("eax") color, options(nostack, preserves_flags));
    }
}

/// Draw the boot banner. Return 1 for an invalid GOP record, 0 on success.
///
/// # Safety
/// A nonzero record must point to the readable BootInfo framebuffer fields.
/// The framebuffer reservation and firmware mapping must remain live on the
/// BSP until this call returns.
#[no_mangle]
pub unsafe extern "sysv64" fn kernel_draw_boot_screen(record: u64) -> u32 {
    if record == 0 || record.checked_add(core::mem::size_of::<Gop>() as u64).is_none() {
        return 1;
    }
    // SAFETY: the caller supplies the BootInfo fields, possibly unaligned.
    let fb = unsafe { (record as *const Gop).read_unaligned() };
    let Some(words) = fb.pixels() else { return 1 };
    // SAFETY: checked the full stride-by-height extent before the first write.
    unsafe { fill(fb.base, words, fb.color(0x001f140c)) };
    if fb.width >= LAYOUT_WIDTH && fb.height >= LAYOUT_HEIGHT {
        let banner = Banner(fb);
        banner.text(64, TITLE, fb.color(0x00f0d050));
        banner.text(104, STATUS, fb.color(0x00d0e8f0));
        for y in 144..147 {
            banner.row(64, y, 640, fb.color(0x00e0b840));
        }
    }
    0
}

// Bit 7 is the leftmost pixel. Each source pixel covers a 2x2 square.
static FONT: [[u8; 8]; 26] = [
    [0x18, 0x24, 0x42, 0x7e, 0x42, 0x42, 0x42, 0x00], // A
    [0x7c, 0x42, 0x42, 0x7c, 0x42, 0x42, 0x7c, 0x00], // B
    [0x3c, 0x42, 0x40, 0x40, 0x40, 0x42, 0x3c, 0x00], // C
    [0x78, 0x44, 0x42, 0x42, 0x42, 0x44, 0x78, 0x00], // D
    [0x7e, 0x40, 0x40, 0x7c, 0x40, 0x40, 0x7e, 0x00], // E
    [0x7e, 0x40, 0x40, 0x7c, 0x40, 0x40, 0x40, 0x00], // F
    [0x3c, 0x42, 0x40, 0x4e, 0x42, 0x42, 0x3c, 0x00], // G
    [0x42, 0x42, 0x42, 0x7e, 0x42, 0x42, 0x42, 0x00], // H
    [0x3e, 0x08, 0x08, 0x08, 0x08, 0x08, 0x3e, 0x00], // I
    [0x1e, 0x04, 0x04, 0x04, 0x44, 0x44, 0x38, 0x00], // J
    [0x42, 0x44, 0x48, 0x70, 0x48, 0x44, 0x42, 0x00], // K
    [0x40, 0x40, 0x40, 0x40, 0x40, 0x40, 0x7e, 0x00], // L
    [0x42, 0x66, 0x5a, 0x5a, 0x42, 0x42, 0x42, 0x00], // M
    [0x42, 0x62, 0x52, 0x4a, 0x46, 0x42, 0x42, 0x00], // N
    [0x3c, 0x42, 0x42, 0x42, 0x42, 0x42, 0x3c, 0x00], // O
    [0x7c, 0x42, 0x42, 0x7c, 0x40, 0x40, 0x40, 0x00], // P
    [0x3c, 0x42, 0x42, 0x42, 0x4a, 0x44, 0x3a, 0x00], // Q
    [0x7c, 0x42, 0x42, 0x7c, 0x48, 0x44, 0x42, 0x00], // R
    [0x3c, 0x42, 0x40, 0x3c, 0x02, 0x42, 0x3c, 0x00], // S
    [0x7f, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x00], // T
    [0x42, 0x42, 0x42, 0x42, 0x42, 0x42, 0x3c, 0x00], // U
    [0x42, 0x42, 0x42, 0x42, 0x42, 0x24, 0x18, 0x00], // V
    [0x42, 0x42, 0x42, 0x5a, 0x5a, 0x66, 0x42, 0x00], // W
    [0x42, 0x42, 0x24, 0x18, 0x24, 0x42, 0x42, 0x00], // X
    [0x41, 0x41, 0x22, 0x14, 0x08, 0x08, 0x08, 0x00], // Y
    [0x7e, 0x02, 0x04, 0x18, 0x20, 0x40, 0x7e, 0x00], // Z
];

#[cfg(test)]
mod tests;
