use super::*;

const GUARD: u32 = 0xc0de_5afe;
const BACKGROUND: u32 = 0x001f140c;
const STRIDE: usize = 709;
const HEIGHT: usize = 147;

fn render(width: u32, height: u32, format: u32) -> Vec<u32> {
    let pixels = STRIDE * height as usize;
    let mut backing = vec![GUARD; pixels + 2];
    let gop = Gop {
        base: backing.as_mut_ptr() as u64 + 4, size: pixels as u64 * 4,
        width, height, stride: STRIDE as u32, format,
    };
    // SAFETY: the record and its guarded framebuffer live for the call.
    assert_eq!(unsafe { kernel_draw_boot_screen(&gop as *const _ as u64) }, 0);
    assert_eq!(backing.first(), Some(&GUARD));
    assert_eq!(backing.last(), Some(&GUARD));
    backing[1..=pixels].to_vec()
}

#[test]
fn invalid_geometry_and_pixel_formats_leave_the_buffer_untouched() {
    let mut buffer = [GUARD; 8];
    let ok = Gop {
        base: buffer.as_mut_ptr() as u64, size: 32, width: 3, height: 2, stride: 4, format: 0,
    };
    for bad in [
        Gop { base: 0, ..ok }, Gop { width: 0, ..ok }, Gop { height: 0, ..ok },
        Gop { stride: 2, ..ok }, Gop { size: 31, ..ok },
        Gop { format: 2, ..ok }, Gop { format: u32::MAX, ..ok },
        Gop { base: u64::MAX - 30, ..ok },
        Gop { stride: u32::MAX, height: u32::MAX, size: u64::MAX, ..ok },
    ] {
        // SAFETY: the record is readable. Each invalid extent must be
        // rejected before the first store to its proposed target.
        assert_eq!(unsafe { kernel_draw_boot_screen(&bad as *const _ as u64) }, 1);
        assert_eq!(buffer, [GUARD; 8]);
    }
    for record in [0, u64::MAX - 30] {
        // SAFETY: null and wrapping input addresses are never dereferenced.
        assert_eq!(unsafe { kernel_draw_boot_screen(record) }, 1);
    }
}

#[test]
fn undersized_screen_clears_every_stride_without_partial_artwork() {
    for (width, height) in [(703, 147), (704, 146), (1, 1)] {
        let words = render(width, height, 0);
        assert!(words.iter().all(|&word| word == BACKGROUND));
    }
}

#[test]
fn banner_has_scaled_glyphs_space_advance_and_exact_rule_bounds() {
    let words = render(704, HEIGHT as u32, 0);
    let pixel = |x: usize, y: usize| words[y * STRIDE + x];
    // P begins with 01111100. Each bit covers two columns and two rows.
    for y in [64usize, 65] {
        for x in 64..80 {
            let expected = if (66..76).contains(&x) { 0x00f0d050 } else { BACKGROUND };
            assert_eq!(pixel(x, y), expected);
        }
    }
    // Seven letters at 20 pixels each, one 12-pixel space, then A.
    assert_eq!(pixel(64 + 7 * 20 + 12 + 6, 64), 0x00f0d050);
    assert_eq!(pixel(66, 104), 0x00d0e8f0);
    for y in 0..HEIGHT {
        for x in 0..STRIDE {
            assert_eq!(pixel(x, y) == 0x00e0b840, (144..147).contains(&y) && (64..704).contains(&x));
            if x >= 704 {
                assert_eq!(pixel(x, y), BACKGROUND);
            }
        }
    }
}

#[test]
fn rgb_and_bgr_have_identical_geometry_with_red_and_blue_exchanged() {
    let rgb = render(704, 147, 0);
    let bgr = render(704, 147, 1);
    assert_eq!(rgb.len(), bgr.len());
    for (left, right) in rgb.into_iter().zip(bgr) {
        assert_eq!(left.swap_bytes() >> 8, right);
    }
}
