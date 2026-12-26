//! Pictures of the desktop's own parts, drawn by the processor when they change.

use std::fs::File;
use std::io::BufReader;
use std::path::{Path, PathBuf};

use fontdue::{Font, FontSettings};
use smithay::utils::{Logical, Point};

use crate::layout::Rect;

/// Red, green and blue, as in `0xE8EAED`.
pub type Color = u32;

pub const BACKGROUND: Color = 0x101317;
pub const SURFACE: Color = 0x1B1F25;
pub const RAISED: Color = 0x2B313A;
pub const TEXT: Color = 0xE8EAED;
pub const FAINT: Color = 0x8B939E;
/// The one accent color.
pub const ACCENT: Color = 0xE8743B;
pub const DANGER: Color = 0xC8372D;

const TEXT_SIZE: f32 = 14.0;
/// The width and height of an app's picture.
pub const ICON: i32 = 32;

/// The one font, which versions of Debian have in different directories.
pub fn font() -> Result<Font, String> {
    let mut directories = vec![PathBuf::from("/usr/share/fonts")];
    while let Some(directory) = directories.pop() {
        for entry in std::fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            } else if path.file_name().is_some_and(|name| name == "Inter-Medium.otf" || name == "Inter-Medium.ttf") {
                let told = |error: &dyn std::fmt::Display| format!("{}: {error}", path.display());
                let bytes = std::fs::read(&path).map_err(|error| told(&error))?;
                return Font::from_bytes(bytes, FontSettings { scale: TEXT_SIZE, ..FontSettings::default() }).map_err(|error| told(&error));
            }
        }
    }
    Err("the font Inter is not installed".into())
}

/// Pixels with alpha, red, green and blue, from the highest byte on. The colors are multiplied by alpha.
#[derive(Clone, Debug)]
pub struct Canvas {
    pub width: i32,
    pub height: i32,
    pub pixels: Vec<u32>,
}

/// `amount` of 255 parts of a color.
fn part(color: Color, amount: u32) -> u32 {
    let of = |shift: u32| ((color >> shift & 0xFF) * amount + 127) / 255 << shift;
    of(16) | of(8) | of(0)
}

fn over(below: u32, color: u32, alpha: u32) -> u32 {
    let below_alpha = below >> 24;
    let rest = 255 - alpha;
    (alpha + (below_alpha * rest + 127) / 255) << 24 | color + part(below & 0xFF_FFFF, rest)
}

impl Canvas {
    pub fn new(width: i32, height: i32, color: Color) -> Canvas {
        Canvas { width, height, pixels: vec![0xFF00_0000 | color; (width * height) as usize] }
    }

    fn clear(width: i32, height: i32) -> Canvas {
        Canvas { width, height, pixels: vec![0; (width * height) as usize] }
    }

    fn at(&mut self, x: i32, y: i32) -> Option<&mut u32> {
        let inside = (0..self.width).contains(&x) && (0..self.height).contains(&y);
        inside.then(|| &mut self.pixels[(y * self.width + x) as usize])
    }

    /// Put a color with this much alpha, up to 255, on a pixel.
    fn mix(&mut self, x: i32, y: i32, color: Color, alpha: u32) {
        if let Some(pixel) = self.at(x, y) {
            *pixel = over(*pixel, part(color, alpha), alpha);
        }
    }

    pub fn fill(&mut self, place: Rect, color: Color) {
        for y in place.loc.y..place.loc.y + place.size.h {
            for x in place.loc.x..place.loc.x + place.size.w {
                self.mix(x, y, color, 255);
            }
        }
    }

    /// The four sides of a rectangle.
    pub fn frame(&mut self, place: Rect, thickness: i32, color: Color) {
        for y in 0..place.size.h {
            for x in 0..place.size.w {
                let inside = (thickness..place.size.w - thickness).contains(&x) && (thickness..place.size.h - thickness).contains(&y);
                if !inside {
                    self.mix(place.loc.x + x, place.loc.y + y, color, 255);
                }
            }
        }
    }

    /// A cross of two diagonal lines.
    pub fn cross(&mut self, place: Rect, color: Color) {
        for step in 0..place.size.w {
            for (x, alpha) in [(step, 255), (step + 1, 96), (step - 1, 96)] {
                if (0..place.size.w).contains(&x) {
                    self.mix(place.loc.x + x, place.loc.y + step, color, alpha);
                    self.mix(place.loc.x + place.size.w - 1 - x, place.loc.y + step, color, alpha);
                }
            }
        }
    }

    pub fn text_width(font: &Font, text: &str) -> i32 {
        text.chars().map(|letter| font.metrics(letter, TEXT_SIZE).advance_width).sum::<f32>().ceil() as i32
    }

    /// One line in the middle of the height of `place`. What does not fit ends with dots.
    pub fn text(&mut self, font: &Font, place: Rect, text: &str, color: Color) {
        let dots = Self::text_width(font, "…");
        let fits = Self::text_width(font, text) <= place.size.w;
        let end = (place.loc.x + place.size.w - if fits { 0 } else { dots }) as f32;
        // Half the height of a capital letter below the middle.
        let line = place.loc.y + (place.size.h + (TEXT_SIZE * 0.73) as i32) / 2;
        let mut x = place.loc.x as f32;
        let letters = text.chars().map(|letter| (letter, end)).chain((!fits).then_some(('…', f32::MAX)));
        let mut full = false;
        for (letter, end) in letters {
            let (size, alpha) = font.rasterize(letter, TEXT_SIZE);
            full |= x + size.advance_width > end + 1.0;
            if full && end != f32::MAX {
                continue;
            }
            let (left, top) = (x.round() as i32 + size.xmin, line - size.height as i32 - size.ymin);
            for (number, alpha) in alpha.iter().enumerate() {
                let (column, row) = ((number % size.width) as i32, (number / size.width) as i32);
                self.mix(left + column, top + row, color, u32::from(*alpha));
            }
            x += size.advance_width;
        }
    }

    pub fn picture(&mut self, picture: &Canvas, place: Point<i32, Logical>) {
        for (number, pixel) in picture.pixels.iter().enumerate() {
            let (x, y) = (number as i32 % picture.width, number as i32 / picture.width);
            if let Some(below) = self.at(place.x + x, place.y + y) {
                *below = over(*below, pixel & 0xFF_FFFF, pixel >> 24);
            }
        }
    }

    /// The same picture with the size of an app's.
    fn icon(&self) -> Canvas {
        let mut icon = Canvas::clear(ICON, ICON);
        for (number, pixel) in icon.pixels.iter_mut().enumerate() {
            let (x, y) = (number as i32 % ICON, number as i32 / ICON);
            // The average of all pixels that become this one.
            let range = |at: i32, size: i32| at * size / ICON..((at + 1) * size / ICON).max(at * size / ICON + 1);
            let (mut sums, mut count) = ([0; 4], 0);
            for row in range(y, self.height) {
                for column in range(x, self.width) {
                    let pixel = self.pixels[(row * self.width + column) as usize];
                    for (sum, byte) in sums.iter_mut().zip(pixel.to_be_bytes()) {
                        *sum += u32::from(byte);
                    }
                    count += 1;
                }
            }
            *pixel = u32::from_be_bytes(sums.map(|sum| ((sum + count / 2) / count) as u8));
        }
        icon
    }

    /// An app's picture from a PNG file.
    pub fn read_icon(path: &Path) -> Option<Canvas> {
        let mut decoder = png::Decoder::new(BufReader::new(File::open(path).ok()?));
        decoder.set_transformations(png::Transformations::normalize_to_color8() | png::Transformations::ALPHA);
        let mut reader = decoder.read_info().ok()?;
        let mut bytes = vec![0; reader.output_buffer_size()];
        let info = reader.next_frame(&mut bytes).ok()?;
        let color = |bytes: &[u8]| match *bytes {
            [gray, alpha] => Some((gray, gray, gray, alpha)),
            [red, green, blue, alpha] => Some((red, green, blue, alpha)),
            _ => None,
        };
        let pixels = bytes[..info.buffer_size()].chunks_exact(info.color_type.samples()).map(|bytes| {
            let (red, green, blue, alpha) = color(bytes)?;
            let color = u32::from(red) << 16 | u32::from(green) << 8 | u32::from(blue);
            Some(u32::from(alpha) << 24 | part(color, alpha.into()))
        }).collect::<Option<Vec<u32>>>()?;
        let picture = Canvas { width: info.width as i32, height: info.height as i32, pixels };
        (picture.width >= 1 && picture.height >= 1).then(|| picture.icon())
    }

    /// A tile with the first letter of the name, for an app without a picture.
    pub fn letter_icon(font: &Font, name: &str) -> Canvas {
        let letter: String = name.chars().take(1).flat_map(char::to_uppercase).collect();
        let mut icon = Canvas::new(ICON, ICON, RAISED);
        let left = (ICON - Self::text_width(font, &letter)) / 2;
        icon.text(font, Rect::new((left, 0).into(), (ICON, ICON).into()), &letter, TEXT);
        icon
    }

    /// A mouse pointer from a drawing: `#` is dark, `.` is light.
    pub fn drawing(lines: &str) -> Canvas {
        let width = lines.lines().map(str::len).max().unwrap_or(0) as i32;
        let mut canvas = Canvas::clear(width, lines.lines().count() as i32);
        for (y, line) in lines.lines().enumerate() {
            for (x, letter) in line.bytes().enumerate() {
                match letter {
                    b'#' => canvas.mix(x as i32, y as i32, BACKGROUND, 255),
                    b'.' => canvas.mix(x as i32, y as i32, TEXT, 255),
                    _ => {}
                }
            }
        }
        canvas
    }

    /// As the renderer takes it.
    pub fn bytes(&self) -> Vec<u8> {
        self.pixels.iter().flat_map(|pixel| pixel.to_le_bytes()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn colors_mix_by_their_alpha() {
        let mut canvas = Canvas::new(2, 1, 0x204060);
        canvas.mix(0, 0, 0xFFFFFF, 0);
        canvas.mix(1, 0, 0xFF0000, 255);
        canvas.mix(5, 0, 0xFF0000, 255);
        assert_eq!(canvas.pixels, [0xFF20_4060, 0xFFFF_0000]);
        canvas.mix(0, 0, 0x204060, 100);
        assert_eq!(canvas.pixels[0] >> 24, 255);
        let mut clear = Canvas::clear(1, 1);
        clear.mix(0, 0, 0xFF0000, 128);
        assert_eq!(clear.pixels, [0x8080_0000]);
        canvas.picture(&clear, (0, 0).into());
        assert_eq!(canvas.pixels[0] >> 24, 255);
    }

    #[test]
    fn a_large_picture_becomes_an_icon() {
        let mut picture = Canvas::new(128, 64, 0);
        picture.fill(Rect::new((64, 0).into(), (64, 64).into()), 0xFFFFFF);
        let icon = picture.icon();
        assert_eq!((icon.width, icon.height), (ICON, ICON));
        assert_eq!((icon.pixels[15], icon.pixels[16]), (0xFF00_0000, 0xFFFF_FFFF));
    }
}
