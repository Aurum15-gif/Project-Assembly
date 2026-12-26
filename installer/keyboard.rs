//! A line from the keyboard. A start from a stick has no terminal that takes keys, so this reads
//! the events of all input devices, as a desktop does.

use std::fs::{self, File};
use std::io::{Error, ErrorKind, Read, Result, Write};
use std::sync::mpsc;
use std::thread;

/// The bytes of an event, and where its kind, its key and what happened to it are.
const EVENT: usize = 24;
const KIND: usize = 16;
const KEY: usize = 18;
const VALUE: usize = 20;
const IS_KEY: u16 = 1;
const PRESSED: i32 = 1;
const ENTER: u16 = 28;
const BACKSPACE: u16 = 14;
/// The first key of each row of a US keyboard, and its letters.
const ROWS: [(u16, &str); 3] = [(16, "QWERTYUIOP"), (30, "ASDFGHJKL"), (44, "ZXCVBNM")];

fn pressed(event: &[u8; EVENT]) -> Option<u16> {
    let word = |at: usize| u16::from_le_bytes([event[at], event[at + 1]]);
    let value = i32::from_le_bytes([event[VALUE], event[VALUE + 1], event[VALUE + 2], event[VALUE + 3]]);
    (word(KIND) == IS_KEY && value == PRESSED).then(|| word(KEY))
}

fn letter(key: u16) -> Option<char> {
    ROWS.iter().find_map(|(first, letters)| letters.chars().nth(key.checked_sub(*first)?.into()))
}

/// The keys that are pressed from now on.
pub struct Keys(mpsc::Receiver<u16>);

impl Keys {
    pub fn new() -> Result<Self> {
        let (sender, keys) = mpsc::channel();
        for device in fs::read_dir("/dev/input")? {
            let path = device?.path();
            if !path.file_name().is_some_and(|name| name.to_string_lossy().starts_with("event")) {
                continue;
            }
            let mut device = File::open(path)?;
            let sender = sender.clone();
            thread::spawn(move || {
                let mut event = [0; EVENT];
                while device.read_exact(&mut event).is_ok() {
                    if pressed(&event).is_some_and(|key| sender.send(key).is_err()) {
                        break;
                    }
                }
            });
        }
        Ok(Self(keys))
    }

    /// The letters that are typed until Enter, in upper case. They appear on the screen.
    pub fn line(self) -> Result<String> {
        let mut line = String::new();
        for key in self.0 {
            match (key, letter(key)) {
                (ENTER, _) => {
                    println!();
                    return Ok(line);
                }
                (BACKSPACE, _) => {
                    line.pop();
                    print!("\n{line}");
                }
                (_, Some(letter)) => {
                    line.push(letter);
                    print!("{letter}");
                }
                _ => {}
            }
            std::io::stdout().flush()?;
        }
        Err(Error::new(ErrorKind::NotFound, "there is no keyboard"))
    }
}
