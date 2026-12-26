//! The desktop of Project Rust: windows, the taskbar and the launcher, in one program that talks
//! to apps with the Wayland protocol. See docs/DESKTOP.md.

pub mod apps;
pub mod canvas;
mod clients;
pub mod desktop;
mod drawing;
mod input;
pub mod layout;
mod panels;
mod windows;

pub use desktop::Desktop;
pub use drawing::{Element, background};
