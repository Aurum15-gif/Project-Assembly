//! Graphics cards that draw by themselves. Now this is only the emulator's virtio
//! card, which passes the work on to the computer that emulates. It is there to
//! develop and test what all cards share: the target PC has none.

#[cfg(target_os = "none")]
pub mod kernel;
pub mod fence;
pub mod render;
pub mod requests;
pub mod virtio;
