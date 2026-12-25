//! The wired network: frames, addresses and datagrams (`docs/NETWORK.md`).

pub mod bytes;
pub mod dhcp;
pub mod groups;
mod memory;
pub mod packet;
#[cfg(target_os = "none")]
mod ports;
pub mod realtek;
pub mod sharing;
pub mod stack;
pub mod tcp;
pub mod virtio;
#[cfg(target_os = "none")]
pub mod kernel;
/// Outside the kernel there is no card, and nothing arrives.
#[cfg(not(target_os = "none"))]
#[path = "no_card.rs"]
pub mod kernel;
