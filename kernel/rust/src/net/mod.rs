//! The wired network: frames, addresses and datagrams (`docs/NETWORK.md`).

pub mod dhcp;
pub mod packet;
pub mod stack;
pub mod virtio;
#[cfg(target_os = "none")]
pub mod kernel;
