//! What stands for the network outside the kernel, where nothing arrives.

use super::bytes::Bytes;
use super::dhcp::Lease;
use super::packet::{End, Mac};
use super::stack::ENETUNREACH;
use super::tcp::table::{Table, Wire};
use super::tcp::Segment;

static mut TABLE: Table = Table::NEW;

pub struct Nothing;

impl Wire for Nothing {
    fn send(&mut self, _: End, _: End, _: &Segment, _: &Bytes, _: u32, _: u32) -> bool {
        true
    }
}

pub fn tcp<R>(work: impl FnOnce(&mut Table, u64, &mut Nothing) -> R) -> R {
    // SAFETY: the tests make one system call at a time.
    work(unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }, 0, &mut Nothing)
}

pub fn change_group(_: u32, _: bool) {}

pub fn send(_: u16, _: End, _: u8, _: usize, _: impl FnOnce(&mut [u8])) -> Result<(), i64> {
    Err(ENETUNREACH)
}

pub fn mac() -> Option<Mac> {
    None
}

pub fn lease() -> Option<&'static Lease> {
    None
}

pub fn is_for_everyone(address: u32) -> bool {
    address == !0
}
