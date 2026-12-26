//! How threads wait for each other and end.

use super::kernel::{request, table, Request};
use super::processors::kernel as processors;
use super::inherit::{OWNER, OWNER_DIED, WAITERS};
use super::*;
use crate::mm::user_memory::kernel as memory;
use crate::syscall::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use crate::syscall::{robust_list, set_tid_address};
use core::sync::atomic::{AtomicU32, Ordering::SeqCst};

const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EFAULT: i64 = -14;
const EDEADLK: i64 = -35;
const ENOSYS: i64 = -38;

/// The name of a futex and its value.
fn futex(address: u64) -> Result<(Word, u32), i64> {
    if address % 4 != 0 {
        return Err(EINVAL);
    }
    let name = memory::word(address).ok_or(EFAULT)?;
    // SAFETY: an aligned word that the running process may read.
    Ok((name, unsafe { (address as *const u32).read_volatile() }))
}

/// Set a futex that had the value `old`. Other threads of the program change it at the same
/// time without the kernel. If one has, this returns false.
///
/// # Safety
/// An aligned word that the running process may write.
unsafe fn exchange(address: u64, old: u32, new: u32) -> bool {
    // SAFETY: the caller's promise.
    unsafe { &*(address as *const AtomicU32) }.compare_exchange(old, new, SeqCst, SeqCst).is_ok()
}

/// Wait until this processor time for a wake-up, if the futex has this value.
pub fn futex_wait(address: u64, value: u32, bits: u32, until: u64) -> Result<i64, i64> {
    if bits == 0 {
        return Err(EINVAL);
    }
    let (name, now) = futex(address)?;
    if now != value {
        return Err(EAGAIN);
    }
    request(Request::Futex(name, bits, until));
    Ok(0)
}

/// The same for any of `count` futexes: `word` tells the address and the value of each.
/// Returns which of them was woken.
pub fn futex_wait_for_any(count: u32, until: u64, word: impl Fn(u32) -> (u64, u32)) -> Result<i64, i64> {
    let names = super::kernel::futex_names().ok_or(ENOMEM)?;
    for (place, name) in (0..count).zip(names.iter_mut()) {
        let (address, value) = word(place);
        let (word, now) = futex(address)?;
        if now != value {
            return Err(EAGAIN);
        }
        *name = short_name(word);
    }
    request(Request::Futexes(names.as_ptr() as u64, count, until));
    Ok(0)
}

pub fn futex_wake(address: u64, bits: u32, count: u32) -> Result<i64, i64> {
    if bits == 0 {
        return Err(EINVAL);
    }
    // Linux wakes at least one.
    Ok(i64::from(table().wake(futex(address)?.0, bits, count.max(1))))
}

/// Wake some threads and let others wait for the second futex. With a value
/// the first futex must have it, and the result also counts the others.
pub fn futex_requeue(
    address: u64, second: u64, wake: u32, requeue: u32, value: Option<u32>,
) -> Result<i64, i64> {
    if wake > i32::MAX as u32 || requeue > i32::MAX as u32 {
        return Err(EINVAL);
    }
    let ((from, now), (to, _)) = (futex(address)?, futex(second)?);
    if value.is_some_and(|value| value != now) {
        return Err(EAGAIN);
    }
    let table = table();
    let woken = table.wake(from, u32::MAX, wake);
    let moved = table.requeue(from, to, requeue);
    Ok(i64::from(woken) + if value.is_some() { i64::from(moved) } else { 0 })
}

/// Change the second futex, then wake threads that wait for the first one and,
/// depending on the old value of the second, threads that wait for that.
pub fn futex_wake_and_change(
    address: u64, second: u64, count: u32, second_count: u32,
    change: impl Fn(u32) -> Option<(u32, bool)>,
) -> Result<i64, i64> {
    let ((first, _), (other, _)) = (futex(address)?, futex(second)?);
    if kernel_user_range_writable(second, 4) == 0 {
        return Err(EFAULT);
    }
    let wakes = loop {
        let (_, old) = futex(second)?;
        let (new, wakes) = change(old).ok_or(ENOSYS)?;
        // SAFETY: just checked.
        if unsafe { exchange(second, old, new) } {
            break wakes;
        }
    };
    let table = table();
    let mut woken = table.wake(first, u32::MAX, count.max(1));
    if wakes {
        woken += table.wake(other, u32::MAX, second_count.max(1));
    }
    Ok(i64::from(woken))
}

/// Take a lock with priority inheritance, or wait for it until this processor time.
/// Without a time, do not wait.
pub fn futex_lock(address: u64, until: Option<u64>) -> Result<i64, i64> {
    let (lock, _) = futex(address)?;
    if kernel_user_range_writable(address, 4) == 0 {
        return Err(EFAULT);
    }
    let table = table();
    let own = table.shown(table.current().thread);
    loop {
        let (_, now) = futex(address)?;
        // SAFETY: just checked.
        let set = |value: u32| unsafe { exchange(address, now, value) };
        match now & OWNER {
            0 => {
                let waiters = if table.own_lock(lock) { WAITERS } else { 0 };
                if set(own | now & OWNER_DIED | waiters) {
                    return Ok(0);
                }
            }
            owner if owner == own => return Err(EDEADLK),
            owner => {
                let until = until.ok_or(EAGAIN)?;
                let owner = table.find_thread(table.known(owner)).ok_or(ESRCH)?;
                if set(now | WAITERS) {
                    request(Request::Lock(lock, owner.thread, until));
                    return Ok(0);
                }
            }
        }
    }
}

/// Give up a lock with priority inheritance. A waiting thread owns it at once.
pub fn futex_unlock(address: u64) -> Result<i64, i64> {
    let (lock, now) = futex(address)?;
    if kernel_user_range_writable(address, 4) == 0 {
        return Err(EFAULT);
    }
    let table = table();
    if now & OWNER != table.shown(table.current().thread) {
        return Err(EPERM);
    }
    let new = table.pass_lock_on(lock, super::kernel::time());
    // SAFETY: an aligned word that the running process may write. Others only add `WAITERS`, and
    // that in the kernel.
    unsafe { (address as *mut u32).write_volatile(new) };
    Ok(0)
}

/// Others get the locks for which they waited until this thread ended.
fn pass_locks_on(table: &mut Table, thread: u32) {
    while let Some(lock) = table.lock_of(thread) {
        let new = table.pass_lock_on(lock, super::kernel::time()) | OWNER_DIED;
        match lock {
            // SAFETY: an aligned word in a page that the waiting thread shares, which
            // the direct map covers.
            (0, physical) => unsafe { (memory::alias(physical) as *mut u32).write_volatile(new) },
            (root, address) => memory::write_word(root, address, new),
        }
    }
}

/// End all threads of the running process but the running one.
pub(super) fn end_others(table: &mut Table) {
    let pid = table.current().pid;
    processors::evict(table, |thread| thread.pid == pid);
    while let Some(thread) = table.remove_other_thread() {
        memory::free_frame(thread.registers);
        if let State::Lock(_, owner, _) = thread.state {
            table.lend(owner);
        }
        pass_locks_on(table, thread.thread);
    }
}

/// End the running thread, while others of its process go on.
pub(super) fn end_one(table: &mut Table, running: &Process, status: u32) {
    give_up_locks(table, running);
    let address = set_tid_address::replace(0);
    if let (Ok((name, _)), true) = (futex(address), kernel_user_range_writable(address, 4) != 0) {
        // SAFETY: an aligned word that the process may write.
        unsafe { (address as *mut u32).write_volatile(0) };
        table.wake(name, u32::MAX, 1);
    }
    memory::free_frame(running.registers);
    table.end_thread(status);
}

/// Mark the robust futexes that the ending thread holds, and wake a waiter of
/// each. The thread keeps them in a list in its own memory.
pub(super) fn give_up_locks(table: &mut Table, running: &Process) {
    mark_locks(table, running);
    pass_locks_on(table, running.thread);
}

fn mark_locks(table: &mut Table, running: &Process) {
    /// As on Linux, a longer list is not followed to its end.
    const LIMIT: usize = 2048;
    /// The lowest bit of a link says that its lock has priority inheritance.
    const LINK: u64 = !1;
    // Programs know themselves by this number.
    let thread = table.shown(running.thread);
    let (head, is_narrow) = robust_list::take_head();
    let size = if is_narrow { 4 } else { 8 };
    let word = |address: u64| {
        if kernel_user_range_readable(address, size) == 0 {
            return None;
        }
        // SAFETY: just checked; user memory may be unaligned.
        Some(unsafe {
            if is_narrow { (address as *const u32).read_unaligned().into() } else { (address as *const u64).read_unaligned() }
        })
    };
    let words = if head == 0 { None } else { word(head).zip(word(head + size)).zip(word(head + 2 * size)) };
    let Some(((first, offset), pending)) = words else { return };
    let place = |entry: u64| {
        if is_narrow { u64::from((entry as u32).wrapping_add(offset as u32)) } else { entry.wrapping_add(offset) }
    };
    let mut entry = first & LINK;
    for _ in 0..LIMIT {
        if entry == head {
            break;
        }
        // It is read before the lock is given up.
        let Some(next) = word(entry).map(|next: u64| next & LINK) else { break };
        if entry != pending & LINK {
            give_up_lock(table, thread, place(entry));
        }
        entry = next;
    }
    if pending & LINK != 0 {
        give_up_lock(table, thread, place(pending & LINK));
    }
}

fn give_up_lock(table: &mut Table, thread: u32, address: u64) {
    let (name, value) = loop {
        let Ok((name, value)) = futex(address) else { return };
        if value & OWNER != thread || kernel_user_range_writable(address, 4) == 0 {
            return;
        }
        // SAFETY: an aligned word that the process may write.
        if unsafe { exchange(address, value, value & WAITERS | OWNER_DIED) } {
            break (name, value);
        }
    };
    if value & WAITERS != 0 {
        table.wake(name, u32::MAX, 1);
    }
}
