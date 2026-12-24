//! System V semaphores: numbers that programs count up and down together, and wait for.
//! Programs find a set of them by a key that they agree on. A set stays after its
//! programs have ended.
//!
//! All operations of a call happen at once or not at all. A program can ask that its
//! changes are undone when it ends, however that happens.

use super::plan_query::{kernel_user_range_readable, kernel_user_range_writable};
use super::{credentials, nr, sleep, task_identity, IrqFrame};
use crate::fs::ext4_permissions::in_group;
use crate::namespaces::{self, Kind};

const SETS: usize = 128;
/// Those of all sets together.
const SEMAPHORES: usize = 2048;
const UNDOS: usize = 512;
/// As on Linux.
const MOST_IN_SET: u32 = 32000;
const MOST_OPERATIONS: u64 = 500;
const MOST: i32 = 32767;
/// An identifier is the place of the set plus this many for each earlier set.
const PLACES: u32 = 32768;

const CREATE: u32 = 0o1000;
const EXCLUSIVE: u32 = 0o2000;
const NO_WAIT: u16 = 0o4000;
const UNDO: u16 = 0x1000;

const CAP_IPC_OWNER: u32 = 15;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const E2BIG: i64 = -7;
const EAGAIN: i64 = -11;
const ENOMEM: i64 = -12;
const EACCES: i64 = -13;
const EFAULT: i64 = -14;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;
const EFBIG: i64 = -27;
const ENOSPC: i64 = -28;
const ERANGE: i64 = -34;
const EIDRM: i64 = -43;

const READ: u32 = 0o444;
const CHANGE: u32 = 0o222;

#[derive(Clone, Copy)]
struct Semaphore {
    value: i32,
    /// Who changed it last.
    process: u32,
}

#[derive(Clone, Copy)]
struct Set {
    /// How many semaphores it has. Zero if this place is free.
    count: usize,
    /// The first of them.
    start: usize,
    /// How many sets had this place before.
    sequence: u32,
    key: u32,
    /// The namespace that it belongs to.
    space: u32,
    /// The owner, and then who made it; the user and the group of each.
    owner: [u32; 2],
    maker: [u32; 2],
    mode: u32,
    /// Seconds since 1970.
    used: u64,
    changed: u64,
}

impl Set {
    const FREE: Self = Self {
        count: 0, start: 0, sequence: 0, key: 0, space: 0, owner: [0; 2], maker: [0; 2], mode: 0, used: 0, changed: 0,
    };
}

/// What is added to a semaphore when a process ends. Zero means a free place.
#[derive(Clone, Copy)]
struct Undo {
    process: u32,
    place: usize,
    semaphore: usize,
    amount: i32,
}

/// `struct sembuf`.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
struct Operation {
    semaphore: u16,
    change: i16,
    flags: u16,
}

/// What an operation waits for: that the semaphore is zero, or else that it is at
/// least `amount`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Wish {
    set: u32,
    semaphore: u16,
    amount: u16,
}

#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Error(i64),
    Wait(Wish),
}

struct Table {
    sets: [Set; SETS],
    /// Those of a set are next to each other, and there is no gap between sets.
    semaphores: [Semaphore; SEMAPHORES],
    used: usize,
    undos: [Undo; UNDOS],
}

impl Table {
    const NEW: Self = Self {
        sets: [Set::FREE; SETS], semaphores: [Semaphore { value: 0, process: 0 }; SEMAPHORES], used: 0,
        undos: [Undo { process: 0, place: 0, semaphore: 0, amount: 0 }; UNDOS],
    };

    fn number(&self, place: usize) -> u32 {
        self.sets.get(place).map_or(0, |set| set.sequence * PLACES + place as u32)
    }

    fn place(&self, number: u32, space: u32) -> Option<usize> {
        let place = (number % PLACES) as usize;
        let set = self.sets.get(place)?;
        (set.count != 0 && set.space == space && set.sequence == number / PLACES).then_some(place)
    }

    fn set(&self, place: usize) -> &Set {
        self.sets.get(place).unwrap_or(&Set::FREE)
    }

    fn of(&self, place: usize) -> &[Semaphore] {
        let set = self.set(place);
        self.semaphores.get(set.start..).and_then(|rest| rest.get(..set.count)).unwrap_or(&[])
    }

    fn of_mut(&mut self, place: usize) -> &mut [Semaphore] {
        let Set { start, count, .. } = *self.set(place);
        self.semaphores.get_mut(start..).and_then(|rest| rest.get_mut(..count)).unwrap_or(&mut [])
    }

    fn add(&mut self, new: Set) -> Result<u32, i64> {
        let place = self.sets.iter().position(|set| set.count == 0).ok_or(ENOSPC)?;
        let end = self.used + new.count;
        let fresh = self.semaphores.get_mut(self.used..end).ok_or(ENOSPC)?;
        fresh.fill(Semaphore { value: 0, process: 0 });
        if let Some(set) = self.sets.get_mut(place) {
            *set = Set { start: self.used, sequence: set.sequence, ..new };
        }
        self.used = end;
        Ok(self.number(place))
    }

    fn remove(&mut self, place: usize) {
        let Set { start, count, sequence, .. } = *self.set(place);
        self.forget(|undo| undo.place == place);
        for index in start + count..self.used {
            if let Some(&moved) = self.semaphores.get(index) {
                if let Some(target) = self.semaphores.get_mut(index - count) {
                    *target = moved;
                }
            }
        }
        self.used -= count;
        for set in self.sets.iter_mut().filter(|set| set.start > start) {
            set.start -= count;
        }
        if let Some(set) = self.sets.get_mut(place) {
            *set = Set { sequence: (sequence + 1) % (i32::MAX as u32 / PLACES), ..Set::FREE };
        }
    }

    fn forget(&mut self, ends: impl Fn(&Undo) -> bool) {
        for undo in self.undos.iter_mut().filter(|undo| ends(undo)) {
            undo.amount = 0;
        }
    }

    /// Change what happens to a semaphore at the end of the process.
    fn undo_later(&mut self, process: u32, place: usize, semaphore: usize, amount: i32) -> Result<(), i64> {
        let is_same = |undo: &Undo| undo.amount != 0 && (undo.process, undo.place, undo.semaphore) == (process, place, semaphore);
        let index = self.undos.iter().position(is_same)
            .or_else(|| self.undos.iter().position(|undo| undo.amount == 0)).ok_or(ENOMEM)?;
        let undo = self.undos.get_mut(index).ok_or(ENOMEM)?;
        let amount = undo.amount + amount;
        if !(-MOST..=MOST).contains(&amount) {
            return Err(ERANGE);
        }
        *undo = Undo { process, place, semaphore, amount };
        Ok(())
    }

    /// Do one operation if it is possible now.
    fn step(&mut self, process: u32, place: usize, operation: Operation) -> Result<(), Refusal> {
        let (index, change) = (usize::from(operation.semaphore), i32::from(operation.change));
        let value = self.of(place).get(index).ok_or(Refusal::Error(EFBIG))?.value;
        let new = value + change;
        if new < 0 || change == 0 && value != 0 {
            let wish = Wish { set: self.number(place), semaphore: operation.semaphore, amount: change.unsigned_abs() as u16 };
            return Err(if operation.flags & NO_WAIT != 0 { Refusal::Error(EAGAIN) } else { Refusal::Wait(wish) });
        }
        if new > MOST {
            return Err(Refusal::Error(ERANGE));
        }
        if operation.flags & UNDO != 0 && change != 0 {
            self.undo_later(process, place, index, -change).map_err(Refusal::Error)?;
        }
        if let Some(semaphore) = self.of_mut(place).get_mut(index) {
            semaphore.value = new;
        }
        Ok(())
    }

    fn take_back(&mut self, process: u32, place: usize, operation: Operation) {
        let (index, change) = (usize::from(operation.semaphore), i32::from(operation.change));
        if operation.flags & UNDO != 0 && change != 0 {
            // The entry, or a free place for it, is there: the operation left it.
            let _ = self.undo_later(process, place, index, change);
        }
        if let Some(semaphore) = self.of_mut(place).get_mut(index) {
            semaphore.value -= change;
        }
    }

    /// Do all operations, or none.
    fn operate(
        &mut self, process: u32, place: usize, operations: impl DoubleEndedIterator<Item = Operation> + Clone, now: u64,
    ) -> Result<(), Refusal> {
        for (done, operation) in operations.clone().enumerate() {
            if let Err(refusal) = self.step(process, place, operation) {
                let mut left = done;
                while left != 0 {
                    left -= 1;
                    if let Some(operation) = operations.clone().nth(left) {
                        self.take_back(process, place, operation);
                    }
                }
                return Err(refusal);
            }
        }
        for operation in operations {
            if let Some(semaphore) = self.of_mut(place).get_mut(usize::from(operation.semaphore)) {
                semaphore.process = process;
            }
        }
        if let Some(set) = self.sets.get_mut(place) {
            set.used = now;
        }
        Ok(())
    }

    fn set_value(&mut self, place: usize, index: usize, value: i32, process: u32) {
        self.forget(|undo| (undo.place, undo.semaphore) == (place, index));
        if let Some(semaphore) = self.of_mut(place).get_mut(index) {
            *semaphore = Semaphore { value, process };
        }
    }

    /// A process has ended.
    fn undo(&mut self, process: u32, now: u64) {
        for index in 0..UNDOS {
            let Some(undo) = self.undos.get_mut(index).filter(|undo| undo.amount != 0 && undo.process == process) else { continue };
            let Undo { place, semaphore, amount, .. } = *undo;
            undo.amount = 0;
            if let Some(semaphore) = self.of_mut(place).get_mut(semaphore) {
                *semaphore = Semaphore { value: (semaphore.value + amount).clamp(0, MOST), process };
            }
            if let Some(set) = self.sets.get_mut(place) {
                set.used = now;
            }
        }
    }

    /// Whether it makes sense to try again.
    fn may_go_on(&self, wish: &Wish, space: u32) -> bool {
        let Some(place) = self.place(wish.set, space) else { return true };
        let value = self.of(place).get(usize::from(wish.semaphore)).map_or(0, |semaphore| semaphore.value);
        if wish.amount == 0 { value == 0 } else { value >= i32::from(wish.amount) }
    }
}

static mut TABLE: Table = Table::NEW;

fn table() -> &'static mut Table {
    let table = address!(TABLE, *mut Table);
    // SAFETY: system calls run one at a time, and no caller keeps this reference while
    // it calls something that takes another one.
    unsafe { &mut *table }
}

/// Before the first program starts.
pub fn reset() {
    let table = table();
    table.sets.fill(Set::FREE);
    table.forget(|_| true);
    table.used = 0;
}

/// Undo what a process that ends has asked for.
#[cfg(target_os = "none")]
pub fn end(process: u32) {
    let table = table();
    if table.used != 0 {
        table.undo(process, now());
    }
}

/// Remove what is in namespaces that nobody uses any more.
#[cfg(target_os = "none")]
pub fn forget_unused(is_used: impl Fn(u32) -> bool) {
    let table = table();
    for place in 0..SETS {
        let set = table.set(place);
        if set.count != 0 && !is_used(set.space) {
            table.remove(place);
        }
    }
}

/// Whether a thread of this namespace can go on that waits for this.
#[cfg(target_os = "none")]
pub fn may_go_on(wish: &Wish, space: u32) -> bool {
    table().may_go_on(wish, space)
}

fn own_space() -> u32 {
    namespaces::own().ipc
}

/// Seconds since 1970.
fn now() -> u64 {
    crate::fs::ext4_times::seconds_now().into()
}

/// Whether the caller may use the set like this, as with the mode of a file.
fn check(set: &Set, wanted: u32) -> Result<(), i64> {
    let [user, group] = credentials::effective();
    let is_member = |id: u32| id == group || in_group(id).unwrap_or(false);
    let shift = if user == set.owner[0] || user == set.maker[0] {
        6
    } else if is_member(set.owner[1]) || is_member(set.maker[1]) {
        3
    } else {
        0
    };
    let wanted = (wanted >> 6 | wanted >> 3 | wanted) & 7;
    let may = wanted & !(set.mode >> shift) == 0
        || namespaces::has(&credentials::caller(), namespaces::own().users, CAP_IPC_OWNER);
    if may { Ok(()) } else { Err(EACCES) }
}

fn get(key: u32, count: u32, flags: u32) -> Result<i64, i64> {
    if count > MOST_IN_SET {
        return Err(EINVAL);
    }
    let (table, space) = (table(), own_space());
    let is_wanted = |set: &Set| set.count != 0 && set.space == space && set.key == key;
    if let Some(place) = table.sets.iter().position(is_wanted).filter(|_| key != 0) {
        if flags & CREATE != 0 && flags & EXCLUSIVE != 0 {
            return Err(EEXIST);
        }
        let set = table.set(place);
        if count as usize > set.count {
            return Err(EINVAL);
        }
        check(set, flags & 0o777)?;
        return Ok(table.number(place).into());
    }
    if key != 0 && flags & CREATE == 0 {
        return Err(ENOENT);
    }
    if count == 0 {
        return Err(EINVAL);
    }
    let maker = credentials::effective();
    let new = Set { count: count as usize, key, space, owner: maker, maker, mode: flags & 0o777, changed: now(), ..Set::FREE };
    table.add(new).map(i64::from)
}

fn readable(address: u64, length: u64) -> Result<(), i64> {
    if kernel_user_range_readable(address, length) == 0 { Err(EFAULT) } else { Ok(()) }
}

fn writable(address: u64, length: u64) -> Result<(), i64> {
    if kernel_user_range_writable(address, length) == 0 { Err(EFAULT) } else { Ok(()) }
}

/// The ticks of a timeout, or `None` without one.
fn timeout(address: u64) -> Result<Option<u64>, i64> {
    const SECOND: u64 = 1_000_000_000;
    if address == 0 {
        return Ok(None);
    }
    readable(address, 16)?;
    // SAFETY: both words were just checked; they may be unaligned.
    let [seconds, nanoseconds] = unsafe { (address as *const [i64; 2]).read_unaligned() };
    if seconds < 0 || !(0..SECOND as i64).contains(&nanoseconds) {
        return Err(EINVAL);
    }
    let (_, hz, _) = super::clock_entry::clock_snapshot();
    // Nobody waits for more than thirty years.
    let time = (seconds as u64).min(SECOND) * SECOND + nanoseconds as u64;
    Ok(Some(sleep::ticks_for_nanoseconds(time, hz)))
}

fn operate(number: u32, address: u64, count: u64, limit: u64) -> Result<i64, i64> {
    const SIZE: u64 = core::mem::size_of::<Operation>() as u64;
    // Linux takes the count as a 32-bit number.
    let count = count & 0xffff_ffff;
    if count == 0 {
        return Err(EINVAL);
    }
    if count > MOST_OPERATIONS {
        return Err(E2BIG);
    }
    readable(address, count * SIZE)?;
    let limit = timeout(limit)?;
    let table = table();
    let Some(place) = table.place(number, own_space()) else {
        // It was there when the call began to wait.
        return Err(if has_waited() { EIDRM } else { EINVAL });
    };
    let operations = (0..count).map(|index| {
        // SAFETY: the whole list was just checked, and nothing changes it during the
        // call; it may be unaligned.
        unsafe { ((address + index * SIZE) as *const Operation).read_unaligned() }
    });
    let set = table.set(place);
    if operations.clone().any(|operation| usize::from(operation.semaphore) >= set.count) {
        return Err(EFBIG);
    }
    let changes = operations.clone().any(|operation| operation.change != 0);
    check(set, if changes { CHANGE } else { READ })?;
    match table.operate(task_identity::own_pid() as u32, place, operations, now()) {
        Ok(()) => Ok(0),
        Err(Refusal::Error(error)) => Err(error),
        Err(Refusal::Wait(wish)) => {
            wait(wish, limit);
            Err(EAGAIN)
        }
    }
}

#[cfg(target_os = "none")]
fn has_waited() -> bool {
    *crate::process::kernel::wait_word() != 0
}

/// Make the call again when it may succeed, if there is time left.
#[cfg(target_os = "none")]
fn wait(wish: Wish, limit: Option<u64>) {
    use crate::process::{kernel, Awaited};
    kernel::wait_only_for(Awaited::Semaphore(wish));
    kernel::wait_for(limit);
}

/// Outside the kernel nobody else could change anything.
#[cfg(not(target_os = "none"))]
fn has_waited() -> bool {
    false
}

#[cfg(not(target_os = "none"))]
fn wait(_wish: Wish, _limit: Option<u64>) {}

/// How many threads wait for the semaphore to be zero, or else to be larger.
#[cfg(target_os = "none")]
fn waiting(number: u32, semaphore: usize, for_zero: bool) -> i64 {
    crate::process::kernel::count_waiting(|wish| {
        wish.set == number && usize::from(wish.semaphore) == semaphore && (wish.amount == 0) == for_zero
    })
}

#[cfg(not(target_os = "none"))]
fn waiting(_number: u32, _semaphore: usize, _for_zero: bool) -> i64 {
    0
}

/// `struct semid64_ds`.
#[repr(C)]
#[derive(Clone, Copy)]
struct Description {
    key: u32,
    owner: [u32; 2],
    maker: [u32; 2],
    mode: u32,
    sequence: u64,
    reserved: [u64; 2],
    used: u64,
    reserved_too: u64,
    changed: u64,
    reserved_again: u64,
    count: u64,
    reserved_last: [u64; 2],
}

fn control(number: u32, semaphore: u32, command: u32, argument: u64) -> Result<i64, i64> {
    const REMOVE: u32 = 0;
    const SET: u32 = 1;
    const DESCRIBE: u32 = 2;
    const GET_PROCESS: u32 = 11;
    const GET_VALUE: u32 = 12;
    const GET_ALL: u32 = 13;
    const COUNT_WAITING: u32 = 14;
    const COUNT_WAITING_FOR_ZERO: u32 = 15;
    const SET_VALUE: u32 = 16;
    const SET_ALL: u32 = 17;
    const SIZE: u64 = core::mem::size_of::<Description>() as u64;

    let process = task_identity::own_pid() as u32;
    let new_value = argument as i32;
    if command == SET_VALUE && !(0..=MOST).contains(&new_value) {
        return Err(ERANGE);
    }
    let table = table();
    let place = table.place(number, own_space()).ok_or(EINVAL)?;
    let set = *table.set(place);
    let index = semaphore as usize;
    let one = table.of(place).get(index).copied().ok_or(EINVAL);
    match command {
        REMOVE | SET => {
            if command == SET {
                readable(argument, SIZE)?;
            }
            let caller = credentials::caller();
            let may = [set.owner[0], set.maker[0]].contains(&caller.user)
                || namespaces::has(&caller, caller.users, namespaces::CAP_SYS_ADMIN);
            if !may {
                return Err(EPERM);
            }
            if command == REMOVE {
                table.remove(place);
                return Ok(0);
            }
            // SAFETY: just checked; user memory may be unaligned.
            let wanted = unsafe { (argument as *const Description).read_unaligned() };
            let [user, group] = wanted.owner;
            let user = namespaces::outside(Kind::User, user).ok_or(EINVAL)?;
            let group = namespaces::outside(Kind::Group, group).ok_or(EINVAL)?;
            if let Some(set) = table.sets.get_mut(place) {
                *set = Set { owner: [user, group], mode: wanted.mode & 0o777, changed: now(), ..*set };
            }
            Ok(0)
        }
        DESCRIBE => {
            check(&set, READ)?;
            writable(argument, SIZE)?;
            let shown = |[user, group]: [u32; 2]| {
                [namespaces::shown(Kind::User, user), namespaces::shown(Kind::Group, group)]
            };
            let description = Description {
                key: set.key, owner: shown(set.owner), maker: shown(set.maker), mode: set.mode,
                sequence: set.sequence.into(), reserved: [0; 2], used: set.used, reserved_too: 0, changed: set.changed,
                reserved_again: 0, count: set.count as u64, reserved_last: [0; 2],
            };
            // SAFETY: as above.
            unsafe { (argument as *mut Description).write_unaligned(description) };
            Ok(0)
        }
        GET_PROCESS | GET_VALUE | COUNT_WAITING | COUNT_WAITING_FOR_ZERO => {
            check(&set, READ)?;
            let one = one?;
            Ok(match command {
                GET_PROCESS => task_identity::shown(one.process).into(),
                GET_VALUE => one.value.into(),
                _ => waiting(number, index, command == COUNT_WAITING_FOR_ZERO),
            })
        }
        GET_ALL => {
            check(&set, READ)?;
            writable(argument, 2 * set.count as u64)?;
            for (index, semaphore) in table.of(place).iter().enumerate() {
                // SAFETY: as above.
                unsafe { (argument as *mut u16).add(index).write_unaligned(semaphore.value as u16) };
            }
            Ok(0)
        }
        SET_VALUE => {
            one?;
            check(&set, CHANGE)?;
            table.set_value(place, index, new_value, process);
            table.note_change(place);
            Ok(0)
        }
        SET_ALL => {
            check(&set, CHANGE)?;
            readable(argument, 2 * set.count as u64)?;
            // SAFETY: as above.
            let value = |index| i32::from(unsafe { (argument as *const u16).add(index).read_unaligned() });
            if (0..set.count).any(|index| value(index) > MOST) {
                return Err(ERANGE);
            }
            for index in 0..set.count {
                table.set_value(place, index, value(index), process);
            }
            table.note_change(place);
            Ok(0)
        }
        _ => Err(EINVAL),
    }
}

impl Table {
    fn note_change(&mut self, place: usize) {
        if let Some(set) = self.sets.get_mut(place) {
            set.changed = now();
        }
    }
}

pub fn call(frame: &IrqFrame) -> i64 {
    let (a, b, c) = (frame.rdi as u32, frame.rsi, frame.rdx);
    match frame.rax {
        nr::SEMGET => get(a, b as u32, c as u32),
        nr::SEMCTL => control(a, b as u32, c as u32, frame.r10),
        nr::SEMOP => operate(a, b, c, 0),
        _ => operate(a, b, c, frame.r10),
    }
    .unwrap_or_else(|error| error)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    const fn operation(semaphore: u16, change: i16, flags: u16) -> Operation {
        Operation { semaphore, change, flags }
    }

    fn values(table: &Table, place: usize) -> Vec<i32> {
        table.of(place).iter().map(|semaphore| semaphore.value).collect()
    }

    fn table(counts: &[usize]) -> Box<Table> {
        let mut table = Box::new(Table::NEW);
        for &count in counts {
            table.add(Set { count, ..Set::FREE }).unwrap();
        }
        table
    }

    #[test]
    fn a_removed_set_leaves_no_gap_and_its_number_is_not_used_again() {
        let mut table = table(&[2, 1, 3]);
        table.set_value(0, 1, 5, 1);
        table.set_value(2, 2, 7, 1);
        table.remove(1);
        assert_eq!((values(&table, 0), values(&table, 2), table.used), (vec![0, 5], vec![0, 0, 7], 5));
        assert_eq!((table.place(1, 0), table.place(2, 0), table.place(2, 1)), (None, Some(2), None));
        assert_eq!(table.add(Set { count: 1, ..Set::FREE }), Ok(PLACES + 1));
        assert_eq!((values(&table, 1), table.place(PLACES + 1, 0)), (vec![0], Some(1)));
        assert_eq!(table.add(Set { count: SEMAPHORES - 5, ..Set::FREE }), Err(ENOSPC));
    }

    #[test]
    fn operations_happen_together_or_not_at_all() {
        let mut table = table(&[2]);
        let mut run = |operations: &[Operation]| {
            let result = table.operate(9, 0, operations.iter().copied(), 1);
            (result, values(&table, 0), table.undos.iter().filter(|undo| undo.amount != 0).count())
        };
        assert_eq!(run(&[operation(0, 3, 0), operation(1, 1, UNDO)]), (Ok(()), vec![3, 1], 1));
        let wish = Wish { set: 0, semaphore: 1, amount: 2 };
        assert_eq!(run(&[operation(0, -1, UNDO), operation(1, -2, 0)]), (Err(Refusal::Wait(wish)), vec![3, 1], 1));
        assert_eq!(run(&[operation(1, -1, UNDO), operation(0, 0, NO_WAIT)]), (Err(Refusal::Error(EAGAIN)), vec![3, 1], 1));
        assert_eq!(run(&[operation(1, 1, 0), operation(0, i16::MAX, 0)]), (Err(Refusal::Error(ERANGE)), vec![3, 1], 1));
        // The first operation makes the second one possible.
        assert_eq!(run(&[operation(1, -1, UNDO), operation(1, 0, 0)]), (Ok(()), vec![3, 0], 0));
    }

    #[test]
    fn the_end_of_a_process_undoes_its_changes() {
        let mut table = table(&[3]);
        let mut run = |process, change| table.operate(process, 0, [operation(1, change, UNDO)].into_iter(), 1).unwrap();
        run(4, 6);
        run(5, -2);
        run(4, 1);
        table.undo(5, 2);
        assert_eq!(values(&table, 0), [0, 7, 0]);
        table.undo(4, 3);
        table.undo(4, 3);
        assert_eq!((values(&table, 0), table.of(0)[1].process), (vec![0; 3], 4));
        // A set value counts for good, and no value goes below zero.
        table.operate(4, 0, [operation(0, 1, UNDO), operation(2, 2, UNDO), operation(2, -1, 0)].into_iter(), 1).unwrap();
        table.set_value(0, 0, 8, 1);
        table.undo(4, 4);
        assert_eq!(values(&table, 0), [8, 0, 0]);
    }

    #[test]
    fn a_wait_ends_when_the_semaphore_allows_it_or_is_gone() {
        let mut table = table(&[1]);
        let (more, zero) = (Wish { set: 0, semaphore: 0, amount: 2 }, Wish { set: 0, semaphore: 0, amount: 0 });
        let may = |table: &Table| [table.may_go_on(&more, 0), table.may_go_on(&zero, 0)];
        assert_eq!(may(&table), [false, true]);
        table.set_value(0, 0, 1, 1);
        assert_eq!(may(&table), [false, false]);
        table.set_value(0, 0, 2, 1);
        assert_eq!(may(&table), [true, false]);
        table.remove(0);
        assert_eq!(may(&table), [true, true]);
    }
}
