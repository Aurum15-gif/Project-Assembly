//! The mounts of private views of the files, which Linux calls mount namespaces.
//!
//! Most processes share the first view. It needs no table: the disk is its root,
//! and `/proc`, `/sys` and `/dev` are where paths look for them. A process that
//! wants its own view gets a copy of these as entries here, which it can change.
//! `syscall::view` follows paths through them.
//!
//! Only a descriptor knows through which mount its file was found. For the others, such
//! as a working directory or the rules for a file, it is the nearest one above it. If two mounts of a view show the same directory, the
//! outer one counts, or the later one if neither is below the other.

use crate::syscall::places::Place;

/// The most mounts that all views have together.
const MOST: usize = 512;

const EPERM: i64 = -1;
const EBUSY: i64 = -16;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// How a mount can be used, with the numbers of `mount`.
pub const READ_ONLY: u32 = 1;
pub const NO_SET_ID: u32 = 2;
pub const NO_DEVICES: u32 = 4;
pub const NO_EXECUTE: u32 = 8;
pub const RULES: u32 = READ_ONLY | NO_SET_ID | NO_DEVICES | NO_EXECUTE;
/// It came from a view of other users, who may hide something with it.
const LOCKED: u32 = 1 << 30;
/// The same for its rules.
const RULES_LOCKED: u32 = 1 << 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mount {
    /// The view that has it. Zero if this entry is free.
    space: u32,
    pub number: u32,
    /// The number of the mount with the place that this one covers. Zero for the
    /// first one of a view.
    pub above: u32,
    pub flags: u32,
    pub covered: Place,
    pub root: Place,
    /// The number of its copy while mounts are copied.
    copy: u32,
}

impl Mount {
    const FREE: Self = Self { space: 0, number: 0, above: 0, flags: 0, covered: Place::TOP, root: Place::TOP, copy: 0 };

    pub fn is_of(&self, space: u32) -> bool {
        self.space == space
    }

    /// The locked rules that it would not have any more with these.
    fn lost_rules(&self, rules: u32) -> u32 {
        if self.flags & RULES_LOCKED != 0 { self.flags & RULES & !rules } else { 0 }
    }
}

pub struct Table {
    /// In the order in which they were made.
    mounts: [Mount; MOST],
    used: usize,
    last: u32,
}

impl Table {
    pub const NEW: Self = Self { mounts: [Mount::FREE; MOST], used: 0, last: 0 };

    pub fn all(&self) -> &[Mount] {
        self.mounts.get(..self.used).unwrap_or(&[])
    }

    fn all_mut(&mut self) -> &mut [Mount] {
        self.mounts.get_mut(..self.used).unwrap_or(&mut [])
    }

    pub fn of(&self, space: u32) -> impl DoubleEndedIterator<Item = &Mount> {
        self.all().iter().filter(move |mount| mount.space == space)
    }

    pub fn find(&self, number: u32) -> Option<Mount> {
        self.all().iter().find(|mount| mount.number == number).copied()
    }

    /// The mount that covers a place of another one.
    pub fn covering(&self, above: u32, place: Place) -> Option<Mount> {
        self.all().iter().rev().find(|mount| mount.above == above && mount.covered == place).copied()
    }

    /// The mount that begins with this place. Of several it is one that is not below
    /// another of them, so that a container's root stays its root.
    pub fn starting(&self, space: u32, place: Place) -> Option<Mount> {
        self.of(space).rev().find(|mount| mount.root == place && !self.is_repeated(mount)).copied()
    }

    /// Whether a mount is below one that begins with the same place.
    fn is_repeated(&self, mount: &Mount) -> bool {
        let mut at = *mount;
        for _ in 0..=MOST {
            match self.find(at.above) {
                Some(above) if above.root == mount.root => return true,
                Some(above) => at = above,
                None => return false,
            }
        }
        false
    }

    fn add(&mut self, mount: Mount) -> Result<u32, i64> {
        self.last = self.last.checked_add(1).unwrap_or(1);
        *self.mounts.get_mut(self.used).ok_or(ENOSPC)? = Mount { number: self.last, ..mount };
        self.used += 1;
        Ok(self.last)
    }

    /// Keep the mounts for which this is true.
    fn keep(&mut self, is_kept: impl Fn(&Mount) -> bool) {
        let mut kept = 0;
        for place in 0..self.used {
            let Some(&mount) = self.mounts.get(place) else { break };
            if is_kept(&mount) {
                if let Some(slot) = self.mounts.get_mut(kept) {
                    *slot = mount;
                }
                kept += 1;
            }
        }
        self.used = kept;
    }

    /// Forget views that nobody has any more.
    pub fn keep_views(&mut self, is_used: impl Fn(u32) -> bool) {
        self.keep(|mount| is_used(mount.space));
    }

    /// Whether a mount is this one or below it.
    fn is_below(&self, mut number: u32, top: u32) -> bool {
        for _ in 0..=MOST {
            if number == top {
                return true;
            }
            match self.find(number) {
                Some(mount) if mount.above != 0 => number = mount.above,
                _ => return false,
            }
        }
        false
    }

    /// Begin a view with one mount, and return its number.
    pub fn begin(&mut self, space: u32, root: Place) -> Result<u32, i64> {
        self.add(Mount { space, root, ..Mount::FREE })
    }

    /// Give a new view the mounts of another one. With other users they cannot
    /// take them apart.
    pub fn copy_view(&mut self, from: u32, to: u32, other_users: bool) -> Result<(), i64> {
        let first = self.of(from).find(|mount| mount.above == 0).copied().ok_or(EINVAL)?;
        let done = self.copy(first, Mount { space: to, ..Mount::FREE }, true, other_users);
        if done.is_err() {
            self.keep(|mount| mount.space != to);
        }
        done
    }

    /// Copy a mount to the view and place in `to`, and with `below` those on it.
    fn copy(&mut self, from: Mount, to: Mount, below: bool, lock: bool) -> Result<(), i64> {
        let lock = if lock { LOCKED | RULES_LOCKED } else { 0 };
        let end = self.used;
        let first = self.add(Mount { root: from.root, flags: from.flags & !LOCKED | lock & RULES_LOCKED, ..to })?;
        for place in 0..end {
            let Some(&mount) = self.all().get(place) else { break };
            let copy = if mount.number == from.number {
                first
            } else if below && mount.space == from.space && self.is_below(mount.number, from.number) {
                self.add(Mount { space: to.space, flags: mount.flags | lock, ..mount })?
            } else {
                continue;
            };
            if let Some(slot) = self.mounts.get_mut(place) {
                slot.copy = copy;
            }
        }
        for place in end + 1..self.used {
            let above = self.all().get(place).and_then(|mount| self.find(mount.above)).ok_or(EINVAL)?.copy;
            if let Some(slot) = self.mounts.get_mut(place) {
                slot.above = above;
            }
        }
        Ok(())
    }

    /// Mount something new on a place.
    pub fn mount(&mut self, above: Mount, covered: Place, root: Place, flags: u32) -> Result<u32, i64> {
        self.add(Mount { space: above.space, above: above.number, covered, root, flags, ..Mount::FREE })
    }

    /// Show a place of a mount at another place too. With `below` this includes
    /// what is mounted there. `is_inside` tells whether a place is below another.
    pub fn bind(
        &mut self, from: Mount, root: Place, above: Mount, covered: Place, below: bool,
        is_inside: impl Fn(Place, Place) -> bool,
    ) -> Result<(), i64> {
        let old = self.used;
        // Only what is on this part of the mount belongs to the copy.
        let other = |table: &Self, mount: &Mount| {
            let mut mount = *mount;
            while mount.above != from.number {
                match table.find(mount.above) {
                    Some(next) => mount = next,
                    None => return false,
                }
            }
            !is_inside(mount.covered, root)
        };
        let is_on_it = |table: &Self, mount: &Mount| {
            mount.number != from.number && mount.space == from.space && table.is_below(mount.number, from.number)
                && !other(table, mount)
        };
        if !below && self.all().iter().any(|mount| mount.flags & LOCKED != 0 && is_on_it(self, mount)) {
            return Err(EINVAL);
        }
        let done = self.copy(
            from, Mount { space: above.space, above: above.number, covered, ..Mount::FREE }, below, false,
        );
        if done.is_err() {
            self.used = old;
            return done;
        }
        let Some(first) = self.mounts.get_mut(old) else { return Err(EINVAL) };
        first.root = root;
        let first = first.number;
        // Drop the copies of what is elsewhere on the mount, with all on them.
        while let Some(wrong) = self.all().iter().skip(old + 1)
            .find(|mount| mount.above == first && !is_inside(mount.covered, root)).copied()
        {
            self.remove_tree(wrong.number);
        }
        Ok(())
    }

    fn remove_tree(&mut self, top: u32) {
        for mount in 0..self.used {
            let is_below = self.all().get(mount).is_some_and(|mount| self.is_below(mount.number, top));
            if let Some(mount) = self.mounts.get_mut(mount).filter(|_| is_below) {
                // It still has its number for those that are looked at next.
                mount.space = 0;
            }
        }
        self.keep(|mount| mount.space != 0);
    }

    /// Add rules to a mount and take others away, and with `below` for those on it
    /// too. Either all of them change or none.
    pub fn change_rules(&mut self, top: u32, add: u32, take: u32, below: bool) -> Result<(), i64> {
        for is_change in [false, true] {
            for place in 0..self.used {
                let Some(&mount) = self.all().get(place) else { break };
                if mount.number != top && !(below && self.is_below(mount.number, top)) {
                    continue;
                }
                let rules = mount.flags & !take | add;
                if is_change {
                    self.set_rules(mount.number, rules)?;
                } else if mount.lost_rules(rules) != 0 {
                    return Err(EPERM);
                }
            }
        }
        Ok(())
    }

    /// Change the rules of a mount.
    pub fn set_rules(&mut self, number: u32, rules: u32) -> Result<(), i64> {
        let mount = self.all_mut().iter_mut().find(|mount| mount.number == number).ok_or(EINVAL)?;
        if mount.lost_rules(rules) != 0 {
            return Err(EPERM);
        }
        mount.flags = mount.flags & !RULES | rules & RULES;
        Ok(())
    }

    /// Take a mount away. `below` includes those on it.
    pub fn unmount(&mut self, mount: Mount, below: bool) -> Result<(), i64> {
        if mount.above == 0 || mount.flags & LOCKED != 0 {
            return Err(EINVAL);
        }
        if !below && self.all().iter().any(|other| other.above == mount.number) {
            return Err(EBUSY);
        }
        self.remove_tree(mount.number);
        Ok(())
    }

    /// Move a mount to another place.
    pub fn move_to(&mut self, mount: Mount, above: Mount, covered: Place) -> Result<(), i64> {
        if mount.above == 0 || mount.flags & LOCKED != 0 || self.is_below(above.number, mount.number) {
            return Err(EINVAL);
        }
        // The last one counts if several cover the same place.
        self.keep(|other| other.number != mount.number);
        *self.mounts.get_mut(self.used).ok_or(ENOSPC)? = Mount { above: above.number, covered, ..mount };
        self.used += 1;
        Ok(())
    }

    /// Make `new` the first mount instead of `old`, which goes to a place on it.
    pub fn pivot(&mut self, old: Mount, new: Mount, above: Mount, covered: Place) -> Result<(), i64> {
        if new.number == old.number {
            return Err(EBUSY);
        }
        if new.above == 0 || new.flags & LOCKED != 0 || !self.is_below(new.number, old.number)
            || !self.is_below(above.number, new.number)
        {
            return Err(EINVAL);
        }
        for mount in self.all_mut() {
            if mount.number == new.number {
                (mount.above, mount.covered) = (old.above, old.covered);
                mount.flags |= old.flags & LOCKED;
            } else if mount.number == old.number {
                (mount.above, mount.covered) = (above.number, covered);
                mount.flags &= !LOCKED;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VIEW: u32 = 7;

    fn row(number: u64) -> Place {
        Place::Disk(number)
    }

    /// Places with larger numbers are inside those that divide them.
    fn is_inside(place: Place, top: Place) -> bool {
        matches!((place, top), (Place::Disk(place), Place::Disk(top)) if place % top == 0)
    }

    /// A disk with something on 2, and on that again on 30.
    fn table() -> (Box<Table>, Mount, Mount, Mount) {
        let mut table = Box::new(Table::NEW);
        let disk = table.begin(VIEW, row(1)).unwrap();
        let disk = table.find(disk).unwrap();
        let first = table.mount(disk, row(2), row(10), 0).unwrap();
        let first = table.find(first).unwrap();
        let second = table.mount(first, row(30), row(100), READ_ONLY).unwrap();
        let second = table.find(second).unwrap();
        (table, disk, first, second)
    }

    /// What is where in a view, from the first mount on.
    fn shown(table: &Table, space: u32) -> Vec<(u64, u64, u64)> {
        let number = |place| if let Place::Disk(row) = place { row } else { 0 };
        table.of(space).map(|mount| {
            let above = table.find(mount.above).map_or(0, |above| number(above.root));
            (above, number(mount.covered), number(mount.root))
        }).collect()
    }

    #[test]
    fn a_copied_view_is_the_same_and_independent() {
        let (mut table, _, first, _) = table();
        table.copy_view(VIEW, 8, false).unwrap();
        assert_eq!(shown(&table, 8), [(0, 0, 1), (1, 2, 10), (10, 30, 100)]);
        table.unmount(first, true).unwrap();
        assert_eq!(shown(&table, VIEW), [(0, 0, 1)]);
        assert_eq!(shown(&table, 8), [(0, 0, 1), (1, 2, 10), (10, 30, 100)]);
        table.keep_views(|space| space == VIEW);
        assert_eq!(shown(&table, 8), []);
    }

    #[test]
    fn other_users_cannot_take_a_view_apart() {
        let (mut table, ..) = table();
        table.copy_view(VIEW, 8, true).unwrap();
        let find = |table: &Table, root| table.starting(8, row(root)).unwrap();
        let (disk, first, second) = (find(&table, 1), find(&table, 10), find(&table, 100));
        assert_eq!(table.unmount(first, true), Err(EINVAL));
        assert_eq!(table.move_to(first, disk, row(5)), Err(EINVAL));
        assert_eq!(table.set_rules(second.number, 0), Err(EPERM));
        assert_eq!(table.set_rules(second.number, READ_ONLY | NO_DEVICES), Ok(()));
        // Nor see what a mount hides.
        assert_eq!(table.bind(disk, row(1), disk, row(5), false, is_inside), Err(EINVAL));
        assert_eq!(table.bind(disk, row(1), disk, row(5), true, is_inside), Ok(()));
    }

    #[test]
    fn rules_change_for_all_mounts_or_none() {
        let (mut table, disk, first, second) = table();
        let rules = |table: &Table, space| table.of(space).map(|mount| mount.flags & RULES).collect::<Vec<_>>();
        table.change_rules(first.number, NO_DEVICES, 0, false).unwrap();
        assert_eq!(rules(&table, VIEW), [0, NO_DEVICES, READ_ONLY]);
        table.change_rules(first.number, NO_EXECUTE, NO_DEVICES, true).unwrap();
        assert_eq!(rules(&table, VIEW), [0, NO_EXECUTE, READ_ONLY | NO_EXECUTE]);
        table.copy_view(VIEW, 8, true).unwrap();
        let top = table.starting(8, disk.root).unwrap().number;
        assert_eq!(table.change_rules(top, NO_SET_ID, READ_ONLY, true), Err(EPERM));
        assert_eq!(rules(&table, 8), rules(&table, VIEW));
        table.change_rules(second.number, 0, READ_ONLY, true).unwrap();
        assert_eq!(rules(&table, VIEW), [0, NO_EXECUTE, NO_EXECUTE]);
    }

    #[test]
    fn a_bound_directory_takes_only_what_is_mounted_in_it() {
        let (mut table, disk, first, _) = table();
        table.mount(disk, row(3), row(1000), 0).unwrap();
        table.bind(disk, row(2), first, row(50), true, is_inside).unwrap();
        assert_eq!(
            shown(&table, VIEW),
            [(0, 0, 1), (1, 2, 10), (10, 30, 100), (1, 3, 1000), (10, 50, 2), (2, 2, 10), (10, 30, 100)]
        );
        table.bind(disk, row(2), first, row(70), false, is_inside).unwrap();
        assert_eq!(shown(&table, VIEW).last(), Some(&(10, 70, 2)));
    }

    #[test]
    fn the_last_mount_on_a_place_counts() {
        let (mut table, disk, first, _) = table();
        let later = table.mount(disk, row(2), row(20), 0).unwrap();
        let later = table.find(later).unwrap();
        assert_eq!(table.covering(disk.number, row(2)), Some(later));
        table.unmount(later, false).unwrap();
        assert_eq!(table.covering(disk.number, row(2)), Some(first));
        assert_eq!(table.unmount(first, false), Err(EBUSY));
        assert_eq!(table.unmount(disk, true), Err(EINVAL));
    }

    #[test]
    fn another_root_puts_the_old_one_below() {
        let (mut table, disk, first, second) = table();
        assert_eq!(table.pivot(disk, disk, disk, row(2)), Err(EBUSY));
        assert_eq!(table.pivot(disk, second, first, row(50)), Err(EINVAL));
        table.pivot(disk, first, first, row(50)).unwrap();
        assert_eq!(shown(&table, VIEW), [(10, 50, 1), (0, 0, 10), (10, 30, 100)]);
        let old = table.find(disk.number).unwrap();
        table.unmount(old, true).unwrap();
        assert_eq!(shown(&table, VIEW), [(0, 0, 10), (10, 30, 100)]);
    }

    #[test]
    fn a_full_table_changes_nothing() {
        let (mut table, disk, ..) = table();
        while table.used < MOST - 1 {
            table.mount(disk, row(3), row(1000), 0).unwrap();
        }
        assert_eq!(table.copy_view(VIEW, 8, false), Err(ENOSPC));
        assert_eq!(table.bind(disk, row(1), disk, row(5), true, is_inside), Err(ENOSPC));
        assert_eq!(table.used, MOST - 1);
    }
}
