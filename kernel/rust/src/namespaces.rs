//! Private views, which Linux calls namespaces. A process can leave the users,
//! the network or the shared memory of the computer for its own.
//!
//! In a namespace of users a program has every right, but only over what
//! belongs to that namespace. The kernel stores users and groups as the whole
//! computer knows them. A map gives them other numbers inside, and who is not
//! in the map is shown as nobody.

/// The number of each namespace that exists from the start.
const FIRST: u32 = 0;
pub const SPACES: usize = 128;
/// The most ranges in a map.
const RANGES: usize = 5;
const MOST_LEVELS: u8 = 32;
/// The user and group that stand for everyone without a number.
pub const NOBODY: u32 = 65534;

const CAP_SETGID: u32 = 6;
const CAP_SETUID: u32 = 7;
pub const CAP_SYS_ADMIN: u32 = 21;
const CAP_SETFCAP: u32 = 31;

const EPERM: i64 = -1;
const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;

/// Flags of `clone` and `unshare`.
pub const NEW_USERS: u64 = 0x1000_0000;
pub const NEW_MOUNTS: u64 = 0x0002_0000;
pub const NEW_NETWORK: u64 = 0x4000_0000;
pub const NEW_IPC: u64 = 0x0800_0000;
pub const NEW_PROCESSES: u64 = 0x2000_0000;

/// A network, or a view of the files; see `mounts`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Network {
    pub number: u32,
    /// The namespace of users whose rights count for it.
    pub users: u32,
}

impl Network {
    pub const FIRST: Self = Self { number: FIRST, users: FIRST };
}

/// The namespaces of a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespaces {
    pub users: u32,
    pub network: Network,
    pub mounts: Network,
    /// Whose System V semaphores and memory it can use; see `syscall::ipc`.
    pub ipc: u32,
    /// Where new processes go. The process itself stays in its own; see
    /// `process::spaces`.
    pub processes: u32,
}

impl Namespaces {
    pub const FIRST: Self = Self { users: FIRST, network: Network::FIRST, mounts: Network::FIRST, ipc: FIRST, processes: FIRST };
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    User,
    Group,
}

/// `count` numbers from `inside` on, and what the computer calls them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub inside: u32,
    pub outside: u32,
    pub count: u32,
}

impl Range {
    const NONE: Self = Self { inside: 0, outside: 0, count: 0 };
}

/// The number that belongs to `id` in a range that starts elsewhere.
fn moved(id: u32, from: u32, to: u32, count: u32) -> Option<u32> {
    id.checked_sub(from).filter(|&offset| offset < count)?.checked_add(to)
}

#[derive(Clone, Copy)]
struct Map {
    ranges: [Range; RANGES],
    used: usize,
}

impl Map {
    const NONE: Self = Self { ranges: [Range::NONE; RANGES], used: 0 };

    fn ranges(&self) -> &[Range] {
        self.ranges.get(..self.used).unwrap_or(&[])
    }

    fn add(&mut self, new: Range) -> Result<(), i64> {
        let overlap = |a: u32, b: u32, other: u32| a < b.saturating_add(other) && b < a.saturating_add(new.count);
        let is_wrong = |start: u32| start == u32::MAX || start.checked_add(new.count).is_none();
        if new.count == 0 || is_wrong(new.inside) || is_wrong(new.outside)
            || self.ranges().iter().any(|old| {
                overlap(new.inside, old.inside, old.count) || overlap(new.outside, old.outside, old.count)
            })
        {
            return Err(EINVAL);
        }
        *self.ranges.get_mut(self.used).ok_or(EINVAL)? = new;
        self.used += 1;
        Ok(())
    }

    /// Read lines with three numbers: the first inside, the first in the
    /// namespace above, and how many.
    fn read(text: &[u8]) -> Result<Self, i64> {
        let text = text.strip_suffix(b"\n").unwrap_or(text);
        let mut map = Self::NONE;
        for line in text.split(|&byte| byte == b'\n') {
            let mut numbers = line.split(u8::is_ascii_whitespace).filter(|word| !word.is_empty()).map(number);
            let mut next = || numbers.next().flatten().ok_or(EINVAL);
            let range = Range { inside: next()?, outside: next()?, count: next()? };
            if numbers.next().is_some() {
                return Err(EINVAL);
            }
            map.add(range)?;
        }
        Ok(map)
    }
}

fn number(word: &[u8]) -> Option<u32> {
    word.iter().try_fold(0u32, |number, &byte| match byte {
        b'0'..=b'9' => number.checked_mul(10)?.checked_add(u32::from(byte - b'0')),
        _ => None,
    })
}

#[derive(Clone, Copy)]
struct Users {
    /// Zero if this place is free.
    number: u32,
    above: u32,
    /// How many are above it.
    level: u8,
    /// Who made it has every right over it.
    owner: u32,
    users: Map,
    groups: Map,
    /// Programs may change the list of their groups once the groups have a map.
    may_set_groups: bool,
    /// Who made it could give files rights, and so may map the root user.
    may_map_root: bool,
}

impl Users {
    const FREE: Self = Self {
        number: 0, above: 0, level: 0, owner: 0, users: Map::NONE, groups: Map::NONE, may_set_groups: false,
        may_map_root: false,
    };

    fn map(&self, kind: Kind) -> &Map {
        match kind {
            Kind::User => &self.users,
            Kind::Group => &self.groups,
        }
    }
}

/// Who asks for something.
#[derive(Clone, Copy, Debug)]
pub struct Caller {
    /// The namespace of the caller.
    pub users: u32,
    pub user: u32,
    pub group: u32,
    pub capabilities: u64,
}

struct Table {
    spaces: [Users; SPACES],
    /// The last number given to a namespace of any kind.
    last: u32,
}

impl Table {
    const NEW: Self = Self { spaces: [Users::FREE; SPACES], last: 0 };

    /// `None` for the first namespace, which has no map.
    fn find(&self, number: u32) -> Option<&Users> {
        self.spaces.iter().find(|space| number != FIRST && space.number == number)
    }

    fn find_mut(&mut self, number: u32) -> Option<&mut Users> {
        self.spaces.iter_mut().find(|space| number != FIRST && space.number == number)
    }

    fn new_number(&mut self) -> u32 {
        self.last = self.last.checked_add(1).unwrap_or(1);
        self.last
    }

    /// What the computer calls a user or group of a namespace.
    fn outside(&self, space: u32, kind: Kind, id: u32) -> Option<u32> {
        if space == FIRST {
            return Some(id).filter(|&id| id != u32::MAX);
        }
        self.find(space)?.map(kind).ranges().iter().find_map(|range| moved(id, range.inside, range.outside, range.count))
    }

    fn inside(&self, space: u32, kind: Kind, id: u32) -> Option<u32> {
        if space == FIRST {
            return Some(id).filter(|&id| id != u32::MAX);
        }
        self.find(space)?.map(kind).ranges().iter().find_map(|range| moved(id, range.outside, range.inside, range.count))
    }

    /// Whether the caller has a right over a namespace: its own, or one below
    /// which it made or has the right over.
    fn has(&self, caller: &Caller, mut space: u32, capability: u32) -> bool {
        for _ in 0..=MOST_LEVELS {
            if space == caller.users {
                return caller.capabilities & 1 << capability != 0;
            }
            let Some(users) = self.find(space) else { return false };
            if users.above == caller.users && users.owner == caller.user {
                return true;
            }
            space = users.above;
        }
        false
    }

    /// A namespace below the caller's. `is_used` tells whether a process is in
    /// one, because those without any are forgotten here.
    fn add(&mut self, caller: &Caller, is_used: impl Fn(u32) -> bool) -> Result<u32, i64> {
        self.inside(caller.users, Kind::User, caller.user).ok_or(EPERM)?;
        self.inside(caller.users, Kind::Group, caller.group).ok_or(EPERM)?;
        let (level, may_set_groups) =
            self.find(caller.users).map_or((0, true), |above| (above.level, above.may_set_groups));
        if level >= MOST_LEVELS {
            return Err(ENOSPC);
        }
        let is_free = |space: &Users| {
            space.number == 0 || space.number != caller.users && !is_used(space.number)
                && !self.spaces.iter().any(|other| other.number != 0 && other.above == space.number)
        };
        let place = self.spaces.iter().position(is_free).ok_or(ENOSPC)?;
        let number = self.new_number();
        *self.spaces.get_mut(place).ok_or(ENOSPC)? = Users {
            number, above: caller.users, level: level + 1, owner: caller.user, may_set_groups,
            may_map_root: caller.capabilities & 1 << CAP_SETFCAP != 0, ..Users::FREE
        };
        Ok(number)
    }

    /// Give a namespace the map of its users or groups, which stays.
    fn set_map(&mut self, space: u32, kind: Kind, text: &[u8], caller: &Caller) -> Result<(), i64> {
        let &users = self.find(space).ok_or(EPERM)?;
        if ![space, users.above].contains(&caller.users) || users.map(kind).used != 0
            || !self.has(caller, space, CAP_SYS_ADMIN)
        {
            return Err(EPERM);
        }
        let mut map = Map::read(text)?;
        let has_root = map.ranges().iter().any(|range| range.outside == 0);
        let may_map_root =
            if caller.users == space { users.may_map_root } else { self.has(caller, users.above, CAP_SETFCAP) };
        if kind == Kind::User && has_root && !may_map_root {
            return Err(EPERM);
        }
        // Everybody may map oneself, but not leave a group by it.
        let is_own = match *map.ranges() {
            [Range { outside, count: 1, .. }] if users.owner == caller.user => {
                let outside = self.outside(users.above, kind, outside);
                match kind {
                    Kind::User => outside == Some(caller.user),
                    Kind::Group => !users.may_set_groups && outside == Some(caller.group),
                }
            }
            _ => false,
        };
        let capability = if kind == Kind::User { CAP_SETUID } else { CAP_SETGID };
        if !is_own && !self.has(caller, users.above, capability) {
            return Err(EPERM);
        }
        for range in map.ranges.iter_mut().take(map.used) {
            let last = self.outside(users.above, kind, range.outside + (range.count - 1)).ok_or(EPERM)?;
            let first = self.outside(users.above, kind, range.outside).ok_or(EPERM)?;
            // One range above has to hold all of it.
            if last.checked_sub(first) != Some(range.count - 1) {
                return Err(EPERM);
            }
            range.outside = first;
        }
        let users = self.find_mut(space).ok_or(EPERM)?;
        match kind {
            Kind::User => users.users = map,
            Kind::Group => users.groups = map,
        }
        Ok(())
    }

    /// `/proc/self/setgroups`, which only takes the right away.
    fn write_group_rule(&mut self, space: u32, text: &[u8]) -> Result<(), i64> {
        let allow = match text.trim_ascii_end() {
            b"allow" => true,
            b"deny" => false,
            _ => return Err(EINVAL),
        };
        let Some(users) = self.find_mut(space) else { return if allow { Ok(()) } else { Err(EPERM) } };
        if allow != users.may_set_groups && (allow || users.groups.used != 0) {
            return Err(EPERM);
        }
        users.may_set_groups = allow;
        Ok(())
    }

    /// A range of a map as a program in the namespace `reader` sees it.
    fn shown_range(&self, space: u32, kind: Kind, index: usize, reader: u32) -> Option<Range> {
        let Some(users) = self.find(space) else {
            return Some(Range { inside: 0, outside: 0, count: u32::MAX }).filter(|_| space == FIRST && index == 0);
        };
        let range = *users.map(kind).ranges().get(index)?;
        let reader = if reader == space { users.above } else { reader };
        Some(Range { outside: self.inside(reader, kind, range.outside).unwrap_or(u32::MAX), ..range })
    }
}

static mut TABLE: Table = Table::NEW;

fn table() -> &'static mut Table {
    // SAFETY: system calls run one at a time, and no caller keeps this
    // reference while it calls something that takes another one.
    unsafe { &mut *core::ptr::addr_of_mut!(TABLE) }
}

/// Those of the running process.
#[cfg_attr(target_os = "none", link_section = ".bss.process_state")]
static mut OWN: Namespaces = Namespaces::FIRST;

pub fn own() -> Namespaces {
    // SAFETY: system calls run one at a time.
    unsafe { (&raw const OWN).read_volatile() }
}

pub fn set_own(namespaces: Namespaces) {
    // SAFETY: as for `own`.
    unsafe { (&raw mut OWN).write_volatile(namespaces) };
}

/// The namespaces for a process that gets those of the flags new. The caller
/// has checked that no other flag asks for one.
pub fn fresh(flags: u64, caller: &Caller, is_used: impl Fn(u32) -> bool) -> Result<Namespaces, i64> {
    let table = table();
    let mut new = own();
    let mut maker = *caller;
    if flags & NEW_USERS != 0 {
        new.users = table.add(caller, is_used)?;
        maker = Caller { users: new.users, capabilities: u64::MAX, ..maker };
    }
    if flags & (NEW_NETWORK | NEW_IPC | NEW_PROCESSES | NEW_MOUNTS) != 0 && !table.has(&maker, new.users, CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    if flags & NEW_NETWORK != 0 {
        new.network = Network { number: table.new_number(), users: new.users };
    }
    if flags & NEW_MOUNTS != 0 {
        new.mounts = Network { number: table.new_number(), users: new.users };
    }
    if flags & NEW_IPC != 0 {
        new.ipc = table.new_number();
    }
    if flags & NEW_PROCESSES != 0 {
        new.processes = table.new_number();
    }
    Ok(new)
}

/// What the computer calls a user or group that a program names.
pub fn outside(kind: Kind, id: u32) -> Option<u32> {
    table().outside(own().users, kind, id)
}

/// The number that the program has for a user or group.
pub fn inside(kind: Kind, id: u32) -> Option<u32> {
    table().inside(own().users, kind, id)
}

/// The same, with a number for everyone.
pub fn shown(kind: Kind, id: u32) -> u32 {
    shown_to(own().users, kind, id)
}

pub fn shown_to(users: u32, kind: Kind, id: u32) -> u32 {
    table().inside(users, kind, id).unwrap_or(NOBODY)
}

/// The same for the real, effective and saved user, and then the groups.
pub fn shown_ids(ids: [u32; 6]) -> [u32; 6] {
    let [real, effective, saved, groups @ ..] = ids;
    let [a, b, c] = [real, effective, saved].map(|id| shown(Kind::User, id));
    let [d, e, f] = groups.map(|id| shown(Kind::Group, id));
    [a, b, c, d, e, f]
}

pub fn has(caller: &Caller, users: u32, capability: u32) -> bool {
    table().has(caller, users, capability)
}

pub fn set_map(users: u32, kind: Kind, text: &[u8], caller: &Caller) -> Result<(), i64> {
    table().set_map(users, kind, text, caller)
}

pub fn write_group_rule(users: u32, text: &[u8]) -> Result<(), i64> {
    table().write_group_rule(users, text)
}

/// What the file for that rule tells.
pub fn group_rule(users: u32) -> &'static [u8] {
    if table().find(users).is_none_or(|users| users.may_set_groups) { b"allow\n" } else { b"deny\n" }
}

/// Whether programs in the caller's namespace may change the list of their
/// groups, if they have the right to.
pub fn may_set_groups() -> bool {
    table().find(own().users).is_none_or(|users| users.may_set_groups && users.groups.used != 0)
}

pub fn shown_range(users: u32, kind: Kind, index: usize) -> Option<Range> {
    table().shown_range(users, kind, index, own().users)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::boxed::Box;

    const ALL: u64 = u64::MAX;
    const USER: Caller = Caller { users: FIRST, user: 1000, group: 1000, capabilities: 0 };
    const ROOT: Caller = Caller { users: FIRST, user: 0, group: 0, capabilities: ALL };

    fn table() -> Box<Table> {
        Box::new(Table::NEW)
    }

    /// A new namespace, and its maker inside.
    fn enter(table: &mut Table, caller: Caller) -> Caller {
        let users = table.add(&caller, |_| true).unwrap();
        Caller { users, capabilities: ALL, ..caller }
    }

    #[test]
    fn a_map_is_read_like_linux_reads_it() {
        for text in [
            &b""[..], b"\n", b"x", b"0 0", b"0 0 0", b"0 0 1 2", b"0 0 1\n0 5 1", b"0 0 1\n\n1 1 1", b"0 0 4294967296",
            b"0 0 1x", b"-1 0 1", b"4294967295 0 1", b"4294967294 0 2", b"0 5 2\n9 6 1", b"0 0 1 \n1 1 1\n2 2 1\n3 3 1\n4 4 1\n5 5 1",
        ] {
            assert_eq!(Map::read(text).err(), Some(EINVAL), "{:?}", core::str::from_utf8(text));
        }
        let map = Map::read(b"  0\t1000 1 \n1 100000 65536\n").ok().unwrap();
        assert_eq!(map.ranges(), [
            Range { inside: 0, outside: 1000, count: 1 }, Range { inside: 1, outside: 100_000, count: 65536 },
        ]);
    }

    #[test]
    fn a_user_can_only_map_itself() {
        let mut table = table();
        let me = enter(&mut table, USER);
        assert_eq!(table.inside(me.users, Kind::User, 1000), None);
        for text in [&b"1 5 1"[..], b"0 0 1", b"0 1000 2", b"0 0 4294967295"] {
            assert_eq!(table.set_map(me.users, Kind::User, text, &me), Err(EPERM));
        }
        assert_eq!(table.set_map(me.users, Kind::User, b"7 1000 1", &me), Ok(()));
        assert_eq!(table.set_map(me.users, Kind::User, b"7 1000 1", &me), Err(EPERM));
        assert_eq!(table.inside(me.users, Kind::User, 1000), Some(7));
        assert_eq!(table.outside(me.users, Kind::User, 7), Some(1000));
        assert_eq!((table.inside(me.users, Kind::User, 0), table.outside(me.users, Kind::User, 0)), (None, None));
        // Outside it, only the owner and root may.
        let other = Caller { user: 1001, ..USER };
        assert_eq!(table.set_map(me.users, Kind::Group, b"0 1000 1", &other), Err(EPERM));
        assert_eq!(table.set_map(me.users, Kind::Group, b"0 1000 2", &ROOT), Ok(()));
        assert_eq!(table.set_map(FIRST, Kind::User, b"0 0 1", &ROOT), Err(EPERM));
    }

    #[test]
    fn a_group_is_mapped_after_the_list_was_given_up() {
        let mut table = table();
        let me = enter(&mut table, USER);
        assert_eq!(table.set_map(me.users, Kind::Group, b"0 1000 1", &me), Err(EPERM));
        for text in [&b""[..], b"den", b"denyx"] {
            assert_eq!(table.write_group_rule(me.users, text), Err(EINVAL));
        }
        assert_eq!(table.write_group_rule(me.users, b"allow"), Ok(()));
        assert_eq!(table.write_group_rule(me.users, b"deny\n"), Ok(()));
        assert_eq!(table.write_group_rule(me.users, b"allow"), Err(EPERM));
        assert_eq!(table.set_map(me.users, Kind::Group, b"0 1000 1", &me), Ok(()));
        assert_eq!(table.write_group_rule(me.users, b"deny"), Ok(()));
        // It holds below too.
        table.set_map(me.users, Kind::User, b"0 1000 1", &me).unwrap();
        let below = enter(&mut table, me);
        assert!(!table.find(below.users).unwrap().may_set_groups);
    }

    #[test]
    fn rights_reach_down_but_not_up() {
        let mut table = table();
        let me = enter(&mut table, USER);
        assert!(table.has(&me, me.users, 18) && !table.has(&me, FIRST, 18));
        assert!(table.has(&USER, me.users, 18) && table.has(&ROOT, me.users, 18));
        assert!(!table.has(&Caller { user: 1001, ..USER }, me.users, 18));
        assert!(!table.has(&Caller { capabilities: 0, ..me }, me.users, 18));
        // Nobody can make one before it has a number of its own.
        assert_eq!(table.add(&me, |_| true), Err(EPERM));
        table.write_group_rule(me.users, b"deny").unwrap();
        table.set_map(me.users, Kind::User, b"0 1000 1", &me).unwrap();
        table.set_map(me.users, Kind::Group, b"0 1000 1", &me).unwrap();
        let below = enter(&mut table, me);
        table.set_map(below.users, Kind::User, b"5 0 1", &below).unwrap();
        assert_eq!(table.inside(below.users, Kind::User, 1000), Some(5));
        assert!(table.has(&USER, below.users, 18) && !table.has(&below, me.users, 18));
        // Each reader sees the numbers that it knows.
        let seen = |table: &Table, reader| table.shown_range(below.users, Kind::User, 0, reader).unwrap().outside;
        assert_eq!([seen(&table, below.users), seen(&table, me.users), seen(&table, FIRST)], [0, 0, 1000]);
        assert_eq!(table.shown_range(FIRST, Kind::User, 0, me.users).unwrap().count, u32::MAX);
        assert_eq!(table.shown_range(below.users, Kind::Group, 0, FIRST), None);
    }

    #[test]
    fn root_may_map_anyone() {
        let mut table = table();
        let me = enter(&mut table, ROOT);
        table.set_map(me.users, Kind::User, b"0 100 10\n20 0 1", &ROOT).unwrap();
        assert_eq!(table.outside(me.users, Kind::User, 9), Some(109));
        assert_eq!(table.outside(me.users, Kind::User, 10), None);
        // A range must be whole in the namespace above.
        table.set_map(me.users, Kind::Group, b"0 0 10", &ROOT).unwrap();
        let below = enter(&mut table, me);
        assert_eq!(table.set_map(below.users, Kind::User, b"0 5 6", &me), Err(EPERM));
        assert_eq!(table.set_map(below.users, Kind::User, b"0 5 5", &me), Ok(()));
        assert_eq!(table.outside(below.users, Kind::User, 4), Some(109));
    }

    #[test]
    fn places_are_used_again_when_nobody_is_inside() {
        let mut table = table();
        let first = table.add(&ROOT, |_| true).unwrap();
        for _ in 1..SPACES {
            table.add(&ROOT, |_| true).unwrap();
        }
        assert_eq!(table.add(&ROOT, |_| true), Err(ENOSPC));
        let new = table.add(&ROOT, |number| number != first).unwrap();
        assert!(new != first && table.find(first).is_none() && table.find(new).is_some());
    }
}
