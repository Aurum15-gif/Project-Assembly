//! What System V semaphores and System V memory have in common: programs find them by a key
//! that they agree on, and use them by a number. Both have an owner and a mode like a file.

use super::credentials;
use crate::fs::ext4_permissions::in_group;
use crate::namespaces::{self, Kind};

/// A number is the place in the table plus this many for each earlier object there.
pub const PLACES: u32 = 32768;

pub const CREATE: u32 = 0o1000;
pub const EXCLUSIVE: u32 = 0o2000;

pub const READ: u32 = 0o444;
pub const CHANGE: u32 = 0o222;

const CAP_IPC_OWNER: u32 = 15;

const EPERM: i64 = -1;
const ENOENT: i64 = -2;
const EACCES: i64 = -13;
const EEXIST: i64 = -17;
const EINVAL: i64 = -22;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    /// Whether this place is taken.
    pub exists: bool,
    /// How many objects had this place before.
    pub sequence: u32,
    pub key: u32,
    /// The namespace that it belongs to.
    pub space: u32,
    /// The owner, and then who made it; the user and the group of each.
    pub owner: [u32; 2],
    pub maker: [u32; 2],
    pub mode: u32,
    /// Seconds since 1970.
    pub changed: u64,
}

/// `struct ipc64_perm`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Permissions {
    pub key: u32,
    pub owner: [u32; 2],
    pub maker: [u32; 2],
    pub mode: u32,
    pub sequence: u64,
    pub reserved: [u64; 2],
}

pub fn own_space() -> u32 {
    namespaces::own().ipc
}

/// Seconds since 1970.
pub fn now() -> u64 {
    crate::fs::ext4_times::seconds_now().into()
}

impl Object {
    pub const FREE: Self = Self {
        exists: false, sequence: 0, key: 0, space: 0, owner: [0; 2], maker: [0; 2], mode: 0, changed: 0,
    };

    /// One of the caller.
    pub fn new(key: u32, flags: u32) -> Self {
        let maker = credentials::effective();
        Self {
            exists: true, key, space: own_space(), owner: maker, maker, mode: flags & 0o777, changed: now(), ..Self::FREE
        }
    }

    /// Its number, which later ones at this place do not get for a long time.
    pub fn number(&self, place: usize) -> u32 {
        self.sequence * PLACES + place as u32
    }

    pub fn has_number(&self, number: u32, space: u32) -> bool {
        self.exists && self.space == space && self.sequence == number / PLACES
    }

    /// Whether a call with this key and these flags gets this object.
    pub fn is_found(&self, key: u32, flags: u32) -> Option<Result<(), i64>> {
        let is_wanted = self.exists && self.space == own_space() && self.key == key && key != 0;
        is_wanted.then(|| if flags & CREATE != 0 && flags & EXCLUSIVE != 0 { Err(EEXIST) } else { Ok(()) })
    }

    /// Whether a new one may be made if none was found.
    pub fn may_be_made(key: u32, flags: u32) -> Result<(), i64> {
        if key != 0 && flags & CREATE == 0 { Err(ENOENT) } else { Ok(()) }
    }

    /// What remains when it is removed.
    pub fn removed(&self) -> Self {
        Self { sequence: (self.sequence + 1) % (i32::MAX as u32 / PLACES), ..Self::FREE }
    }

    /// Whether the caller may use it like this, as with the mode of a file.
    pub fn check(&self, wanted: u32) -> Result<(), i64> {
        let [user, group] = credentials::effective();
        let is_member = |id: u32| id == group || in_group(id).unwrap_or(false);
        let shift = if user == self.owner[0] || user == self.maker[0] {
            6
        } else if is_member(self.owner[1]) || is_member(self.maker[1]) {
            3
        } else {
            0
        };
        let wanted = (wanted >> 6 | wanted >> 3 | wanted) & 7;
        let may = wanted & !(self.mode >> shift) == 0
            || namespaces::has(&credentials::caller(), namespaces::own().users, CAP_IPC_OWNER);
        if may { Ok(()) } else { Err(EACCES) }
    }

    /// Whether the caller may remove it or give it away.
    pub fn check_owner(&self) -> Result<(), i64> {
        let caller = credentials::caller();
        let may = [self.owner[0], self.maker[0]].contains(&caller.user)
            || namespaces::has(&caller, caller.users, namespaces::CAP_SYS_ADMIN);
        if may { Ok(()) } else { Err(EPERM) }
    }

    /// Take over the owner and the mode.
    pub fn set(&mut self, wanted: &Permissions) -> Result<(), i64> {
        let [user, group] = wanted.owner;
        let user = namespaces::outside(Kind::User, user).ok_or(EINVAL)?;
        let group = namespaces::outside(Kind::Group, group).ok_or(EINVAL)?;
        *self = Self { owner: [user, group], mode: self.mode & !0o777 | wanted.mode & 0o777, changed: now(), ..*self };
        Ok(())
    }

    /// As the caller sees it.
    pub fn permissions(&self) -> Permissions {
        let shown = |[user, group]: [u32; 2]| {
            [namespaces::shown(Kind::User, user), namespaces::shown(Kind::Group, group)]
        };
        Permissions {
            key: self.key, owner: shown(self.owner), maker: shown(self.maker), mode: self.mode,
            sequence: self.sequence.into(), reserved: [0; 2],
        }
    }
}
