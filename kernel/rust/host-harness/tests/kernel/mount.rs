//! A mounted disk, and a program that uses its files with system calls.

use std::cell::Cell;
use std::ops::Deref;

use project_rust_host_harness as kernel;

use crate::disk::{directory, Disk, Entry, Header, Row, DIRECTORY, FILE, ROOT, ROWS};
use crate::machine::{ext4_snapshot_free_blocks, nr, put, set, PF_R, PF_W};
use kernel::ext4_roots::{current_root, set_root};

/// The page tables of the program and those of the kernel.
const PROGRAM_ROOT: u64 = 0x3000;
const KERNEL_ROOT: u64 = 0x1000;
const PROGRAM_MEMORY: usize = 1 << 16;
/// The memory for the contents of files.
pub const ARENA: usize = 1 << 16;
/// When the clock started, in seconds.
pub const EPOCH: i64 = 100;
/// What the program's memory has before the kernel writes to it.
pub const UNTOUCHED: u8 = 0xA5;
/// A file that [`Mount::small`] has in its root directory.
pub const CHILD: u32 = 11;

/// What of a file differs from the disk.
pub const DATA: u8 = 1;
pub const METADATA: u8 = 2;

/// The block with the numbers of the used inodes.
const BITMAP: usize = 2;

pub struct Mount {
    disk: Disk,
    arena: Vec<u64>,
    program: Vec<u64>,
    /// How much of the program's memory is in use.
    used: Cell<usize>,
    _device: Vec<u8>,
}

impl Deref for Mount {
    type Target = Disk;

    fn deref(&self) -> &Disk {
        &self.disk
    }
}

/// Everything that a system call can change in files.
#[derive(PartialEq, Eq)]
pub struct Snapshot(Vec<u8>, Vec<u64>, Vec<u8>, Vec<u32>, Vec<u8>, u64);

impl Mount {
    /// Mount what `fill` puts on a disk with blocks of 1024 bytes.
    pub fn new(fill: impl FnOnce(&Disk)) -> Self {
        Self::with_blocks(1024, fill)
    }

    pub fn with_blocks(size: usize, fill: impl FnOnce(&Disk)) -> Self {
        let disk = Disk::new(size);
        fill(&disk);
        // The group of all inodes, and which of them are used.
        let mut device = vec![0; 8 * size];
        put(&mut device, size + 4, BITMAP as u32);
        put(&mut device, size + 14, 1000u16);
        for number in (1..11).chain(disk.numbers()) {
            device[BITMAP * size + (number as usize - 1) / 8] |= 1 << ((number - 1) % 8);
        }
        let header = disk.header();
        let mut reader = kernel::ext4_extents::InodeReader {
            block_count: 8, gdt_start: 0, cached_gdt: 0, disk_block: 0, inode_count: header.inode_count,
            inodes_per_group: header.inode_count, block_size: size as u32, inode_size: 128, desc_size: 32,
            inode_offset: 0,
        };
        let arena = vec![0; ARENA / 8];
        // SAFETY: the disk holds the lock of the kernel's tables.
        unsafe {
            core::ptr::swap(&raw mut kernel::ext4_disk::ext4_inode_reader, &mut reader);
            kernel::ext4_disk::ext4_host_disk = device.as_mut_ptr() as u64;
            kernel::ext4_disk::ext4_host_disk_blocks = 8;
            kernel::ext4_path::ext4_root_mode = 0o040755;
            let process = (&raw mut kernel::ext4_roots::kernel_elf64_process_state).cast::<u64>();
            process.add(1).write(PROGRAM_ROOT);
            process.add(11).write(KERNEL_ROOT);
            set_root(PROGRAM_ROOT);
        }
        set! {
            kernel_user_snapshot_dirty = 0;
            ext4_block_size = size as u32;
            ext4_inode_count = header.inode_count;
            ext4_dirent_has_filetype = 1;
        }
        disk.machine.set_clock(1 << 40, EPOCH as u64);
        disk.set_header(Header { arena: arena.as_ptr() as u64, capacity: ARENA as u32, ..header });
        assert_eq!(disk.build(), 0);
        disk.read_only_with(KERNEL_ROOT);
        disk.reads();
        let program = vec![u64::from_ne_bytes([UNTOUCHED; 8]); PROGRAM_MEMORY / 8];
        disk.machine.map(&[(program.as_ptr() as u64, PROGRAM_MEMORY, PF_R | PF_W)]);
        Self { disk, arena, program, used: Cell::new(0), _device: device }
    }

    /// `/child` with the text `hello`, and nothing else. All names are loaded.
    pub fn small() -> Self {
        Self::loaded(|disk| {
            disk.put_names(ROOT, ROOT, &[(CHILD, b"child", FILE)]);
            disk.put_file(CHILD, b"hello");
        })
    }

    /// As [`Mount::new`], with every directory in memory and a row for every
    /// file, so that a call changes nothing but what it is meant to.
    pub fn loaded(fill: impl FnOnce(&Disk)) -> Self {
        let mount = Self::new(fill);
        let mut next = 0;
        while next < mount.count() {
            let row = mount.address(next);
            if mount.row(next).kind == DIRECTORY {
                mount.load(row);
                for (_, number, kind) in names(&mount.contents(row)) {
                    mount.discover_as_kernel(kind, row, number);
                }
            }
            next += 1;
        }
        mount.reads();
        mount
    }

    fn discover_as_kernel(&self, kind: u32, parent: u64, number: u32) {
        // SAFETY: the disk holds the lock of the kernel's tables.
        unsafe { set_root(KERNEL_ROOT) };
        self.discover(kind, parent, number).expect("a file on the disk");
        // SAFETY: as above.
        unsafe { set_root(PROGRAM_ROOT) };
    }

    /// Bring the contents of a file into memory.
    pub fn load(&self, row: u64) {
        // SAFETY: the disk is mounted, and `row` is one of the table.
        assert_eq!(unsafe { kernel::ext4_user::ext4_user_materialize_row(row) }, 0);
    }

    /// Make a system call. It leaves the program's page tables active.
    pub fn call(&self, number: u64, arguments: &[u64]) -> i64 {
        let result = self.machine.call(number, arguments);
        assert_eq!(current_root(), PROGRAM_ROOT);
        assert!(!self.was_read_with_others());
        result
    }

    pub fn open(&self, path: &str, flags: u64) -> u64 {
        let fd = self.call(nr::OPEN, &[self.text(path), flags, 0]);
        assert!(fd > 2, "{path}: {fd}");
        fd as u64
    }

    /// Room in the program's memory.
    pub fn room(&self, length: usize) -> u64 {
        let start = self.used.get();
        self.used.set((start + length).next_multiple_of(8));
        assert!(self.used.get() <= PROGRAM_MEMORY);
        self.program.as_ptr() as u64 + start as u64
    }

    /// The last bytes of the program's memory.
    pub fn edge(&self, length: usize) -> u64 {
        (self.program.as_ptr() as usize + PROGRAM_MEMORY - length) as u64
    }

    pub fn write(&self, address: u64, bytes: &[u8]) {
        // SAFETY: the address is from `room` or `edge`.
        unsafe { (address as *mut u8).copy_from(bytes.as_ptr(), bytes.len()) };
    }

    pub fn read(&self, address: u64, length: usize) -> Vec<u8> {
        // SAFETY: the tests read memory of the program or of the arena.
        unsafe { core::slice::from_raw_parts(address as *const u8, length) }.to_vec()
    }

    /// A string for the kernel.
    pub fn text(&self, text: impl AsRef<[u8]>) -> u64 {
        let text = text.as_ref();
        let address = self.room(text.len() + 1);
        self.write(address, text);
        self.write(address + text.len() as u64, &[0]);
        address
    }

    /// Numbers for the kernel.
    pub fn words(&self, words: &[u64]) -> u64 {
        let address = self.room(8 * words.len());
        for (index, word) in words.iter().enumerate() {
            self.write(address + 8 * index as u64, &word.to_le_bytes());
        }
        address
    }

    pub fn index(&self, number: u32) -> usize {
        (0..self.count()).find(|&index| self.row(index).inode == number).expect("a file with a row")
    }

    /// The row of an inode.
    pub fn at(&self, number: u32) -> u64 {
        self.address(self.index(number))
    }

    pub fn file(&self, number: u32) -> Row {
        self.row(self.index(number))
    }

    pub fn change(&self, number: u32, change: impl FnOnce(&mut Row)) {
        let mut row = self.file(number);
        change(&mut row);
        row.store(self.at(number));
    }

    /// The contents of a file that is in memory.
    pub fn contents(&self, row: u64) -> Vec<u8> {
        let Row { data, size, .. } = Row::at(row);
        assert!(data != 0);
        self.read(data, size as usize)
    }

    pub fn set_contents(&self, number: u32, contents: &[u8]) {
        let row = self.file(number);
        assert_eq!((row.data != 0, row.size as usize), (true, contents.len()));
        self.write(row.data, contents);
    }

    /// The names in a directory that is in memory, without its dots.
    pub fn names(&self, number: u32) -> Vec<(String, u32, u32)> {
        names(&self.contents(self.at(number)))
            .into_iter()
            .map(|(name, number, kind)| (String::from_utf8(name).unwrap(), number, kind))
            .collect()
    }

    /// Replace the names in a directory of one block.
    pub fn set_names(&self, number: u32, children: &[Entry]) {
        let parent = Row::at(self.file(number).parent).inode;
        self.set_contents(number, &directory(self.size, number, parent, children));
    }

    /// What of a file has to be saved: [`DATA`], [`METADATA`] or both.
    pub fn changed(&self, number: u32) -> u8 {
        // SAFETY: the disk holds the lock of the kernel's tables.
        unsafe { kernel::ext4_snapshot_dirty_rows[self.index(number)] & (DATA | METADATA) }
    }

    /// The memory that a file has for its contents, in bytes.
    pub fn reserved(&self, number: u32) -> u32 {
        // SAFETY: as above.
        unsafe { kernel::ext4_snapshot_capacities[self.index(number)] }
    }

    /// The blocks of the arena that were given back.
    pub fn free_blocks(&self) -> Vec<usize> {
        (0..self.arena.len() * 8 / self.size).filter(|&block| self.is_free(block)).collect()
    }

    fn is_free(&self, block: usize) -> bool {
        // SAFETY: as above.
        unsafe { ext4_snapshot_free_blocks[block] != 0 }
    }

    pub fn set_free(&self, blocks: &[usize]) {
        for &block in blocks {
            // SAFETY: as above.
            unsafe { ext4_snapshot_free_blocks[block] = 1 };
        }
    }

    /// The first byte of a block of the arena.
    pub fn arena_block(&self, block: usize) -> u64 {
        self.arena.as_ptr() as u64 + (block * self.size) as u64
    }

    /// The program belongs to this user and group, without any capability.
    pub fn become_user(&self, user: u32, group: u32) {
        set! {
            kernel_user_ids = [user, user, user, group, group, group];
            kernel_user_fsids = [user, group];
        }
        self.machine.allow(&[]);
    }

    pub fn set_working_directory(&self, row: u64) {
        set! { kernel_user_cwd_node = row; }
    }

    pub fn working_directory(&self) -> u64 {
        crate::machine::seen!(kernel_user_cwd_node)
    }

    pub fn snapshot(&self) -> Snapshot {
        let table = kernel::ext4_times::NAMESPACE_BYTES;
        // SAFETY: the disk holds the lock of the kernel's tables.
        let (dirty, reserved) =
            unsafe { ({ kernel::ext4_snapshot_dirty_rows }, { kernel::ext4_snapshot_capacities }) };
        let blocks = 0..self.arena.len() * 8 / self.size;
        Snapshot(
            self.read(self.namespace(), table),
            // The kernel changes it behind the compiler's back.
            (0..self.arena.len()).map(|word| unsafe { self.arena.as_ptr().add(word).read_volatile() }).collect(),
            dirty.to_vec(),
            reserved[..ROWS].to_vec(),
            blocks.map(|block| u8::from(self.is_free(block))).collect(),
            self.working_directory(),
        )
    }

    /// Run a check that may not change any file.
    pub fn unchanged<T>(&self, check: impl FnOnce() -> T) -> T {
        let before = self.snapshot();
        let result = check();
        assert!(self.snapshot() == before, "a file changed");
        result
    }
}

fn names(block: &[u8]) -> Vec<(Vec<u8>, u32, u32)> {
    let mut found = Vec::new();
    let mut rest = block;
    while !rest.is_empty() {
        let number: u32 = crate::machine::get(rest, 0);
        let length: u16 = crate::machine::get(rest, 4);
        if number != 0 {
            found.push((rest[8..8 + usize::from(rest[6])].to_vec(), number, u32::from(rest[7])));
        }
        rest = &rest[usize::from(length)..];
    }
    assert_eq!((&found[0].0[..], &found[1].0[..]), (&b"."[..], &b".."[..]));
    found.split_off(2)
}

/// Check that system calls fail and change nothing:
/// `refused!(mount; EBADF => FSYNC(9); …)`.
macro_rules! refused {
    ($mount:expr; $($rows:tt)+) => {
        $mount.unchanged(|| crate::machine::calls!($mount; $($rows)+))
    };
}
pub(crate) use refused;
