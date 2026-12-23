//! An ext4 disk made of single inodes and blocks, and the kernel's file table
//! on top of it.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use project_rust_kernel::host as kernel;

use crate::machine::{put, Machine};

pub const ROOT: u32 = 2;
pub const FILE: u32 = 1;
pub const DIRECTORY: u32 = 2;
pub const LINK: u32 = 7;
/// The files whose metadata is in memory at once.
pub const ROWS: usize = kernel::ext4_rows::MAX_NODES as usize;
/// The block sizes that ext4 can have here.
pub const SIZES: [usize; 3] = [1024, 2048, 4096];

const DIRECTORY_MODE: u16 = 0o040755;
const FILE_MODE: u16 = 0o100644;
const LINK_MODE: u16 = 0o120777;
/// Where an inode has its contents: a list of blocks, or the target of a link.
const INODE_BLOCKS: usize = 40;

/// What the kernel read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Read {
    Inode(u32),
    Block(u32, u32),
}

struct State {
    inodes: BTreeMap<u32, Vec<u8>>,
    /// `None` is a hole. A block that is not here cannot be read.
    blocks: BTreeMap<(u32, u32), Option<Vec<u8>>>,
    /// A block that is replaced after it was read this many times.
    later: Option<((u32, u32), u32, Option<Vec<u8>>)>,
    reads: Vec<Read>,
    /// The inode that the kernel has in memory. There is room for one.
    loaded: (u32, [u64; 32]),
    /// The only page tables that reach the disk.
    root: Option<u64>,
    /// Whether something was read with others.
    wrong_root: bool,
}

impl State {
    fn read(&mut self, what: Read) {
        self.reads.push(what);
        self.wrong_root |= self.root.is_some_and(|root| root != kernel::ext4_roots::current_root());
    }
}

static STATE: Mutex<State> =
    Mutex::new(State {
        inodes: BTreeMap::new(),
        blocks: BTreeMap::new(),
        later: None,
        reads: Vec::new(),
        loaded: (0, [0; 32]),
        root: None,
        wrong_root: false,
    });

fn state() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(PoisonError::into_inner)
}

extern "sysv64" fn read_inode(number: u32) -> u64 {
    let state = &mut *state();
    state.read(Read::Inode(number));
    let Some(inode) = state.inodes.get(&number) else { return 0 };
    let mut words = [0; 32];
    for (word, bytes) in words.iter_mut().zip(inode.chunks(8)) {
        *word = u64::from_le_bytes(bytes.try_into().unwrap());
    }
    state.loaded = (number, words);
    state.loaded.1.as_ptr() as u64
}

extern "sysv64" fn copy_block(inode: u64, logical: u32, page: u64) -> i32 {
    let state = &mut *state();
    let number = state.loaded.0;
    state.read(Read::Block(number, logical));
    if inode != state.loaded.1.as_ptr() as u64 {
        return -1;
    }
    if let Some((key, left, block)) = &mut state.later {
        if *key == (number, logical) {
            if *left == 0 {
                match block.take() {
                    Some(block) => drop(state.blocks.insert(*key, Some(block))),
                    None => drop(state.blocks.remove(key)),
                }
                state.later = None;
            } else {
                *left -= 1;
            }
        }
    }
    match state.blocks.get(&(number, logical)) {
        // SAFETY: the kernel gives a page with room for one block.
        Some(Some(block)) => unsafe { (page as *mut u8).copy_from(block.as_ptr(), block.len()) },
        Some(None) => return 1,
        None => return -1,
    }
    0
}

/// An inode with two links.
pub fn inode(mode: u16, size: usize) -> Vec<u8> {
    let mut inode = vec![0; 128];
    put(&mut inode, 0, mode);
    put(&mut inode, 2, 0x1234u16);
    put(&mut inode, 4, size as u32);
    put(&mut inode, 24, 0xABCDu16);
    put(&mut inode, 26, 2u16);
    put(&mut inode, 28, 8u32);
    put(&mut inode, 32, 0x80000u32);
    put(&mut inode, 120, 0x5678u16);
    put(&mut inode, 122, 0x4321u16);
    inode
}

/// The owner and the group of [`inode`].
pub const OWNER: (u32, u32) = (0x5678_1234, 0x4321_ABCD);

/// The inode as one of the user root, with this many names.
fn roots(mut inode: Vec<u8>, links: u16) -> Vec<u8> {
    for owner in [2, 24, 120, 122] {
        put(&mut inode, owner, 0u16);
    }
    put(&mut inode, 26, links);
    inode
}

pub fn directory_inode(size: usize) -> Vec<u8> {
    inode(DIRECTORY_MODE, size)
}

pub fn file_inode(size: usize) -> Vec<u8> {
    inode(FILE_MODE, size)
}

/// A link whose target is in blocks.
pub fn link_inode(size: usize) -> Vec<u8> {
    inode(LINK_MODE, size)
}

/// A link whose target is in the inode.
pub fn short_link(target: &[u8]) -> Vec<u8> {
    let mut inode = link_inode(target.len());
    put(&mut inode, 28, 0u32);
    put(&mut inode, 32, 0u32);
    inode[INODE_BLOCKS..INODE_BLOCKS + target.len()].copy_from_slice(target);
    inode
}

/// A directory entry: inode, name and kind.
pub type Entry<'a> = (u32, &'a [u8], u32);

/// A block that holds only these entries.
pub fn entries(size: usize, entries: &[Entry]) -> Vec<u8> {
    let mut block = vec![0; size];
    let mut offset = 0;
    for (index, &(number, name, kind)) in entries.iter().enumerate() {
        let length = if index + 1 < entries.len() { (8 + name.len()).next_multiple_of(4) } else { size - offset };
        put(&mut block, offset, number);
        put(&mut block, offset + 4, length as u16);
        block[offset + 6] = name.len() as u8;
        block[offset + 7] = kind as u8;
        block[offset + 8..offset + 8 + name.len()].copy_from_slice(name);
        offset += length;
    }
    if entries.is_empty() {
        put(&mut block, 4, size as u16);
    }
    block
}

/// The first block of a directory. Its own first entry is at offset 24.
pub fn directory(size: usize, number: u32, parent: u32, children: &[Entry]) -> Vec<u8> {
    let mut all = vec![(number, &b"."[..], DIRECTORY), (parent, &b".."[..], DIRECTORY)];
    all.extend(children);
    entries(size, &all)
}

/// A row of the file table.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row {
    pub inode: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub links: u32,
    pub size: u32,
    pub blocks: u64,
    pub data: u64,
    pub parent: u64,
    /// One more than the offset of its entry in the parent.
    pub cookie: u64,
    pub kind: u32,
    pub references: u32,
}

const _: () = assert!(size_of::<Row>() as u64 == kernel::ext4_rows::NODE_SIZE);

impl Row {
    pub fn at(address: u64) -> Self {
        // SAFETY: the tests take the addresses of rows from the kernel.
        unsafe { (address as *const Self).read() }
    }

    pub fn store(self, address: u64) {
        // SAFETY: as above.
        unsafe { (address as *mut Self).write(self) }
    }
}

/// What describes the disk to the kernel, before the rows of the table.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub arena: u64,
    pub capacity: u32,
    pub used: u32,
    pub block_size: u32,
    pub inode_count: u32,
    pub has_filetype: u32,
    pub ro_compat: u32,
    pub read_inode: u64,
    pub copy_block: u64,
    pub count: u32,
    pub inode_size: u32,
}

const HEADER: u64 = kernel::ext4_rows::NAMESPACE_NODES;
const _: () = assert!(size_of::<Header>() as u64 == HEADER);

/// The kernel's tables with an empty disk.
pub struct Disk {
    pub machine: Machine,
    pub size: usize,
}

impl Disk {
    pub fn new(size: usize) -> Self {
        let machine = Machine::new();
        let state = &mut *state();
        state.inodes.clear();
        state.blocks.clear();
        state.reads.clear();
        state.later = None;
        (state.root, state.wrong_root) = (None, false);
        let disk = Self { machine, size };
        disk.set_header(Header {
            // Nothing here puts contents into the kernel's own memory for them.
            arena: 1 << 32,
            capacity: 0,
            used: 0,
            block_size: size as u32,
            inode_count: 4000,
            has_filetype: 1,
            ro_compat: 0,
            read_inode: read_inode as *const () as u64,
            copy_block: copy_block as *const () as u64,
            count: 0,
            inode_size: 128,
        });
        disk
    }

    pub fn namespace(&self) -> u64 {
        (&raw const kernel::ext4_namespace) as u64
    }

    pub fn header(&self) -> Header {
        // SAFETY: `Machine` holds the lock of the kernel's tables.
        unsafe { (self.namespace() as *const Header).read() }
    }

    pub fn set_header(&self, header: Header) {
        // SAFETY: as above.
        unsafe { (self.namespace() as *mut Header).write(header) }
    }

    /// How many rows the kernel looks at.
    pub fn count(&self) -> usize {
        self.header().count as usize
    }

    pub fn address(&self, index: usize) -> u64 {
        self.namespace() + HEADER + (index * size_of::<Row>()) as u64
    }

    pub fn row(&self, index: usize) -> Row {
        Row::at(self.address(index))
    }

    /// The times of a row: last access, change of the contents, any change.
    pub fn times(&self, index: usize) -> [(i64, u64); 3] {
        let table = self.address(ROWS) as *const [(i64, u64); 3];
        // SAFETY: the kernel keeps the times of all rows behind the rows.
        unsafe { table.add(index).read() }
    }

    pub fn put(&self, number: u32, inode: Vec<u8>) {
        state().inodes.insert(number, inode);
    }

    pub fn put_block(&self, number: u32, logical: u32, block: Vec<u8>) {
        assert_eq!(block.len(), self.size);
        state().blocks.insert((number, logical), Some(block));
    }

    pub fn put_hole(&self, number: u32, logical: u32) {
        state().blocks.insert((number, logical), None);
    }

    /// From now on, this block cannot be read.
    pub fn lose_block(&self, number: u32, logical: u32) {
        state().blocks.remove(&(number, logical));
    }

    /// A directory of one block.
    pub fn put_directory(&self, number: u32, parent: u32, children: &[Entry]) {
        self.put(number, directory_inode(self.size));
        self.put_block(number, 0, directory(self.size, number, parent, children));
    }

    /// A regular file of root's with one name.
    pub fn put_file(&self, number: u32, contents: &[u8]) {
        self.put(number, roots(file_inode(contents.len()), 1));
        for (logical, part) in contents.chunks(self.size).enumerate() {
            let mut block = part.to_vec();
            block.resize(self.size, 0);
            self.put_block(number, logical as u32, block);
        }
    }

    /// A file has more than one name.
    pub fn set_links(&self, number: u32, links: u16) {
        put(state().inodes.get_mut(&number).expect("an inode"), 26, links);
    }

    /// A link of root's.
    pub fn put_link(&self, number: u32, target: &[u8]) {
        self.put(number, roots(short_link(target), 1));
    }

    /// A directory of root's, in one block.
    pub fn put_names(&self, number: u32, parent: u32, children: &[Entry]) {
        self.put_directory(number, parent, children);
        let directories = children.iter().filter(|child| child.2 == DIRECTORY).count();
        self.put(number, roots(directory_inode(self.size), 2 + directories as u16));
    }

    /// The files on the disk.
    pub fn numbers(&self) -> Vec<u32> {
        state().inodes.keys().copied().collect()
    }

    /// From now on, only these page tables may be active when the disk is read.
    pub fn read_only_with(&self, root: u64) {
        state().root = Some(root);
    }

    pub fn was_read_with_others(&self) -> bool {
        state().wrong_root
    }

    /// Run `check` while a block is replaced. Without `block`, reading fails.
    pub fn with_block(&self, number: u32, logical: u32, block: Option<Vec<u8>>, check: impl FnOnce()) {
        let key = (number, logical);
        let old = state().blocks.remove(&key).expect("a block to replace");
        if let Some(block) = block {
            self.put_block(number, logical, block);
        }
        check();
        state().blocks.insert(key, old);
    }

    /// Replace a block once it was read `reads` more times. Without `block`,
    /// it cannot be read any more.
    pub fn replace_after(&self, number: u32, logical: u32, reads: u32, block: Option<Vec<u8>>) {
        state().later = Some(((number, logical), reads, block));
    }

    /// Run `check` while an inode is replaced.
    pub fn with_inode(&self, number: u32, inode: Vec<u8>, check: impl FnOnce()) {
        let old = state().inodes.insert(number, inode).expect("an inode to replace");
        check();
        self.put(number, old);
    }

    /// What the kernel has read since the last call.
    pub fn reads(&self) -> Vec<Read> {
        core::mem::take(&mut state().reads)
    }

    pub fn blocks_read(&self) -> Vec<(u32, u32)> {
        self.reads().into_iter().filter_map(|read| if let Read::Block(a, b) = read { Some((a, b)) } else { None }).collect()
    }

    pub fn build(&self) -> u32 {
        // SAFETY: the header above is complete.
        unsafe { kernel::ext4_mount::ext4_namespace_build(self.namespace()) }
    }

    /// Give a file a row. `parent` is a directory that names it.
    pub fn discover(&self, kind: u32, parent: u64, number: u32) -> Option<u64> {
        let discover = match kind {
            FILE => kernel::ext4_rows::ext4_discover_regular_row,
            DIRECTORY => kernel::ext4_rows::ext4_discover_directory_row,
            _ => kernel::ext4_rows::ext4_discover_symlink_row,
        };
        // SAFETY: the table was built, and `parent` is one of its rows.
        let row = unsafe { discover(self.namespace(), parent, number) };
        (row != 0).then_some(row)
    }

    /// Free rows until `wanted` are free, except for the rows in `keep`.
    pub fn reclaim(&self, keep: &[u64], wanted: u32) -> u32 {
        let mut kept = [0u8; ROWS];
        for row in keep {
            kept[(row - self.address(0)) as usize / size_of::<Row>()] = 1;
        }
        // SAFETY: the table was built, and there is a mark for each row.
        unsafe { kernel::ext4_rows::ext4_reclaim_metadata_rows(self.namespace(), kept.as_ptr() as u64, wanted) }
    }
}
