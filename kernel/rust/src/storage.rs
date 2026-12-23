//! The kernel's fixed storage. The entry point clears all of it before any
//! Rust runs, and other modules reach it by symbol name.
//!
//! Most records are only valid once start-up fills them in, so they are
//! reserved here as uninitialized values of the right type.
#![allow(non_upper_case_globals)]

use crate::fs::ext4_extents::InodeReader;
use crate::fs::ext4_permissions::GROUPS_CAPACITY;
use crate::fs::ext4_times::NAMESPACE_BYTES;
use crate::syscall::fd_table;
use core::mem::MaybeUninit;

#[cfg(target_os = "none")]
mod machine;
#[cfg(target_os = "none")]
pub use machine::*;

/// Files and directories the kernel remembers at once.
const NODES: usize = crate::fs::ext4_rows::MAX_NODES as usize;
const _: () = assert!(NODES == crate::syscall::access::MAX_NODES as usize);

/// Room for a `T` that start-up fills in, on a 16-byte boundary.
#[repr(C, align(16))]
pub struct Record<T>(MaybeUninit<T>);

impl<T> Record<T> {
    const ZERO: Self = Self(MaybeUninit::zeroed());
}

/// One page, read and written by the disk directly.
#[repr(C, align(4096))]
pub struct Page([u8; 4096]);

// State that outlives a process: the reboot policy and the disk snapshot.
#[no_mangle]
pub static mut kernel_user_cad_enabled: u8 = 0;
#[no_mangle]
pub static mut kernel_user_snapshot_dirty: u8 = 0;
#[no_mangle]
pub static mut ext4_writeback_failed: u8 = 0;

// The running program's memory layout, set before it is entered.
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_heap_base: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_heap_limit: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_stack_bytes: u64 = 0;
#[no_mangle]
pub static mut kernel_user_image_segments: u32 = 0;

// The files, pipes and event counters that processes may share.
#[no_mangle]
pub static mut kernel_user_pipes: Record<[u8; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE]> = Record::ZERO;
#[no_mangle]
pub static mut kernel_user_eventfds: Record<[u8; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE]> = Record::ZERO;
#[no_mangle]
pub static mut kernel_user_ext4_files: Record<[u8; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE]> = Record::ZERO;

// The second byte of each descriptor of the running process, kept apart from
// the section below because both together do not fit into a page.
#[no_mangle]
pub static mut kernel_user_fd_high: Record<[u8; fd_table::NOFILE_LIMIT]> = Record::ZERO;

// The running process's own state, exchanged when another process runs. Zero
// is the default everywhere, and the whole section is cleared before a new
// first process starts (`syscall::process_reset`).
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_saved_fs_base: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fs_saved: u8 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fd_xor: Record<[u8; fd_table::NOFILE_LIMIT]> = Record::ZERO;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_cwd_node: u64 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_ioprio: u32 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_ids: [u32; 6] = [0; 6];
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_group_count: u32 = 0;
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_groups: [u32; GROUPS_CAPACITY] = [0; GROUPS_CAPACITY];
#[no_mangle]
#[link_section = ".bss.process_state"]
pub static mut kernel_user_fsids: [u32; 2] = [0; 2];

// The mounted disk.
#[no_mangle]
pub static mut ext4_block_size: u32 = 0;
#[no_mangle]
pub static mut ext4_checksum_type: u8 = 0;
#[no_mangle]
pub static mut ext4_block_count: u64 = 0;
#[no_mangle]
pub static mut ext4_inode_reader: Record<InodeReader> = Record::ZERO;
#[no_mangle]
pub static mut ext4_namespace: Record<[u8; NAMESPACE_BYTES]> = Record::ZERO;
#[no_mangle]
pub static mut ext4_snapshot_capacities: [u32; NODES] = [0; NODES];
#[no_mangle]
pub static mut ext4_snapshot_dirty_rows: [u8; NODES] = [0; NODES];
#[no_mangle]
pub static mut ext4_reclaim_protected: [u8; NODES] = [0; NODES];
#[no_mangle]
pub static mut ext4_inode_count: u32 = 0;
#[no_mangle]
pub static mut ext4_dirent_has_filetype: u32 = 0;
#[no_mangle]
pub static mut ext4_gdt_block: Page = Page([0; 4096]);
pub static mut ext4_inode_block: Page = Page([0; 4096]);
pub static mut ext4_data_block: Page = Page([0; 4096]);
