//! Host build of self-contained kernel modules for the Python tests.
//! The `#[no_mangle]` kernel ABI functions are exported unchanged
//! from a shared library (cdylib).

#![no_std]

#[path = "../../src/elf64/script.rs"]
pub mod script;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_init_interp_name: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_init_interp_arg: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_init_script: [u8; script::BINPRM_BUF_SIZE] = [0; script::BINPRM_BUF_SIZE];

#[path = "../../src/irq_frame.rs"]
pub mod irq_frame;
#[path = "../../src/cpu/ap_entry.rs"]
pub mod cpu_ap_entry;
pub use irq_frame::IrqFrame;

#[path = "../../src/mm/user_memory.rs"]
pub mod user_memory;

pub mod mm {
    pub use crate::user_memory;
}

pub mod fs {
    pub use crate::patience;
}

#[path = "../../src/syscall/brk.rs"]
pub mod brk;
#[path = "../../src/syscall/mempolicy.rs"]
pub mod mempolicy;
#[path = "../../src/syscall/numa_pages.rs"]
pub mod numa_pages;
#[path = "../../src/syscall/fd_table.rs"]
pub mod fd_table;
#[path = "../../src/syscall/devices.rs"]
pub mod devices;
#[path = "../../src/syscall/system_files.rs"]
mod system_files;
#[path = "../../src/syscall/pipe_io.rs"]
pub mod pipe_io;
#[path = "../../src/syscall/epoll.rs"]
mod epoll;
#[path = "../../src/syscall/seals.rs"]
mod seals;
#[path = "../../src/syscall/event_files.rs"]
mod event_files;
#[path = "../../src/syscall/input.rs"]
mod input;
#[path = "../../src/syscall/screen.rs"]
mod screen;
#[path = "../../src/bus/xhci/reports.rs"]
mod reports;
mod bus {
    pub mod xhci {
        pub(crate) use crate::reports;
    }
}
#[path = "../../src/net/mod.rs"]
mod net;
#[path = "../../src/syscall/packet_filter.rs"]
mod packet_filter;
#[path = "../../src/syscall/sockets.rs"]
mod sockets;
#[path = "../../src/syscall/inotify.rs"]
mod inotify;
#[path = "../../src/syscall/own_files.rs"]
mod own_files;
#[path = "../../src/syscall/proc_files.rs"]
mod proc_files;
#[path = "../../src/syscall/eventfd.rs"]
pub mod eventfd;
#[path = "../../src/syscall/open.rs"]
pub mod open;
#[path = "../../src/syscall/read_ext4.rs"]
pub mod read_ext4;
#[path = "../../src/syscall/read.rs"]
pub mod read;
#[path = "../../src/syscall/write.rs"]
pub mod write;

#[path = "../../src/syscall/writev.rs"]
pub mod writev;
#[path = "../../src/syscall/readlink.rs"]
pub mod readlink;
#[path = "../../src/syscall/io_port.rs"]
pub mod io_port;
#[path = "../../src/syscall/access.rs"]
pub mod access;
#[path = "../../src/syscall/wait.rs"]
pub mod wait;
#[path = "../../src/syscall/fd_close.rs"]
pub mod fd_close;
#[path = "../../src/syscall/fd_dup.rs"]
pub mod fd_dup;
#[path = "../../src/syscall/fd_cloexec.rs"]
pub mod fd_cloexec;
#[path = "../../src/syscall/sync.rs"]
pub mod sync;
#[path = "../../src/syscall/sync_file_range.rs"]
pub mod sync_file_range;
#[path = "../../src/syscall/fadvise.rs"]
pub mod fadvise;
#[path = "../../src/syscall/fallocate.rs"]
pub mod fallocate;
#[path = "../../src/syscall/truncate.rs"]
pub mod truncate;
#[path = "../../src/syscall/flock.rs"]
pub mod flock;
#[path = "../../src/syscall/readv.rs"]
pub mod readv;
#[path = "../../src/syscall/getdents64.rs"]
pub mod getdents64;
#[path = "../../src/syscall/stat.rs"]
pub mod stat;
#[path = "../../src/syscall/directory_entries.rs"]
pub mod directory_entries;
#[path = "../../src/syscall/attributes.rs"]
pub mod attributes;
#[path = "../../src/syscall/positional_io.rs"]
pub mod positional_io;
#[path = "../../src/syscall/reboot.rs"]
pub mod reboot;
#[path = "../../src/syscall/mincore.rs"]
pub mod mincore;
#[path = "../../src/syscall/memory_control.rs"]
pub mod memory_control;
#[path = "../../src/syscall/process_vm.rs"]
pub mod process_vm;
#[path = "../../src/syscall/process_reset.rs"]
pub mod process_reset;
#[path = "../../src/syscall/task_identity.rs"]
pub mod task_identity;
#[path = "../../src/syscall/namespace.rs"]
pub mod namespace;
#[path = "../../src/syscall/pidfd.rs"]
pub mod pidfd;
#[path = "../../src/syscall/dispatch.rs"]
pub mod dispatch;
#[path = "../../src/syscall/nr.rs"]
pub mod nr;
#[path = "../../src/syscall/rseq.rs"]
pub mod rseq;
#[path = "../../src/syscall/robust_list.rs"]
pub mod robust_list;
#[path = "../../src/syscall/set_tid_address.rs"]
pub mod set_tid_address;
#[path = "../../src/syscall/time.rs"]
pub mod time;
#[path = "../../src/syscall/utime.rs"]
pub mod utime;
#[path = "../../src/syscall/itimer.rs"]
pub mod itimer;
#[path = "../../src/syscall/futex.rs"]
pub mod futex;
#[path = "../../src/syscall/lseek.rs"]
pub mod lseek;
#[path = "../../src/syscall/sigaltstack.rs"]
pub mod sigaltstack;
#[path = "../../src/syscall/getrandom.rs"]
pub mod getrandom;
#[path = "../../src/syscall/getcwd.rs"]
pub mod getcwd;
#[path = "../../src/syscall/adjtimex.rs"]
pub mod adjtimex;
#[path = "../../src/syscall/prctl_name.rs"]
pub mod prctl_name;
#[path = "../../src/syscall/prctl.rs"]
pub mod prctl;
#[path = "../../src/syscall/groups.rs"]
pub mod groups;
#[path = "../../src/syscall/utsname.rs"]
pub mod utsname;
#[path = "../../src/syscall/terminal.rs"]
pub mod terminal;
#[path = "../../src/syscall/clock.rs"]
pub mod clock;
#[path = "../../src/syscall/clock_entry.rs"]
pub mod clock_entry;
#[path = "../../src/syscall/sleep.rs"]
pub mod sleep;
#[path = "../../src/syscall/sysinfo.rs"]
pub mod sysinfo;
#[path = "../../src/syscall/user_ids.rs"]
pub mod user_ids;
#[path = "../../src/syscall/arch_prctl.rs"]
pub mod arch_prctl;
#[path = "../../src/syscall/personality.rs"]
pub mod personality;
#[path = "../../src/syscall/credentials.rs"]
pub mod credentials;
#[path = "../../src/syscall/capabilities.rs"]
pub mod capabilities;
#[path = "../../src/user_capabilities.rs"]
pub mod user_capabilities;
#[path = "../../src/syscall/sched_rr_interval.rs"]
pub mod sched_rr_interval;
#[path = "../../src/syscall/rt_sigpending.rs"]
pub mod rt_sigpending;
#[path = "../../src/syscall/signal_state.rs"]
pub mod signal_state;
#[path = "../../src/syscall/system_admin.rs"]
pub mod system_admin;
#[path = "../../src/syscall/unavailable.rs"]
pub mod unavailable;
#[path = "../../src/syscall/poll.rs"]
pub mod poll;
#[path = "../../src/syscall/close_range.rs"]
pub mod close_range;
#[path = "../../src/syscall/ioprio.rs"]
pub mod ioprio;
#[path = "../../src/syscall/priority.rs"]
pub mod priority;
#[path = "../../src/syscall/getcpu.rs"]
pub mod getcpu;
#[path = "../../src/syscall/getrusage.rs"]
pub mod getrusage;
#[path = "../../src/syscall/rlimit.rs"]
pub mod rlimit;
#[path = "../../src/syscall/sched_getaffinity.rs"]
pub mod sched_getaffinity;
#[path = "../../src/syscall/sched_setaffinity.rs"]
pub mod sched_setaffinity;
#[path = "../../src/syscall/sched_policy_update.rs"]
pub mod sched_policy_update;
#[path = "../../src/syscall/sched_policy_query.rs"]
pub mod sched_policy_query;
#[path = "../../src/syscall/sched_policy_state.rs"]
pub mod sched_policy_state;
#[path = "../../src/syscall/sched_priority_range.rs"]
pub mod sched_priority_range;
#[path = "../../src/syscall/membarrier.rs"]
pub mod membarrier;
#[path = "../../src/syscall/umask.rs"]
pub mod umask;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_process_state_host:
    [u8; process_reset::HOST_PROCESS_STATE_BYTES] =
    [0; process_reset::HOST_PROCESS_STATE_BYTES];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_exit_status: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_exit_count: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_write_count: u64 = 0;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_host_serial_bytes: [u8; 8192] = [0; 8192];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_host_serial_len: usize = 0;

/// Host-harness sink for the kernel's COM1 output side effect.
///
/// The real kernel links the serial driver; host tests validate the user
/// buffer and syscall return path without issuing privileged port I/O.
#[no_mangle]
pub unsafe extern "sysv64" fn arch_serial_write_bytes(data: *const u8, count: usize) {
    const CAPACITY: usize = 8192;
    if data.is_null() || count == 0 {
        return;
    }
    // SAFETY: host integration calls pass the same source spans validated by
    // the kernel's syscall range checker before reaching the serial sink.
    unsafe {
        let length_pointer = core::ptr::addr_of_mut!(kernel_user_host_serial_len);
        let start = core::ptr::read_volatile(length_pointer);
        if start >= CAPACITY {
            return;
        }
        let copied = core::cmp::min(count, CAPACITY - start);
        let destination = core::ptr::addr_of_mut!(kernel_user_host_serial_bytes)
            .cast::<u8>()
            .add(start);
        core::ptr::copy_nonoverlapping(data, destination, copied);
        core::ptr::write_volatile(length_pointer, start + copied);
    }
}

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_fd_xor: fd_table::AlignedBytes<{ fd_table::NOFILE_LIMIT }> =
    fd_table::AlignedBytes([0; fd_table::NOFILE_LIMIT]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_fd_high: fd_table::AlignedBytes<{ fd_table::NOFILE_LIMIT }> =
    fd_table::AlignedBytes([0; fd_table::NOFILE_LIMIT]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_pipes: fd_table::AlignedBytes<{ fd_table::PIPE_COUNT * fd_table::PIPE_SIZE }> =
    fd_table::AlignedBytes([0; fd_table::PIPE_COUNT * fd_table::PIPE_SIZE]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_pipe_rings: fd_table::AlignedBytes<{ pipe_io::RINGS_BYTES }> =
    fd_table::AlignedBytes([0; pipe_io::RINGS_BYTES]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_eventfds: fd_table::AlignedBytes<{ fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE }> =
    fd_table::AlignedBytes([0; fd_table::EVENTFD_COUNT * fd_table::EVENTFD_SIZE]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_ext4_files: fd_table::AlignedBytes<{ fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE }> =
    fd_table::AlignedBytes([0; fd_table::EXT4_FD_COUNT * fd_table::EXT4_FD_SIZE]);

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_state(fd: u64) -> u32 {
    fd_table::kernel_user_fd_state_impl(fd)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_store(fd: u64, state: u32) {
    fd_table::kernel_user_fd_store_impl(fd, state)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_lowest_free(first: u64) -> u64 {
    fd_table::kernel_user_fd_lowest_free_impl(first)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_acquire(fd: u64, state: u32) {
    fd_table::kernel_user_fd_acquire_impl(fd, state)
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_fd_release(fd: u64) {
    fd_table::kernel_user_fd_release_impl(fd)
}

#[path = "../../src/elf64/plan.rs"]
pub mod plan;
#[path = "../../src/elf64/init.rs"]
pub mod elf64_init;
#[path = "../../src/elf64/plan_query.rs"]
pub mod plan_query;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_elf64_test_plan: plan::LoadPlan = plan::LoadPlan::ZERO;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_image_segments: u32 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_heap_base: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_heap_limit: u64 = 0;

#[path = "../../src/fs/ext4_directory.rs"]
pub mod ext4_directory;

#[path = "../../src/elf64/process_map/state.rs"]
pub mod process_map;
mod ext4_roots;
mod ext4_disk;
#[path = "../../src/fs/ext4_superblock.rs"]
pub mod ext4_superblock;
#[path = "../../src/fs/ext4_boot.rs"]
pub mod ext4_boot;
#[path = "../../src/fs/ext4_checksum.rs"]
pub mod ext4_checksum;
#[path = "../../src/fs/ext4_writeback/mod.rs"]
pub mod ext4_writeback;
#[path = "../../src/fs/ext4_stream.rs"]
pub mod ext4_stream;
#[path = "../../src/fs/patience.rs"]
pub mod patience;
#[path = "../../src/fs/ext4_user.rs"]
pub mod ext4_user;
#[path = "../../src/fs/ext4_entries.rs"]
pub mod ext4_entries;
#[path = "../../src/fs/ext4_mutation.rs"]
pub mod ext4_mutation;
#[path = "../../src/fs/ext4_path.rs"]
pub mod ext4_path;

#[path = "../../src/fs/ext4_growth.rs"]
pub mod ext4_growth;

#[path = "../../src/fs/ext4_times.rs"]
pub mod ext4_times;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_namespace: fd_table::AlignedBytes<{ ext4_times::NAMESPACE_BYTES }> =
    fd_table::AlignedBytes([0; ext4_times::NAMESPACE_BYTES]);
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_snapshot_dirty_rows: [u8; 512] = [0; 512];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_snapshot_dirty: u8 = 2;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_namespace_sparse: u8 = 1;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_writeback_failed: u8 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_snapshot_capacities: [u32; 512] = [0; 512];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_reclaim_protected: [u8; 512] = [0; 512];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_cwd_node: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_tsc_hz: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_tsc_base: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_boot_epoch_seconds: u64 = 0;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_block_size: u32 = 1024;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_inode_count: u32 = 42;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_dirent_has_filetype: u32 = 1;

#[path = "../../src/fs/ext4_extents.rs"]
pub mod ext4_extents;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_block_count: u64 = 1 << 48;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut ext4_test_cached_extent: [u8; 4096] = [0; 4096];

#[no_mangle]
pub unsafe extern "sysv64" fn ext4_cached_read_block(page: *mut u8, block: u64) -> i32 {
    // SAFETY: tests that supply an image read every block from it.
    unsafe {
        if ext4_disk::ext4_host_disk != 0 && !page.is_null() {
            return ext4_disk::ext4_device_read(page, block, 0) as i32;
        }
    }
    if block != 20 || page.is_null() {
        return 1;
    }
    // SAFETY: the test harness provides a 4096-byte child extent block, and
    // the extent mapper supplies its own 4096-byte-aligned destination page.
    unsafe {
        core::ptr::copy_nonoverlapping(
            core::ptr::addr_of!(ext4_test_cached_extent).cast::<u8>(),
            page,
            4096,
        );
    }
    0
}

#[no_mangle]
pub unsafe extern "sysv64" fn ext4_inode_map_block(inode: *const u8, logical: u64) -> i64 {
    // SAFETY: these host geometry words mirror the exported BSP mount values.
    let (block_count, block_size) = unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!(ext4_block_count)),
            core::ptr::read_volatile(core::ptr::addr_of!(ext4_block_size)),
        )
    };
    // SAFETY: forwarded to the same mapper used by the kernel shim.
    unsafe {
        ext4_extents::ext4_map_extent_block(
            inode,
            logical,
            block_count,
            block_size,
            Some(ext4_cached_read_block),
        )
    }
}

#[path = "../../src/fs/ext4_permissions.rs"]
pub mod ext4_permissions;

#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_ids: [u32; 6] = [0; 6];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_group_count: u32 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_groups: [u32; ext4_permissions::GROUPS_CAPACITY] =
    [0; ext4_permissions::GROUPS_CAPACITY];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_fsids: [u32; 2] = [0; 2];
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_test_effective_caps: u64 = 0;
#[allow(non_upper_case_globals)]
#[no_mangle]
pub static mut kernel_user_test_permitted_caps: u64 = 0;

#[no_mangle]
pub extern "sysv64" fn kernel_user_caps_load() -> ext4_permissions::CapabilityRegisters {
    // SAFETY: tests serialize access to these deterministic capability fixtures.
    unsafe {
        ext4_permissions::CapabilityRegisters {
            effective: core::ptr::read_volatile(
                core::ptr::addr_of!(kernel_user_test_effective_caps),
            ),
            permitted: core::ptr::read_volatile(
                core::ptr::addr_of!(kernel_user_test_permitted_caps),
            ),
        }
    }
}

#[no_mangle]
pub extern "sysv64" fn kernel_user_caps_store(effective: u64, permitted: u64) {
    // SAFETY: credential tests serialize updates to these host capability fixtures.
    unsafe {
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_test_effective_caps),
            effective,
        );
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(kernel_user_test_permitted_caps),
            permitted,
        );
    }
}

// Check the two caller-saved registers that the callers use after permission checks. Keep the probes out of the kernel and export them from the cdylib.
macro_rules! permission_probe {
    ($name:ident, $target:ident, $($arg:ident: $ty:ty),+) => {
        /// # Safety
        /// Pass the same live namespace rows as the corresponding kernel entry.
        #[no_mangle]
        #[unsafe(naked)]
        pub unsafe extern "sysv64" fn $name($($arg: $ty),+) -> u32 {
            core::arch::naked_asm!(
                "push rdi", "push rsi", "push rax",
                "call {entry}",
                "xor eax, eax",
                "cmp rsi, [rsp + 8]", "jne 2f",
                "cmp rdi, [rsp + 16]", "jne 2f",
                "mov eax, 1",
                "2:", "add rsp, 24", "ret",
                entry = sym ext4_permissions::$target,
            )
        }
    }
}

permission_probe!(ext4_permissions_node_register_probe, ext4_node_permission,
                  node: *const u8, requested: u32, real_ids: u32);
permission_probe!(ext4_permissions_mutation_register_probe, ext4_mutation_permission,
                  parent: *const u8, victim: *const u8);

#[path = "../../src/fs/ext4_lookup.rs"]
pub mod ext4_lookup;
#[path = "../../src/fs/ext4_mount.rs"]
pub mod ext4_mount;

#[path = "../../src/fs/ext4_rows.rs"]
pub mod ext4_rows;

#[path = "../../src/fs/ext4_original.rs"]
pub mod ext4_original;

#[path = "../../src/fs/ext4_reference.rs"]
pub mod ext4_reference;

#[path = "../../src/mm/allocator_init.rs"]
pub mod allocator_init;

#[path = "../../src/mm/allocator_claim.rs"]
pub mod allocator_claim;

#[path = "../../src/mm/allocator_owner_validation.rs"]
pub mod allocator_owner_validation;

#[path = "../../src/mm/allocator_mapping.rs"]
pub mod allocator_mapping;

#[path = "../../src/mm/page_access.rs"]
pub mod page_access;

#[path = "../../src/mm/bucket_delta.rs"]
pub mod bucket_delta;

#[path = "../../src/mm/records.rs"]
pub mod records;


// The allocator-table callback is self-contained apart from the cookie layout
// that production shares with the direct-map installer.
pub mod direct_map_install {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub struct TableAllocCookie {
        pub allocator_info: u64,
        pub table_pages_pointer: u64,
        pub table_capacity: u32,
        pub table_count: u32,
        pub flags: u32,
        pub reserved: u32,
    }
}

#[path = "../../src/mm/allocator_tables.rs"]
pub mod allocator_tables;

#[path = "../../src/mm/guard_canonical.rs"]
pub mod guard_canonical;
#[path = "../../src/mm/smp_lookup.rs"]
pub mod smp_lookup;

#[path = "../../src/mm/guard_ledger.rs"]
pub mod guard_ledger;

#[path = "../../src/mm/guard_registry.rs"]
pub mod guard_registry;

#[path = "../../src/mm/paging_smp_lock.rs"]
pub mod paging_smp_lock;

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    // End the test process at once. A loop would hang the whole run.
    // SAFETY: raises an illegal-instruction signal and does nothing else.
    unsafe { core::arch::asm!("ud2", options(noreturn, nomem, nostack)) }
}


// Host-harness substitute for the lock-ownership query used by
// paging_guard_forget_root. Tests explicitly control this flag; production
// kernel code resolves the same symbol from mm::paging_smp_lock.
#[no_mangle]
pub static mut paging_guard_host_lock_owned: u32 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_owned() -> u32 {
    // SAFETY: the real AtomicU64 is the production synchronization word. The
    // compatibility flag models callers which enter with a pre-owned lock in
    // legacy host tests that do not exercise acquisition.
    let real_lock = paging_smp_lock::paging_smp_host_mutation_lock
        .0
        .load(core::sync::atomic::Ordering::Acquire);
    if real_lock == 1 {
        return paging_smp_lock::paging_global_lock_is_owned_inner();
    }
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_owned))
    }
}


// Deterministic host substitutes for the platform calls used by the
// AP guard reservation and release entry points. These symbols exist only in
// this harness; the kernel resolves them from the paging and aperture modules.
#[no_mangle]
pub static mut paging_guard_host_lock_available: u32 = 1;
#[no_mangle]
pub static mut paging_guard_host_pair_status: u32 = 0;
#[no_mangle]
pub static mut paging_guard_host_ledger_status: u32 = 0;
#[no_mangle]
pub static mut paging_guard_host_walk_present_va: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_any_present: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_page_size: u64 = 4096;
#[no_mangle]
pub static mut page_allocator_host_walk_leaf_entry: u64 = (1u64 << 63) | 1;
#[no_mangle]
pub static mut page_allocator_host_walk_effective_flags: u64 = 1 | 8;
#[no_mangle]
pub static mut page_allocator_host_walk_resolver: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_cookie: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_paging_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_walk_virtual_address: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_base: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_cache_policy_length: u64 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_try_acquire() -> u32 {
    // SAFETY: host tests serialize these compatibility controls. The actual
    // ownership decision and publication still use the AtomicU64 lock.
    unsafe {
        let available = core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_available));
        let owned = core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_lock_owned));
        if available == 0 || owned != 0 {
            return 0;
        }
    }
    let acquired = paging_smp_lock::paging_global_lock_try_acquire_inner();
    if acquired == 1 {
        // SAFETY: only the successful lock owner publishes this compatibility
        // flag, and host tests serialize its reads and writes.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!(paging_guard_host_lock_owned), 1);
        }
    }
    acquired
}

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_release() {
    if paging_smp_lock::paging_global_lock_is_owned_inner() != 1 {
        return;
    }
    paging_smp_lock::paging_global_lock_release_inner();
    // SAFETY: the real owner released the AtomicU64 lock immediately above.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(paging_guard_host_lock_owned), 0);
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_global_lock_is_held_by(apic_id: u64) -> u32 {
    paging_smp_lock::paging_global_lock_is_held_by_inner(apic_id)
}

#[no_mangle]
pub extern "sysv64" fn paging_space_validate_pair(_space_info: u64, _context: u64) -> u32 {
    // SAFETY: host tests serialize access to the configurable status word.
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_pair_status))
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_validate_ledger(_space_info: u64, _context: u64) -> u32 {
    // SAFETY: host tests serialize access to the configurable status word.
    unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_ledger_status))
    }
}


#[no_mangle]
pub static mut paging_guard_host_walk_present_pa: u64 = 0x9000;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct HostMappingLeaf {
    pub virtual_page: u64,
    pub physical_page: u64,
    pub map_flags: u32,
    pub valid: u32,
}

#[no_mangle]
pub static mut page_allocator_host_mapping_target_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_leaf_count: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_leaves: [HostMappingLeaf; 8] =
    [HostMappingLeaf { virtual_page:0, physical_page:0, map_flags:0, valid:0 }; 8];
#[no_mangle]
pub static mut page_allocator_host_mapping_plan_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_commit_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_register_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_unmap_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_commit_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_table_fail_after: u32 = u32::MAX;
#[no_mangle]
pub static mut page_allocator_host_mapping_plan_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_register_calls: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_mapping_unmap_calls: u32 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_walk_virtual(
    paging_info: u64,
    virtual_address: u64,
    resolver: u64,
    resolver_cookie: u64,
    result: *mut crate::records::PagingResult,
) -> u32 {
    // SAFETY: host tests serialize access to these deterministic ABI fixtures.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_paging_info), paging_info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_virtual_address), virtual_address);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_resolver), resolver);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_walk_cookie), resolver_cookie);
    }
    let status = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_status))
    };
    let target = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_mapping_target_info))
    };
    if result.is_null() {
        return 1;
    }
    if target != 0 && paging_info == target {
        if status != 0 {
            return status;
        }
        // SAFETY: host mapping tests serialize these bounded synthetic leaf rows.
        unsafe {
            let count = core::ptr::read_volatile(
                core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
            );
            if count > 8 {
                return 7;
            }
            let rows = core::ptr::addr_of!(page_allocator_host_mapping_leaves) as *const HostMappingLeaf;
            for index in 0..count {
                let row = core::ptr::read_volatile(rows.add(index as usize));
                if row.valid == 1
                    && virtual_address >= row.virtual_page
                    && virtual_address < row.virtual_page.saturating_add(4096)
                {
                    let offset = virtual_address - row.virtual_page;
                    let physical = row.physical_page.saturating_add(offset);
                    let mut leaf = row.physical_page | 1 | (1 << 2);
                    let mut effective = 1 | (1 << 2);
                    if row.map_flags & 1 != 0 {
                        leaf |= 1 << 1;
                        effective |= 1 << 1;
                    }
                    if row.map_flags & 4 != 0 {
                        leaf |= 1 << 63;
                        effective |= 1 << 3;
                    }
                    let value = crate::records::PagingResult {
                        physical_address: physical,
                        page_size: 4096,
                        leaf_entry: leaf,
                        effective_flags: effective,
                    };
                    core::ptr::write_volatile(result, value);
                    return 0;
                }
            }
        }
        return 7;
    }
    let present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_walk_present_va))
    };
    let any_present = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_any_present))
    };
    if status != 0 || (any_present == 0 && (present == 0 || present != virtual_address)) {
        return if status != 0 { status } else { 7 };
    }
    let physical = if any_present != 0 {
        virtual_address
    } else {
        unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!(paging_guard_host_walk_present_pa))
        }
    };
    let page_size = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_page_size))
    };
    let leaf_entry = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_leaf_entry))
    };
    let effective_flags = unsafe {
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_walk_effective_flags))
    };
    let value = crate::records::PagingResult {
        physical_address: physical,
        page_size,
        leaf_entry,
        effective_flags,
    };
    unsafe { core::ptr::write_volatile(result, value) };
    0
}

#[no_mangle]
pub extern "sysv64" fn paging_resolve_uefi_identity(page: u64, _context: u64) -> u64 {
    page
}

#[no_mangle]
pub extern "sysv64" fn cache_policy_range_is_wb(info: u64, base: u64, length: u64) -> u32 {
    // SAFETY: host tests serialize access to this cache-policy fixture.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_info), info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_base), base);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_cache_policy_length), length);
        core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_cache_policy_status))
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_checked_table_resolver(_table: u64, _context: u64) -> u64 {
    0x100000
}


// The aperture-registry host fixture supplies the manifest-hash identity
// symbol that production receives from the mm::manifest module.
#[repr(C, align(64))]
pub struct HostApertureManifestHash(pub [u64; 65_536]);

#[no_mangle]
pub static mut paging_alias_manifest_hash: HostApertureManifestHash =
    HostApertureManifestHash([0; 65_536]);

#[path = "../../src/mm/aperture_registry.rs"]
pub mod aperture_registry;


// Host controls for the sparse-aperture reservation transaction.
#[no_mangle]
pub static mut paging_aperture_host_if_enabled: u32 = 0;
#[no_mangle]
pub static mut paging_aperture_host_root_set_status: u32 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_success: u64 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_fingerprint: u64 = 0x1234_5678;
#[no_mangle]
pub static mut paging_alias_manifest_generation: u64 = 7;
#[no_mangle]
pub static mut paging_alias_manifest_count: u32 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct HostApertureManifestResult {
    pub success: u64,
    pub value: u64,
}

#[no_mangle]
pub extern "sysv64" fn paging_aperture_host_interrupts_enabled() -> u32 {
    // SAFETY: deterministic host-test input.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_if_enabled)) }
}

#[no_mangle]
pub extern "sysv64" fn paging_root_set_validate_locked(_root_set: u64) -> u32 {
    // SAFETY: deterministic host-test input.
    unsafe { core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_root_set_status)) }
}

#[no_mangle]
pub extern "sysv64" fn paging_alias_manifest_validate() -> HostApertureManifestResult {
    // SAFETY: deterministic host-test inputs; ABI returns status in RAX and
    // manifest fingerprint in RDX as two integer eightbytes.
    unsafe {
        HostApertureManifestResult {
            success: core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_manifest_success)),
            value: core::ptr::read_volatile(core::ptr::addr_of!(paging_aperture_host_manifest_fingerprint)),
        }
    }
}


#[no_mangle]
pub static mut paging_aperture_host_manifest_find_success: u64 = 1;
#[no_mangle]
pub static mut paging_aperture_host_manifest_find_slot: u64 = 5;

#[no_mangle]
pub extern "sysv64" fn paging_alias_manifest_find(_page: u64) -> HostApertureManifestResult {
    // SAFETY: deterministic host-test inputs; two integer eightbytes return
    // the success and slot values in RAX and RDX as required by the ABI.
    unsafe {
        HostApertureManifestResult {
            success: core::ptr::read_volatile(
                core::ptr::addr_of!(paging_aperture_host_manifest_find_success)
            ),
            value: core::ptr::read_volatile(
                core::ptr::addr_of!(paging_aperture_host_manifest_find_slot)
            ),
        }
    }
}


// Host fixtures for the direct-map plan and resolver calls.
#[no_mangle]
pub static mut page_allocator_host_direct_plan_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_alias: u64 = 0xFFFF_8000_0000_9000;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_info: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_physical: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_direct_plan_length: u64 = 0;

#[no_mangle]
pub extern "sysv64" fn direct_map_plan_address(
    info: u64,
    physical: u64,
    length: u64,
    output_alias: *mut u64,
) -> u32 {
    // SAFETY: host tests serialize fixture access and pass a live output slot.
    unsafe {
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_info), info);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_physical), physical);
        core::ptr::write_volatile(core::ptr::addr_of_mut!(page_allocator_host_direct_plan_length), length);
        let status = core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_direct_plan_status));
        if status != 0 || output_alias.is_null() {
            return if status != 0 { status } else { 1 };
        }
        let alias = core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_direct_plan_alias));
        core::ptr::write_volatile(output_alias, alias);
        0
    }
}

#[no_mangle]
pub extern "sysv64" fn direct_map_resolve_table(_page: u64, _context: u64) -> u64 {
    0xFFFF_8000_0000_1000
}


#[no_mangle]
pub static mut page_allocator_host_reclamation_allowed: u32 = 1;

#[no_mangle]
pub extern "sysv64" fn paging_smp_reclamation_allowed() -> u32 {
    // SAFETY: host tests serialize access to this modeled reclamation barrier.
    unsafe {
        core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_reclamation_allowed)
        )
    }
}


// Host fixtures for the inactive-root bootstrap. The actual page-access
// registry, allocator and zeroing code are the real ones; only privileged root-set
// and current-CPU paging services are replaced by deterministic host shims.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostRootSetInfo {
    flags:u32, count:u32, capacity:u32, reserved0:u32,
    generation:u64, roots:u64, reserved1:u64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostRootDescriptor {
    paging:u64, resolver:u64, resolver_cookie:u64,
    owner_validator:u64, owner_cookie:u64, flags:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostPagingInfo {
    flags:u32, last_error:u32, cr0:u64, cr3:u64, root:u64,
    cr4:u64, efer:u64, physical_bits:u32, virtual_bits:u32,
    levels:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostSpaceContext {
    target:u64, active:u64, resolver:u64, resolver_cookie:u64,
    table_owner:u64, table_cookie:u64, target_owner:u64, target_cookie:u64,
    lock:u64, flags:u32, reserved:u32,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostSpaceInfo {
    flags:u32, error:u32, root:u64, generation:u64,
    count:u32, capacity:u32, rows:u64, pcid:u32, levels:u32,
    activation_generation:u64, release_failures:u32, physical_bits:u32,
}

#[no_mangle]
pub static mut paging_global_mutation_lock: u64 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_register_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_unregister_status: u32 = 0;
#[no_mangle]
pub static mut page_allocator_host_root_validate_result: u32 = 1;
#[no_mangle]
pub static mut page_allocator_host_space_init_status: u32 = 0;

#[no_mangle]
pub extern "sysv64" fn paging_root_set_register_inactive(
    set_address:u64, descriptor_address:u64,
)->u32 {
    // Root lifecycle updates serialize under the same mutation lock as paging.
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 3; }
    let result = (|| -> u32 {
        unsafe {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_register_status));
        if injected!=0 { return injected; }
        if set_address==0 || descriptor_address==0 || set_address&7!=0 || descriptor_address&7!=0 { return 1; }
        let set=&mut *(set_address as *mut HostRootSetInfo);
        let descriptor=core::ptr::read(descriptor_address as *const HostRootDescriptor);
        if set.flags!=7 || set.reserved0!=0 || set.reserved1!=0
            || set.count==0 || set.count>=set.capacity || set.capacity>64
            || set.generation==0 || set.generation==u64::MAX
            || descriptor.flags!=5 || descriptor.reserved!=0 || descriptor.paging==0
            || descriptor.resolver==0 || descriptor.resolver_cookie==0
            || descriptor.owner_validator==0 || descriptor.owner_cookie==0
            || set.roots==0 || set.roots&7!=0
            || set.roots.checked_add(u64::from(set.capacity)*48).is_none()
        { return 2; }
        let rows=set.roots as *mut HostRootDescriptor;
        for index in 0..set.count {
            let existing=core::ptr::read(rows.add(index as usize));
            if existing.paging==descriptor.paging { return 5; }
            if existing.paging==0 || existing.flags==0 || existing.reserved!=0 { return 2; }
            let existing_info=core::ptr::read(existing.paging as *const HostPagingInfo);
            let new_info=core::ptr::read(descriptor.paging as *const HostPagingInfo);
            if existing_info.root==new_info.root { return 5; }
        }
        core::ptr::write(rows.add(set.count as usize),descriptor);
        set.count+=1;
        set.generation+=1;
        0
        }
    })();
    unsafe { paging_global_lock_release(); }
    result
}

#[no_mangle]
pub extern "sysv64" fn paging_root_set_unregister_inactive(
    set_address:u64, root_physical:u64,
)->u32 {
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 3; }
    let result = (|| -> u32 {
        unsafe {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_unregister_status));
        if injected!=0 { return injected; }
        if set_address==0 || set_address&7!=0 || root_physical==0 { return 1; }
        let set=&mut *(set_address as *mut HostRootSetInfo);
        if set.flags!=7 || set.count==0 || set.count>set.capacity
            || set.capacity>64 || set.generation==u64::MAX
        { return 2; }
        let rows=set.roots as *mut HostRootDescriptor;
        for index in 0..set.count {
            let row=core::ptr::read(rows.add(index as usize));
            if row.paging!=0 {
                let paging=core::ptr::read(row.paging as *const HostPagingInfo);
                if paging.root==root_physical {
                    if row.flags!=5 { return 7; }
                    core::ptr::copy(
                        rows.add(index as usize+1),
                        rows.add(index as usize),
                        (set.count-index-1) as usize
                    );
                    set.count-=1;
                    set.generation+=1;
                    core::ptr::write(rows.add(set.count as usize),HostRootDescriptor::default());
                    return 0;
                }
            }
        }
        6
        }
    })();
    unsafe { paging_global_lock_release(); }
    result
}

#[no_mangle]
pub extern "sysv64" fn page_allocator_host_validate_root_set(set_address: u64) -> u32 {
    // SAFETY: validate only while the modeled global mutation lock is owned.
    unsafe {
        if paging_global_lock_is_owned()!=1 || set_address==0 || set_address&7!=0 { return 0; }
        let set=&*(set_address as *const HostRootSetInfo);
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_root_validate_result));
        if injected!=1 || set.flags!=7 || set.reserved0!=0 || set.reserved1!=0
            || set.count==0 || set.count>set.capacity || set.capacity>64
            || set.generation==0 || set.roots==0 || set.roots&7!=0
            || set.roots.checked_add(u64::from(set.capacity)*48).is_none()
        { return 0; }
        let rows=set.roots as *const HostRootDescriptor;
        for index in 0..set.count {
            let row=core::ptr::read(rows.add(index as usize));
            if row.paging==0 || row.flags==0 || row.reserved!=0 { return 0; }
            let paging=core::ptr::read(row.paging as *const HostPagingInfo);
            if paging.flags&1==0 || paging.root&0xFFF!=0 { return 0; }
            for prior in 0..index {
                let other=core::ptr::read(rows.add(prior as usize));
                let prior_paging=core::ptr::read(other.paging as *const HostPagingInfo);
                if prior_paging.root==paging.root { return 0; }
            }
        }
        1
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_init(
    info_address:u64, rows:u64, capacity:u32, context_address:u64,
)->u32 {
    if unsafe { paging_global_lock_try_acquire() } != 1 { return 30; }
    let result = (|| -> u32 {
        unsafe {
        let injected=core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_space_init_status));
        if injected!=0 { return injected; }
        if info_address==0 || info_address&7!=0 || rows==0 || rows&7!=0
            || context_address==0 || context_address&7!=0 || capacity==0 || capacity>256
            || u64::from(capacity).checked_mul(40).and_then(|bytes| rows.checked_add(bytes)).is_none()
        { return 26; }
        let context=core::ptr::read(context_address as *const HostSpaceContext);
        if context.flags!=1 || context.reserved!=0
            || context.lock!=core::ptr::addr_of!(paging_global_mutation_lock) as u64
            || context.target==0 || context.active==0
        { return 27; }
        let target=core::ptr::read(context.target as *const HostPagingInfo);
        if target.flags&1==0 || target.root&0xFFF!=0 || target.physical_bits<32 || target.physical_bits>52
        { return 27; }
        core::ptr::write_bytes(rows as *mut u8,0,capacity as usize*40);
        let output=HostSpaceInfo {
            flags:9, error:0, root:target.root, generation:1,
            count:0, capacity, rows, pcid:0, levels:target.levels,
            activation_generation:0, release_failures:0, physical_bits:target.physical_bits,
        };
        core::ptr::write(info_address as *mut HostSpaceInfo,output);
        0
        }
    })();
    unsafe { paging_global_lock_release(); }
    result
}


// Deterministic host paging-space services used by the inactive-mapping
// smoke. The allocator, owner ledger, table callbacks, access registry and
// alias verification are real; only page-table planning/publication and
// target-root PTE walks are represented by the bounded HostMappingLeaf array.
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostMappingRequest {
    virtual_base: u64,
    physical_base: u64,
    page_count: u64,
    owner_id: u32,
    map_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostMappingTableAllocContext {
    allocate_page: u64,
    allocate_cookie: u64,
    release_page: u64,
    release_cookie: u64,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostMappingTableCookie {
    allocator_info: u64,
    table_pages_pointer: u64,
    table_capacity: u32,
    table_count: u32,
    flags: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct HostMappingAllocation {
    status: u64,
    physical: u64,
}

type HostTableAllocate = unsafe extern "sysv64" fn(u32, u64) -> HostMappingAllocation;
type HostTableRelease = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;
type HostTargetValidator = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;
type HostMappingTargetValidator = unsafe extern "sysv64" fn(u64, u32, u64, u64) -> u32;

fn host_mapping_canonical(address: u64, bits: u32) -> bool {
    if bits != 48 && bits != 57 { return false; }
    let shift = 64 - bits;
    (((address << shift) as i64) >> shift) as u64 == address
}
type HostWritableAlias = unsafe extern "sysv64" fn(u64, u64) -> u64;

unsafe fn host_mapping_leaf_find(virtual_address: u64) -> Option<usize> {
    // SAFETY: callers serialize changes to the eight-entry host PTE fixture.
    unsafe {
        let count = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
        );
        if count > 8 { return None; }
        let rows = core::ptr::addr_of!(page_allocator_host_mapping_leaves) as *const HostMappingLeaf;
        for index in 0..count {
            let row = core::ptr::read_volatile(rows.add(index as usize));
            let end = row.virtual_page.checked_add(4096)?;
            if row.valid == 1 && virtual_address >= row.virtual_page && virtual_address < end {
                return Some(index as usize);
            }
        }
        None
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_plan_map_4k(
    edit_address: u64,
    virtual_address: u64,
    physical_address: u64,
    map_flags: u32,
    output: *mut crate::records::PagingEditPlan,
) -> u32 {
    // SAFETY: smoke callers supply live aligned stack records. Host tests
    // serialize access to the target-root fixture and status controls.
    unsafe {
        let calls = core::ptr::addr_of_mut!(page_allocator_host_mapping_plan_calls);
        calls.write_volatile(calls.read_volatile().saturating_add(1));
        let injected = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_plan_status)
        );
        if injected != 0 { return injected; }
        if edit_address == 0 || edit_address & 7 != 0 || output.is_null()
            || (output as usize) & 7 != 0 || virtual_address == 0
            || virtual_address & 0xFFF != 0 || physical_address == 0
            || physical_address & 0xFFF != 0
        { return 1; }
        let edit = core::ptr::read(edit_address as *const crate::records::PagingEditContext);
        if edit.flags != 1 || edit.paging_info == 0 || edit.target_validator == 0
            || edit.target_owner_id == 0 || edit.reserved != 0
        { return 14; }
        let target = core::ptr::read(edit.paging_info as *const crate::records::PagingInfo);
        if target.flags & 1 == 0 || target.root_physical == 0
            || target.level_count < 4 || target.level_count > 5
        { return 14; }
        let count = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
        );
        if count > 8 { return 14; }
        if host_mapping_leaf_find(virtual_address).is_some() { return 11; }
        let missing = if count == 0 { target.level_count } else { 0 };
        core::ptr::write(output, crate::records::PagingEditPlan {
            virtual_address,
            physical_address,
            leaf_entry: physical_address | 1 | 4
                | if map_flags & 1 != 0 { 2 } else { 0 }
                | if map_flags & 4 != 0 { 1u64 << 63 } else { 0 },
            parent_table_physical: target.root_physical,
            indices: [0; 5],
            level_count: target.level_count,
            missing_level: missing,
            map_flags,
            owner_id: edit.target_owner_id,
            plan_flags: 1 | if missing != 0 { 2 } else { 0 },
            reserved: 0,
            root_physical: target.root_physical,
            cr3_raw: target.cr3_raw,
        });
        0
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_commit_map_full(
    context_address: u64,
    plan_address: u64,
    allocation_address: u64,
) -> u32 {
    // SAFETY: the smoke provides validated stack contexts and a fresh
    // planner snapshot. The host model serializes all simulated PTE writes.
    unsafe {
        let calls = core::ptr::addr_of_mut!(page_allocator_host_mapping_commit_calls);
        calls.write_volatile(calls.read_volatile().saturating_add(1));
        let injected = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_commit_status)
        );
        if injected != 0 { return injected; }
        if context_address == 0 || context_address & 7 != 0
            || plan_address == 0 || plan_address & 7 != 0
            || allocation_address == 0 || allocation_address & 7 != 0
        { return 22; }
        let context = core::ptr::read(context_address as *const crate::records::PagingCommitContext);
        let plan = core::ptr::read(plan_address as *const crate::records::PagingEditPlan);
        let allocation = core::ptr::read(allocation_address as *const HostMappingTableAllocContext);
        if context.flags != 1 || context.table_owner_id != 2 || context.serialization_lock == 0
            || context.edit_context == 0 || context.table_owner_validator == 0
            || context.writable_alias_resolver == 0 || context.mmio_registry == 0
            || context.cache_policy == 0 || allocation.flags != 1 || allocation.reserved != 0
            || allocation.allocate_page == 0 || allocation.release_page == 0
            || plan.plan_flags & 1 == 0 || plan.virtual_address == 0 || plan.physical_address == 0
            || plan.owner_id != 5
        { return 22; }

        if plan.plan_flags & 2 != 0 {
            if paging_global_lock_try_acquire() != 1 { return 17; }
            let cookie = allocation.allocate_cookie;
            let alloc_fn: HostTableAllocate = core::mem::transmute(allocation.allocate_page);
            let release_fn: HostTableRelease = core::mem::transmute(allocation.release_page);
            let alias_fn: HostWritableAlias = core::mem::transmute(context.writable_alias_resolver);
            let owner_fn: HostTargetValidator = core::mem::transmute(context.table_owner_validator);
            let cookie_header = core::ptr::read(cookie as *const HostMappingTableCookie);
            if cookie_header.flags != 1 || cookie_header.reserved != 0
                || cookie_header.table_count > cookie_header.table_capacity
                || cookie_header.table_capacity > 4
                || cookie_header.table_capacity < 3
            {
                paging_global_lock_release();
                return 25;
            }
            let target = core::ptr::read(plan_address as *const crate::records::PagingEditPlan);
            let root_info = context.edit_context as *const crate::records::PagingEditContext;
            let edit = core::ptr::read(root_info);
            let paging = core::ptr::read(edit.paging_info as *const crate::records::PagingInfo);
            let required_tables = paging.level_count.saturating_sub(1);
            for table_index in 0..required_tables {
                let fail_after = core::ptr::read_volatile(
                    core::ptr::addr_of!(page_allocator_host_mapping_table_fail_after)
                );
                if table_index == fail_after {
                    while core::ptr::read(cookie as *const HostMappingTableCookie).table_count != 0 {
                        let current = core::ptr::read(cookie as *const HostMappingTableCookie);
                        let slot = (current.table_pages_pointer
                            + u64::from(current.table_count - 1) * 8) as *const u64;
                        let page = core::ptr::read(slot);
                        if release_fn(page, 2, allocation.release_cookie) != 1 {
                            break;
                        }
                    }
                    paging_global_lock_release();
                    return 23;
                }
                let allocated = alloc_fn(2, cookie);
                if allocated.status != 1 || allocated.physical == 0
                    || owner_fn(allocated.physical, 2, context.table_owner_cookie) != 1
                {
                    while core::ptr::read((cookie as *const HostMappingTableCookie).add(0)).table_count != 0 {
                        let current = core::ptr::read(cookie as *const HostMappingTableCookie);
                        let Some(offset) = u64::from(current.table_count - 1).checked_mul(8) else { break };
                        let Some(slot) = current.table_pages_pointer.checked_add(offset) else { break };
                        let page = core::ptr::read(slot as *const u64);
                        if release_fn(page, 2, allocation.release_cookie) != 1 { break; }
                    }
                    paging_global_lock_release();
                    return 23;
                }
                let alias = alias_fn(allocated.physical, context.writable_cookie);
                if alias != allocated.physical || alias & 0xFFF != 0 {
                    while core::ptr::read(cookie as *const HostMappingTableCookie).table_count != 0 {
                        let current = core::ptr::read(cookie as *const HostMappingTableCookie);
                        let slot = (current.table_pages_pointer
                            + u64::from(current.table_count - 1) * 8) as *const u64;
                        let page = core::ptr::read(slot);
                        if release_fn(page, 2, allocation.release_cookie) != 1 {
                            break;
                        }
                    }
                    paging_global_lock_release();
                    return 20;
                }
                core::ptr::write_bytes(alias as *mut u8, 0, 4096);
            }
            paging_global_lock_release();
            let _ = target;
        }

        let count = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
        );
        if count >= 8 { return 23; }
        let rows = core::ptr::addr_of_mut!(page_allocator_host_mapping_leaves) as *mut HostMappingLeaf;
        for index in 0..count {
            let row = core::ptr::read(rows.add(index as usize));
            let end = row.virtual_page.checked_add(4096);
            if let Some(end) = end {
                if plan.virtual_address >= row.virtual_page && plan.virtual_address < end {
                    return 11;
                }
            } else {
                return 11;
            }
        }
        core::ptr::write(rows.add(count as usize), HostMappingLeaf {
            virtual_page: plan.virtual_address,
            physical_page: plan.physical_address,
            map_flags: plan.map_flags,
            valid: 1,
        });
        core::ptr::write_volatile(
            core::ptr::addr_of_mut!(page_allocator_host_mapping_leaf_count),
            count + 1,
        );
        let plan_mut = plan_address as *mut crate::records::PagingEditPlan;
        (*plan_mut).plan_flags = 1 | 4;
        (*plan_mut).missing_level = 0;
        0
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_register_verified(
    info_address: u64,
    context_address: u64,
    request_address: u64,
) -> u32 {
    // SAFETY: smoke callers pin a validated space pair and a local request.
    unsafe {
        let calls = core::ptr::addr_of_mut!(page_allocator_host_mapping_register_calls);
        calls.write_volatile(calls.read_volatile().saturating_add(1));
        let injected = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_register_status)
        );
        if injected != 0 { return injected; }
        if paging_global_lock_try_acquire() != 1 { return 30; }
        let status = (|| -> u32 {
            unsafe {
            if info_address == 0 || info_address & 7 != 0 || context_address == 0
                || context_address & 7 != 0 || request_address == 0 || request_address & 7 != 0
            { return 26; }
            let info = &mut *(info_address as *mut crate::records::PagingSpaceInfo);
            let context = core::ptr::read(context_address as *const crate::records::PagingSpaceContext);
            let request = core::ptr::read(request_address as *const HostMappingRequest);
            if info.flags & 1 == 0 || info.flags & (2 | 4) != 0 || info.generation == u64::MAX
                || context.flags != 1 || context.reserved != 0
                || request.owner_id != 5 || request.page_count == 0 || request.map_flags & !7 != 0
                || request.virtual_base == 0 || request.virtual_base & 0xFFF != 0
                || request.physical_base == 0 || request.physical_base & 0xFFF != 0
            { return 33; }
            let length = match request.page_count.checked_mul(4096) { Some(v) => v, None => return 36 };
            let end = match request.virtual_base.checked_add(length) { Some(v) => v, None => return 36 };
            let pa_end = match request.physical_base.checked_add(length) { Some(v) => v, None => return 36 };
            if info.mapping_count >= info.mapping_capacity || info.mapping_count > 8
                || info.mappings_pointer == 0 || info.mappings_pointer & 7 != 0
                || info.mappings_pointer.checked_add(u64::from(info.mapping_capacity) * 40).is_none()
            { return 35; }
            if context.target_paging_info == 0 || context.target_validator == 0 { return 27; }
            let target = core::ptr::read(context.target_paging_info as *const crate::records::PagingInfo);
            if target.flags & 1 == 0 || !((target.virtual_address_bits == 48 && target.level_count == 4)
                || (target.virtual_address_bits == 57 && target.level_count == 5))
                || !host_mapping_canonical(request.virtual_base, target.virtual_address_bits)
                || !host_mapping_canonical(end - 1, target.virtual_address_bits)
                || (pa_end - 1) >> target.physical_address_bits != 0
            { return 27; }
            let validate: HostMappingTargetValidator = core::mem::transmute(context.target_validator);
            let mut insert = info.mapping_count;
            let rows = info.mappings_pointer as *mut crate::records::PagingSpaceMapping;
            for index in 0..info.mapping_count {
                let old = core::ptr::read(rows.add(index as usize));
                let old_end = match old.virtual_base.checked_add(old.page_count.saturating_mul(4096)) { Some(v) => v, None => return 38 };
                if end <= old.virtual_base { insert = index; break; }
                if request.virtual_base < old_end { return 33; }
            }
            let offset = match u64::from(insert).checked_mul(40) { Some(v) => v, None => return 36 };
            for index in 0..request.page_count {
                let va = request.virtual_base + index * 4096;
                let pa = request.physical_base + index * 4096;
                if validate(pa, request.owner_id, u64::from(request.map_flags), context.target_cookie) != 1 {
                    return 32;
                }
                let mut walk = crate::records::PagingResult::default();
                if paging_walk_virtual(context.target_paging_info, va,
                    paging_space_checked_table_resolver as usize as u64, context_address,
                    &mut walk) != 0 || walk.physical_address != pa || walk.page_size != 4096
                { return 33; }
                let flags = walk.effective_flags;
                if flags & 1 == 0 || (flags & 2 != 0) != (request.map_flags & 1 != 0)
                    || (flags & 4 != 0) != (request.map_flags & 2 != 0)
                    || (flags & 8 != 0) != (request.map_flags & 4 != 0)
                { return 33; }
            }
            core::ptr::copy(
                rows.add(insert as usize),
                rows.add(insert as usize + 1),
                (info.mapping_count - insert) as usize,
            );
            core::ptr::write(rows.add(insert as usize), crate::records::PagingSpaceMapping {
                virtual_base: request.virtual_base,
                physical_base: request.physical_base,
                page_count: request.page_count,
                owner_id: request.owner_id,
                map_flags: request.map_flags,
                flags: 1,
                reserved: 0,
            });
            info.mapping_count += 1;
            info.generation += 1;
            info.last_error = 0;
            let _ = (pa_end, offset);
            0
            }
        })();
        paging_global_lock_release();
        status
    }
}

#[no_mangle]
pub extern "sysv64" fn paging_space_unmap_page(
    info_address: u64,
    unmap_address: u64,
    virtual_address: u64,
    owner: u32,
) -> u32 {
    // SAFETY: smoke callers pin the unmap context and space ledger.
    unsafe {
        let calls = core::ptr::addr_of_mut!(page_allocator_host_mapping_unmap_calls);
        calls.write_volatile(calls.read_volatile().saturating_add(1));
        let injected = core::ptr::read_volatile(
            core::ptr::addr_of!(page_allocator_host_mapping_unmap_status)
        );
        if injected != 0 { return injected; }
        if paging_global_lock_try_acquire() != 1 { return 30; }
        let status = (|| -> u32 {
            unsafe {
            if info_address == 0 || info_address & 7 != 0 || unmap_address == 0 || unmap_address & 7 != 0
                || virtual_address == 0 || virtual_address & 0xFFF != 0
            { return 26; }
            let info = &mut *(info_address as *mut crate::records::PagingSpaceInfo);
            let unmap = &mut *(unmap_address as *mut crate::records::PagingSpaceUnmapContext);
            if unmap.flags != 1 || unmap.reserved != 0 || unmap.space_context == 0
                || unmap.release_table_page == 0
            { return 39; }
            unmap.reclaimed_count = 0;
            unmap.leaked_count = 0;
            if info.mapping_count == 0 || info.mapping_count > info.mapping_capacity || info.generation == u64::MAX
                || info.flags & (2 | 4) != 0 || info.mappings_pointer == 0
            { return 38; }
            let context = core::ptr::read(unmap.space_context as *const crate::records::PagingSpaceContext);
            let rows = info.mappings_pointer as *mut crate::records::PagingSpaceMapping;
            let mut found = None;
            for index in 0..info.mapping_count {
                let row = core::ptr::read(rows.add(index as usize));
                let row_end = match row.virtual_base.checked_add(row.page_count.saturating_mul(4096)) {
                    Some(v) => v, None => return 38,
                };
                if virtual_address >= row.virtual_base && virtual_address < row_end {
                    if row.owner_id != owner { return 32; }
                    found = Some((index, row));
                    break;
                }
            }
            let Some((index, mut row)) = found else { return 33 };
            let offset = virtual_address - row.virtual_base;
            let page_offset = offset / 4096;
            let physical = match row.physical_base.checked_add(page_offset * 4096) {
                Some(v) => v, None => return 36,
            };
            let target_validate: HostMappingTargetValidator = core::mem::transmute(context.target_validator);
            if target_validate(physical, owner, u64::from(row.map_flags), context.target_cookie) != 1 { return 32; }
            let mut walk = crate::records::PagingResult::default();
            if paging_walk_virtual(context.target_paging_info, virtual_address,
                paging_space_checked_table_resolver as usize as u64, unmap.space_context,
                &mut walk) != 0 || walk.physical_address != physical || walk.page_size != 4096
            { return 33; }
            let leaf_index = match host_mapping_leaf_find(virtual_address) {
                Some(v) => v, None => return 33,
            };
            let leaf_rows = core::ptr::addr_of_mut!(page_allocator_host_mapping_leaves) as *mut HostMappingLeaf;
            let leaf = core::ptr::read(leaf_rows.add(leaf_index));
            if leaf.physical_page + (virtual_address - leaf.virtual_page) != physical
                || leaf.map_flags != row.map_flags
            { return 33; }
            let flags = walk.effective_flags;
            if flags & 1 == 0 || (flags & 2 != 0) != (row.map_flags & 1 != 0)
                || (flags & 4 != 0) != (row.map_flags & 2 != 0)
                || (flags & 8 != 0) != (row.map_flags & 4 != 0)
            { return 33; }
            let last_offset = row.page_count - 1;
            if page_offset == 0 && row.page_count > 1 {
                row.virtual_base += 4096;
                row.physical_base += 4096;
                row.page_count -= 1;
                core::ptr::write(rows.add(index as usize), row);
            } else if page_offset == last_offset && row.page_count > 1 {
                row.page_count -= 1;
                core::ptr::write(rows.add(index as usize), row);
            } else if row.page_count == 1 {
                core::ptr::copy(
                    rows.add(index as usize + 1),
                    rows.add(index as usize),
                    (info.mapping_count - index - 1) as usize,
                );
                info.mapping_count -= 1;
                core::ptr::write(rows.add(info.mapping_count as usize), crate::records::PagingSpaceMapping::default());
            } else {
                return 35;
            }
            core::ptr::copy(
                leaf_rows.add(leaf_index + 1),
                leaf_rows.add(leaf_index),
                (core::ptr::read_volatile(core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)) as usize - leaf_index - 1),
            );
            let leaf_count = core::ptr::read_volatile(
                core::ptr::addr_of!(page_allocator_host_mapping_leaf_count)
            );
            core::ptr::write(leaf_rows.add(leaf_count as usize - 1), HostMappingLeaf::default());
            core::ptr::write_volatile(
                core::ptr::addr_of_mut!(page_allocator_host_mapping_leaf_count),
                leaf_count - 1,
            );
            info.generation += 1;
            info.last_error = 0;
            if info.mapping_count == 0 {
                type ReleaseTable = unsafe extern "sysv64" fn(u64, u32, u64) -> u32;
                let release: ReleaseTable = core::mem::transmute(unmap.release_table_page);
                let cookie = unmap.release_cookie;
                let cookie_head = cookie as *mut HostMappingTableCookie;
                while (*cookie_head).table_count != 0 {
                    let current = core::ptr::read(cookie_head);
                    let slot = (current.table_pages_pointer + u64::from(current.table_count - 1) * 8) as *const u64;
                    let page = core::ptr::read(slot);
                    if release(page, 2, cookie) == 1 {
                        unmap.reclaimed_count += 1;
                    } else {
                        unmap.leaked_count += 1;
                        info.table_page_release_failures = info.table_page_release_failures.saturating_add(1);
                        break;
                    }
                }
            }
            0
            }
        })();
        paging_global_lock_release();
        status
    }
}
