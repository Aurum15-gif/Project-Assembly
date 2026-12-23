//! Linux system calls.

pub(crate) use crate::elf64::{plan, plan_query};
#[cfg(not(test))]
pub(crate) use crate::fs::{
    ext4_directory, ext4_entries, ext4_growth, ext4_mutation, ext4_path, ext4_permissions, ext4_rows, ext4_stream, ext4_times,
    ext4_user,
};
pub(crate) use crate::irq_frame::IrqFrame;

pub mod access;
pub mod brk;
pub mod devices;
mod system_files;
#[cfg(target_os = "none")]
pub mod statfs;
pub mod exec;
pub mod mapping;
pub mod mempolicy;
pub mod numa_pages;
pub mod open;
pub mod fd_table;
pub mod fallocate;
pub mod read_ext4;
pub mod read;
pub mod write;
pub mod writev;
pub mod readlink;
pub mod io_port;
pub mod wait;
pub mod fd_close;
pub mod fd_dup;
pub mod fd_cloexec;
pub mod sync;
pub mod sync_file_range;
pub mod fadvise;
pub mod flock;
pub mod mincore;
pub mod memory_control;
pub mod process_reset;
pub mod process_vm;
pub mod task_identity;
pub mod pidfd;
pub mod dispatch;
pub mod nr;
pub mod rseq;
pub mod robust_list;
pub mod set_tid_address;
pub mod time;
pub mod utime;
pub mod itimer;
pub mod futex;
pub mod locks;
pub mod lseek;
pub mod sigaltstack;
pub mod getrandom;
pub mod getcwd;
pub mod getdents64;
#[cfg(not(test))]
pub mod stat;
#[cfg(not(test))]
pub mod attributes;
#[cfg(not(test))]
pub mod directory_entries;
pub mod adjtimex;
pub mod prctl_name;
pub mod prctl;
pub mod proc_files;
pub mod groups;
pub mod utsname;
pub mod terminal;
pub mod clock;
pub mod clock_entry;
pub mod sleep;
pub mod sysinfo;
pub mod user_ids;
pub mod arch_prctl;
pub mod personality;
pub mod pipe_io;
mod epoll;
pub(crate) mod event_files;
pub mod eventfd;
pub mod input;
pub mod screen;
mod packet_filter;
pub mod seccomp;
#[cfg(target_os = "none")]
pub mod crash_report;
mod sockets;
pub(crate) mod inotify;
mod own_files;
pub mod readv;
pub mod positional_io;
pub mod reboot;
pub mod close_range;
pub mod credentials;
pub mod capabilities;
pub mod sched_rr_interval;
pub mod rt_sigpending;
pub mod signal_state;
pub mod system_admin;
#[cfg(not(test))]
pub mod unavailable;
pub mod ioprio;
pub mod priority;
pub mod getcpu;
pub mod getrusage;
pub mod rlimit;
pub mod sched_getaffinity;
pub mod sched_setaffinity;
pub mod sched_policy_update;
pub mod sched_policy_query;
pub mod sched_policy_state;
pub mod sched_priority_range;
pub mod membarrier;
pub mod umask;
pub mod namespace;
pub mod poll;
pub mod truncate;
pub mod seals;
