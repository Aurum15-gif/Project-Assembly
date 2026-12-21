//! Linux syscall support shared by the NASM entry path and Rust kernel code.

pub mod fd_table;
pub mod process_reset;
pub mod task_identity;
pub mod robust_list;
pub mod set_tid_address;
pub mod time;
pub mod itimer;
pub mod sigaltstack;
pub mod getrandom;
pub mod adjtimex;
pub mod prctl_name;
pub mod groups;
pub mod utsname;
pub mod clock;
pub mod sysinfo;
pub mod user_ids;
pub mod sched_rr_interval;
pub mod rt_sigpending;
pub mod ioprio;
pub mod priority;
pub mod getcpu;
pub mod sched_getaffinity;
pub mod sched_policy_update;
pub mod sched_priority_range;
pub mod membarrier;
pub mod umask;
