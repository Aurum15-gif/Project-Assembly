//! Linux x86-64 system-call numbers handled by the Rust dispatcher.

pub const SCHED_YIELD: u64 = 24;
pub const GETITIMER: u64 = 36;
pub const GETPID: u64 = 39;
pub const GETRUSAGE: u64 = 98;
pub const SETPGID: u64 = 109;
pub const GETPPID: u64 = 110;
pub const GETPGRP: u64 = 111;
pub const SETSID: u64 = 112;
pub const GETPGID: u64 = 121;
pub const GETSID: u64 = 124;
pub const PERSONALITY: u64 = 135;
pub const SCHED_GET_PRIORITY_MAX: u64 = 146;
pub const SCHED_GET_PRIORITY_MIN: u64 = 147;
pub const SCHED_RR_GET_INTERVAL: u64 = 148;
pub const PRCTL: u64 = 157;
pub const GETTID: u64 = 186;
pub const FUTEX: u64 = 202;
pub const SCHED_SETAFFINITY: u64 = 203;
pub const SCHED_GETAFFINITY: u64 = 204;
pub const SET_TID_ADDRESS: u64 = 218;
pub const SET_ROBUST_LIST: u64 = 273;
pub const GET_ROBUST_LIST: u64 = 274;
pub const GETCPU: u64 = 309;
pub const RSEQ: u64 = 334;
