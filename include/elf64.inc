; Sizes of the per-process records in kernel/rust/src/storage.rs. Rust owns their layout
; and every other ELF64 and Linux ABI constant.
%define LINUX_GROUPS_CAPACITY  32
%define LINUX_EXT4_FD_COUNT    8
%define LINUX_EXT4_FD_SIZE     32
%define LINUX_PIPE_COUNT       8
%define LINUX_PIPE_SIZE        4112
%define LINUX_EVENTFD_COUNT    8
%define LINUX_EVENTFD_SIZE     16
%define LINUX_NOFILE_LIMIT     1024
