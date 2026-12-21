#!/usr/bin/env python3
"""Host reference tests for bounded static and PIE ELF64 load planning."""
from __future__ import annotations

import ctypes
import struct
import unittest
from dataclasses import replace

import rust_harness
from rust_harness import SyscallFrame as _SyscallFrame

from elf64_model import ELF64_ET_DYN, inspect_elf64_metadata
from inspect_debian_elf import inspect_debian_root
from elf64_model import (
    ELF64_DYN_LOAD_BASE, ELF64_INTERP_LOAD_BASE, ELF64_PROCESS_HEAP_PAGE_COUNT, ELF64_MAX_USER_PAGES,
    ELF64_PROCESS_MMAP_BASE, ELF64_PAGE_SIZE, ELF64_EHDR_SIZE, ELF64_PHDR_SIZE,
    ELF64_PT_DYNAMIC, ELF64_PT_INTERP,
    copy_interpreter_path, combine_page_plans, place_interpreter_plan, validate_interpreter_pair,
    materialize_page_backing_sources,
    ELF64_PF_R, ELF64_PF_W, ELF64_PF_X,
)

from elf64_model import (
    LINUX_SYS_READ,
    LINUX_SYS_FCNTL,
    LINUX_SYS_DUP,
    LINUX_SYS_DUP2,
    LINUX_SYS_DUP3,
    LINUX_O_CLOEXEC,
    LINUX_SYS_IOCTL,
    LINUX_SYS_CLOSE,
    LINUX_EXT4_ROOT_DIRECTORY_SIZE,
    LINUX_SYS_PREAD64,
    LINUX_SYS_GETITIMER,
    LINUX_SYS_STAT,
    LINUX_SYS_LSTAT,
    LINUX_SYS_CREAT,
    LINUX_SYS_FCHMOD,
    LINUX_SYS_FCHOWN,
    LINUX_SYS_FTRUNCATE,
    LINUX_SYS_GETCWD,
    LINUX_SYS_FCHDIR,
    LINUX_SYS_CHDIR,
    LINUX_SYS_NEWFSTATAT,
    LINUX_SYS_STATX,
    LINUX_AT_EMPTY_PATH,
    LINUX_PATH_MAX,
    LINUX_SYS_FSYNC,
    LINUX_SYS_FDATASYNC,
    LINUX_SYS_SYNCFS,
    LINUX_SYS_FLOCK,
    LINUX_F_GETFD,
    LINUX_FD_CLOEXEC,
    LINUX_FIONREAD,
    LINUX_ENOTTY,
    LINUX_SYS_UTIME,
    LINUX_SYS_UTIMES,
    LINUX_SYS_FUTIMESAT,
    LINUX_SYS_UTIMENSAT,
    LINUX_SYS_MKDIRAT,
    LINUX_SYS_FCHOWNAT,
    LINUX_SYS_UNLINKAT,
    LINUX_SYS_RENAMEAT,
    LINUX_SYS_LINKAT,
    LINUX_SYS_SYMLINKAT,
    LINUX_SYS_FCHMODAT,
    LINUX_SYS_RENAMEAT2,
    LINUX_SYS_TRUNCATE,
    LINUX_SYS_RENAME,
    LINUX_SYS_MKDIR,
    LINUX_SYS_RMDIR,
    LINUX_SYS_LINK,
    LINUX_SYS_UNLINK,
    LINUX_SYS_CHMOD,
    LINUX_SYS_CHOWN,
    LINUX_SYS_LCHOWN,
    LINUX_SYS_SYMLINK,
    LINUX_SYS_IOPL,
    LINUX_SYS_IOPERM,
    LINUX_CAP_SYS_RAWIO,
    LINUX_SYS_SOCKET,
    LINUX_SYS_SOCKETPAIR,
    LINUX_SYS_CONNECT,
    LINUX_SYS_ACCEPT,
    LINUX_SYS_SENDTO,
    LINUX_SYS_RECVFROM,
    LINUX_SYS_SENDMSG,
    LINUX_SYS_RECVMSG,
    LINUX_SYS_SHUTDOWN,
    LINUX_SYS_BIND,
    LINUX_SYS_LISTEN,
    LINUX_SYS_GETSOCKNAME,
    LINUX_SYS_GETPEERNAME,
    LINUX_SYS_SETSOCKOPT,
    LINUX_SYS_GETSOCKOPT,
    LINUX_SYS_ACCEPT4,
    LINUX_SYS_RECVMMSG,
    LINUX_SYS_SENDMMSG,
    LINUX_ENOTSOCK,
    LINUX_EAFNOSUPPORT,
    LINUX_SYS_MQ_OPEN,
    LINUX_SYS_MQ_UNLINK,
    LINUX_SYS_MQ_TIMEDSEND,
    LINUX_SYS_MQ_TIMEDRECEIVE,
    LINUX_SYS_MQ_NOTIFY,
    LINUX_SYS_MQ_GETSETATTR,
    LINUX_SYS_SHMGET,
    LINUX_SYS_SHMAT,
    LINUX_SYS_SEMGET,
    LINUX_SYS_SEMOP,
    LINUX_SYS_SHMDT,
    LINUX_SYS_MSGGET,
    LINUX_SYS_MSGCTL,
    LINUX_SYS_SEMTIMEDOP,
    LINUX_SYS_FUTEX_WAITV,
    LINUX_SYS_FUTEX2_WAIT,
    LINUX_SYS_ADD_KEY,
    LINUX_SYS_REQUEST_KEY,
    LINUX_SYS_KEYCTL,
    LINUX_SYS_IO_URING_SETUP,
    LINUX_SYS_IO_URING_ENTER,
    LINUX_SYS_IO_URING_REGISTER,
    LINUX_SYS_BPF,
    LINUX_SYS_SETXATTRAT,
    LINUX_SYS_GETXATTRAT,
    LINUX_SYS_LISTXATTRAT,
    LINUX_SYS_REMOVEXATTRAT,
    LINUX_SYS_SETXATTR,
    LINUX_SYS_FSETXATTR,
    LINUX_SYS_FGETXATTR,
    LINUX_SYS_FLISTXATTR,
    LINUX_SYS_FREMOVEXATTR,
    LINUX_SYS_CLONE,
    LINUX_SYS_FORK,
    LINUX_SYS_VFORK,
    LINUX_SYS_CLONE3,
    LINUX_SYS_PIDFD_OPEN,
    LINUX_SYS_FANOTIFY_INIT,
    LINUX_SYS_FANOTIFY_MARK,
    LINUX_SYS_INOTIFY_INIT,
    LINUX_SYS_INOTIFY_INIT1,
    LINUX_SYS_INOTIFY_ADD_WATCH,
    LINUX_SYS_INOTIFY_RM_WATCH,
    LINUX_SYS_EPOLL_CREATE,
    LINUX_SYS_EPOLL_CREATE1,
    LINUX_SYS_EPOLL_CTL,
    LINUX_SYS_EPOLL_WAIT,
    LINUX_SYS_EPOLL_PWAIT,
    LINUX_SYS_EPOLL_PWAIT2,
    LINUX_SYS_PREADV2,
    LINUX_SYS_PWRITEV2,
    LINUX_SYS_REMAP_FILE_PAGES,
    LINUX_SYS_USERFAULTFD,
    LINUX_SYS_PROCESS_VM_READV,
    LINUX_SYS_PROCESS_VM_WRITEV,
    LINUX_SYS_KEXEC_LOAD,
    LINUX_SYS_KEXEC_FILE_LOAD,
    LINUX_SYS_PERF_EVENT_OPEN,
    LINUX_SYS_COPY_FILE_RANGE,
    LINUX_EXDEV,
    LINUX_SYS_MAP_SHADOW_STACK,
    LINUX_SYS_LANDLOCK_CREATE_RULESET,
    LINUX_SYS_LANDLOCK_RESTRICT_SELF,
    LINUX_SYS_CACHESTAT,
    LINUX_SYS_PROCESS_MADVISE,
    LINUX_SYS_FUTEX_REQUEUE,
    LINUX_SYS_FUTEX_WAKE,
    LINUX_SYS_LISTMOUNT,
    LINUX_SYS_STATMOUNT,
    LINUX_SYS_LSM_GET_SELF_ATTR,
    LINUX_SYS_LSM_LIST_MODULES,
    LINUX_SYS_OPENAT2,
    LINUX_SYS_MOUNT_SETATTR,
    LINUX_SYS_FACCESSAT2,
    LINUX_SYS_FCHMODAT2,
    LINUX_ESTALE,
    LINUX_SYS_NAME_TO_HANDLE_AT,
    LINUX_SYS_OPEN_BY_HANDLE_AT,
    LINUX_SYS_SYSFS,
    LINUX_SYS_USELIB,
    LINUX_SYS_USTAT,
    LINUX_SYS_QUOTACTL,
    LINUX_SYS_MSEAL,
    LINUX_SYS_PIDFD_GETFD,
    LINUX_SYS_PIDFD_SEND_SIGNAL,
    LINUX_SYS_PROCESS_MRELEASE,
    LINUX_SYS_SET_MEMPOLICY_HOME_NODE,
    LINUX_SYS_MOVE_PAGES,
    LINUX_SYS_MIGRATE_PAGES,
    LINUX_SYS_MBIND,
    LINUX_SYS_GET_MEMPOLICY,
    LINUX_SYS_SET_MEMPOLICY,
    LINUX_SYS_KCMP,
    LINUX_SYS_CLOCK_ADJTIME,
    LINUX_SYS_ADJTIMEX,
    LINUX_SYS_SETTIMEOFDAY,
    LINUX_SYS_CLOCK_SETTIME,
    LINUX_SYS_TIMES,
    LINUX_SYS_TIME,
    LINUX_SYS_GETTIMEOFDAY,
    LINUX_SYS_CLOCK_GETRES,
    LINUX_SYS_CLOCK_GETTIME,
    LINUX_SYS_MKNOD,
    LINUX_SYS_MKNODAT,
    LINUX_SYS_REBOOT,
    LINUX_ENOEXEC,
    LINUX_SYS_DELETE_MODULE,
    LINUX_SYS_FINIT_MODULE,
    LINUX_SYS_INIT_MODULE,
    LINUX_SYS_SETNS,
    LINUX_SYS_UNSHARE,
    LINUX_ENODEV,
    LINUX_EOPNOTSUPP,
    LINUX_SYS_FALLOCATE,
    LINUX_SYS_SYNC_FILE_RANGE,
    BootstrapPipe,
    LINUX_SYS_FADVISE64,
    LINUX_SYS_READAHEAD,
    LINUX_SYS_CHROOT,
    LINUX_SYS_PIVOT_ROOT,
    LINUX_SYS_SWAPON,
    LINUX_SYS_UMOUNT2,
    LINUX_SYS_ACCT,
    LINUX_SYS_VHANGUP,
    LINUX_SYS_SYSLOG,
    LINUX_SYS_SETHOSTNAME,
    LINUX_SYS_SETDOMAINNAME,
    LINUX_EINVAL,
    LINUX_EEXIST,
    LINUX_ENOSPC,
    LINUX_SYS_PKEY_ALLOC,
    LINUX_SYS_PKEY_FREE,
    LINUX_SYS_PKEY_MPROTECT,
    ELF64_EM_X86_64,
    ELF64_ET_EXEC,
    ELF64_EV_CURRENT,
    ELF64_MAX_PHDRS,
    ELF64_BOOTSTRAP_STACK_BASE,
    ELF64_BOOTSTRAP_STACK_PAGE_COUNT,
    ELF64_BOOTSTRAP_STACK_TOP,
    ELF64_BOOTSTRAP_STACK_FRAME_BYTES,
    ELF64_BOOTSTRAP_STACK_FRAME_OFFSET,
    ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET,
    ELF64_BOOTSTRAP_ARGV0,
    ELF64_BOOTSTRAP_TEST_ENTRY_VA,
    ELF64_BOOTSTRAP_TEST_WRITE_RETURN_RIP,
    ELF64_BOOTSTRAP_TEST_HELLO_VA,
    ELF64_BOOTSTRAP_TEST_HELLO_LENGTH,
    ELF64_BOOTSTRAP_TEST_HELLO_BUFFER,
    ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA,
    LINUX_SYS_OPEN,
    LINUX_SYS_OPENAT,
    LINUX_SYS_FSTAT,
    LINUX_SYS_READV,
    LINUX_EISDIR,
    LINUX_ENOTDIR,
    LINUX_NAME_MAX,
    LINUX_O_DIRECTORY,
    LINUX_O_NOFOLLOW,
    LINUX_ELOOP,
    LINUX_O_NONBLOCK,
    LINUX_O_LARGEFILE,
    LINUX_F_GETFL,
    LINUX_F_SETFL,
    LINUX_EXT4_FILE_FD_BASE,
    LINUX_SYS_LSEEK,
    LINUX_SYS_GETDENTS64,
    LINUX_SEEK_SET,
    LINUX_SEEK_CUR,
    LINUX_SEEK_END,
    LINUX_AT_FDCWD,
    LINUX_EROFS,
    LINUX_EOVERFLOW,
    LINUX_ENAMETOOLONG,
    ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT,
    ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP,
    ELF64_BOOTSTRAP_TEST_EXIT_CODE,
    ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE,
    BootstrapSyscallState,
    rtc_to_epoch,
    ext4_map_extent_leaf_block,
    ext4_filesystem_block_to_lba,
    ext4_lookup_dirent_inode,
    ELF64_BOOTSTRAP_TEST_STDOUT_FD,
    LINUX_EBADF,
    LINUX_EMFILE,
    LINUX_EFAULT,
    LINUX_ETIMEDOUT,
    LINUX_EAGAIN,
    LINUX_INIT_PID,
    LINUX_E2BIG,
    LINUX_ENOMEM,
    LINUX_ESRCH,
    LINUX_ESPIPE,
    LINUX_ENOENT,
    LINUX_EIO,
    linux_ext4_first_extent_block,
    linux_ext4_inode_location,
    linux_ext4_inode_owner_ids,
    linux_ext4_inode_blocks_512,
    linux_ext4_validate_incompat_features,
    linux_ext4_validate_creator_os,
    linux_ext4_block_to_lba,
    linux_ext4_validate_nvme_namespace,
    linux_ext4_root_lookup,
    linux_ext4_dirent64_entries,
    linux_ext4_fixture_root_directory,
    LINUX_EPERM,
    LINUX_ENOSYS,
    LINUX_SYS_EXIT,
    LINUX_SYS_EXIT_GROUP,
    LINUX_SYS_WRITE,
    ELF64_AT_NULL,
    ELF64_AT_PAGESZ,
    ELF64_AT_ENTRY,
    ELF64_PAGE_MAP_NX,
    ELF64_PAGE_MAP_USER,
    ELF64_PAGE_MAP_PWT,
    ELF64_PAGE_MAP_PCD,
    ELF64_PAGE_MAP_WRITE,
    ELF64_PT_LOAD,
    ELF64_PT_TLS,
    ELF64_DT_NULL, ELF64_DT_RELA, ELF64_DT_RELASZ, ELF64_DT_RELAENT, ELF64_DT_RELACOUNT, ELF64_DT_REL, ELF64_DT_RELR, ELF64_DT_JMPREL,
    ELF64_R_X86_64_RELATIVE, ELF64_RELA_ENTRY_SIZE, parse_relative_relocations, apply_relative_relocations,
    ELF64_OSABI_GNU,
    ELF64_STATUS_BOUNDS,
    ELF64_STATUS_CAPACITY,
    ELF64_STATUS_INVALID,
    ELF64_STATUS_UNSUPPORTED,
    ELF64_USER_ADDRESS_LIMIT,
    ElfPlanError,
    MappedPage,
    RetainedProcessRoot,
    build_load_plan,
    build_page_plan,
    materialize_page_backing,
    build_initial_stack,
    retain_process_root,
    ELF64_AT_BASE,
    ELF64_AT_CLKTCK,
    ELF64_AT_EGID,
    ELF64_AT_EUID,
    ELF64_AT_EXECFN,
    ELF64_AT_FLAGS,
    ELF64_AT_GID,
    ELF64_AT_HWCAP,
    ELF64_AT_HWCAP2,
    ELF64_AT_PHDR,
    ELF64_AT_PHENT,
    ELF64_AT_PHNUM,
    ELF64_AT_PLATFORM,
    ELF64_AT_RANDOM,
    ELF64_AT_SECURE,
    ELF64_AT_UID,
    ELF64_BOOTSTRAP_HEAP_BASE,
    ELF64_BOOTSTRAP_MMAP_BASE,
    ELF64_EXEC_AUXV_PAIRS,
    ELF64_EXEC_MAX_STRING_BYTES,
    ELF64_STACK_STATUS_BACKING,
    ELF64_STACK_STATUS_CAPACITY,
    ELF64_STACK_STATUS_INVALID,
    ELF64_STACK_STATUS_PLAN,
    LinuxExecArgs,
    LoadPlan,
    LoadSegment,
    ProcessLayout,
    append_process_reserves,
    build_linux_initial_stack,
    phdr_address,
    process_syscall_state,
    LINUX_BINPRM_BUF_SIZE,
    ScriptError,
    parse_script_interpreter,
    script_argv,
    map_page_backing,
)

DEFAULT_LOAD = {
    "p_type": ELF64_PT_LOAD,
    "p_flags": ELF64_PF_R | ELF64_PF_X,
    "p_offset": 0x1000,
    "p_vaddr": 0x400000,
    "p_filesz": 1,
    "p_memsz": 16,
    "p_align": 0x1000,
}


def make_elf(*, loads=None, entry=0x400000, phdr_types=None, phnum=None, image_size=0x1001) -> bytearray:
    """Build a compact ELF64 fixture with one file-backed page and a PHDR table."""
    rows = list(loads if loads is not None else [DEFAULT_LOAD])
    if phdr_types is not None:
        rows = [dict(DEFAULT_LOAD, p_type=t) for t in phdr_types]
    count = len(rows) if phnum is None else phnum
    image = bytearray(image_size)
    image[:16] = b"\x7fELF" + bytes((2, 1, 1, 0, 0)) + bytes(7)
    struct.pack_into(
        "<HHIQQQIHHHHHH", image, 16,
        ELF64_ET_EXEC, ELF64_EM_X86_64, ELF64_EV_CURRENT,
        entry, ELF64_EHDR_SIZE, 0, 0,
        ELF64_EHDR_SIZE, ELF64_PHDR_SIZE, count, ELF64_EHDR_SIZE, 0, 0,
    )
    for index, row in enumerate(rows):
        struct.pack_into(
            "<IIQQQQQQ", image, ELF64_EHDR_SIZE + index * ELF64_PHDR_SIZE,
            row.get("p_type", ELF64_PT_LOAD), row.get("p_flags", ELF64_PF_R | ELF64_PF_X),
            row.get("p_offset", 0x1000), row.get("p_vaddr", 0x400000), 0,
            row.get("p_filesz", 1), row.get("p_memsz", 16), row.get("p_align", 0x1000),
        )
    if len(image) > 0x1000:
        image[0x1000] = 0xC3
    if len(image) > 0x1001:
        image[0x1001] = 0x90
    return image


def make_dynamic_pie(*, interpreter=b"/lib64/ld-linux-x86-64.so.2\x00", include_dynamic=True, load_origin=0, relative_relocation=True, main_jmprel=False, addend=0x1234):
    text = dict(
        DEFAULT_LOAD, p_type=1, p_offset=0, p_vaddr=load_origin,
        p_filesz=0x1000, p_memsz=0x1000, p_align=0x1000,
        p_flags=ELF64_PF_R | ELF64_PF_X,
    )
    data = dict(
        DEFAULT_LOAD, p_type=1, p_offset=0x2000, p_vaddr=load_origin + 0x2000,
        p_filesz=0x100, p_memsz=0x100, p_align=0x1000,
        p_flags=ELF64_PF_R | ELF64_PF_W,
    )
    rows = [text, data]
    if interpreter is not None:
        rows.append(dict(
            DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
            p_offset=0x300, p_vaddr=load_origin + 0x300,
            p_filesz=len(interpreter), p_memsz=len(interpreter), p_align=1,
        ))
    if include_dynamic:
        dynamic_size = 64 if relative_relocation else 32
        dynamic_start = 0x2080
        if main_jmprel:
            dynamic_start -= 16
            dynamic_size += 16
        rows.append(dict(
            DEFAULT_LOAD, p_type=ELF64_PT_DYNAMIC, p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=dynamic_start, p_vaddr=load_origin + dynamic_start,
            p_filesz=dynamic_size, p_memsz=dynamic_size, p_align=8,
        ))
    image = make_elf(loads=rows, entry=load_origin + 0x200, image_size=0x3000)
    struct.pack_into("<H", image, 16, ELF64_ET_DYN)
    if interpreter is not None:
        image[0x300:0x300 + len(interpreter)] = interpreter
    if main_jmprel:
        if not include_dynamic or not relative_relocation or interpreter is None:
            raise ValueError("JMPREL probe requires a dynamic main with RELA")
        # Isolate tag rejection without introducing PLTRELSZ or PLTREL.
        struct.pack_into("<QQ", image, 0x2070, ELF64_DT_JMPREL, load_origin + 0x20E0)
    if include_dynamic and relative_relocation:
        struct.pack_into(
            "<QQQQ", image, 0x2080,
            ELF64_DT_RELA, load_origin + 0x20C0,
            ELF64_DT_RELASZ, ELF64_RELA_ENTRY_SIZE,
        )
        struct.pack_into("<QQ", image, 0x20A0, ELF64_DT_RELAENT, ELF64_RELA_ENTRY_SIZE)
        struct.pack_into("<QQ", image, 0x20B0, ELF64_DT_NULL, 0)
        struct.pack_into(
            "<QQq", image, 0x20C0,
            load_origin + 0x2040, ELF64_R_X86_64_RELATIVE, addend,
        )
    return image


class Elf64RelativeRelocationTests(unittest.TestCase):
    def test_main_jmprel_rejected_after_load_planning(self) -> None:
        image = make_dynamic_pie(main_jmprel=True)
        plan = build_load_plan(image)
        with self.assertRaisesRegex(ElfPlanError, "unsupported dynamic relocation"):
            parse_relative_relocations(image, plan)

    def test_parses_and_applies_main_and_rebased_interpreter_relative_relocations(self) -> None:
        main_image = make_dynamic_pie(interpreter=b"/ld.so\x00")
        interpreter_image = make_dynamic_pie(interpreter=None, addend=0x234)
        main_plan = build_load_plan(main_image)
        interpreter_plan = place_interpreter_plan(main_plan, build_load_plan(interpreter_image))
        main_full, _layout = append_process_reserves(main_plan)
        combined = combine_page_plans(build_page_plan(main_full), build_page_plan(interpreter_plan))
        backing = materialize_page_backing_sources((main_image, interpreter_image), combined)

        self.assertEqual(
            parse_relative_relocations(main_image, main_plan),
            ((ELF64_DYN_LOAD_BASE + 0x2040, ELF64_DYN_LOAD_BASE + 0x1234),),
        )
        self.assertEqual(
            parse_relative_relocations(interpreter_image, interpreter_plan),
            ((ELF64_INTERP_LOAD_BASE + 0x2040, ELF64_INTERP_LOAD_BASE + 0x234),),
        )
        backing = apply_relative_relocations(main_image, main_plan, combined, backing, source_index=0)
        backing = apply_relative_relocations(interpreter_image, interpreter_plan, combined, backing, source_index=1)
        main_index = next(i for i, segment in enumerate(combined.segments) if segment.source_index == 0 and segment.virtual_address == ELF64_DYN_LOAD_BASE + 0x2000)
        interp_index = next(i for i, segment in enumerate(combined.segments) if segment.source_index == 1 and segment.virtual_address == ELF64_INTERP_LOAD_BASE + 0x2000)
        self.assertEqual(struct.unpack_from("<Q", backing[main_index], 0x40)[0], ELF64_DYN_LOAD_BASE + 0x1234)
        self.assertEqual(struct.unpack_from("<Q", backing[interp_index], 0x40)[0], ELF64_INTERP_LOAD_BASE + 0x234)

    def test_rejects_unsupported_relocation_types_and_duplicate_dynamic_tags(self) -> None:
        image = make_dynamic_pie(interpreter=None)
        plan = build_load_plan(image)
        bad_type = bytearray(image)
        struct.pack_into("<Q", bad_type, 0x20C8, 1)
        with self.assertRaisesRegex(ElfPlanError, "only symbol-free"):
            parse_relative_relocations(bad_type, plan)
        duplicate = bytearray(image)
        struct.pack_into("<QQ", duplicate, 0x20A0, ELF64_DT_RELA, 0x20C0)
        with self.assertRaisesRegex(ElfPlanError, "duplicate dynamic"):
            parse_relative_relocations(duplicate, plan)

    def test_rejects_relocation_targets_outside_writable_load_segments(self) -> None:
        image = make_dynamic_pie(interpreter=None)
        plan = build_load_plan(image)
        bad_target = bytearray(image)
        struct.pack_into("<Q", bad_target, 0x20C0, 0x1000)
        with self.assertRaises(ElfPlanError):
            parse_relative_relocations(bad_target, plan)

    def test_rejects_relacount_without_a_rela_descriptor(self) -> None:
        image = make_dynamic_pie(interpreter=None)
        plan = build_load_plan(image)
        bad = bytearray(image)
        struct.pack_into("<QQ", bad, 0x2080, ELF64_DT_RELACOUNT, 1)
        struct.pack_into("<QQ", bad, 0x2090, ELF64_DT_NULL, 0)
        with self.assertRaisesRegex(ElfPlanError, "DT_RELACOUNT has no DT_RELA"):
            parse_relative_relocations(bad, plan)

    def test_rejects_rel_relr_and_plt_relocation_tables(self) -> None:
        image = make_dynamic_pie(interpreter=None)
        plan = build_load_plan(image)
        for tag in (ELF64_DT_REL, ELF64_DT_RELR, ELF64_DT_JMPREL):
            bad = bytearray(image)
            struct.pack_into("<QQ", bad, 0x20B0, tag, 0)
            with self.subTest(tag=tag), self.assertRaisesRegex(ElfPlanError, "unsupported dynamic relocation"):
                parse_relative_relocations(bad, plan)


class Elf64LoadPlanTests(unittest.TestCase):
    def assert_status(self, image, status: int) -> None:
        with self.assertRaises(ElfPlanError) as caught:
            build_load_plan(image)
        self.assertEqual(caught.exception.status, status)

    def test_pie_dynamic_image_gets_aligned_load_bias_and_rebased_segments(self) -> None:
        image = make_dynamic_pie()
        plan = build_load_plan(image)
        self.assertEqual(plan.image_type, ELF64_ET_DYN)
        self.assertEqual(plan.load_bias, ELF64_DYN_LOAD_BASE)
        self.assertEqual(plan.entry_point, ELF64_DYN_LOAD_BASE + 0x200)
        self.assertEqual(
            [segment.virtual_address for segment in plan.segments],
            [ELF64_DYN_LOAD_BASE, ELF64_DYN_LOAD_BASE + 0x2000],
        )
        self.assertEqual(plan.interpreter_path, b"/lib64/ld-linux-x86-64.so.2")
        self.assertEqual(plan.interpreter_offset, 0x300)
        self.assertEqual(plan.interpreter_size, len(plan.interpreter_path) + 1)
        self.assertEqual(plan.dynamic_offset, 0x2080)
        self.assertEqual(plan.dynamic_size, 64)
        self.assertEqual(plan.dynamic_virtual_address, ELF64_DYN_LOAD_BASE + 0x2080)
        pages = build_page_plan(plan)
        self.assertEqual(pages.entry_point, ELF64_DYN_LOAD_BASE + 0x200)
        self.assertEqual(pages.segments[0].virtual_page_base, ELF64_DYN_LOAD_BASE)

    def test_page_plan_rejects_inconsistent_static_and_dynamic_metadata(self) -> None:
        static_plan = build_load_plan(make_elf())
        self.assert_status_for_plan(replace(static_plan, load_bias=ELF64_DYN_LOAD_BASE))
        self.assert_status_for_plan(replace(static_plan, dynamic_size=16))

        dynamic_plan = build_load_plan(make_dynamic_pie())
        self.assert_status_for_plan(replace(dynamic_plan, load_bias=0))
        self.assert_status_for_plan(replace(dynamic_plan, dynamic_size=0))
        self.assert_status_for_plan(replace(dynamic_plan, interpreter_size=0))

    def assert_status_for_plan(self, plan) -> None:
        with self.assertRaises(ElfPlanError) as caught:
            build_page_plan(plan)
        self.assertEqual(caught.exception.status, ELF64_STATUS_INVALID)

    def test_pie_load_bias_rebases_nonzero_link_time_origin(self) -> None:
        plan = build_load_plan(make_dynamic_pie(load_origin=0x200000))
        self.assertEqual(plan.load_bias, ELF64_DYN_LOAD_BASE - 0x200000)
        self.assertEqual(plan.entry_point, ELF64_DYN_LOAD_BASE + 0x200)
        self.assertEqual(plan.segments[0].virtual_address, ELF64_DYN_LOAD_BASE)

    def test_dynamic_linker_pie_needs_dynamic_segment_but_no_nested_interpreter(self) -> None:
        plan = build_load_plan(make_dynamic_pie(interpreter=None))
        self.assertEqual(plan.image_type, ELF64_ET_DYN)
        self.assertIsNone(plan.interpreter_path)
        self.assertIsNone(plan.interpreter_offset)
        self.assertIsNotNone(plan.dynamic_offset)
        self.assert_status(make_dynamic_pie(include_dynamic=False), ELF64_STATUS_UNSUPPORTED)

    def test_resolved_interpreter_must_be_dynamic_non_nested_and_fit_combined_plan(self) -> None:
        main_plan = build_load_plan(make_dynamic_pie())
        valid = validate_interpreter_pair(main_plan, make_dynamic_pie(interpreter=None))
        self.assertEqual(valid.image_type, ELF64_ET_DYN)
        self.assertIsNone(valid.interpreter_path)
        self.assertIsNotNone(valid.dynamic_offset)

        with self.assertRaises(ElfPlanError) as static:
            validate_interpreter_pair(main_plan, make_elf())
        self.assertEqual(static.exception.status, ELF64_STATUS_UNSUPPORTED)

        with self.assertRaises(ElfPlanError) as nested:
            validate_interpreter_pair(main_plan, make_dynamic_pie())
        self.assertEqual(nested.exception.status, ELF64_STATUS_UNSUPPORTED)

        with self.assertRaises(ElfPlanError) as invalid_main:
            validate_interpreter_pair(build_load_plan(make_elf()), make_dynamic_pie(interpreter=None))
        self.assertEqual(invalid_main.exception.status, ELF64_STATUS_UNSUPPORTED)


    def test_interpreter_is_rebased_above_main_image_and_heap(self) -> None:
        main = build_load_plan(make_dynamic_pie())
        interpreter = build_load_plan(make_dynamic_pie(interpreter=None))
        placed = place_interpreter_plan(main, interpreter)
        self.assertEqual(placed.load_bias, ELF64_INTERP_LOAD_BASE)
        self.assertEqual(placed.entry_point, ELF64_INTERP_LOAD_BASE + 0x200)
        self.assertEqual(placed.dynamic_virtual_address, ELF64_INTERP_LOAD_BASE + 0x2080)
        self.assertEqual(
            [segment.virtual_address for segment in placed.segments],
            [ELF64_INTERP_LOAD_BASE, ELF64_INTERP_LOAD_BASE + 0x2000],
        )
        main_pages = build_page_plan(main)
        interpreter_pages = build_page_plan(placed)
        main_end = max(
            segment.virtual_page_base + segment.page_count * ELF64_PAGE_SIZE
            for segment in main_pages.segments
        )
        self.assertLessEqual(
            main_end + ELF64_PROCESS_HEAP_PAGE_COUNT * ELF64_PAGE_SIZE,
            interpreter_pages.segments[0].virtual_page_base,
        )
        self.assertLess(
            max(s.virtual_page_base + s.page_count * ELF64_PAGE_SIZE for s in interpreter_pages.segments),
            ELF64_PROCESS_MMAP_BASE,
        )

    def test_interpreter_placement_rejects_main_heap_collision_without_mutation(self) -> None:
        main = build_load_plan(make_dynamic_pie())
        interpreter = build_load_plan(make_dynamic_pie(interpreter=None))
        colliding_main = replace(
            main,
            segments=(replace(main.segments[0], virtual_address=ELF64_INTERP_LOAD_BASE - 0x1000),),
        )
        with self.assertRaisesRegex(ElfPlanError, "heap"):
            place_interpreter_plan(colliding_main, interpreter)
        self.assertEqual(interpreter.load_bias, ELF64_DYN_LOAD_BASE)
        self.assertEqual(interpreter.segments[0].virtual_address, ELF64_DYN_LOAD_BASE)

    def test_interpreter_placement_rejects_mmap_collision_and_bad_alignment(self) -> None:
        main = build_load_plan(make_dynamic_pie())
        interpreter = build_load_plan(make_dynamic_pie(interpreter=None))
        too_large = replace(
            interpreter.segments[0],
            memory_size=ELF64_PROCESS_MMAP_BASE - ELF64_INTERP_LOAD_BASE + ELF64_PAGE_SIZE,
        )
        with self.assertRaisesRegex(ElfPlanError, "mmap"):
            place_interpreter_plan(main, replace(interpreter, segments=(too_large,)))
        bad_alignment = replace(interpreter.segments[0], alignment=0x3000)
        with self.assertRaisesRegex(ElfPlanError, "power of two"):
            place_interpreter_plan(main, replace(interpreter, segments=(bad_alignment,)))

    def test_pie_interpreter_path_is_bounded_absolute_and_terminated(self) -> None:
        for path in (
            b"lib64/ld.so\x00",
            b"/lib64/ld.so",
            b"/lib/../ld.so\x00",
            b"/lib\x00evil\x00",
            b"/" + (b"x" * 4096) + b"\x00",
        ):
            with self.subTest(path=path[:40]):
                self.assert_status(make_dynamic_pie(interpreter=path), ELF64_STATUS_INVALID)

    def test_pie_rejects_dynamic_segment_memory_tail(self) -> None:
        image = make_dynamic_pie()
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + (3 * ELF64_PHDR_SIZE) + 40, 48)
        self.assert_status(image, ELF64_STATUS_INVALID)

    def test_pie_rejects_duplicate_or_unmapped_interpreter_and_dynamic_headers(self) -> None:
        path = b"/lib64/ld-linux-x86-64.so.2\x00"
        duplicate = dict(
            DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
            p_offset=0x380, p_vaddr=0x380,
            p_filesz=len(path), p_memsz=len(path), p_align=1,
        )
        image2 = make_elf(
            loads=[
                dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0, p_filesz=0x1000,
                     p_memsz=0x1000, p_align=0x1000, p_flags=ELF64_PF_R | ELF64_PF_X),
                dict(DEFAULT_LOAD, p_offset=0x2000, p_vaddr=0x2000, p_filesz=0x100,
                     p_memsz=0x100, p_align=0x1000, p_flags=ELF64_PF_R | ELF64_PF_W),
                dict(DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
                     p_offset=0x300, p_vaddr=0x300, p_filesz=len(path), p_memsz=len(path), p_align=1),
                duplicate,
                dict(DEFAULT_LOAD, p_type=ELF64_PT_DYNAMIC, p_flags=ELF64_PF_R | ELF64_PF_W,
                     p_offset=0x2080, p_vaddr=0x2080, p_filesz=32, p_memsz=32, p_align=8),
            ],
            entry=0x200, image_size=0x3000,
        )
        struct.pack_into("<H", image2, 16, ELF64_ET_DYN)
        image2[0x300:0x300 + len(path)] = path
        image2[0x380:0x380 + len(path)] = path
        self.assert_status(image2, ELF64_STATUS_INVALID)

        unmapped = make_dynamic_pie()
        struct.pack_into("<Q", unmapped, ELF64_EHDR_SIZE + (3 * ELF64_PHDR_SIZE) + 8, 0x2800)
        self.assert_status(unmapped, ELF64_STATUS_INVALID)

        unmapped_interpreter = make_dynamic_pie()
        struct.pack_into("<Q", unmapped_interpreter, ELF64_EHDR_SIZE + (2 * ELF64_PHDR_SIZE) + 8, 0x1800)
        struct.pack_into("<Q", unmapped_interpreter, ELF64_EHDR_SIZE + (2 * ELF64_PHDR_SIZE) + 16, 0x1800)
        unmapped_interpreter[0x1800:0x1800 + len(path)] = path
        self.assert_status(unmapped_interpreter, ELF64_STATUS_INVALID)

        duplicate_dynamic = make_elf(
            loads=[
                dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0, p_filesz=0x1000,
                     p_memsz=0x1000, p_align=0x1000, p_flags=ELF64_PF_R | ELF64_PF_X),
                dict(DEFAULT_LOAD, p_offset=0x2000, p_vaddr=0x2000, p_filesz=0x100,
                     p_memsz=0x100, p_align=0x1000, p_flags=ELF64_PF_R | ELF64_PF_W),
                dict(DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
                     p_offset=0x300, p_vaddr=0x300, p_filesz=len(path), p_memsz=len(path), p_align=1),
                dict(DEFAULT_LOAD, p_type=ELF64_PT_DYNAMIC, p_flags=ELF64_PF_R | ELF64_PF_W,
                     p_offset=0x2080, p_vaddr=0x2080, p_filesz=32, p_memsz=32, p_align=8),
                dict(DEFAULT_LOAD, p_type=ELF64_PT_DYNAMIC, p_flags=ELF64_PF_R | ELF64_PF_W,
                     p_offset=0x2080, p_vaddr=0x2080, p_filesz=32, p_memsz=32, p_align=8),
            ],
            entry=0x200, image_size=0x3000,
        )
        struct.pack_into("<H", duplicate_dynamic, 16, ELF64_ET_DYN)
        duplicate_dynamic[0x300:0x300 + len(path)] = path
        self.assert_status(duplicate_dynamic, ELF64_STATUS_INVALID)

    def test_pie_rejects_unaligned_load_bias_and_excessive_alignment(self) -> None:
        image = make_dynamic_pie()
        # The lowest PT_LOAD page must be aligned to the largest segment alignment.
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + 16, 0x1000)
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + 24, 0x1000)
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + 48, 0x200000)
        self.assert_status(image, ELF64_STATUS_INVALID)

        image = make_dynamic_pie()
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + 48, 0x80000000)
        self.assert_status(image, ELF64_STATUS_CAPACITY)

    def test_valid_static_executable_builds_one_load_segment_plan(self) -> None:
        plan = build_load_plan(make_elf())
        self.assertEqual(plan.entry_point, 0x400000)
        self.assertEqual(plan.image_size, 0x1001)
        self.assertEqual(len(plan.segments), 1)
        self.assertEqual(plan.segments[0].file_offset, 0x1000)
        self.assertEqual(plan.segments[0].virtual_address, 0x400000)
        self.assertEqual(plan.segments[0].file_size, 1)
        self.assertEqual(plan.segments[0].memory_size, 16)
        self.assertEqual(plan.segments[0].flags, ELF64_PF_R | ELF64_PF_X)

    def test_valid_executable_with_bss_only_load_segment(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_vaddr=0x401000,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        plan = build_load_plan(make_elf(loads=[DEFAULT_LOAD, bss]))
        self.assertEqual(len(plan.segments), 2)
        self.assertEqual(plan.segments[0].flags, ELF64_PF_R | ELF64_PF_X)
        self.assertEqual(plan.segments[1].virtual_address, 0x401000)
        self.assertEqual(plan.segments[1].file_size, 0)
        self.assertEqual(plan.segments[1].memory_size, 16)
        self.assertEqual(plan.segments[1].flags, ELF64_PF_R | ELF64_PF_W)

    def test_page_plan_preserves_segment_extents_and_permissions(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_vaddr=0x401000,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        load = build_load_plan(make_elf(loads=[DEFAULT_LOAD, bss]))
        plan = build_page_plan(load)
        self.assertEqual(plan.entry_point, 0x400000)
        self.assertEqual(plan.total_page_count, 2)
        self.assertEqual(len(plan.segments), 2)
        text, data = plan.segments
        self.assertEqual((text.virtual_page_base, text.page_count), (0x400000, 1))
        self.assertEqual((text.virtual_address, text.first_page_offset), (0x400000, 0))
        self.assertEqual((text.file_offset, text.file_size, text.memory_size), (0x1000, 1, 16))
        self.assertEqual(text.map_flags, ELF64_PAGE_MAP_USER)
        self.assertEqual((data.virtual_page_base, data.page_count), (0x401000, 1))
        self.assertEqual((data.file_offset, data.file_size, data.memory_size), (0x1000, 0, 16))
        self.assertEqual(
            data.map_flags,
            ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX,
        )

    def test_unaligned_segment_keeps_its_offset_inside_the_first_page(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_offset=0x1001,
            p_vaddr=0x401001,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, bss])))
        segment = plan.segments[1]
        self.assertEqual(segment.virtual_page_base, 0x401000)
        self.assertEqual(segment.page_count, 1)
        self.assertEqual(segment.first_page_offset, 1)

    def test_byte_disjoint_segments_that_share_a_page_are_rejected(self) -> None:
        second = dict(
            DEFAULT_LOAD,
            p_vaddr=0x400018,
            p_filesz=0,
            p_memsz=16,
            p_align=1,
        )
        load = build_load_plan(make_elf(loads=[DEFAULT_LOAD, second]))
        self.assert_status_page_plan(load, ELF64_STATUS_INVALID)

    def assert_status_page_plan(self, load, status: int) -> None:
        with self.assertRaises(ElfPlanError) as caught:
            build_page_plan(load)
        self.assertEqual(caught.exception.status, status)

    def test_total_page_capacity_is_bounded(self) -> None:
        oversized = dict(DEFAULT_LOAD, p_memsz=(ELF64_MAX_USER_PAGES + 1) * 4096)
        load = build_load_plan(make_elf(loads=[oversized]))
        self.assert_status_page_plan(load, ELF64_STATUS_CAPACITY)

    def test_page_backing_copies_file_data_and_keeps_bss_and_padding_zero(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_vaddr=0x401000,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        image = make_elf(loads=[DEFAULT_LOAD, bss])
        page_plan = build_page_plan(build_load_plan(image))
        backing = materialize_page_backing(image, page_plan)

        self.assertEqual(len(backing), 2)
        self.assertEqual(len(backing[0]), 4096)
        self.assertEqual(backing[0][0], 0xC3)
        self.assertEqual(backing[0][1:16], bytes(15))
        self.assertEqual(backing[0][16:], bytes(4096 - 16))
        self.assertEqual(backing[1], bytes(4096))

    def test_unaligned_file_bytes_are_copied_at_first_page_offset(self) -> None:
        load = dict(
            DEFAULT_LOAD,
            p_offset=0x1001,
            p_vaddr=0x400001,
            p_filesz=1,
            p_memsz=16,
        )
        image = make_elf(loads=[load], entry=0x400001, image_size=0x1002)
        page_plan = build_page_plan(build_load_plan(image))
        backing = materialize_page_backing(image, page_plan)
        self.assertEqual(page_plan.segments[0].first_page_offset, 1)
        self.assertEqual(backing[0][0], 0)
        self.assertEqual(backing[0][1], 0x90)
        self.assertEqual(backing[0][2:17], bytes(15))
        self.assertEqual(backing[0][17:], bytes(4096 - 17))

    def test_page_backing_rejects_a_short_source_image(self) -> None:
        image = make_elf()
        plan = build_page_plan(build_load_plan(image))
        with self.assertRaises(ElfPlanError) as caught:
            materialize_page_backing(image[:-1], plan)
        self.assertEqual(caught.exception.status, ELF64_STATUS_BOUNDS)

    def test_m209_maps_rx_and_rw_nx_pages_to_exact_backing_frames(self) -> None:
        second = dict(
            DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=0x1000, p_vaddr=0x401000,
            p_filesz=0, p_memsz=16, p_align=0x1000,
        )
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, second])))
        mapped = map_page_backing(plan, (0x200000, 0x300000))
        self.assertEqual(
            mapped,
            (
                MappedPage(0x400000, 0x200000, ELF64_PAGE_MAP_USER),
                MappedPage(0x401000, 0x300000,
                           ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX),
            ),
        )

    def test_m210_user_stack_is_four_rw_nx_pages_with_an_unmapped_guard(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_vaddr=0x401000,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        stack_base = 0x70000000
        stack_pages = 4
        stack = dict(
            DEFAULT_LOAD,
            p_offset=0x1000,
            p_vaddr=stack_base,
            p_filesz=0,
            p_memsz=stack_pages * ELF64_PAGE_SIZE,
            p_flags=ELF64_PF_R | ELF64_PF_W,
            p_align=ELF64_PAGE_SIZE,
        )
        image = make_elf(loads=[DEFAULT_LOAD, bss, stack])
        plan = build_page_plan(build_load_plan(image))

        self.assertEqual(len(plan.segments), 3)
        self.assertEqual(plan.total_page_count, 1 + 1 + stack_pages)
        stack_segment = plan.segments[2]
        self.assertEqual(stack_segment.virtual_page_base, stack_base)
        self.assertEqual(stack_segment.page_count, stack_pages)
        self.assertEqual(stack_segment.first_page_offset, 0)
        self.assertEqual(stack_segment.file_size, 0)
        self.assertEqual(stack_segment.memory_size, stack_pages * ELF64_PAGE_SIZE)
        self.assertEqual(
            stack_segment.map_flags,
            ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX,
        )
        top = stack_segment.virtual_page_base + stack_segment.page_count * ELF64_PAGE_SIZE
        guard = stack_base - ELF64_PAGE_SIZE
        self.assertEqual(top, 0x70004000)
        self.assertEqual(top % 16, 0)
        backing = materialize_page_backing(image, plan)
        self.assertEqual(backing[2], bytes(stack_pages * ELF64_PAGE_SIZE))
        mapped = map_page_backing(plan, (0x200000, 0x300000, 0x400000))
        stack_pages_mapped = tuple(page for page in mapped if stack_base <= page.virtual_address < top)
        self.assertEqual(len(stack_pages_mapped), stack_pages)
        self.assertEqual(
            {page.map_flags for page in stack_pages_mapped},
            {ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX},
        )
        self.assertNotIn(guard, {page.virtual_address for page in mapped})

    def test_m210_builds_a_sysv_initial_stack_with_argv_envp_and_auxv(self) -> None:
        bss = dict(
            DEFAULT_LOAD,
            p_vaddr=0x401000,
            p_filesz=0,
            p_memsz=16,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        stack = dict(
            DEFAULT_LOAD,
            p_vaddr=ELF64_BOOTSTRAP_STACK_BASE,
            p_filesz=0,
            p_memsz=ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        image = make_elf(loads=[DEFAULT_LOAD, bss, stack])
        plan = build_page_plan(build_load_plan(image))
        backing = materialize_page_backing(image, plan)

        prepared, initial = build_initial_stack(plan, backing)
        stack_bytes = prepared[2]
        frame = struct.unpack_from("<10Q", stack_bytes, ELF64_BOOTSTRAP_STACK_FRAME_OFFSET)

        self.assertEqual(initial.rsp, ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_FRAME_OFFSET)
        self.assertEqual(initial.rsp & 15, 0)
        self.assertEqual(initial.argv0, ELF64_BOOTSTRAP_STACK_BASE + ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)
        self.assertEqual(initial.argc, 1)
        self.assertEqual(frame, (
            1, initial.argv0, 0, 0,
            ELF64_AT_PAGESZ, ELF64_PAGE_SIZE,
            ELF64_AT_ENTRY, plan.entry_point,
            ELF64_AT_NULL, 0,
        ))
        self.assertEqual(
            stack_bytes[ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET:
                        ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET + len(ELF64_BOOTSTRAP_ARGV0)],
            ELF64_BOOTSTRAP_ARGV0,
        )
        self.assertEqual(initial.auxv, (
            (ELF64_AT_PAGESZ, ELF64_PAGE_SIZE),
            (ELF64_AT_ENTRY, plan.entry_point),
            (ELF64_AT_NULL, 0),
        ))
        self.assertEqual(stack_bytes[:ELF64_BOOTSTRAP_STACK_FRAME_OFFSET],
                         bytes(ELF64_BOOTSTRAP_STACK_FRAME_OFFSET))
        suffix_start = ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET + len(ELF64_BOOTSTRAP_ARGV0)
        self.assertEqual(stack_bytes[suffix_start:], bytes(len(stack_bytes) - suffix_start))
        self.assertEqual(len(stack_bytes), ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE)
        self.assertEqual(prepared[0], backing[0])
        self.assertEqual(prepared[1], backing[1])
        self.assertEqual(ELF64_BOOTSTRAP_STACK_TOP, 0x70004000)
        self.assertEqual(ELF64_BOOTSTRAP_STACK_FRAME_OFFSET + ELF64_BOOTSTRAP_STACK_FRAME_BYTES,
                         ELF64_BOOTSTRAP_STACK_ARGV0_OFFSET)

    def test_m210_initial_stack_rejects_nonzero_or_mismatched_backing(self) -> None:
        stack = dict(
            DEFAULT_LOAD,
            p_vaddr=ELF64_BOOTSTRAP_STACK_BASE,
            p_filesz=0,
            p_memsz=ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE,
            p_flags=ELF64_PF_R | ELF64_PF_W,
        )
        bss = dict(DEFAULT_LOAD, p_vaddr=0x401000, p_filesz=0,
                   p_memsz=16, p_flags=ELF64_PF_R | ELF64_PF_W)
        image = make_elf(loads=[DEFAULT_LOAD, bss, stack])
        plan = build_page_plan(build_load_plan(image))
        backing = list(materialize_page_backing(image, plan))
        dirty = bytearray(backing[2])
        dirty[0] = 1
        backing[2] = bytes(dirty)
        with self.assertRaises(ElfPlanError):
            build_initial_stack(plan, backing)
        with self.assertRaises(ElfPlanError):
            build_initial_stack(plan, backing[:2])

    def test_m210_retains_a_valid_process_root_without_marking_it_activatable(self) -> None:
        bss = dict(DEFAULT_LOAD, p_vaddr=0x401000, p_filesz=0,
                   p_memsz=16, p_flags=ELF64_PF_R | ELF64_PF_W)
        stack = dict(DEFAULT_LOAD, p_vaddr=ELF64_BOOTSTRAP_STACK_BASE,
                     p_filesz=0, p_memsz=ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE,
                     p_flags=ELF64_PF_R | ELF64_PF_W)
        image = make_elf(loads=[DEFAULT_LOAD, bss, stack])
        plan = build_page_plan(build_load_plan(image))
        _prepared, initial = build_initial_stack(plan, materialize_page_backing(image, plan))
        mapped = map_page_backing(plan, (0x200000, 0x300000, 0x400000))

        kernel_mappings = (
            # Deliberate physical alias of a user backing frame through the
            # supervisor-only writable/NX direct map.
            MappedPage(0xFFFF800000200000, 0x200000,
                       ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX),
            # A supervisor identity mapping from the boot-continuity set.
            MappedPage(0x100000, 0x100000, 0),
            # A framebuffer-style UC identity page retains both cache bits.
            MappedPage(0x300000, 0x300000,
                       ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX |
                       ELF64_PAGE_MAP_PWT | ELF64_PAGE_MAP_PCD),
        )
        process = retain_process_root(
            plan, initial, mapped,
            root_physical=0x800000, root_set_generation=9,
            active_root_physical=0x900000,
            kernel_root_physical=0x900000,
            kernel_mappings=kernel_mappings,
            direct_map_verified=True,
            boot_map_verified=True,
        )
        self.assertIsInstance(process, RetainedProcessRoot)
        self.assertEqual(process.root_physical, 0x800000)
        self.assertEqual(process.root_set_generation, 9)
        self.assertEqual(process.entry_point, plan.entry_point)
        self.assertEqual(process.initial_rsp, initial.rsp)
        self.assertEqual(process.stack_base, ELF64_BOOTSTRAP_STACK_BASE)
        self.assertEqual(process.stack_top, ELF64_BOOTSTRAP_STACK_TOP)
        self.assertEqual(len(process.mapped_pages), plan.total_page_count)
        self.assertEqual(process.kernel_root_physical, 0x900000)
        self.assertEqual(len(process.kernel_mappings), 3)
        self.assertTrue(process.direct_map_verified)
        self.assertTrue(process.boot_map_verified)
        self.assertFalse(process.cr3_switched)
        self.assertFalse(process.activation_ready)

    def test_m210_retained_process_root_requires_supervisor_kernel_map_proof(self) -> None:
        bss = dict(DEFAULT_LOAD, p_vaddr=0x401000, p_filesz=0,
                   p_memsz=16, p_flags=ELF64_PF_R | ELF64_PF_W)
        stack = dict(DEFAULT_LOAD, p_vaddr=ELF64_BOOTSTRAP_STACK_BASE,
                     p_filesz=0, p_memsz=ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE,
                     p_flags=ELF64_PF_R | ELF64_PF_W)
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, bss, stack])))
        _prepared, initial = build_initial_stack(plan, materialize_page_backing(make_elf(loads=[DEFAULT_LOAD, bss, stack]), plan))
        mapped = map_page_backing(plan, (0x200000, 0x300000, 0x400000))
        base = dict(
            root_physical=0x800000, root_set_generation=1,
            active_root_physical=0x900000, kernel_root_physical=0x900000,
            direct_map_verified=True, boot_map_verified=True,
        )
        direct = MappedPage(0xFFFF800000200000, 0x200000,
                            ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX)
        identity = MappedPage(0x100000, 0x100000, 0)
        with self.assertRaises(ElfPlanError):
            retain_process_root(plan, initial, mapped, **base)
        bad_kernel_root = dict(base)
        bad_kernel_root["kernel_root_physical"] = 0xA00000
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **bad_kernel_root,
                kernel_mappings=(direct, identity),
            )
        bad_kernel_alias = dict(base)
        bad_kernel_alias["active_root_physical"] = mapped[0].physical_address
        bad_kernel_alias["kernel_root_physical"] = mapped[0].physical_address
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **bad_kernel_alias,
                kernel_mappings=(direct, identity),
            )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **base,
                kernel_mappings=(
                    MappedPage(direct.virtual_address, direct.physical_address,
                               ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX),
                    identity,
                ),
            )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **base,
                kernel_mappings=(
                    MappedPage(direct.virtual_address, direct.physical_address,
                               ELF64_PAGE_MAP_WRITE),
                    identity,
                ),
            )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **base,
                kernel_mappings=(direct, MappedPage(0x400000, 0x400000, 0)),
            )
        bad_direct_proof = dict(base)
        bad_direct_proof["direct_map_verified"] = False
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **bad_direct_proof,
                kernel_mappings=(direct, identity),
            )
        bad_boot_proof = dict(base)
        bad_boot_proof["boot_map_verified"] = False
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped, **bad_boot_proof,
                kernel_mappings=(direct, identity),
            )

    def test_m210_retained_process_root_rejects_active_or_incomplete_roots(self) -> None:
        bss = dict(DEFAULT_LOAD, p_vaddr=0x401000, p_filesz=0,
                   p_memsz=16, p_flags=ELF64_PF_R | ELF64_PF_W)
        stack = dict(DEFAULT_LOAD, p_vaddr=ELF64_BOOTSTRAP_STACK_BASE,
                     p_filesz=0, p_memsz=ELF64_BOOTSTRAP_STACK_PAGE_COUNT * ELF64_PAGE_SIZE,
                     p_flags=ELF64_PF_R | ELF64_PF_W)
        image = make_elf(loads=[DEFAULT_LOAD, bss, stack])
        plan = build_page_plan(build_load_plan(image))
        _prepared, initial = build_initial_stack(plan, materialize_page_backing(image, plan))
        mapped = map_page_backing(plan, (0x200000, 0x300000, 0x400000))
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped,
                root_physical=0x800000, root_set_generation=1,
                active_root_physical=0x800000,
            )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped[:-1],
                root_physical=0x800000, root_set_generation=1,
                active_root_physical=0x900000,
            )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, mapped,
                root_physical=mapped[0].physical_address, root_set_generation=1,
                active_root_physical=0x900000,
            )
        altered = list(mapped)
        altered[0] = MappedPage(
            altered[0].virtual_address, altered[0].physical_address,
            ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX,
        )
        with self.assertRaises(ElfPlanError):
            retain_process_root(
                plan, initial, altered,
                root_physical=0x800000, root_set_generation=1,
                active_root_physical=0x900000,
            )

    def test_m209_rejects_overlapping_physical_backing_extents(self) -> None:
        second = dict(
            DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=0x1000, p_vaddr=0x401000,
            p_filesz=0, p_memsz=16, p_align=0x1000,
        )
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, second])))
        with self.assertRaises(ElfPlanError):
            map_page_backing(plan, (0x200000, 0x200000))

    def test_m209_rejects_writable_executable_mapping_flags(self) -> None:
        second = dict(
            DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=0x1000, p_vaddr=0x401000,
            p_filesz=0, p_memsz=16, p_align=0x1000,
        )
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, second])))
        bad = plan.segments[1]
        bad = type(bad)(
            virtual_page_base=bad.virtual_page_base,
            page_count=bad.page_count,
            file_offset=bad.file_offset,
            file_size=bad.file_size,
            virtual_address=bad.virtual_address,
            memory_size=bad.memory_size,
            first_page_offset=bad.first_page_offset,
            map_flags=ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE,
        )
        invalid_plan = type(plan)(plan.image_size, plan.entry_point, plan.total_page_count, (plan.segments[0], bad))
        with self.assertRaises(ElfPlanError):
            map_page_backing(invalid_plan, (0x200000, 0x300000))

    def test_m209_requires_the_entry_point_to_remain_executable(self) -> None:
        second = dict(
            DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=0x1000, p_vaddr=0x401000,
            p_filesz=0, p_memsz=16, p_align=0x1000,
        )
        plan = build_page_plan(build_load_plan(make_elf(loads=[DEFAULT_LOAD, second])))
        invalid_plan = type(plan)(
            plan.image_size, 0x401000, plan.total_page_count, plan.segments
        )
        with self.assertRaises(ElfPlanError):
            map_page_backing(invalid_plan, (0x200000, 0x300000))

    def test_truncated_header_is_bounds_error(self) -> None:
        self.assert_status(b"\x7fELF", ELF64_STATUS_BOUNDS)

    def test_wrong_class_or_endianness_is_rejected(self) -> None:
        image = make_elf()
        image[4] = 1
        self.assert_status(image, ELF64_STATUS_INVALID)
        image = make_elf()
        image[5] = 2
        self.assert_status(image, ELF64_STATUS_INVALID)

    def test_gnu_osabi_is_accepted_like_system_v(self) -> None:
        # M471: static glibc sets EI_OSABI to GNU when it uses IFUNC symbols,
        # as the pinned BusyBox does; Linux runs both.
        image = make_elf()
        image[7] = ELF64_OSABI_GNU
        self.assertEqual(build_load_plan(image), build_load_plan(make_elf()))
        for offset, value in ((7, 9), (7, 2), (7, 0x61), (8, 1), (6, 0)):
            image = make_elf()
            image[offset] = value
            with self.subTest(offset=offset, value=value):
                self.assert_status(image, ELF64_STATUS_INVALID)
        image = make_elf()
        image[7], image[8] = ELF64_OSABI_GNU, 1
        self.assert_status(image, ELF64_STATUS_INVALID)

    def test_ehdr_size_field_must_match_the_64_byte_header(self) -> None:
        image = make_elf()
        struct.pack_into("<H", image, 52, 52)
        self.assert_status(image, ELF64_STATUS_INVALID)

    def test_wrong_machine_and_non_executable_image_type_are_unsupported(self) -> None:
        image = make_elf()
        struct.pack_into("<H", image, 18, 3)
        self.assert_status(image, ELF64_STATUS_UNSUPPORTED)
        image = make_elf()
        struct.pack_into("<H", image, 16, 3)
        self.assert_status(image, ELF64_STATUS_UNSUPPORTED)

    def test_program_header_table_must_fit_image(self) -> None:
        image = make_elf()
        struct.pack_into("<Q", image, 32, len(image) - 8)
        self.assert_status(image, ELF64_STATUS_BOUNDS)

    def test_program_header_count_is_bounded(self) -> None:
        image = make_elf()
        struct.pack_into("<H", image, 56, ELF64_MAX_PHDRS + 1)
        self.assert_status(image, ELF64_STATUS_CAPACITY)

    def test_dynamic_and_interpreter_segments_are_unsupported(self) -> None:
        for segment_type in (ELF64_PT_DYNAMIC, ELF64_PT_INTERP):
            with self.subTest(segment_type=segment_type):
                self.assert_status(make_elf(phdr_types=[segment_type]), ELF64_STATUS_UNSUPPORTED)

    def test_static_libc_tls_and_metadata_headers_are_ignored(self) -> None:
        # M469: the program-header shape of a static glibc executable. PT_TLS
        # and the GNU metadata headers describe bytes inside the PT_LOADs.
        text = dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0x400000, p_filesz=0x1001, p_memsz=0x1001)
        data = dict(DEFAULT_LOAD, p_offset=0x1000, p_vaddr=0x402000, p_filesz=1, p_memsz=0x80,
                    p_flags=ELF64_PF_R | ELF64_PF_W)
        tls = dict(DEFAULT_LOAD, p_type=ELF64_PT_TLS, p_offset=0x1000, p_vaddr=0x402000,
                   p_filesz=1, p_memsz=0x40, p_flags=ELF64_PF_R, p_align=8)
        note = dict(DEFAULT_LOAD, p_type=4, p_offset=0x100, p_vaddr=0x400100, p_filesz=0x20,
                    p_memsz=0x20, p_flags=ELF64_PF_R, p_align=8)
        gnu_stack = dict(p_type=0x6474E551, p_flags=ELF64_PF_R | ELF64_PF_W, p_offset=0,
                         p_vaddr=0, p_filesz=0, p_memsz=0, p_align=16)
        relro = dict(DEFAULT_LOAD, p_type=0x6474E552, p_offset=0x1000, p_vaddr=0x402000,
                     p_filesz=1, p_memsz=1, p_flags=ELF64_PF_R, p_align=1)
        plan = build_load_plan(make_elf(loads=[text, note, tls, data, gnu_stack, relro]))
        self.assertEqual(
            [(seg.virtual_address, seg.memory_size, seg.flags) for seg in plan.segments],
            [(0x400000, 0x1001, ELF64_PF_R | ELF64_PF_X), (0x402000, 0x80, ELF64_PF_R | ELF64_PF_W)],
        )
        # A TLS header alone still leaves the image without a PT_LOAD.
        self.assert_status(make_elf(phdr_types=[ELF64_PT_TLS]), ELF64_STATUS_INVALID)

    def test_file_and_memory_sizes_must_be_consistent(self) -> None:
        row = dict(DEFAULT_LOAD, p_filesz=17, p_memsz=16)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)
        row = dict(DEFAULT_LOAD, p_memsz=0)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)

    def test_file_extent_must_fit_image_and_rejects_wrap(self) -> None:
        row = dict(DEFAULT_LOAD, p_offset=0xFFFFFFFFFFFFFFF8, p_filesz=16, p_memsz=16)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_BOUNDS)
        row = dict(DEFAULT_LOAD, p_offset=len(make_elf()) - 1, p_filesz=4, p_memsz=4)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_BOUNDS)

    def test_user_memory_range_must_be_canonical_and_nonwrapping(self) -> None:
        row = dict(DEFAULT_LOAD, p_vaddr=ELF64_USER_ADDRESS_LIMIT - 8, p_memsz=16, p_filesz=1)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)
        row = dict(DEFAULT_LOAD, p_vaddr=0x8000)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)

    def test_writable_executable_and_unknown_permission_bits_are_rejected(self) -> None:
        row = dict(DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W | ELF64_PF_X)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)
        row = dict(DEFAULT_LOAD, p_flags=ELF64_PF_R | 8)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)

    def test_alignment_must_be_power_of_two_and_offset_congruent(self) -> None:
        row = dict(DEFAULT_LOAD, p_align=24)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)
        # Keep the file extent in bounds so this case isolates only the
        # ELF p_offset/p_vaddr alignment-congruence violation.
        row = dict(DEFAULT_LOAD, p_vaddr=0x400001)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)

    def test_load_segments_may_not_overlap(self) -> None:
        second = dict(DEFAULT_LOAD, p_offset=0x1000, p_vaddr=0x400008, p_align=1)
        self.assert_status(make_elf(loads=[DEFAULT_LOAD, second]), ELF64_STATUS_INVALID)

    def test_entry_must_reside_inside_an_executable_load_segment(self) -> None:
        row = dict(DEFAULT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_W)
        self.assert_status(make_elf(loads=[row]), ELF64_STATUS_INVALID)
        self.assert_status(make_elf(entry=0x500000), ELF64_STATUS_INVALID)

    def test_image_with_no_loadable_segments_is_rejected(self) -> None:
        self.assert_status(make_elf(phdr_types=[0]), ELF64_STATUS_INVALID)

    def test_segment_capacity_is_bounded(self) -> None:
        rows = [dict(DEFAULT_LOAD, p_vaddr=0x400000 + index * 0x1000,
                     p_offset=0x1000, p_align=1) for index in range(17)]
        self.assert_status(make_elf(loads=rows), ELF64_STATUS_CAPACITY)


def read_linux_initial_stack(stack: bytes, base: int, rsp: int) -> dict:
    """Walk an entry stack the way a static libc's _start does."""
    def word(address: int) -> int:
        return struct.unpack_from("<Q", stack, address - base)[0]

    def string(address: int) -> bytes:
        start = address - base
        return bytes(stack[start:stack.index(b"\x00", start)])

    argc = word(rsp)
    cursor = rsp + 8
    argv = [word(cursor + 8 * index) for index in range(argc)]
    cursor += 8 * argc
    assert word(cursor) == 0
    cursor += 8
    envp = []
    while word(cursor):
        envp.append(word(cursor))
        cursor += 8
    cursor += 8
    auxv = []
    while True:
        pair = (word(cursor), word(cursor + 8))
        auxv.append(pair)
        cursor += 16
        if pair[0] == ELF64_AT_NULL:
            break
    return {
        "argv": [string(address) for address in argv],
        "envp": [string(address) for address in envp],
        "argv_addresses": argv,
        "envp_addresses": envp,
        "auxv": auxv,
        "table_end": cursor,
        "string": string,
    }


TWO_LOADS = [
    dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0x400000, p_filesz=0x1001, p_memsz=0x1001),
    dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0x402000, p_filesz=0, p_memsz=0x1800,
         p_flags=ELF64_PF_R | ELF64_PF_W),
]


class Elf64CombinedPagePlanTests(unittest.TestCase):
    def test_combines_disjoint_main_and_interpreter_page_ranges(self) -> None:
        main = build_page_plan(build_load_plan(make_dynamic_pie()))
        interpreter = build_page_plan(
            place_interpreter_plan(
                build_load_plan(make_dynamic_pie()),
                build_load_plan(make_dynamic_pie(interpreter=None)),
            )
        )
        combined = combine_page_plans(main, interpreter)
        self.assertEqual(combined.entry_point, main.entry_point)
        self.assertEqual(combined.image_size, max(main.image_size, interpreter.image_size))
        self.assertEqual(combined.total_page_count, main.total_page_count + interpreter.total_page_count)
        self.assertEqual(combined.segments, main.segments + tuple(replace(segment, source_index=1) for segment in interpreter.segments))

    def test_rejects_cross_image_page_overlap(self) -> None:
        main = build_page_plan(build_load_plan(make_dynamic_pie()))
        interpreter = build_page_plan(
            place_interpreter_plan(
                build_load_plan(make_dynamic_pie()),
                build_load_plan(make_dynamic_pie(interpreter=None)),
            )
        )
        overlapping_segment = replace(
            interpreter.segments[0],
            virtual_page_base=main.segments[0].virtual_page_base,
        )
        overlapping = replace(interpreter, segments=(overlapping_segment,) + interpreter.segments[1:])
        with self.assertRaisesRegex(ElfPlanError, "overlap"):
            combine_page_plans(main, overlapping)

    def test_rejects_capacity_and_invalid_main_entry(self) -> None:
        main = build_page_plan(build_load_plan(make_dynamic_pie()))
        interpreter = build_page_plan(
            place_interpreter_plan(
                build_load_plan(make_dynamic_pie()),
                build_load_plan(make_dynamic_pie(interpreter=None)),
            )
        )
        with self.assertRaises(ElfPlanError):
            combine_page_plans(replace(main, entry_point=0x500000), interpreter)
        interpreter_nonexec = replace(
            interpreter,
            segments=(replace(
                interpreter.segments[0],
                map_flags=interpreter.segments[0].map_flags | 4,
            ),) + interpreter.segments[1:],
        )
        with self.assertRaises(ElfPlanError):
            combine_page_plans(main, interpreter_nonexec)
        with self.assertRaises(ElfPlanError):
            combine_page_plans(
                replace(main, total_page_count=ELF64_MAX_USER_PAGES),
                interpreter,
            )


class Elf64MultiSourceBackingTests(unittest.TestCase):
    def test_combined_plan_copies_each_image_from_its_own_source(self) -> None:
        main_image = make_dynamic_pie()
        main_image.extend(bytes(0x300))
        interpreter_image = make_dynamic_pie(interpreter=None)
        struct.pack_into("<Q", interpreter_image, ELF64_EHDR_SIZE + ELF64_PHDR_SIZE + 40, 0x180)
        main = build_page_plan(build_load_plan(main_image))
        interpreter = build_page_plan(
            place_interpreter_plan(
                build_load_plan(main_image),
                build_load_plan(interpreter_image),
            )
        )
        combined = combine_page_plans(main, interpreter)
        self.assertEqual([segment.source_index for segment in combined.segments], [0, 0, 1, 1])
        backing = materialize_page_backing_sources((main_image, interpreter_image), combined)
        for segment, extent in zip(combined.segments, backing, strict=True):
            source = (main_image, interpreter_image)[segment.source_index]
            start = segment.first_page_offset
            self.assertEqual(
                extent[start:start + segment.file_size],
                source[segment.file_offset:segment.file_offset + segment.file_size],
            )
            self.assertEqual(
                extent[start + segment.file_size:start + segment.memory_size],
                bytes(segment.memory_size - segment.file_size),
            )
            self.assertEqual(extent[:start], bytes(start))
            self.assertEqual(
                extent[start + segment.memory_size:],
                bytes(len(extent) - start - segment.memory_size),
            )

    def test_multi_source_backing_rejects_missing_or_short_source(self) -> None:
        main_image = make_dynamic_pie()
        interpreter_image = make_dynamic_pie(interpreter=None)
        main = build_page_plan(build_load_plan(main_image))
        interpreter = build_page_plan(
            place_interpreter_plan(
                build_load_plan(main_image),
                build_load_plan(interpreter_image),
            )
        )
        combined = combine_page_plans(main, interpreter)
        with self.assertRaises(ElfPlanError):
            materialize_page_backing_sources((main_image,), combined)
        with self.assertRaises(ElfPlanError):
            materialize_page_backing_sources((main_image, interpreter_image[:0x20FF]), combined)


class Elf64CombinedProcessStackTests(unittest.TestCase):
    def test_combined_images_build_main_entry_stack_before_interpreter_entry(self) -> None:
        main_image = make_dynamic_pie()
        interpreter_image = make_dynamic_pie(interpreter=None)
        main_plan = build_load_plan(main_image)
        interpreter_plan = place_interpreter_plan(main_plan, build_load_plan(interpreter_image))
        full_main, layout = append_process_reserves(main_plan)
        main_pages = build_page_plan(full_main)
        interpreter_pages = build_page_plan(interpreter_plan)
        combined = combine_page_plans(main_pages, interpreter_pages)
        backing = materialize_page_backing_sources((main_image, interpreter_image), combined)
        phdr = phdr_address(main_image, full_main, layout.image_segment_count)
        phnum = struct.unpack_from("<H", main_image, 56)[0]
        args = LinuxExecArgs(
            argv=(b"/init",), envp=(b"HOME=/", b"TERM=linux"), execfn=b"/init",
            entry=main_plan.entry_point, phdr=phdr, phnum=phnum,
            random=bytes(range(1, 17)), interp_base=0,
        )
        prepared, initial = build_linux_initial_stack(
            combined, backing, layout.stack_segment_index, args,
        )
        auxv = dict(initial.auxv)
        self.assertEqual(auxv[ELF64_AT_ENTRY], main_plan.entry_point)
        self.assertEqual(auxv[ELF64_AT_PHDR], phdr)
        self.assertEqual(auxv[ELF64_AT_BASE], 0)
        self.assertEqual(len(prepared), len(combined.segments))
        self.assertNotEqual(prepared[layout.stack_segment_index], backing[layout.stack_segment_index])
        self.assertTrue(any(segment.virtual_page_base >= ELF64_INTERP_LOAD_BASE for segment in combined.segments))


class ProcessStartTests(unittest.TestCase):
    """M470: the layout and entry stack of a process started from a file."""

    RANDOM = bytes(range(0xA0, 0xB0))

    def _process(self, loads=TWO_LOADS):
        image = make_elf(loads=loads)
        plan, layout = append_process_reserves(build_load_plan(image))
        pages = build_page_plan(plan)
        return image, plan, layout, pages

    def _args(self, **overrides):
        values = dict(
            argv=(b"/init",),
            envp=(b"HOME=/", b"TERM=linux"),
            execfn=b"/init",
            entry=0x400000,
            phdr=0x400040,
            phnum=2,
            hwcap=0x178BFBFF,
            random=self.RANDOM,
        )
        values.update(overrides)
        return LinuxExecArgs(**values)

    def test_reserves_follow_the_image_and_leave_the_stack_guard_unmapped(self) -> None:
        _image, plan, layout, pages = self._process()
        self.assertEqual(layout, ProcessLayout(
            image_segment_count=2,
            stack_segment_index=2,
            stack_base=0x00007FFFFFFBF000,
            stack_top=0x00007FFFFFFFF000,
            heap_base=0x404000,
            heap_limit=0x504000,
            mmap_base=0x00007FFEFFF00000,
            mmap_limit=0x00007FFF00000000,
        ))
        self.assertEqual(len(plan.segments), 5)
        rw_nx = ELF64_PAGE_MAP_USER | ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX
        stack, heap, mmap = pages.segments[2:]
        self.assertEqual((stack.virtual_page_base, stack.page_count, stack.map_flags), (layout.stack_base, 64, rw_nx))
        self.assertEqual((heap.virtual_page_base, heap.page_count, heap.map_flags), (layout.heap_base, 256, rw_nx))
        self.assertEqual((mmap.virtual_page_base, mmap.page_count, mmap.map_flags), (layout.mmap_base, 256, rw_nx))
        self.assertEqual(pages.total_page_count, 2 + 2 + 64 + 256 + 256)
        backing = materialize_page_backing(make_elf(loads=TWO_LOADS), pages)
        self.assertEqual(backing[2:], (bytes(64 * 4096), bytes(256 * 4096), bytes(256 * 4096)))
        mapped = {page.virtual_address for page in map_page_backing(pages, tuple(0x1000000 * (i + 1) for i in range(5)))}
        self.assertIn(layout.stack_top - ELF64_PAGE_SIZE, mapped)
        self.assertNotIn(layout.stack_base - ELF64_PAGE_SIZE, mapped)
        self.assertNotIn(layout.stack_top, mapped)
        self.assertLess(layout.mmap_limit, layout.stack_base - ELF64_PAGE_SIZE)

    def test_reserves_need_plan_room_and_a_heap_below_the_mmap_arena(self) -> None:
        text = LoadSegment(0, 0x400000, 0x100, 0x100, ELF64_PF_R | ELF64_PF_X, 0x1000)

        def plan(*extra):
            return LoadPlan(0x1000, 0x400000, (text, *extra))

        full = tuple(LoadSegment(0, 0x1000000 + i * 0x1000, 0, 0x10, ELF64_PF_R, 0x1000) for i in range(12))
        self.assertEqual(len(append_process_reserves(plan(*full))[0].segments), 16)
        with self.assertRaises(ElfPlanError) as caught:
            append_process_reserves(plan(*full, LoadSegment(0, 0x2000000, 0, 0x10, ELF64_PF_R, 0x1000)))
        self.assertEqual(caught.exception.status, ELF64_STATUS_CAPACITY)

        mmap_base = ELF64_PROCESS_MMAP_BASE
        highest = LoadSegment(0, mmap_base - 0x101000, 0, 0x1000, ELF64_PF_R | ELF64_PF_W, 0x1000)
        _plan, layout = append_process_reserves(plan(highest))
        self.assertEqual(layout.heap_limit, mmap_base)
        too_high = replace(highest, memory_size=0x1001)
        with self.assertRaises(ElfPlanError) as caught:
            append_process_reserves(plan(too_high))
        self.assertEqual(caught.exception.status, ELF64_STATUS_BOUNDS)

    def test_phdr_address_needs_a_load_that_maps_the_whole_table(self) -> None:
        image, plan, layout, _pages = self._process()
        self.assertEqual(phdr_address(image, plan, layout.image_segment_count), 0x400040)
        # The default fixture's only PT_LOAD starts at file offset 0x1000.
        image = make_elf()
        self.assertEqual(phdr_address(image, build_load_plan(image), 1), 0)
        # A PT_LOAD that ends inside the table does not map it.
        short = [dict(TWO_LOADS[0], p_filesz=0x40 + ELF64_PHDR_SIZE, p_memsz=0x1001), TWO_LOADS[1]]
        image = make_elf(loads=short)
        self.assertEqual(phdr_address(image, build_load_plan(image), 2), 0)
        image = make_elf(loads=[dict(TWO_LOADS[0], p_filesz=0x40 + 2 * ELF64_PHDR_SIZE, p_memsz=0x1001), TWO_LOADS[1]])
        self.assertEqual(phdr_address(image, build_load_plan(image), 2), 0x400040)
        # Reserve segments map no file bytes and are never searched.
        self.assertEqual(phdr_address(image, build_load_plan(image), 0), 0)

    def test_linux_entry_stack_follows_create_elf_tables(self) -> None:
        image, plan, layout, pages = self._process()
        backing = materialize_page_backing(image, pages)
        args = self._args()
        prepared, initial = build_linux_initial_stack(pages, backing, layout.stack_segment_index, args)
        self.assertEqual(prepared[:2] + prepared[3:], backing[:2] + backing[3:])
        stack = prepared[2]
        top = layout.stack_top
        # 30 string bytes end at the NULL top word; under the 16-byte boundary
        # come "x86_64" and the random bytes; 44 table words reach down to RSP.
        self.assertEqual(initial.execfn, top - 8 - 6)
        self.assertEqual(initial.argv, (top - 8 - 30,))
        self.assertEqual(initial.platform, top - 0x30 - 7)
        self.assertEqual(initial.random, top - 0x30 - 7 - 16)
        self.assertEqual(initial.rsp, (initial.random - 44 * 8) & -16)
        self.assertEqual(initial.rsp, 0x00007FFFFFFFEE50)
        self.assertEqual(stack[-8:], bytes(8))

        walked = read_linux_initial_stack(stack, layout.stack_base, initial.rsp)
        self.assertEqual(walked["argv"], [b"/init"])
        self.assertEqual(walked["envp"], [b"HOME=/", b"TERM=linux"])
        self.assertEqual(tuple(walked["envp_addresses"]), initial.envp)
        self.assertEqual(len(walked["auxv"]), ELF64_EXEC_AUXV_PAIRS)
        self.assertEqual(tuple(walked["auxv"]), initial.auxv)
        self.assertLessEqual(walked["table_end"], initial.random)
        auxv = dict(walked["auxv"])
        self.assertEqual([pair[0] for pair in walked["auxv"]], [
            ELF64_AT_HWCAP, ELF64_AT_PAGESZ, ELF64_AT_CLKTCK, ELF64_AT_PHDR, ELF64_AT_PHENT,
            ELF64_AT_PHNUM, ELF64_AT_BASE, ELF64_AT_FLAGS, ELF64_AT_ENTRY, ELF64_AT_UID,
            ELF64_AT_EUID, ELF64_AT_GID, ELF64_AT_EGID, ELF64_AT_SECURE, ELF64_AT_RANDOM,
            ELF64_AT_HWCAP2, ELF64_AT_EXECFN, ELF64_AT_PLATFORM, ELF64_AT_NULL,
        ])
        self.assertEqual(auxv[ELF64_AT_HWCAP], 0x178BFBFF)
        self.assertEqual(auxv[ELF64_AT_PAGESZ], ELF64_PAGE_SIZE)
        self.assertEqual(auxv[ELF64_AT_CLKTCK], 100)
        self.assertEqual(auxv[ELF64_AT_PHDR], phdr_address(image, plan, 2))
        self.assertEqual((auxv[ELF64_AT_PHENT], auxv[ELF64_AT_PHNUM]), (ELF64_PHDR_SIZE, 2))
        self.assertEqual(auxv[ELF64_AT_ENTRY], 0x400000)
        self.assertEqual([auxv[key] for key in (ELF64_AT_BASE, ELF64_AT_FLAGS, ELF64_AT_UID, ELF64_AT_EUID,
                                                ELF64_AT_GID, ELF64_AT_EGID, ELF64_AT_SECURE, ELF64_AT_HWCAP2)], [0] * 8)
        self.assertEqual(walked["string"](auxv[ELF64_AT_EXECFN]), b"/init")
        self.assertEqual(walked["string"](auxv[ELF64_AT_PLATFORM]), b"x86_64")
        random = auxv[ELF64_AT_RANDOM] - layout.stack_base
        self.assertEqual(stack[random:random + 16], self.RANDOM)
        self.assertEqual(stack[:initial.rsp - layout.stack_base], bytes(initial.rsp - layout.stack_base))

    def test_linux_entry_stack_carries_nonzero_interpreter_base(self) -> None:
        image, plan, layout, pages = self._process()
        backing = materialize_page_backing(image, pages)
        interpreter_base = 0x0000555555554000
        prepared, initial = build_linux_initial_stack(
            pages, backing, layout.stack_segment_index,
            self._args(interp_base=interpreter_base),
        )
        walked = read_linux_initial_stack(prepared[2], layout.stack_base, initial.rsp)
        auxv = dict(walked["auxv"])
        self.assertEqual(auxv[ELF64_AT_BASE], interpreter_base)
        self.assertEqual(auxv[ELF64_AT_ENTRY], 0x400000)
        self.assertEqual(auxv[ELF64_AT_PHDR], phdr_address(image, plan, layout.image_segment_count))

    def test_linux_entry_stack_alignment_tracks_argc_and_string_sizes(self) -> None:
        image, _plan, layout, pages = self._process()
        backing = materialize_page_backing(image, pages)
        for argc in range(1, 5):
            for pad in range(0, 17):
                args = self._args(argv=tuple(b"a" * (pad + i) for i in range(argc)), envp=())
                prepared, initial = build_linux_initial_stack(pages, backing, 2, args)
                with self.subTest(argc=argc, pad=pad):
                    self.assertEqual(initial.rsp % 16, 0)
                    walked = read_linux_initial_stack(prepared[2], layout.stack_base, initial.rsp)
                    self.assertEqual(walked["argv"], list(args.argv))
                    self.assertLessEqual(walked["table_end"], initial.random)
                    self.assertLess(initial.random - walked["table_end"], 16)

    def test_linux_entry_stack_rejects_bad_segments_and_oversized_frames(self) -> None:
        image, _plan, layout, pages = self._process()
        backing = materialize_page_backing(image, pages)

        def status(*, index=2, plan=pages, stack_backing=backing, **overrides):
            with self.assertRaises(ElfPlanError) as caught:
                build_linux_initial_stack(plan, stack_backing, index, self._args(**overrides))
            return caught.exception.status

        self.assertEqual(status(index=0), ELF64_STACK_STATUS_PLAN)
        self.assertEqual(status(index=5), ELF64_STACK_STATUS_PLAN)
        self.assertEqual(status(index=3), ELF64_STACK_STATUS_PLAN)  # 256-page heap
        self.assertEqual(status(stack_backing=backing[:2] + (bytes(4096),) + backing[3:]), ELF64_STACK_STATUS_BACKING)
        self.assertEqual(status(argv=()), ELF64_STACK_STATUS_INVALID)
        self.assertEqual(status(argv=(b"a",) * 65), ELF64_STACK_STATUS_CAPACITY)
        self.assertEqual(status(envp=(b"A=1",) * 65), ELF64_STACK_STATUS_CAPACITY)
        self.assertEqual(status(argv=(b"x" * ELF64_EXEC_MAX_STRING_BYTES,)), ELF64_STACK_STATUS_CAPACITY)
        self.assertEqual(status(argv=(b"x" * 0x8000, b"y" * 0x7FFF)), ELF64_STACK_STATUS_CAPACITY)
        self.assertEqual(status(argv=(b"a\x00b",)), ELF64_STACK_STATUS_INVALID)
        self.assertEqual(status(random=bytes(8)), ELF64_STACK_STATUS_INVALID)
        # The bound counts every NUL: 0x8001 + 0x7FFC + 3 bytes fill it exactly.
        exact = dict(argv=(b"x" * 0x8000, b"y" * 0x7FFB), envp=(), execfn=b"/i")
        build_linux_initial_stack(pages, backing, 2, self._args(**exact))
        self.assertEqual(status(**dict(exact, execfn=b"/in")), ELF64_STACK_STATUS_CAPACITY)

        # A four-page stack keeps one free page below its frame, or refuses.
        small = [*TWO_LOADS, dict(DEFAULT_LOAD, p_offset=0, p_vaddr=0x70000000, p_filesz=0,
                                  p_memsz=4 * ELF64_PAGE_SIZE, p_flags=ELF64_PF_R | ELF64_PF_W)]
        small_image = make_elf(loads=small)
        small_pages = build_page_plan(build_load_plan(small_image))
        small_backing = materialize_page_backing(small_image, small_pages)
        _prepared, initial = build_linux_initial_stack(small_pages, small_backing, 2, self._args(argv=(b"x" * 0x2E5F,)))
        self.assertEqual(initial.rsp, 0x70001000)
        self.assertEqual(status(plan=small_pages, stack_backing=small_backing, argv=(b"x" * 0x2E60,)),
                         ELF64_STACK_STATUS_CAPACITY)

    def test_started_process_root_is_retained_with_the_named_stack_segment(self) -> None:
        image, _plan, layout, pages = self._process()
        backing = materialize_page_backing(image, pages)
        _prepared, initial = build_linux_initial_stack(pages, backing, layout.stack_segment_index, self._args())
        mapped = map_page_backing(pages, tuple(0x1000000 * (i + 1) for i in range(5)))
        proof = dict(
            root_physical=0x800000, root_set_generation=3,
            active_root_physical=0x900000, kernel_root_physical=0x900000,
            direct_map_verified=True, boot_map_verified=True,
            kernel_mappings=(
                MappedPage(0xFFFF800001000000, 0x1000000, ELF64_PAGE_MAP_WRITE | ELF64_PAGE_MAP_NX),
                MappedPage(0x100000, 0x100000, 0),
            ),
        )
        process = retain_process_root(pages, initial, mapped, stack_segment_index=2, **proof)
        self.assertEqual((process.stack_base, process.stack_top, process.initial_rsp),
                         (layout.stack_base, layout.stack_top, initial.rsp))
        self.assertEqual(process.entry_point, 0x400000)
        # Text is not RW+NX; the heap and mmap reserves do not hold RSP.
        for index in (0, 3, 4, 5):
            with self.subTest(index=index), self.assertRaises(ElfPlanError):
                retain_process_root(pages, initial, mapped, stack_segment_index=index, **proof)
        with self.assertRaises(ElfPlanError):
            retain_process_root(pages, replace(initial, rsp=initial.rsp + 8), mapped, stack_segment_index=2, **proof)

    def test_started_process_syscalls_use_its_reserves(self) -> None:
        _image, _plan, layout, _pages = self._process()
        state = process_syscall_state(layout)
        stack = ((layout.stack_base, layout.stack_top),)

        def dispatch(number, *args, **extra):
            values = dict(zip(("arg0", "arg1", "arg2", "arg3", "arg4", "arg5"), args))
            return state.dispatch(syscall_number=number, process_root_pa=0x900000, live_cr3=0x900000, **values, **extra)

        def call(number, *args):
            return dispatch(number, *args).return_value

        self.assertEqual(call(12, 0), layout.heap_base)
        self.assertEqual(call(12, layout.heap_base + 0x21000), layout.heap_base + 0x21000)
        self.assertEqual(call(12, layout.heap_limit + 1), layout.heap_base + 0x21000)
        self.assertEqual(call(12, layout.heap_limit), layout.heap_limit)
        self.assertEqual(call(12, ELF64_BOOTSTRAP_HEAP_BASE), layout.heap_limit)
        self.assertEqual(call(9, 0, 0x2000, 3, 0x22, 2**64 - 1, 0), layout.mmap_base)
        self.assertEqual(call(9, 0, 0x1000, 3, 0x22, 2**64 - 1, 0), layout.mmap_base + 0x2000)
        self.assertEqual(call(9, 0, layout.mmap_limit - layout.mmap_base + 1, 3, 0x22, 2**64 - 1, 0), -12)
        self.assertEqual(call(9, 0, layout.mmap_limit - layout.mmap_base - 0x3000, 3, 0x22, 2**64 - 1, 0),
                         layout.mmap_base + 0x3000)
        self.assertEqual(call(9, 0, 1, 3, 0x22, 2**64 - 1, 0), -12)
        self.assertEqual(call(11, layout.mmap_base, 0x2000), 0)
        self.assertEqual(call(11, ELF64_BOOTSTRAP_MMAP_BASE, 0x1000), -22)
        self.assertEqual(call(11, layout.mmap_limit - 0x1000, 0x2000), -22)
        rlimit = dispatch(302, 0, 3, 0, layout.stack_top - 16, writable_ranges=stack)
        self.assertEqual(rlimit.output, (64 * ELF64_PAGE_SIZE).to_bytes(8, "little") * 2)



class ScriptInterpreterTests(unittest.TestCase):
    """The #! interpreter line follows Linux binfmt_script rules."""

    def parsed(self, data: bytes):
        return parse_script_interpreter(data)

    def refused(self, data: bytes) -> None:
        with self.assertRaises(ScriptError) as caught:
            parse_script_interpreter(data)
        self.assertEqual(caught.exception.errno, LINUX_ENOEXEC)

    def test_files_without_a_hash_bang_are_not_scripts(self) -> None:
        for data in (b"", b"#", b"# !/bin/sh\n", b"\x7fELF\x02\x01\x01\x03", b"!#/bin/sh\n"):
            with self.subTest(data=data):
                self.assertIsNone(self.parsed(data))

    def test_interpreter_and_one_optional_argument(self) -> None:
        self.assertEqual(self.parsed(b"#!/bin/sh\necho hi\n"), (b"/bin/sh", None))
        self.assertEqual(self.parsed(b"#! /bin/sh -e \n"), (b"/bin/sh", b"-e"))
        self.assertEqual(self.parsed(b"#!\t/bin/sh\t-x\t\n"), (b"/bin/sh", b"-x"))
        # Everything after the interpreter is one argument, blanks included.
        self.assertEqual(self.parsed(b"#!/usr/bin/env  python3  -u\n"), (b"/usr/bin/env", b"python3  -u"))
        # A carriage return is part of the name ("bad interpreter: ^M").
        self.assertEqual(self.parsed(b"#!/bin/sh\r\n"), (b"/bin/sh\r", None))

    def test_lines_without_a_newline_inside_the_buffer(self) -> None:
        self.assertEqual(self.parsed(b"#!/bin/sh"), (b"/bin/sh", None))
        self.assertEqual(self.parsed(b"#!/bin/sh -x"), (b"/bin/sh", b"-x"))
        # A trailing blank before the zero padding gives an empty argument.
        self.assertEqual(self.parsed(b"#!/bin/sh "), (b"/bin/sh", b""))
        # A NUL ends the newline search and the name.
        self.assertEqual(self.parsed(b"#!/bin/sh\x00junk\n"), (b"/bin/sh", None))
        # Arguments may be cut at the buffer; the path may not.
        name, argument = self.parsed(b"#!/bin/sh " + b"a" * 300 + b"\n")
        self.assertEqual((name, argument), (b"/bin/sh", b"a" * (LINUX_BINPRM_BUF_SIZE - 11)))
        self.refused(b"#!" + b"a" * (LINUX_BINPRM_BUF_SIZE - 2))
        self.assertEqual(self.parsed(b"#!" + b"a" * (LINUX_BINPRM_BUF_SIZE - 3) + b" "),
                         (b"a" * (LINUX_BINPRM_BUF_SIZE - 3), None))
        # "#!" alone names the empty path, which lookup then refuses.
        self.assertEqual(self.parsed(b"#!"), (b"", None))

    def test_lines_that_name_no_interpreter_are_refused(self) -> None:
        for data in (b"#!\n", b"#!   \n", b"#!\t \t\nexit\n", b"#!" + b" " * (LINUX_BINPRM_BUF_SIZE - 2)):
            with self.subTest(data=data[:12]):
                self.refused(data)

    def test_script_argv_puts_the_filename_after_the_interpreter(self) -> None:
        self.assertEqual(script_argv(b"/bin/sh", None, b"/init"), (b"/bin/sh", b"/init"))
        self.assertEqual(script_argv(b"/usr/bin/env", b"python3  -u", b"/init"),
                         (b"/usr/bin/env", b"python3  -u", b"/init"))

class BootstrapSyscallTests(unittest.TestCase):
    """M228 Linux x86-64 system-call table reference behaviour."""

    PROCESS_ROOT_PA = 0x900000
    TEXT_START = ELF64_BOOTSTRAP_TEST_ENTRY_VA
    TEXT_END = ELF64_BOOTSTRAP_TEST_ENTRY_VA + ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE
    TEXT = (bytes(ELF64_BOOTSTRAP_TEST_HELLO_VA - ELF64_BOOTSTRAP_TEST_ENTRY_VA) + ELF64_BOOTSTRAP_TEST_HELLO_BUFFER + b"/hello.txt\0" + ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA + b"Project Assembly: CPL3 ext4 open/read verified /hello.txt\r\n")

    def _dispatch(self, state, **overrides):
        args = {
            "syscall_number": LINUX_SYS_WRITE,
            "arg0": ELF64_BOOTSTRAP_TEST_STDOUT_FD,
            "arg1": ELF64_BOOTSTRAP_TEST_HELLO_VA,
            "arg2": ELF64_BOOTSTRAP_TEST_HELLO_LENGTH,
            "process_root_pa": self.PROCESS_ROOT_PA,
            "live_cr3": self.PROCESS_ROOT_PA,
            "readable_ranges": ((self.TEXT_START, self.TEXT_END),),
            "user_memory": {self.TEXT_START: self.TEXT},
        }
        args.update(overrides)
        return state.dispatch(**args)

    def test_fixture_writes_hello_then_exits_with_42(self) -> None:
        state = BootstrapSyscallState()
        written = self._dispatch(state)
        self.assertTrue(written.accepted)
        self.assertEqual(written.return_value, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH)
        self.assertEqual(written.output, ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT)
        self.assertEqual(ELF64_BOOTSTRAP_TEST_TEXT_FILE_SIZE, 0xFFF)
        self.assertEqual(ELF64_BOOTSTRAP_TEST_WRITE_RETURN_RIP, ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x16)
        self.assertEqual(ELF64_BOOTSTRAP_TEST_EXIT_RETURN_RIP, ELF64_BOOTSTRAP_TEST_ENTRY_VA + 0x5B5)
        exited = self._dispatch(state, syscall_number=LINUX_SYS_EXIT, arg0=ELF64_BOOTSTRAP_TEST_EXIT_CODE)
        self.assertEqual(exited.exit_status, 42)
        self.assertTrue(state.exited)

    def test_write_to_stderr_is_accepted(self) -> None:
        result = self._dispatch(BootstrapSyscallState(), arg0=2)
        self.assertEqual(result.return_value, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH)

    def test_write_to_other_fd_is_ebadf(self) -> None:
        # M285: fd 0 is the console terminal too (opened O_RDWR), so only
        # closed descriptors are refused.
        self.assertEqual(self._dispatch(BootstrapSyscallState(), arg0=0).return_value, ELF64_BOOTSTRAP_TEST_HELLO_LENGTH)
        for fd in (3, 2**64 - 1):
            with self.subTest(fd=fd):
                result = self._dispatch(BootstrapSyscallState(), arg0=fd)
                self.assertEqual(result.return_value, -LINUX_EBADF)
                self.assertEqual(result.output, b"")

    def test_write_outside_readable_segments_is_efault(self) -> None:
        cases = (
            {"arg1": self.TEXT_END - 1, "arg2": 2},
            {"arg1": self.TEXT_START - 1},
            {"arg1": 2**64 - 4, "arg2": 8},
            {"readable_ranges": ()},
        )
        for override in cases:
            with self.subTest(override=override):
                state = BootstrapSyscallState()
                result = self._dispatch(state, **override)
                self.assertEqual(result.return_value, -LINUX_EFAULT)
                self.assertEqual(state.write_count, 0)

    def test_zero_length_write_returns_zero(self) -> None:
        result = self._dispatch(BootstrapSyscallState(), arg2=0)
        self.assertEqual(result.return_value, 0)
        self.assertEqual(result.output, b"")

    def test_dup_family_on_console_descriptors(self) -> None:
        state = BootstrapSyscallState()
        def call(number, a0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2).return_value
        # M285: real descriptor numbers over the one console.
        self.assertEqual(call(32, 1), 3)
        self.assertEqual(call(32, 5), -9)
        self.assertEqual(call(33, 1, 2), 2)
        self.assertEqual(call(33, 2, 2), 2)
        self.assertEqual(call(33, 1, 7), 7)
        self.assertEqual(call(33, 1, 1024), -9)
        self.assertEqual(call(33, 9, 1), -9)
        self.assertEqual(call(292, 1, 2, 0x80000), 2)
        self.assertEqual(call(72, 2, 1), 1)
        self.assertEqual(call(292, 1, 1), -22)
        self.assertEqual(call(292, 1, 2, 1), -22)
        self.assertEqual(call(292, 9, 1), -9)

    def test_descriptor_table_close_reuse_and_cloexec(self) -> None:
        state = BootstrapSyscallState()
        def call(number, a0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2).return_value
        self.assertEqual(call(3, 0), 0)
        self.assertEqual(call(3, 0), -9)
        self.assertEqual(call(0, 0, 0, 0), -9)
        self.assertEqual(call(32, 2), 0)
        self.assertEqual(call(72, 1, 0, 10), 10)
        self.assertEqual(call(72, 1, 1030, 10), 11)
        self.assertEqual(call(72, 11, 1), 1)
        self.assertEqual(call(72, 10, 1), 0)
        self.assertEqual(call(72, 10, 2, 1), 0)
        self.assertEqual(call(72, 10, 1), 1)
        self.assertEqual(call(72, 1, 0, 1024), -22)
        self.assertEqual(call(3, 10), 0)
        self.assertEqual(call(72, 1, 0, 10), 10)
        for fd in range(12, 1024):
            self.assertEqual(call(33, 1, fd), fd)
        self.assertEqual(call(32, 1), 3)
        self.assertEqual(call(32, 1), 4)
        for _ in range(5, 10):
            call(32, 1)
        self.assertEqual(call(32, 1), -24)
        self.assertEqual(call(72, 1, 0, 0), -24)

    def test_rt_sigpending_reports_empty_set(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        def call(a0, a1):
            return self._dispatch(BootstrapSyscallState(), syscall_number=127, arg0=a0, arg1=a1, writable_ranges=stack)
        result = call(0x70003000, 8)
        self.assertEqual((result.return_value, result.output), (0, bytes(8)))
        self.assertEqual(call(0x70003000, 4).output, bytes(4))
        self.assertEqual(call(0x10, 0).return_value, 0)
        self.assertEqual(call(0x70003000, 9).return_value, -22)
        self.assertEqual(call(0x70003FFC, 8).return_value, -LINUX_EFAULT)

    def test_get_and_set_priority(self) -> None:
        state = BootstrapSyscallState()
        def call(number, a0, a1, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2).return_value
        self.assertEqual(call(140, 0, 0), 20)
        self.assertEqual(call(141, 0, 1, 5), 0)
        self.assertEqual(call(140, 1, 0), 15)
        self.assertEqual(call(141, 2, 0, (-50) & 0xFFFFFFFF), 0)
        self.assertEqual(call(140, 0, 1), 40)
        self.assertEqual(call(141, 0, 0, 99), 0)
        self.assertEqual(call(140, 0, 0), 1)
        self.assertEqual(call(140, 3, 0), -22)
        self.assertEqual(call(140, 0, 7), -3)
        self.assertEqual(call(141, 2, 1, 0), -3)

    def test_sched_policy_queries(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        def call(number, a0, a1=0):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1, writable_ranges=stack)
        self.assertEqual(call(146, 1).return_value, 99)
        self.assertEqual(call(147, 2).return_value, 1)
        self.assertEqual(call(146, 0).return_value, 0)
        self.assertEqual(call(147, 5).return_value, 0)
        self.assertEqual(call(146, 4).return_value, -22)
        self.assertEqual(call(145, 0).return_value, 0)
        self.assertEqual(call(145, 1).return_value, 0)
        self.assertEqual(call(145, 7).return_value, -3)
        self.assertEqual(call(145, (1 << 64) - 1).return_value, -22)
        param = call(143, 0, 0x70003000)
        self.assertEqual((param.return_value, param.output), (0, bytes(4)))
        self.assertEqual(call(143, 0, 0).return_value, -22)
        self.assertEqual(call(143, 0, 0x70003FFE).return_value, -LINUX_EFAULT)
        self.assertEqual(call(143, 9, 0x70003000).return_value, -3)

    def test_prctl_task_name(self) -> None:
        state = BootstrapSyscallState()
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3000:0x3014] = b"firefox-main-thread!"
        memory[0x3100:0x3104] = b"ab\0c"
        stack = ((low, high),)
        def call(a0, a1):
            return self._dispatch(state, syscall_number=157, arg0=a0, arg1=a1, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        self.assertEqual(call(16, 0x70002000).output, b"init".ljust(16, b"\0"))
        self.assertEqual(call(15, 0x70003000).return_value, 0)
        self.assertEqual(call(16, 0x70002000).output, b"firefox-main-th\0")
        self.assertEqual(call(15, 0x70003100).return_value, 0)
        self.assertEqual(call(16, 0x70002000).output, b"ab".ljust(16, b"\0"))
        self.assertEqual(call(15, 0x70003FF8).return_value, -LINUX_EFAULT)
        self.assertEqual(call(16, 0x10).return_value, -LINUX_EFAULT)
        self.assertEqual(call(99, 0x70003000).return_value, -22)

    def test_resuid_resgid_and_groups(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        def call(number, a0, a1=0, a2=0):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1, arg2=a2, writable_ranges=stack)
        for number in (118, 120):
            result = call(number, 0x70003000, 0x70003004, 0x70003008)
            self.assertEqual((result.return_value, result.output), (0, bytes(12)))
            self.assertEqual(call(number, 0x70003000, 0x10, 0x70003008).return_value, -LINUX_EFAULT)
            self.assertEqual(call(number, 0x70003000, 0x70003004, 0x70003FFE).return_value, -LINUX_EFAULT)
        self.assertEqual(call(115, 0, 0).return_value, 0)
        self.assertEqual(call(115, 32, 0x70003000).return_value, 0)
        self.assertEqual(call(115, 0xFFFFFFFF, 0x70003000).return_value, -22)

    def test_getrlimit_and_setrlimit(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        def call(number, a0, a1):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1, writable_ranges=stack)
        nofile = call(97, 7, 0x70003000)
        self.assertEqual((nofile.return_value, nofile.output), (0, (1024).to_bytes(8, "little") * 2))
        self.assertEqual(call(97, 0, 0x70003000).output, ((1 << 64) - 1).to_bytes(8, "little") * 2)
        self.assertEqual(call(97, 99, 0x70003000).return_value, -22)
        self.assertEqual(call(97, 7, 0).return_value, -LINUX_EFAULT)
        self.assertEqual(call(160, 7, 0x70003000).return_value, -1)
        self.assertEqual(call(160, 99, 0x70003000).return_value, -22)

    def test_wait_reports_no_children(self) -> None:
        def call(number, a0, a1=0, a2=0, a3=0):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1, arg2=a2, arg3=a3).return_value
        self.assertEqual(call(61, (1 << 64) - 1, 0, 0), -10)
        self.assertEqual(call(61, 5, 0, 1 | 2 | 8 | 0x40000000), -10)
        self.assertEqual(call(61, 5, 0, 4), -22)
        self.assertEqual(call(247, 0, 0, 0, 4), -10)
        self.assertEqual(call(247, 3, 0, 0, 4 | 1 | 0x01000000), -10)
        self.assertEqual(call(247, 0, 0, 0, 1), -22)
        self.assertEqual(call(247, 4, 0, 0, 4), -22)
        self.assertEqual(call(247, 0, 0, 0, 4 | 0x10), -22)

    def test_newfstatat_empty_path_and_missing_files(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3100:0x3105] = b"/etc\0"
        stack = ((low, high),)
        def call(a0, a1, a3):
            return self._dispatch(BootstrapSyscallState(), syscall_number=262, arg0=a0, arg1=a1, arg2=0x70002000, arg3=a3, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        tty = call(1, 0x70003000, 0x1000)
        fstat = self._dispatch(BootstrapSyscallState(), syscall_number=5, arg0=1, arg1=0x70002000, writable_ranges=stack)
        self.assertEqual((tty.return_value, tty.output), (0, fstat.output))
        self.assertEqual(call(9, 0x70003000, 0x1000).return_value, -9)
        self.assertEqual(call(1, 0x70003000, 0).return_value, -2)
        self.assertEqual(call((-100) & ((1 << 64) - 1), 0x70003100, 0x100).return_value, -2)
        self.assertEqual(call(1, 0x10, 0x1000).return_value, -LINUX_EFAULT)
        self.assertEqual(call(1, 0x70003000, 0x2).return_value, -22)

    def test_statx_empty_path_on_console(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3100:0x3105] = b"/etc\0"
        stack = ((low, high),)
        def call(a0, a1, flags, mask=0x7FF, buf=0x70002000):
            return self._dispatch(BootstrapSyscallState(), syscall_number=332, arg0=a0, arg1=a1, arg2=flags, arg3=mask, arg4=buf, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        result = call(2, 0x70003000, 0x1000)
        self.assertEqual(result.return_value, 0)
        out = result.output
        self.assertEqual(len(out), 256)
        self.assertEqual(int.from_bytes(out[0:4], "little"), 0x7FF)
        self.assertEqual(int.from_bytes(out[28:30], "little"), 0o020620)
        self.assertEqual(int.from_bytes(out[128:132], "little"), 136)
        self.assertEqual(call(5, 0x70003000, 0x1000).return_value, -9)
        self.assertEqual(call(1, 0x70003100, 0x1000).return_value, -2)
        self.assertEqual(call(1, 0x70003000, 0).return_value, -2)
        self.assertEqual(call(1, 0x70003000, 0x1000 | 0x6000).return_value, -22)
        self.assertEqual(call(1, 0x70003000, 0x1000, mask=0x80000000).return_value, -22)
        self.assertEqual(call(1, 0x70003000, 0x10).return_value, -22)
        self.assertEqual(call(1, 0x10, 0x1000).return_value, -LINUX_EFAULT)
        self.assertEqual(call(1, 0x70003000, 0x1000, buf=0x70003F80).return_value, -LINUX_EFAULT)

    def test_getcpu_reports_cpu_zero(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        def call(a0, a1):
            return self._dispatch(BootstrapSyscallState(), syscall_number=309, arg0=a0, arg1=a1, arg2=0, writable_ranges=stack)
        self.assertEqual((call(0x70003000, 0x70003004).return_value, call(0x70003000, 0x70003004).output), (0, bytes(8)))
        self.assertEqual(call(0, 0).return_value, 0)
        self.assertEqual(call(0x70003000, 0).output, bytes(4))
        self.assertEqual(call(0x10, 0).return_value, -LINUX_EFAULT)
        self.assertEqual(call(0, 0x70003FFE).return_value, -LINUX_EFAULT)

    def test_membarrier_on_one_cpu(self) -> None:
        state = BootstrapSyscallState()
        def call(a0, a1=0):
            return self._dispatch(state, syscall_number=324, arg0=a0, arg1=a1, arg2=0).return_value
        self.assertEqual(call(0), 25)
        self.assertEqual(call(1), 0)
        self.assertEqual(call(8), -1)
        self.assertEqual(call(16), 0)
        self.assertEqual(call(8), 0)
        self.assertEqual(call(2), -22)
        self.assertEqual(call(0, 1), -22)

    def test_sched_setaffinity_needs_cpu_zero(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3000] = 0x03
        memory[0x3008] = 0x02
        stack = ((low, high),)
        def call(a0, a1, a2):
            return self._dispatch(BootstrapSyscallState(), syscall_number=203, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, user_memory={low: bytes(memory)}).return_value
        self.assertEqual(call(0, 128, 0x70003000), 0)
        self.assertEqual(call(1, 1, 0x70003000), 0)
        self.assertEqual(call(0, 8, 0x70003008), -22)
        self.assertEqual(call(0, 0, 0x70003000), -22)
        self.assertEqual(call(5, 8, 0x70003000), -3)
        self.assertEqual(call(0, 8, 0x70003FFC), -LINUX_EFAULT)

    def test_sched_setscheduler_records_normal_policies(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3004] = 10
        memory[0x3008:0x300C] = (200).to_bytes(4, "little")
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(number, a0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)}).return_value
        zero, ten, big = 0x70003000, 0x70003004, 0x70003008
        self.assertEqual(call(144, 0, 3, zero), 0)
        self.assertEqual(call(145, 0), 3)
        self.assertEqual(call(144, 1, 5 | 0x40000000, zero), 0)
        self.assertEqual(call(145, 1), 5)
        self.assertEqual(call(142, 0, zero), 0)
        self.assertEqual(call(142, 0, ten), -22)
        self.assertEqual(call(144, 0, 1, ten), -1)
        self.assertEqual(call(144, 0, 2, big), -22)
        self.assertEqual(call(144, 0, 2, zero), -22)
        self.assertEqual(call(144, 0, 0, ten), -22)
        self.assertEqual(call(144, 0, 4, zero), -22)
        self.assertEqual(call(144, 0, 0, 0), -22)
        self.assertEqual(call(144, 9, 0, zero), -3)
        self.assertEqual(call(144, 0, 0, 0x10), -LINUX_EFAULT)
        self.assertEqual(call(144, 0, 0, zero), 0)
        self.assertEqual(call(145, 0), 0)

    def test_session_leader_cannot_move(self) -> None:
        def call(number, a0=0, a1=0):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1).return_value
        self.assertEqual(call(112), -1)
        self.assertEqual(call(109, 0, 0), -1)
        self.assertEqual(call(109, 1, 1), -1)
        self.assertEqual(call(109, 7, 0), -3)
        self.assertEqual(call(109, 0, 0xFFFFFFFF), -22)

    def test_personality_round_trip(self) -> None:
        state = BootstrapSyscallState()
        def call(a0):
            return self._dispatch(state, syscall_number=135, arg0=a0).return_value
        self.assertEqual(call(0xFFFFFFFF), 0)
        self.assertEqual(call(0x0040000), 0)
        self.assertEqual(call(0xFFFFFFFF), 0x0040000)
        self.assertEqual(call((1 << 64) - 1), 0x0040000)
        self.assertEqual(call(0), 0x0040000)
        self.assertEqual(call(0xFFFFFFFF), 0)

    def test_mlock_family_is_a_checked_no_op(self) -> None:
        mapped = ((0x70000000, 0x70004000),)
        def call(number, a0=0, a1=0, a2=0):
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=mapped).return_value
        self.assertEqual(call(149, 0x70001234, 0x100), 0)
        self.assertEqual(call(150, 0x70000000, 0x4000), 0)
        self.assertEqual(call(325, 0x70003000, 1, 1), 0)
        self.assertEqual(call(325, 0x70003000, 1, 2), -22)
        self.assertEqual(call(149, 0x70003FFF, 2), -12)
        self.assertEqual(call(149, 0x10, 0), 0)
        self.assertEqual(call(149, (1 << 64) - 0x10, 0x100), -22)
        self.assertEqual(call(151, 1), 0)
        self.assertEqual(call(151, 2 | 4), 0)
        self.assertEqual(call(151, 4), -22)
        self.assertEqual(call(151, 0), -22)
        self.assertEqual(call(151, 8 | 1), -22)
        self.assertEqual(call(152), 0)

    def test_msync_on_anonymous_memory(self) -> None:
        mapped = ((0x70000000, 0x70004000),)
        def call(a0, a1, a2):
            return self._dispatch(BootstrapSyscallState(), syscall_number=26, arg0=a0, arg1=a1, arg2=a2, readable_ranges=mapped).return_value
        self.assertEqual(call(0x70001000, 0x1800, 4), 0)
        self.assertEqual(call(0x70000000, 0x4000, 1 | 2), 0)
        self.assertEqual(call(0x70001000, 0, 0), 0)
        self.assertEqual(call(0x70001004, 0x10, 4), -22)
        self.assertEqual(call(0x70001000, 0x10, 5), -22)
        self.assertEqual(call(0x70001000, 0x10, 8), -22)
        self.assertEqual(call(0x70003000, 0x2000, 4), -12)
        self.assertEqual(call((1 << 64) - 0x1000, 0x2000, 4), -12)

    def test_capget_reports_root_capabilities(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3000:0x3008] = (0x20080522).to_bytes(4, "little") + (0).to_bytes(4, "little")
        memory[0x3010:0x3018] = (0x19980330).to_bytes(4, "little") + (0).to_bytes(4, "little")
        memory[0x3020:0x3028] = (0x20080522).to_bytes(4, "little") + (9).to_bytes(4, "little")
        memory[0x3030:0x3038] = (0x20080522).to_bytes(4, "little") + (-1 & 0xFFFFFFFF).to_bytes(4, "little")
        stack = ((low, high),)
        def call(a0, a1):
            return self._dispatch(BootstrapSyscallState(), syscall_number=125, arg0=a0, arg1=a1, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        full = call(0x70003000, 0x70002000)
        words = [int.from_bytes(full.output[i:i + 4], "little") for i in range(0, 24, 4)]
        self.assertEqual((full.return_value, words), (0, [0xFFFFFFFF, 0xFFFFFFFF, 0, 0x1FF, 0x1FF, 0]))
        self.assertEqual(call(0x70003000, 0).return_value, 0)
        old = call(0x70003010, 0x70002000)
        self.assertEqual((old.return_value, old.output), (-22, (0x20080522).to_bytes(4, "little")))
        self.assertEqual(call(0x70003020, 0x70002000).return_value, -3)
        self.assertEqual(call(0x70003030, 0x70002000).return_value, -22)
        self.assertEqual(call(0x10, 0x70002000).return_value, -LINUX_EFAULT)
        self.assertEqual(call(0x70003000, 0x70003FF0).return_value, -LINUX_EFAULT)

    def test_capset_only_drops_capabilities(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3000:0x3008] = (0x20080522).to_bytes(4, "little") + bytes(4)
        memory[0x3008:0x3010] = (0x20080522).to_bytes(4, "little") + (9).to_bytes(4, "little")
        def caps(eff, perm, inh):
            return b"".join(v.to_bytes(4, "little") for v in (eff & 0xFFFFFFFF, perm & 0xFFFFFFFF, inh & 0xFFFFFFFF, eff >> 32, perm >> 32, inh >> 32))
        memory[0x3100:0x3118] = caps(0x0F, 0xFF, 0x1)          # drop to a small set
        memory[0x3200:0x3218] = caps(0x1FF, 0x1FF, 0)          # regain: refused
        memory[0x3300:0x3318] = caps(0x10, 0x0F, 0)           # effective not in permitted
        memory[0x3400:0x3418] = caps(0x0F, 0x0F, 1 << 20)      # inheritable beyond P|I without SETPCAP
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(number, header, data):
            return self._dispatch(state, syscall_number=number, arg0=header, arg1=data, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        self.assertEqual(call(126, 0x70003008, 0x70003100).return_value, -1)
        self.assertEqual(call(126, 0x70003000, 0x10).return_value, -LINUX_EFAULT)
        self.assertEqual(call(126, 0x70003000, 0x70003300).return_value, -1)
        self.assertEqual(call(126, 0x70003000, 0x70003100).return_value, 0)
        got = call(125, 0x70003000, 0x70002000)
        self.assertEqual((got.return_value, got.output), (0, caps(0x0F, 0xFF, 0x1)))
        self.assertEqual(call(126, 0x70003000, 0x70003200).return_value, -1)
        self.assertEqual(call(126, 0x70003000, 0x70003400).return_value, -1)

    def test_prctl_sandbox_options(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        def call(a0, a1=0, a2=0, a3=0, a4=0):
            return self._dispatch(state, syscall_number=157, arg0=a0, arg1=a1, arg2=a2, arg3=a3, arg4=a4, writable_ranges=stack)
        self.assertEqual(call(39).return_value, 0)
        self.assertEqual(call(38, 1).return_value, 0)
        self.assertEqual(call(39).return_value, 1)
        self.assertEqual(call(38, 0).return_value, -22)
        self.assertEqual(call(38, 1, 1).return_value, -22)
        self.assertEqual(call(39, 1).return_value, -22)
        self.assertEqual(call(3).return_value, 1)
        self.assertEqual(call(4, 0).return_value, 0)
        self.assertEqual(call(3).return_value, 0)
        self.assertEqual(call(4, 2).return_value, -22)
        self.assertEqual(call(1, 9).return_value, 0)
        got = call(2, 0x70003000)
        self.assertEqual((got.return_value, got.output), (0, (9).to_bytes(4, "little")))
        self.assertEqual(call(2, 0x10).return_value, -LINUX_EFAULT)
        self.assertEqual(call(1, 65).return_value, -22)
        self.assertEqual(call(23, 40).return_value, 1)
        self.assertEqual(call(23, 41).return_value, -22)

    def test_pipe_round_trip_and_end_rules(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3100:0x310B] = b"hello pipe!"
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(number, a0=0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        made = call(22, 0x70003000)
        self.assertEqual((made.return_value, made.output), (0, (3).to_bytes(4, "little") + (4).to_bytes(4, "little")))
        self.assertEqual(call(0, 3, 0x70002000, 16).return_value, -11)
        self.assertEqual(call(1, 4, 0x70003100, 11).return_value, 11)
        self.assertEqual(call(1, 3, 0x70003100, 1).return_value, -9)
        self.assertEqual(call(0, 4, 0x70002000, 1).return_value, -9)
        part = call(0, 3, 0x70002000, 5)
        self.assertEqual((part.return_value, part.output), (5, b"hello"))
        self.assertEqual(call(16, 3, 0x5401, 0x70002000).return_value, -25)
        self.assertEqual(call(72, 3, 3).return_value, 0)
        self.assertEqual(call(72, 4, 3).return_value, 1)
        self.assertEqual(call(33, 4, 9).return_value, 9)
        self.assertEqual(call(3, 4).return_value, 0)
        rest = call(0, 3, 0x70002000, 64)
        self.assertEqual((rest.return_value, rest.output), (6, b" pipe!"))
        self.assertEqual(call(0, 3, 0x70002000, 64).return_value, -11)
        self.assertEqual(call(3, 9).return_value, 0)
        self.assertEqual(call(0, 3, 0x70002000, 64).return_value, 0)
        self.assertEqual(call(3, 3).return_value, 0)
        self.assertEqual(state.pipes, {})

    def test_pipe2_flags_limits_and_sigpipe(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        def call(number, a0=0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack)
        self.assertEqual(call(293, 0x70003000, 0x4000).return_value, -22)
        self.assertEqual(call(293, 0x10, 0).return_value, -LINUX_EFAULT)
        made = call(293, 0x70003000, 0x80000 | 0x800)
        self.assertEqual(made.return_value, 0)
        self.assertEqual(call(72, 3, 1).return_value, 1)
        self.assertEqual(call(72, 3, 3).return_value, 0x800)
        self.assertEqual(call(72, 4, 3).return_value, 0x801)
        for _ in range(7):
            self.assertEqual(call(22, 0x70003000).return_value, 0)
        self.assertEqual(call(22, 0x70003000).return_value, -23)
        self.assertEqual(call(1, 4, 0x70003000, 4096).return_value, 4096)
        self.assertEqual(call(1, 4, 0x70003000, 1).return_value, -11)
        self.assertEqual(call(3, 3).return_value, 0)
        state.sigactions[13] = (1, 0, 0, 0)
        self.assertEqual(call(1, 4, 0x70003000, 1).return_value, -32)
        del state.sigactions[13]
        ended = call(1, 4, 0x70003000, 1)
        self.assertEqual(ended.exit_status, 141)

    def test_pipe_stat_poll_vectors_and_flags(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3100:0x3106] = b"abcdef"
        def iov(base, length):
            return base.to_bytes(8, "little") + length.to_bytes(8, "little")
        memory[0x3200:0x3220] = iov(0x70003100, 2) + iov(0x70003102, 4)
        memory[0x3300:0x3330] = iov(0x70002000, 1) + iov(0x70002010, 0) + iov(0x70002020, 8)
        memory[0x3400:0x3410] = iov(0x10, 4)
        def pollfd(fd, events):
            return fd.to_bytes(4, "little") + events.to_bytes(2, "little") + bytes(2)
        memory[0x3500:0x3510] = pollfd(3, 1 | 4) + pollfd(4, 1 | 4)
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(number, a0=0, a1=0, a2=0, a4=0, a3=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, arg3=a3, arg4=a4, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        self.assertEqual(call(22, 0x70003000).return_value, 0)
        stat = call(5, 3, 0x70002000).output
        self.assertEqual(int.from_bytes(stat[24:28], "little"), 0o010600)
        self.assertEqual(int.from_bytes(stat[56:64], "little"), 4096)
        statx = call(332, 4, 0x70003F00, 0x1000, a4=0x70002000).output
        self.assertEqual(int.from_bytes(statx[28:30], "little"), 0o010600)
        polled = call(7, 0x70003500, 2, 0)
        self.assertEqual(polled.return_value, 1)
        self.assertEqual(int.from_bytes(polled.output[6:8], "little"), 0)
        self.assertEqual(int.from_bytes(polled.output[14:16], "little"), 4)
        self.assertEqual(call(20, 4, 0x70003200, 2).return_value, 6)
        self.assertEqual(call(20, 3, 0x70003200, 2).return_value, -9)
        self.assertEqual(call(16, 3, 0x541B, 0x70002000).output, (6).to_bytes(4, "little"))
        self.assertEqual(int.from_bytes(call(7, 0x70003500, 2, 0).output[6:8], "little"), 1)
        self.assertEqual(call(19, 3, 0x70003400, 1).return_value, -LINUX_EFAULT)
        got = call(19, 3, 0x70003300, 3)
        self.assertEqual((got.return_value, got.output), (6, b"abcdef"))
        self.assertEqual(call(19, 4, 0x70003300, 3).return_value, -9)
        self.assertEqual(call(72, 3, 4, 0x800).return_value, 0)
        self.assertEqual(call(72, 3, 3).return_value, 0x800)
        self.assertEqual(call(72, 4, 3).return_value, 1)
        self.assertEqual(call(72, 3, 4, 0).return_value, 0)
        self.assertEqual(call(72, 3, 3).return_value, 0)
        self.assertEqual(call(3, 4).return_value, 0)
        hup = call(7, 0x70003500, 1, 0)
        self.assertEqual(int.from_bytes(hup.output[6:8], "little"), 0x10)
        self.assertEqual(call(19, 3, 0x70003300, 3).return_value, 0)

    def test_eventfd_counter_read_write_and_semaphore(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, *a, **k: self._dispatch(state, syscall_number=n, **dict(zip(("arg0", "arg1", "arg2"), a)), **k)
        fd = d(290, 5, 1 | 0o4000).return_value
        self.assertEqual(fd, 3)
        buf = ((0x1000, 0x1008),)
        r = d(0, fd, 0x1000, 8, writable_ranges=buf)
        self.assertEqual((r.return_value, r.output), (8, (1).to_bytes(8, "little")))
        self.assertEqual(d(0, fd, 0x1000, 4, writable_ranges=buf).return_value, -22)
        mem = {0x1000: (2**64 - 1).to_bytes(8, "little")}
        self.assertEqual(d(1, fd, 0x1000, 8, readable_ranges=buf, user_memory=mem).return_value, -22)
        mem = {0x1000: (7).to_bytes(8, "little")}
        self.assertEqual(d(1, fd, 0x1000, 8, readable_ranges=buf, user_memory=mem).return_value, 8)
        self.assertEqual(d(290, 0, 0x80).return_value, -22)

    def test_sync_family_and_flock(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, a0=0, a1=0: self._dispatch(state, syscall_number=n, arg0=a0, arg1=a1).return_value
        self.assertEqual((d(74, 1), d(75, 2), d(74, 9)), (-22, -22, -9))
        self.assertEqual((d(162), d(306, 0), d(306, 9)), (0, 0, -9))
        self.assertEqual((d(73, 1, 2), d(73, 1, 6), d(73, 1, 8), d(73, 1, 3), d(73, 9, 2)), (0, 0, 0, -22, -9))

    def test_ftruncate_and_mincore(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, *a, **k: self._dispatch(state, syscall_number=n, **dict(zip(("arg0", "arg1", "arg2"), a)), **k)
        self.assertEqual((d(77, 1, 0).return_value, d(77, 9, 0).return_value), (-22, -9))
        mapped = ((0x400000, 0x403000),)
        vec = ((0x9000, 0x9010),)
        r = d(27, 0x400000, 0x2001, 0x9000, readable_ranges=mapped, writable_ranges=vec)
        self.assertEqual((r.return_value, r.output), (0, b"\x01" * 3))
        self.assertEqual(d(27, 0x400001, 1, 0x9000, readable_ranges=mapped, writable_ranges=vec).return_value, -22)
        self.assertEqual(d(27, 0x400000, 0x4000, 0x9000, readable_ranges=mapped, writable_ranges=vec).return_value, -12)
        self.assertEqual(d(27, 0x400000, 0x1000, 0x8000, readable_ranges=mapped, writable_ranges=vec).return_value, -14)

    def test_chdir_and_fchdir_without_a_filesystem(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, a0=0: self._dispatch(state, syscall_number=n, arg0=a0).return_value
        self.assertEqual((d(80, 0x1000), d(81, 0), d(81, 9)), (-14, -20, -9))
        self.assertEqual(self._dispatch(state, syscall_number=80, arg0=0x9000, readable_ranges=((0x9000, 0x9004),), user_memory={0x9000: b"/x\0\0"}).return_value, -2)

    def test_sched_rr_get_interval_reports_zero_quantum(self) -> None:
        state = BootstrapSyscallState()
        ts = ((0x9000, 0x9010),)
        d = lambda a0, a1: self._dispatch(state, syscall_number=148, arg0=a0, arg1=a1, writable_ranges=ts)
        r = d(0, 0x9000)
        self.assertEqual((r.return_value, r.output), (0, bytes(16)))
        self.assertEqual((d(1, 0x9000).return_value, d(2, 0x9000).return_value), (0, -3))
        self.assertEqual((d(2**64 - 1, 0x9000).return_value, d(0, 0x9008).return_value), (-22, -14))

    def test_ioprio_get_and_set(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, *a: self._dispatch(state, syscall_number=n, **dict(zip(("arg0", "arg1", "arg2"), a))).return_value
        self.assertEqual(d(252, 1, 0), 0)
        self.assertEqual(d(251, 1, 0, (2 << 13) | 5), 0)
        self.assertEqual(d(252, 2, 1), (2 << 13) | 5)
        self.assertEqual((d(251, 1, 0, 1 << 13), d(251, 1, 0, (2 << 13) | 8), d(251, 1, 0, 4 << 13)), (-1, -22, -22))
        self.assertEqual((d(252, 4, 0), d(252, 1, 2), d(252, 3, 1)), (-22, -3, -3))
        self.assertEqual((d(251, 3, 0, 3 << 13), d(252, 1, 0)), (0, 3 << 13))

    def test_get_robust_list_reports_the_recorded_head(self) -> None:
        state = BootstrapSyscallState()
        self._dispatch(state, syscall_number=273, arg0=0x7000, arg1=24)
        w = ((0x9000, 0x9010),)
        r = self._dispatch(state, syscall_number=274, arg0=0, arg1=0x9000, arg2=0x9008, writable_ranges=w)
        self.assertEqual((r.return_value, r.output), (0, (0x7000).to_bytes(8, "little") + (24).to_bytes(8, "little")))
        self.assertEqual(self._dispatch(state, syscall_number=274, arg0=2, arg1=0x9000, arg2=0x9008, writable_ranges=w).return_value, -3)
        self.assertEqual(self._dispatch(state, syscall_number=274, arg0=1, arg1=0x9000, arg2=0x9010, writable_ranges=w).return_value, -14)

    def test_setuid_setgid_change_credentials_and_drop_capabilities(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, a0=0: self._dispatch(state, syscall_number=n, arg0=a0).return_value
        self.assertEqual((d(106, 100), d(104), d(108)), (0, 100, 100))
        self.assertEqual((d(105, 2**32 - 1), d(105, 1000)), (-22, 0))
        self.assertEqual((d(102), d(107)), (1000, 1000))
        self.assertEqual((state.cap_effective, state.cap_permitted), (0, 0))
        self.assertEqual((d(105, 0), d(105, 1000), d(106, 5)), (-1, 0, -1))
        w = ((0x9000, 0x900C),)
        r = self._dispatch(state, syscall_number=118, arg0=0x9000, arg1=0x9004, arg2=0x9008, writable_ranges=w)
        self.assertEqual(r.output, (1000).to_bytes(4, "little") * 3)

    def test_setgroups_and_getgroups(self) -> None:
        state = BootstrapSyscallState()
        mem = {0x8000: b"".join(g.to_bytes(4, "little") for g in (10, 20, 30))}
        r = ((0x8000, 0x800C),)
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=3, arg1=0x8000, readable_ranges=r, user_memory=mem).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=115, arg0=0, arg1=0).return_value, 3)
        self.assertEqual(self._dispatch(state, syscall_number=115, arg0=2, arg1=0x9000).return_value, -22)
        g = self._dispatch(state, syscall_number=115, arg0=8, arg1=0x9000, writable_ranges=((0x9000, 0x9020),))
        self.assertEqual((g.return_value, g.output), (3, mem[0x8000]))
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=33, arg1=0x8000).return_value, -12)
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=65537, arg1=0x8000).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=1, arg1=0x7000).return_value, -14)
        self._dispatch(state, syscall_number=105, arg0=1000)
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=0, arg1=0).return_value, -1)

    def test_setresuid_and_setresgid(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=119, arg0=5, arg1=6, arg2=0xFFFFFFFF).return_value, 0)
        self.assertEqual(state.gids, [5, 6, 0])
        self.assertEqual(self._dispatch(state, syscall_number=117, arg0=1000, arg1=0, arg2=0xFFFFFFFF).return_value, 0)
        self.assertEqual(state.uids, [1000, 0, 0])
        self.assertEqual(self._dispatch(state, syscall_number=117, arg0=-1 & 0xFFFFFFFF, arg1=1000, arg2=1000).return_value, 0)
        self.assertEqual((state.uids, state.cap_effective, state.cap_permitted), ([1000, 1000, 1000], 0, 0))
        self.assertEqual(self._dispatch(state, syscall_number=117, arg0=0, arg1=0xFFFFFFFF, arg2=0xFFFFFFFF).return_value, -1)
        self.assertEqual(self._dispatch(state, syscall_number=119, arg0=7, arg1=0xFFFFFFFF, arg2=0xFFFFFFFF).return_value, -1)
        self.assertEqual(self._dispatch(state, syscall_number=119, arg0=0, arg1=5, arg2=6).return_value, 0)

    def test_setreuid_and_setregid(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=114, arg0=0xFFFFFFFF, arg1=7).return_value, 0)
        self.assertEqual(state.gids, [0, 7, 7])
        self.assertEqual(self._dispatch(state, syscall_number=113, arg0=0xFFFFFFFF, arg1=0).return_value, 0)
        self.assertEqual(state.uids, [0, 0, 0])
        self.assertEqual(self._dispatch(state, syscall_number=113, arg0=1000, arg1=1001).return_value, 0)
        self.assertEqual((state.uids, state.cap_permitted), ([1000, 1001, 1001], 0))
        self.assertEqual(self._dispatch(state, syscall_number=113, arg0=1001, arg1=1000).return_value, 0)
        self.assertEqual(state.uids, [1001, 1000, 1000])
        self.assertEqual(self._dispatch(state, syscall_number=113, arg0=0xFFFFFFFF, arg1=5).return_value, -1)
        self.assertEqual(self._dispatch(state, syscall_number=114, arg0=3, arg1=0xFFFFFFFF).return_value, -1)

    def test_setfsuid_and_setfsgid(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=500).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=0xFFFFFFFF).return_value, 500)
        self.assertEqual(self._dispatch(state, syscall_number=123, arg0=9).return_value, 0)
        self._dispatch(state, syscall_number=105, arg0=1000)
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=0).return_value, 1000)
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=0xFFFFFFFF).return_value, 1000)

    def test_rseq_register_and_unregister(self) -> None:
        state = BootstrapSyscallState()
        w = ((0x9000, 0x9100),)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9010, arg1=32, arg2=0, arg3=5, writable_ranges=w).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=16, arg2=0, arg3=5, writable_ranges=w).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0xA000, arg1=32, arg2=0, arg3=5, writable_ranges=w).return_value, -14)
        r = self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=0, arg3=5, writable_ranges=w)
        self.assertEqual((r.return_value, r.output), (0, bytes(8)))
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=0, arg3=5, writable_ranges=w).return_value, -16)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=0, arg3=6, writable_ranges=w).return_value, -1)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=2, arg3=5).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=1, arg3=6).return_value, -1)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=1, arg3=5).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=334, arg0=0x9000, arg1=32, arg2=1, arg3=5).return_value, -22)

    def test_prctl_keepcaps_keeps_permitted_after_setuid(self) -> None:
        state = BootstrapSyscallState()
        permitted = state.cap_permitted
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=7, arg1=0, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=8, arg1=2, arg2=0).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=8, arg1=1, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=7, arg1=0, arg2=0).return_value, 1)
        self.assertEqual(self._dispatch(state, syscall_number=105, arg0=1000).return_value, 0)
        self.assertEqual((state.cap_effective, state.cap_permitted), (0, permitted))

    def test_prctl_timerslack_and_child_subreaper(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=30, arg1=0, arg2=0).return_value, 50000)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=29, arg1=1, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=30, arg1=0, arg2=0).return_value, 1)
        self._dispatch(state, syscall_number=157, arg0=29, arg1=0, arg2=0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=30, arg1=0, arg2=0).return_value, 50000)
        w = ((0x9000, 0x9004),)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=37, arg1=0x9002, arg2=0, writable_ranges=w).return_value, -14)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=36, arg1=5, arg2=0).return_value, 0)
        r = self._dispatch(state, syscall_number=157, arg0=37, arg1=0x9000, arg2=0, writable_ranges=w)
        self.assertEqual((r.return_value, r.output), (0, (1).to_bytes(4, "little")))

    def test_prctl_thp_disable_and_get_seccomp(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=21, arg1=0, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=42, arg1=0, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=41, arg1=1, arg2=1).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=41, arg1=7, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=42, arg1=0, arg2=0).return_value, 1)
        self.assertEqual(self._dispatch(state, syscall_number=157, arg0=42, arg1=1, arg2=0).return_value, -22)

    def test_id_calls_reject_minus_one_and_keep_fsid_on_noop(self) -> None:
        state = BootstrapSyscallState()
        self._dispatch(state, syscall_number=122, arg0=77)
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=0xFFFFFFFF).return_value, 77)
        self.assertEqual(self._dispatch(state, syscall_number=122, arg0=0xFFFFFFFF).return_value, 77)
        self._dispatch(state, syscall_number=117, arg0=0xFFFFFFFF, arg1=0xFFFFFFFF, arg2=0xFFFFFFFF)
        self._dispatch(state, syscall_number=113, arg0=0xFFFFFFFF, arg1=0xFFFFFFFF)
        self.assertEqual(state.fsids[0], 77)
        mem = {0x8000: (5).to_bytes(4, "little") + (0xFFFFFFFF).to_bytes(4, "little")}
        self.assertEqual(self._dispatch(state, syscall_number=116, arg0=2, arg1=0x8000, readable_ranges=((0x8000, 0x8008),), user_memory=mem).return_value, -22)
        self.assertEqual(state.groups, [])

    def test_pipe_zero_write_and_atomic_small_writes(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        def call(number, a0=0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack)
        self.assertEqual(call(22, 0x70003000).return_value, 0)
        self.assertEqual(call(1, 4, 0x70003000, 4000).return_value, 4000)
        self.assertEqual(call(1, 4, 0x70003000, 200).return_value, -11)
        self.assertEqual(call(1, 4, 0x70003000, 96).return_value, 96)
        self.assertEqual(call(3, 3).return_value, 0)
        self.assertEqual(call(1, 4, 0x70003000, 0).return_value, 0)
        self.assertFalse(state.exited)

    def test_futex_wake_checks_address(self) -> None:
        state = BootstrapSyscallState()
        r = ((0x9000, 0x9010),)
        self.assertEqual(self._dispatch(state, syscall_number=202, arg0=0x9002, arg1=1, arg2=1, readable_ranges=r).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=202, arg0=0xA000, arg1=1, arg2=1, readable_ranges=r).return_value, -14)
        self.assertEqual(self._dispatch(state, syscall_number=202, arg0=0xA000, arg1=129, arg2=1, readable_ranges=r).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=202, arg0=0x9004, arg1=1, arg2=1, readable_ranges=r).return_value, 0)

    def test_readv_checks_iovec_array_before_eof(self) -> None:
        state = BootstrapSyscallState()
        r = ((0x9000, 0x9100),)
        self.assertEqual(self._dispatch(state, syscall_number=19, arg0=0, arg1=0xA000, arg2=1, readable_ranges=r).return_value, -14)
        self.assertEqual(self._dispatch(state, syscall_number=19, arg0=0, arg1=0x9000, arg2=1, readable_ranges=r).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=19, arg0=0, arg1=0xA000, arg2=0, readable_ranges=r).return_value, 0)

    def test_stat_paths_are_read_to_their_nul(self) -> None:
        state = BootstrapSyscallState()
        r = ((0x9000, 0x9004),)
        for number, flags in ((262, {"arg3": 0}), (332, {"arg2": 0, "arg3": 0})):
            with self.subTest(number=number):
                cut = self._dispatch(state, syscall_number=number, arg0=LINUX_AT_FDCWD & 0xFFFFFFFF, arg1=0x9000, readable_ranges=r, user_memory={0x9000: b"abcd"}, **({"arg2": 0} | flags))
                self.assertEqual(cut.return_value, -14)
                ok = self._dispatch(state, syscall_number=number, arg0=LINUX_AT_FDCWD & 0xFFFFFFFF, arg1=0x9000, readable_ranges=r, user_memory={0x9000: b"ab\0d"}, **({"arg2": 0} | flags))
                self.assertEqual(ok.return_value, -2)
        big = ((0x9000, 0xB000),)
        long_path = self._dispatch(state, syscall_number=262, arg0=0, arg1=0x9000, arg2=0, arg3=0, readable_ranges=big, user_memory={0x9000: b"a" * 0x2000})
        self.assertEqual(long_path.return_value, -36)

    def test_path_syscalls_read_the_path_first(self) -> None:
        r = ((0x9000, 0x9004),)
        for number in (2, 21, 80, 89, 257, 267, 269):
            at = number in (257, 267, 269)
            with self.subTest(number=number):
                args = {"arg0": 0xFFFFFF9C if at else 0x9000, "arg1": 0x9000 if at else 0, "arg2": 0}
                bad = self._dispatch(BootstrapSyscallState(), syscall_number=number, readable_ranges=r, user_memory={0x9000: b"abcd"}, **args)
                self.assertEqual(bad.return_value, -14)
                ok = self._dispatch(BootstrapSyscallState(), syscall_number=number, readable_ranges=r, user_memory={0x9000: b"ab\0d"}, **args)
                self.assertEqual(ok.return_value, -2)

    def test_writev_small_pipe_writes_are_atomic(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        iov = lambda base, length: base.to_bytes(8, "little") + length.to_bytes(8, "little")
        memory[0x3200:0x3210] = iov(0x70000000, 200)
        memory[0x3300:0x3310] = iov(0x70000000, 96)
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(number, a0=0, a1=0, a2=0):
            return self._dispatch(state, syscall_number=number, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        self.assertEqual(call(22, 0x70003000).return_value, 0)
        self.assertEqual(call(1, 4, 0x70000000, 4000).return_value, 4000)
        self.assertEqual(call(20, 4, 0x70003200, 1).return_value, -11)
        self.assertEqual(call(20, 4, 0x70003300, 1).return_value, 96)

    def test_close_range(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x70000000, 0x70004000),)
        call = lambda n, a0=0, a1=0, a2=0: self._dispatch(state, syscall_number=n, arg0=a0, arg1=a1, arg2=a2, readable_ranges=stack, writable_ranges=stack).return_value
        self.assertEqual(call(22, 0x70003000), 0)
        self.assertEqual(call(436, 5, 4, 0), -22)
        self.assertEqual(call(436, 0, 9, 1), -22)
        self.assertEqual(call(436, 3, 0xFFFFFFFF, 4), 0)
        self.assertEqual((state.fds[3], state.fds[4]), (True, True))
        self.assertEqual(call(436, 3, 0xFFFFFFFF, 0), 0)
        self.assertNotIn(3, state.fds)
        self.assertNotIn(4, state.fds)
        self.assertEqual(state.pipes, {})
        self.assertIn(0, state.fds)

    def test_preadv_and_pwritev_cannot_seek(self) -> None:
        for number in (295, 296):
            with self.subTest(number=number):
                d = lambda fd, pos: self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=fd, arg1=0, arg2=1, arg3=pos).return_value
                self.assertEqual(d(1, 0), -29)
                self.assertEqual(d(7, 0), -9)
                self.assertEqual(d(7, (1 << 64) - 1), -22)

    def test_pkeys_are_unavailable(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_ALLOC, arg0=0, arg1=0).return_value, -LINUX_ENOSPC)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_ALLOC, arg0=1, arg1=0).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_ALLOC, arg0=0, arg1=4).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_FREE, arg0=0).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_MPROTECT, arg0=0x1000, arg3=-1).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_MPROTECT, arg0=0x1001, arg3=-1).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PKEY_MPROTECT, arg0=0x1000, arg3=1).return_value, -LINUX_EINVAL)

    def test_sethostname_changes_uname(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETHOSTNAME, arg0=self.TEXT_START, arg1=65).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETHOSTNAME, arg0=0, arg1=4).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETHOSTNAME, arg0=self.TEXT_START, arg1=4).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETDOMAINNAME, arg0=self.TEXT_START, arg1=0).return_value, 0)
        self.assertEqual(state.utsname[1], self.TEXT[:4])
        self.assertEqual(state.utsname[5], b"")
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETHOSTNAME, arg0=self.TEXT_START, arg1=4).return_value, -LINUX_EPERM)

    def test_syslog_reports_an_empty_log(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=10).return_value, 4096)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=11).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=3, arg1=0, arg2=16).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=3, arg1=8, arg2=16).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=3, arg1=8, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=5).return_value, 0)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=5).return_value, -LINUX_EPERM)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYSLOG, arg0=10).return_value, 4096)

    def test_vhangup_needs_tty_config(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_VHANGUP).return_value, 0)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_VHANGUP).return_value, -LINUX_EPERM)

    def test_acct_has_no_accounting_file(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ACCT, arg0=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ACCT, arg0=8).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ACCT, arg0=self.TEXT_START).return_value, -LINUX_ENOENT)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ACCT, arg0=0).return_value, -LINUX_EPERM)

    def test_swapon_and_umount2_find_nothing(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_UMOUNT2, arg0=self.TEXT_START, arg1=16).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_UMOUNT2, arg0=self.TEXT_START, arg1=2).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SWAPON, arg0=8, arg1=0).return_value, -LINUX_EFAULT)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SWAPON, arg0=self.TEXT_START, arg1=0).return_value, -LINUX_EPERM)

    def test_chroot_and_pivot_root_find_nothing(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CHROOT, arg0=self.TEXT_START).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CHROOT, arg0=8).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PIVOT_ROOT, arg0=self.TEXT_START).return_value, -LINUX_ENOENT)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PIVOT_ROOT, arg0=self.TEXT_START).return_value, -LINUX_EPERM)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CHROOT, arg0=self.TEXT_START).return_value, -LINUX_ENOENT)

    def test_fadvise64_and_readahead_have_no_page_cache(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=9).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=0).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=0).return_value, -LINUX_EINVAL)
        state.pipes[0] = BootstrapPipe(readers=0, writers=0, nonblock_read=False, nonblock_write=False)
        state._fd_open(5, ("r", 0), False)
        state._fd_open(6, ("w", 0), False)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=5).return_value, -LINUX_ESPIPE)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=5).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=6).return_value, -LINUX_EBADF)

    def test_sync_file_range_and_fallocate_have_no_files(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_SYNC_FILE_RANGE, arg0=9, arg1=0, arg2=0, arg3=0), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_SYNC_FILE_RANGE, arg0=0, arg1=0, arg2=0, arg3=8), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_SYNC_FILE_RANGE, arg0=0, arg1=1 << 62, arg2=1 << 62, arg3=0), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_SYNC_FILE_RANGE, arg0=0, arg1=0, arg2=0, arg3=0), -LINUX_ESPIPE)
        self.assertEqual(d(LINUX_SYS_FALLOCATE, arg0=0, arg1=0, arg2=0, arg3=0), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_FALLOCATE, arg0=0, arg1=0x80, arg2=0, arg3=1), -LINUX_EOPNOTSUPP)
        self.assertEqual(d(LINUX_SYS_FALLOCATE, arg0=0, arg1=0, arg2=0, arg3=1), -LINUX_ENODEV)
        state.pipes[0] = BootstrapPipe(readers=0, writers=0, nonblock_read=False, nonblock_write=False)
        state._fd_open(5, ("r", 0), False)
        state._fd_open(6, ("w", 0), False)
        self.assertEqual(d(LINUX_SYS_FALLOCATE, arg0=5, arg1=0, arg2=0, arg3=1), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FALLOCATE, arg0=6, arg1=0, arg2=0, arg3=1), -LINUX_ESPIPE)

    def test_unshare_and_setns_without_namespaces(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_UNSHARE, arg0=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_UNSHARE, arg0=0x400 | 0x200).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_UNSHARE, arg0=0x20000).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETNS, arg0=9).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SETNS, arg0=0).return_value, -LINUX_EINVAL)

    def test_module_calls_without_a_loader(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_INIT_MODULE, arg0=self.TEXT_START, arg1=8), -LINUX_ENOEXEC)
        self.assertEqual(d(LINUX_SYS_INIT_MODULE, arg0=8, arg1=64), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_INIT_MODULE, arg0=self.TEXT_START, arg1=64), -LINUX_ENOEXEC)
        self.assertEqual(d(LINUX_SYS_FINIT_MODULE, arg0=0, arg1=0, arg2=8), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_FINIT_MODULE, arg0=9, arg1=0, arg2=0), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FINIT_MODULE, arg0=0, arg1=0, arg2=0), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_DELETE_MODULE, arg0=8, arg1=0), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_DELETE_MODULE, arg0=self.TEXT_START, arg1=0), -LINUX_ENOENT)
        state.cap_effective = 0
        self.assertEqual(d(LINUX_SYS_DELETE_MODULE, arg0=self.TEXT_START, arg1=0), -LINUX_EPERM)

    def test_reboot_checks_magic_and_sets_cad(self) -> None:
        state = BootstrapSyscallState()
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_REBOOT, **kw).return_value
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=1, arg2=0), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=672274793, arg2=0x89ABCDEF), 0)
        self.assertTrue(state.cad_enabled)
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=672274793, arg2=0), 0)
        self.assertFalse(state.cad_enabled)
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=672274793, arg2=0x4321FEDC), -LINUX_ENOSYS)
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=672274793, arg2=0x45584543), -LINUX_EINVAL)
        state.cap_effective = 0
        self.assertEqual(d(arg0=0xFEE1DEAD, arg1=672274793, arg2=0), -LINUX_EPERM)

    def test_mknod_checks_type_then_path(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_MKNOD, arg0=self.TEXT_START, arg1=0o040755), -LINUX_EPERM)
        self.assertEqual(d(LINUX_SYS_MKNOD, arg0=self.TEXT_START, arg1=0o070000), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_MKNOD, arg0=self.TEXT_START, arg1=0o010644), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_MKNODAT, arg0=0, arg1=8, arg2=0o100644), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_MKNODAT, arg0=0, arg1=self.TEXT_START, arg2=0o644), -LINUX_ENOENT)

    def test_clock_settime_moves_the_realtime_clock(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=5_250_000_000)
        ts = (1_800_000_000).to_bytes(8, "little") + (0).to_bytes(8, "little")
        bad = (1).to_bytes(8, "little") + (1_000_000_000).to_bytes(8, "little")
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_CLOCK_SETTIME, **kw).return_value
        self.assertEqual(d(arg0=1, arg1=self.TEXT_START), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=8), -LINUX_EFAULT)
        self.assertEqual(d(arg0=0, arg1=self.TEXT_START, user_memory={self.TEXT_START: bad}), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=self.TEXT_START, user_memory={self.TEXT_START: ts}), 0)
        self.assertEqual(state.boot_epoch_seconds, 1_800_000_000 - 5)
        state.cap_effective = 0
        self.assertEqual(d(arg0=0, arg1=self.TEXT_START, user_memory={self.TEXT_START: ts}), -LINUX_EPERM)

    def test_settimeofday_sets_clock_and_timezone(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=3_000_000_000)
        tv = (1_800_000_000).to_bytes(8, "little") + (5).to_bytes(8, "little")
        tz = (-60).to_bytes(4, "little", signed=True) + (0).to_bytes(4, "little")
        badtz = (901).to_bytes(4, "little") + bytes(4)
        d = lambda mem, **kw: self._dispatch(state, syscall_number=LINUX_SYS_SETTIMEOFDAY, user_memory={self.TEXT_START: mem}, **kw).return_value
        self.assertEqual(d(tv, arg0=8, arg1=0), -LINUX_EFAULT)
        self.assertEqual(d(badtz, arg0=0, arg1=self.TEXT_START), -LINUX_EINVAL)
        self.assertEqual(d(tv, arg0=self.TEXT_START, arg1=0), 0)
        self.assertEqual(state.boot_epoch_seconds, 1_800_000_000 - 3)
        self.assertEqual(d(tz, arg0=0, arg1=self.TEXT_START), 0)
        self.assertEqual(state.timezone, tz)
        state.cap_effective = 0
        self.assertEqual(d(tz, arg0=0, arg1=0), -LINUX_EPERM)

    def test_adjtimex_reports_an_unsynchronized_clock(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=2_500_000_000, boot_epoch_seconds=1_700_000_000)
        stack = ((0x7000_0000, 0x7000_1000),)
        result = self._dispatch(state, syscall_number=LINUX_SYS_ADJTIMEX, arg0=0x7000_0000, writable_ranges=stack)
        self.assertEqual(result.return_value, 5)
        self.assertEqual(int.from_bytes(result.output[40:44], "little"), 0x40)
        self.assertEqual(int.from_bytes(result.output[72:80], "little"), 1_700_000_002)
        self.assertEqual(int.from_bytes(result.output[80:88], "little"), 500_000)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ADJTIMEX, arg0=8, writable_ranges=stack).return_value, -LINUX_EFAULT)
        mem = {0x7000_0000: (1).to_bytes(4, "little") + bytes(0xFFC)}
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_ADJTIMEX, arg0=0x7000_0000, writable_ranges=stack, user_memory=mem).return_value, -LINUX_EINVAL)

    def test_clock_adjtime_only_adjusts_realtime(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=0, boot_epoch_seconds=1_700_000_000)
        stack = ((0x7000_0000, 0x7000_1000),)
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_CLOCK_ADJTIME, writable_ranges=stack, **kw).return_value
        self.assertEqual(d(arg0=0, arg1=0x7000_0000), 5)
        self.assertEqual(d(arg0=1, arg1=0x7000_0000), -LINUX_EOPNOTSUPP)
        self.assertEqual(d(arg0=10, arg1=0x7000_0000), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=8), -LINUX_EFAULT)

    def test_kcmp_compares_descriptors(self) -> None:
        state = BootstrapSyscallState()
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_KCMP, **kw).return_value
        self.assertEqual(d(arg0=1, arg1=2, arg2=0, arg3=0, arg4=1), -LINUX_ESRCH)
        self.assertEqual(d(arg0=0, arg1=1, arg2=7, arg3=0, arg4=1), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=1, arg2=1, arg3=0, arg4=1), 0)
        self.assertEqual(d(arg0=1, arg1=1, arg2=0, arg3=0, arg4=2), 0)
        self.assertEqual(d(arg0=1, arg1=1, arg2=0, arg3=0, arg4=9), -LINUX_EBADF)
        state.pipes[0] = BootstrapPipe(readers=0, writers=0, nonblock_read=False, nonblock_write=False)
        state._fd_open(5, ("r", 0), False)
        state._fd_open(6, ("w", 0), True)
        self.assertEqual(d(arg0=1, arg1=1, arg2=0, arg3=0, arg4=5), 1)
        self.assertEqual(d(arg0=1, arg1=1, arg2=0, arg3=6, arg4=5), 2)

    def test_mempolicy_with_one_node(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        one = {0x7000_0000: (1).to_bytes(8, "little") + bytes(0xFF8)}
        setp = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_SET_MEMPOLICY, readable_ranges=stack, user_memory=one, **kw).return_value
        getp = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_GET_MEMPOLICY, writable_ranges=stack, readable_ranges=stack, **kw)
        self.assertEqual(setp(arg0=7, arg1=0, arg2=0), -LINUX_EINVAL)
        self.assertEqual(setp(arg0=2, arg1=0, arg2=0), -LINUX_EINVAL)
        self.assertEqual(setp(arg0=0, arg1=0x7000_0000, arg2=64), -LINUX_EINVAL)
        self.assertEqual(setp(arg0=2, arg1=0x7000_0000, arg2=64), 0)
        result = getp(arg0=0x7000_0000, arg1=0x7000_0008, arg2=64, arg3=0, arg4=0)
        self.assertEqual(result.return_value, 0)
        self.assertEqual(result.output, (2).to_bytes(4, "little") + (1).to_bytes(8, "little"))
        self.assertEqual(getp(arg0=0, arg1=0, arg2=0, arg3=0, arg4=1).return_value, -LINUX_EINVAL)
        self.assertEqual(getp(arg0=0, arg1=0x7000_0008, arg2=0, arg3=0, arg4=0).return_value, -LINUX_EINVAL)
        self.assertEqual(getp(arg0=0x7000_0000, arg1=0, arg2=0, arg3=8, arg4=2).return_value, -LINUX_EFAULT)

    def test_mbind_with_one_node_keeps_task_policy(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        one = {0x7000_0000: (1).to_bytes(8, "little") + bytes(0xFF8)}
        mbind = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_MBIND, readable_ranges=stack, user_memory=one, **kw).return_value
        self.assertEqual(mbind(arg0=0x7000_0001, arg1=0, arg2=0), -LINUX_EINVAL)
        self.assertEqual(mbind(arg0=0x6000_0000, arg1=0x1000, arg2=0), -LINUX_EFAULT)
        self.assertEqual(mbind(arg0=0x7000_0000, arg1=0x1000, arg2=7), -LINUX_EINVAL)
        self.assertEqual(mbind(arg0=0x7000_0000, arg1=0x1000, arg2=2), -LINUX_EINVAL)
        self.assertEqual(mbind(arg0=0x7000_0000, arg1=0x1000, arg2=2, arg3=0x7000_0000, arg4=64), 0)
        self.assertEqual(state.mempolicy, 0)

    def test_migrate_pages_moves_nothing(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        mig = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_MIGRATE_PAGES, readable_ranges=stack, **kw).return_value
        self.assertEqual(mig(arg0=7, arg1=64), -LINUX_ESRCH)
        self.assertEqual(mig(arg0=0, arg1=64, arg2=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(mig(arg0=1, arg1=64, arg2=0x7000_0000, arg3=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(mig(arg0=0, arg1=64, arg2=0x7000_0000, arg3=0x7000_0008), 0)
        self.assertEqual(mig(arg0=0, arg1=1, arg2=0x6000_0000), 0)

    def test_move_pages_reports_node_zero(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        memory = {0x7000_0000: (0x7000_0000).to_bytes(8, "little") + (0x6000_0000).to_bytes(8, "little") + (0).to_bytes(4, "little") + (1).to_bytes(4, "little") + bytes(0xFE8)}
        move = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_MOVE_PAGES, readable_ranges=stack, writable_ranges=stack, user_memory=memory, **kw)
        self.assertEqual(move(arg1=1, arg5=1).return_value, -LINUX_EINVAL)
        self.assertEqual(move(arg0=5, arg1=1).return_value, -LINUX_ESRCH)
        self.assertEqual(move(arg1=2, arg2=0x6000_0000, arg4=0x7000_0800).return_value, -LINUX_EFAULT)
        result = move(arg1=2, arg2=0x7000_0000, arg4=0x7000_0800)
        self.assertEqual(result.return_value, 0)
        self.assertEqual(result.output, (0).to_bytes(4, "little") + (-LINUX_EFAULT & 0xFFFFFFFF).to_bytes(4, "little"))
        result = move(arg1=2, arg2=0x7000_0000, arg3=0x7000_0010, arg4=0x7000_0800, arg5=2)
        self.assertEqual(result.output, (0).to_bytes(4, "little") + (-LINUX_ENODEV & 0xFFFFFFFF).to_bytes(4, "little"))
        state.cap_effective = 0
        self.assertEqual(move(arg1=1, arg5=4).return_value, -LINUX_EPERM)

    def test_set_mempolicy_home_node_accepts_node_zero(self) -> None:
        state = BootstrapSyscallState()
        home = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_SET_MEMPOLICY_HOME_NODE, **{"arg2": 0, **kw}).return_value
        self.assertEqual(home(arg0=0x7000_0000, arg1=0x1000), 0)
        self.assertEqual(home(arg0=0x7000_0000, arg1=0x1000, arg2=1), -LINUX_EINVAL)
        self.assertEqual(home(arg0=0x7000_0000, arg1=0x1000, arg3=1), -LINUX_EINVAL)
        self.assertEqual(home(arg0=0x7000_0010, arg1=0x1000), -LINUX_EINVAL)
        self.assertEqual(home(arg0=0xFFFF_FFFF_FFFF_F000, arg1=0x2000), -LINUX_EINVAL)

    def test_pidfd_calls_without_pidfds(self) -> None:
        state = BootstrapSyscallState()
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, **{"arg0": 1, "arg1": 0, "arg2": 0, "arg3": 0, **kw}).return_value
        self.assertEqual(call(LINUX_SYS_PIDFD_SEND_SIGNAL, arg1=9), -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_PIDFD_SEND_SIGNAL, arg3=1), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_PIDFD_GETFD, arg1=1), -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_PIDFD_GETFD, arg2=1), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_PROCESS_MRELEASE), -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_PROCESS_MRELEASE, arg1=1), -LINUX_EINVAL)

    def test_mseal_checks_range(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_2000),)
        seal = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_MSEAL, readable_ranges=stack, **{"arg2": 0, **kw}).return_value
        self.assertEqual(seal(arg0=0x7000_0000, arg1=0x1800), 0)
        self.assertEqual(seal(arg0=0x7000_1000, arg1=0x1001), -LINUX_ENOMEM)
        self.assertEqual(seal(arg0=0x6000_0000, arg1=0), 0)
        self.assertEqual(seal(arg0=0x7000_0001, arg1=1), -LINUX_EINVAL)
        self.assertEqual(seal(arg0=0x7000_0000, arg1=1, arg2=1), -LINUX_EINVAL)
        self.assertEqual(seal(arg0=0xFFFF_FFFF_FFFF_F000, arg1=0x2000), -LINUX_EINVAL)

    def test_quotactl_without_block_devices(self) -> None:
        state = BootstrapSyscallState()
        path = {0x7000_0000: b"/dev/sda\0" + bytes(0xFF7)}
        quota = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_QUOTACTL, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=path, **kw).return_value
        self.assertEqual(quota(arg0=0x80000100, arg1=0), 0)
        self.assertEqual(quota(arg0=0x80000103, arg1=0), -LINUX_EINVAL)
        self.assertEqual(quota(arg0=0x80000700, arg1=0x7000_0000), -LINUX_ENOENT)
        self.assertEqual(quota(arg0=0x80000700, arg1=0x6000_0000), -LINUX_EFAULT)

    def test_uselib_and_ustat(self) -> None:
        state = BootstrapSyscallState()
        path = {0x7000_0000: b"/lib/libc.so\0" + bytes(0xFF3)}
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=path, **kw).return_value
        self.assertEqual(call(LINUX_SYS_USELIB, arg0=0x7000_0000), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_USELIB, arg0=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(LINUX_SYS_USTAT, arg0=0x803, arg1=0x7000_0000), -LINUX_EINVAL)

    def test_sysfs_without_filesystem_types(self) -> None:
        state = BootstrapSyscallState()
        call = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_SYSFS, readable_ranges=((0x7000_0000, 0x7000_1000),), **kw).return_value
        self.assertEqual(call(arg0=3), 0)
        self.assertEqual(call(arg0=2, arg1=0, arg2=0x7000_0000), -LINUX_EINVAL)
        self.assertEqual(call(arg0=1, arg1=0x7000_0000), -LINUX_EINVAL)
        self.assertEqual(call(arg0=1, arg1=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(arg0=4), -LINUX_EINVAL)

    def test_file_handles_without_files(self) -> None:
        state = BootstrapSyscallState()
        path = {0x7000_0000: b"/etc/passwd\0" + bytes(0xFF4)}
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=path, **kw).return_value
        self.assertEqual(call(LINUX_SYS_NAME_TO_HANDLE_AT, arg0=-100 & (2**64 - 1), arg1=0x7000_0000, arg4=0x400), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_NAME_TO_HANDLE_AT, arg1=0x7000_0000, arg4=1), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_OPEN_BY_HANDLE_AT, arg0=1, arg1=0x7000_0000), -LINUX_ESTALE)
        self.assertEqual(call(LINUX_SYS_OPEN_BY_HANDLE_AT, arg0=1, arg1=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(LINUX_SYS_OPEN_BY_HANDLE_AT, arg0=9, arg1=0x7000_0000), -LINUX_EBADF)
        state.cap_effective = 0
        self.assertEqual(call(LINUX_SYS_OPEN_BY_HANDLE_AT, arg0=1, arg1=0x7000_0000), -LINUX_EPERM)

    def test_faccessat2_and_fchmodat2(self) -> None:
        state = BootstrapSyscallState()
        path = {0x7000_0000: b"/bin/sh\0" + bytes(0xFF8)}
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=path, **{"arg2": 0, **kw}).return_value
        self.assertEqual(call(LINUX_SYS_FACCESSAT2, arg1=0x7000_0000, arg2=4, arg3=0x200), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_FACCESSAT2, arg1=0x7000_0000, arg2=8), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_FACCESSAT2, arg1=0x7000_0000, arg3=0x400), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_FCHMODAT2, arg1=0x7000_0000, arg2=0o644, arg3=0x100), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_FCHMODAT2, arg1=0x7000_0000, arg3=0x200), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_FCHMODAT2, arg1=0x6000_0000), -LINUX_EFAULT)

    def test_mount_setattr_with_nothing_mounted(self) -> None:
        state = BootstrapSyscallState()
        path = {0x7000_0000: b"/mnt\0" + bytes(0xFFB)}
        call = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_MOUNT_SETATTR, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=path, **{"arg2": 0, **kw}).return_value
        self.assertEqual(call(arg1=0x7000_0000, arg2=0x8000, arg3=0x7000_0100, arg4=32), -LINUX_ENOENT)
        self.assertEqual(call(arg1=0x7000_0000, arg2=1, arg3=0x7000_0100, arg4=32), -LINUX_EINVAL)
        self.assertEqual(call(arg1=0x7000_0000, arg3=0x7000_0100, arg4=24), -LINUX_EINVAL)
        self.assertEqual(call(arg1=0x7000_0000, arg3=0x7000_0100, arg4=4097), -LINUX_E2BIG)
        self.assertEqual(call(arg1=0x7000_0000, arg3=0x6000_0000, arg4=32), -LINUX_EFAULT)

    def test_openat2_checks_open_how(self) -> None:
        state = BootstrapSyscallState()
        how = lambda flags, mode, resolve: flags.to_bytes(8, "little") + mode.to_bytes(8, "little") + resolve.to_bytes(8, "little")
        def call(flags=0, mode=0, resolve=0, size=24, how_va=0x7000_0100):
            memory = {0x7000_0000: (b"/etc/hosts\0".ljust(0x100, b"\0") + how(flags, mode, resolve)).ljust(0x1000, b"\0")}
            return self._dispatch(state, syscall_number=LINUX_SYS_OPENAT2, arg0=-100 & (2**64 - 1), arg1=0x7000_0000, arg2=how_va, arg3=size, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=memory).return_value
        self.assertEqual(call(), -LINUX_ENOENT)
        self.assertEqual(call(flags=0x41, mode=0o644, resolve=0x8), -LINUX_ENOENT)
        self.assertEqual(call(size=16), -LINUX_EINVAL)
        self.assertEqual(call(size=8192), -LINUX_E2BIG)
        self.assertEqual(call(how_va=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(flags=1 << 32), -LINUX_EINVAL)
        self.assertEqual(call(resolve=0x40), -LINUX_EINVAL)
        self.assertEqual(call(mode=0o644), -LINUX_EINVAL)

    def test_lsm_calls_without_modules(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, readable_ranges=stack, writable_ranges=stack, **{"arg2": 0, **kw})
        result = call(LINUX_SYS_LSM_LIST_MODULES, arg0=0x7000_0100, arg1=0x7000_0000)
        self.assertEqual((result.return_value, result.output), (0, bytes(4)))
        self.assertEqual(call(LINUX_SYS_LSM_LIST_MODULES, arg1=0x7000_0000, arg2=1).return_value, -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_LSM_LIST_MODULES, arg1=0x6000_0000).return_value, -LINUX_EFAULT)
        result = call(LINUX_SYS_LSM_GET_SELF_ATTR, arg0=100, arg1=0x7000_0100, arg2=0x7000_0000, arg3=1)
        self.assertEqual((result.return_value, result.output), (0, bytes(4)))
        self.assertEqual(call(LINUX_SYS_LSM_GET_SELF_ATTR, arg2=0x7000_0000, arg3=2).return_value, -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_LSM_GET_SELF_ATTR, arg2=0x6000_0000).return_value, -LINUX_EFAULT)

    def test_statmount_and_listmount_find_no_mounts(self) -> None:
        state = BootstrapSyscallState()
        memory = {0x7000_0000: ((24).to_bytes(4, "little").ljust(0x100, b"\0") + (16).to_bytes(4, "little")).ljust(0x1000, b"\0")}
        call = lambda number, **kw: self._dispatch(state, syscall_number=number, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=memory, **{"arg2": 0, **kw}).return_value
        self.assertEqual(call(LINUX_SYS_STATMOUNT, arg0=0x7000_0000), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_LISTMOUNT, arg0=0x7000_0000, arg3=1), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_STATMOUNT, arg0=0x7000_0000, arg3=1), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_LISTMOUNT, arg0=0x7000_0000, arg3=2), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_STATMOUNT, arg0=0x7000_0100), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_LISTMOUNT, arg0=0x6000_0000), -LINUX_EFAULT)

    def test_futex_wake_has_no_waiters(self) -> None:
        state = BootstrapSyscallState()
        wake = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_FUTEX_WAKE, **{"arg0": 0x7000_0000, "arg1": 0xFFFFFFFF, "arg2": 1, "arg3": 0x82, **kw}).return_value
        self.assertEqual(wake(), 0)
        self.assertEqual(wake(arg3=2), 0)
        self.assertEqual(wake(arg3=3), -LINUX_EINVAL)
        self.assertEqual(wake(arg3=0x86), -LINUX_EINVAL)
        self.assertEqual(wake(arg0=0x7000_0002), -LINUX_EINVAL)
        self.assertEqual(wake(arg1=0), -LINUX_EINVAL)

    def test_futex_requeue_validates_waiters(self) -> None:
        state = BootstrapSyscallState()
        waitv = lambda uaddr, flags, reserved=0: bytes(8) + uaddr.to_bytes(8, "little") + flags.to_bytes(4, "little") + reserved.to_bytes(4, "little")
        def call(first, second, flags=0, address=0x7000_0000):
            memory = {0x7000_0000: (first + second).ljust(0x1000, b"\0")}
            return self._dispatch(state, syscall_number=LINUX_SYS_FUTEX_REQUEUE, arg0=address, arg1=flags, arg2=1, arg3=1, readable_ranges=((0x7000_0000, 0x7000_1000),), user_memory=memory).return_value
        good = waitv(0x7000_0800, 0x82)
        self.assertEqual(call(good, waitv(0x7000_0804, 2)), 0)
        self.assertEqual(call(good, good, flags=1), -LINUX_EINVAL)
        self.assertEqual(call(good, good, address=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(good, waitv(0x7000_0802, 2)), -LINUX_EINVAL)
        self.assertEqual(call(waitv(0x7000_0800, 3), good), -LINUX_EINVAL)
        self.assertEqual(call(good, waitv(0x7000_0800, 2, reserved=1)), -LINUX_EINVAL)

    def test_process_madvise_without_pidfds(self) -> None:
        state = BootstrapSyscallState()
        call = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_PROCESS_MADVISE, readable_ranges=((0x7000_0000, 0x7000_1000),), **{"arg0": 3, "arg1": 0x7000_0000, "arg2": 2, "arg3": 4, "arg4": 0, **kw}).return_value
        self.assertEqual(call(), -LINUX_EBADF)
        self.assertEqual(call(arg4=1), -LINUX_EINVAL)
        self.assertEqual(call(arg2=1025), -LINUX_EINVAL)
        self.assertEqual(call(arg1=0x6000_0000), -LINUX_EFAULT)
        self.assertEqual(call(arg1=0x6000_0000, arg2=0), -LINUX_EBADF)

    def test_cachestat_reports_nothing_cached(self) -> None:
        state = BootstrapSyscallState()
        stack = ((0x7000_0000, 0x7000_1000),)
        call = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_CACHESTAT, readable_ranges=stack, writable_ranges=stack, **{"arg0": 1, "arg1": 0x7000_0000, "arg2": 0x7000_0100, "arg3": 0, **kw})
        result = call()
        self.assertEqual((result.return_value, result.output), (0, bytes(40)))
        self.assertEqual(call(arg1=0x6000_0000).return_value, -LINUX_EFAULT)
        self.assertEqual(call(arg3=1).return_value, -LINUX_EINVAL)
        self.assertEqual(call(arg0=9).return_value, -LINUX_EBADF)
        self.assertEqual(call(arg2=0x6000_0000).return_value, -LINUX_EFAULT)

    def test_landlock_is_not_supported(self) -> None:
        state = BootstrapSyscallState()
        for number in range(LINUX_SYS_LANDLOCK_CREATE_RULESET, LINUX_SYS_LANDLOCK_RESTRICT_SELF + 1):
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=0, arg1=0, arg2=1).return_value, -LINUX_EOPNOTSUPP)

    def test_map_shadow_stack_is_not_supported(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_MAP_SHADOW_STACK, arg0=0, arg1=0x1000, arg2=1).return_value, -LINUX_EOPNOTSUPP)

    def test_copy_file_range_falls_back(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_COPY_FILE_RANGE, arg0=1, arg2=1, arg5=1).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_COPY_FILE_RANGE, arg0=99, arg2=1, arg5=0).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_COPY_FILE_RANGE, arg0=1, arg2=99, arg5=0).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_COPY_FILE_RANGE, arg0=1, arg2=1, arg5=0).return_value, -LINUX_EXDEV)

    def test_perf_event_open_has_no_sources(self) -> None:
        state = BootstrapSyscallState()
        ok = [(0x1000, 0x2000)]
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PERF_EVENT_OPEN, arg0=0x1000, arg4=0x10, readable_ranges=ok).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PERF_EVENT_OPEN, arg0=0x5000, arg4=0, readable_ranges=ok).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_PERF_EVENT_OPEN, arg0=0x1000, arg4=8, readable_ranges=ok).return_value, -LINUX_ENOENT)

    def test_kexec_is_not_supported(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_LOAD, arg1=17).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_LOAD, arg1=1).return_value, -LINUX_EOPNOTSUPP)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_FILE_LOAD, arg0=1, arg4=0x20).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_FILE_LOAD, arg0=99, arg4=0).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_FILE_LOAD, arg0=1, arg4=0).return_value, -LINUX_EOPNOTSUPP)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_KEXEC_LOAD, arg1=1).return_value, -LINUX_EPERM)

    def test_process_vm_checks(self) -> None:
        state = BootstrapSyscallState()
        for number in (LINUX_SYS_PROCESS_VM_READV, LINUX_SYS_PROCESS_VM_WRITEV):
            d = lambda **kw: self._dispatch(state, syscall_number=number, **{"arg0": LINUX_INIT_PID, "arg2": 1, "arg4": 1, "arg5": 0, **kw}).return_value
            self.assertEqual(d(arg5=1), -LINUX_EINVAL)
            self.assertEqual(d(arg2=1025), -LINUX_EINVAL)
            self.assertEqual(d(arg0=0), -LINUX_ESRCH)
            self.assertEqual(d(arg2=0), 0)
            self.assertEqual(d(), -LINUX_ENOSYS)

    def test_userfaultfd_checks(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_USERFAULTFD, arg0=2).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_USERFAULTFD, arg0=0x80800).return_value, -LINUX_ENOSYS)
        state.cap_effective = 0
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_USERFAULTFD, arg0=0).return_value, -LINUX_EPERM)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_USERFAULTFD, arg0=1).return_value, -LINUX_ENOSYS)

    def test_remap_file_pages_is_einval(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_REMAP_FILE_PAGES, arg0=0x400000, arg1=0x1000).return_value, -LINUX_EINVAL)

    def test_preadv2_pwritev2(self) -> None:
        state = BootstrapSyscallState()
        for number in (LINUX_SYS_PREADV2, LINUX_SYS_PWRITEV2):
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=1, arg3=0, arg5=0x80).return_value, -LINUX_EOPNOTSUPP)
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=1, arg3=0, arg5=0).return_value, -LINUX_ESPIPE)
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=99, arg3=0, arg5=0).return_value, -LINUX_EBADF)
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=1, arg3=(1 << 64) - 2, arg5=0).return_value, -LINUX_EINVAL)
            self.assertEqual(self._dispatch(state, syscall_number=number, arg0=99, arg3=(1 << 64) - 1, arg5=0).return_value, -LINUX_EBADF)

    def test_epoll_argument_checks(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_EPOLL_CREATE, arg0=0), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_EPOLL_CREATE, arg0=1), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_EPOLL_CREATE1, arg0=1), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_EPOLL_CREATE1, arg0=0), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_EPOLL_CTL, arg0=99, arg2=1), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_EPOLL_CTL, arg0=1, arg2=99), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_EPOLL_CTL, arg0=1, arg2=1), -LINUX_EINVAL)
        for n in (LINUX_SYS_EPOLL_WAIT, LINUX_SYS_EPOLL_PWAIT, LINUX_SYS_EPOLL_PWAIT2):
            self.assertEqual(d(n, arg0=1, arg2=0), -LINUX_EINVAL)
            self.assertEqual(d(n, arg0=99, arg2=1), -LINUX_EBADF)
            self.assertEqual(d(n, arg0=1, arg2=1), -LINUX_EINVAL)

    def test_inotify_argument_checks(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_INOTIFY_INIT), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_INOTIFY_INIT1, arg0=1), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_INOTIFY_INIT1, arg0=0), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_INOTIFY_ADD_WATCH, arg0=1, arg2=0x1000), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_INOTIFY_ADD_WATCH, arg0=99, arg2=2), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_INOTIFY_ADD_WATCH, arg0=1, arg2=2), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_INOTIFY_RM_WATCH, arg0=99), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_INOTIFY_RM_WATCH, arg0=1), -LINUX_EINVAL)

    def test_fanotify_argument_checks(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_FANOTIFY_INIT, arg0=0x4000), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_FANOTIFY_INIT, arg0=1), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_FANOTIFY_MARK, arg0=99), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FANOTIFY_MARK, arg0=1), -LINUX_EINVAL)
        state.cap_effective = 0
        self.assertEqual(d(LINUX_SYS_FANOTIFY_INIT, arg0=0), -LINUX_EPERM)

    def test_pidfd_open_checks(self) -> None:
        state = BootstrapSyscallState()
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_PIDFD_OPEN, **kw).return_value
        self.assertEqual(d(arg0=LINUX_INIT_PID, arg1=1), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=0), -LINUX_EINVAL)
        self.assertEqual(d(arg0=LINUX_INIT_PID + 1, arg1=0), -LINUX_ESRCH)
        self.assertEqual(d(arg0=LINUX_INIT_PID, arg1=0x80), -LINUX_ENOSYS)

    def test_clone3_checks(self) -> None:
        state = BootstrapSyscallState()
        ok = [(0x1000, 0x2000)]
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_CLONE3, readable_ranges=ok, **kw).return_value
        self.assertEqual(d(arg0=0x1000, arg1=63), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0x1000, arg1=4097), -LINUX_E2BIG)
        self.assertEqual(d(arg0=0x5000, arg1=88), -LINUX_EFAULT)
        self.assertEqual(d(arg0=0x1000, arg1=88), -LINUX_ENOSYS)

    def test_fork_reports_task_limit(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_FORK), -LINUX_EAGAIN)
        self.assertEqual(d(LINUX_SYS_VFORK), -LINUX_EAGAIN)
        self.assertEqual(d(LINUX_SYS_CLONE, arg0=0x10000), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_CLONE, arg0=0x10800), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_CLONE, arg0=0x20200), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_CLONE, arg0=0x10F00), -LINUX_EAGAIN)
        self.assertEqual(d(LINUX_SYS_CLONE, arg0=17), -LINUX_EAGAIN)

    def test_xattr_calls(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        for n in (LINUX_SYS_FSETXATTR, LINUX_SYS_FGETXATTR, LINUX_SYS_FLISTXATTR, LINUX_SYS_FREMOVEXATTR):
            self.assertEqual(d(n, arg0=99), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FLISTXATTR, arg0=1), 0)
        for n in (LINUX_SYS_FSETXATTR, LINUX_SYS_FGETXATTR, LINUX_SYS_FREMOVEXATTR):
            self.assertEqual(d(n, arg0=1), -LINUX_EOPNOTSUPP)
        for n in range(LINUX_SYS_SETXATTR, LINUX_SYS_FREMOVEXATTR + 1):
            if (n - LINUX_SYS_SETXATTR) % 3 != 2:
                self.assertEqual(d(n, arg0=self.TEXT_START), -LINUX_ENOENT)

    def test_xattrat_calls(self) -> None:
        state = BootstrapSyscallState()
        empty = {"readable_ranges": ((0x1000, 0x2000),), "user_memory": {0x1000: bytes(0x1000)}}
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        for n in range(LINUX_SYS_SETXATTRAT, LINUX_SYS_REMOVEXATTRAT + 1):
            self.assertEqual(d(n, arg0=1, arg1=0x1000, arg2=1, **empty), -LINUX_EINVAL)
            self.assertEqual(d(n, arg0=99, arg1=0x1000, arg2=0x1000, **empty), -LINUX_EBADF)
            self.assertEqual(d(n, arg0=1, arg1=0x1000, arg2=0, **empty), -LINUX_ENOENT)
            self.assertEqual(d(n, arg0=1, arg1=0x9000, arg2=0x1000, **empty), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_LISTXATTRAT, arg0=1, arg1=0x1000, arg2=0x1000, **empty), 0)
        self.assertEqual(d(LINUX_SYS_GETXATTRAT, arg0=1, arg1=0x1000, arg2=0x1000, **empty), -LINUX_EOPNOTSUPP)

    def test_bpf_checks(self) -> None:
        state = BootstrapSyscallState()
        ok = ((0x1000, 0x2000),)
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_BPF, readable_ranges=ok, **kw).return_value
        self.assertEqual(d(arg1=0x1000, arg2=4097), -LINUX_E2BIG)
        self.assertEqual(d(arg1=0x5000, arg2=16), -LINUX_EFAULT)
        self.assertEqual(d(arg1=0x1000, arg2=16), -LINUX_ENOSYS)
        state.cap_effective = 0
        self.assertEqual(d(arg1=0x1000, arg2=16), -LINUX_EPERM)

    def test_io_uring_checks(self) -> None:
        state = BootstrapSyscallState()
        mem = bytearray(0x1000)
        rw = {"readable_ranges": ((0x1000, 0x2000),), "writable_ranges": ((0x1000, 0x2000),), "user_memory": {0x1000: bytes(mem)}}
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_IO_URING_SETUP, arg0=0, arg1=0x1000, **rw), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_IO_URING_SETUP, arg0=40000, arg1=0x1000, **rw), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_IO_URING_SETUP, arg0=8, arg1=0x9000, **rw), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_IO_URING_SETUP, arg0=8, arg1=0x1000, **rw), -LINUX_ENOSYS)
        mem[8] = 0x10
        rw["user_memory"] = {0x1000: bytes(mem)}
        self.assertEqual(d(LINUX_SYS_IO_URING_SETUP, arg0=40000, arg1=0x1000, **rw), -LINUX_ENOSYS)
        for n in (LINUX_SYS_IO_URING_ENTER, LINUX_SYS_IO_URING_REGISTER):
            self.assertEqual(d(n, arg0=99), -LINUX_EBADF)
            self.assertEqual(d(n, arg0=1), -LINUX_EOPNOTSUPP)

    def test_key_syscalls(self) -> None:
        state = BootstrapSyscallState()
        ok = ((0x1000, 0x2000),)
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, readable_ranges=ok, **kw).return_value
        self.assertEqual(d(LINUX_SYS_ADD_KEY, arg0=0x1000, arg2=0x1000, arg3=0x100000), -LINUX_E2BIG)
        self.assertEqual(d(LINUX_SYS_ADD_KEY, arg0=0x1000, arg2=0x9000, arg3=4), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_ADD_KEY, arg0=0x9000, arg2=0x1000, arg3=4), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_ADD_KEY, arg0=0x1000, arg2=0, arg3=0), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_REQUEST_KEY, arg0=0x9000), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_REQUEST_KEY, arg0=0x1000), -LINUX_ENOSYS)
        self.assertEqual(d(LINUX_SYS_KEYCTL, arg0=33), -LINUX_EOPNOTSUPP)
        self.assertEqual(d(LINUX_SYS_KEYCTL, arg0=0), -LINUX_ENOSYS)

    def test_futex2_wait(self) -> None:
        state = BootstrapSyscallState()
        mem = {"readable_ranges": ((0x1000, 0x2000),), "user_memory": {0x1000: (7).to_bytes(4, "little") + bytes(0xFFC)}}
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_FUTEX2_WAIT, **{"arg2": 0xFFFFFFFF, "arg3": 0x82, "arg5": 1, **kw}, **mem).return_value
        self.assertEqual(d(arg0=0x1000, arg1=7, arg3=3), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0x1002, arg1=7), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0x1000, arg1=7, arg2=0), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0x1000, arg1=7, arg5=2), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0x9000, arg1=7), -LINUX_EFAULT)
        self.assertEqual(d(arg0=0x1000, arg1=8), -LINUX_EAGAIN)
        self.assertEqual(d(arg0=0x1000, arg1=7), -LINUX_ETIMEDOUT)

    def test_futex_waitv(self) -> None:
        state = BootstrapSyscallState()

        def run(entry_flags=0x82, value=7, word=7, **kw):
            mem = bytearray(0x1000)
            mem[0:24] = value.to_bytes(8, "little") + (0x1100).to_bytes(8, "little") + entry_flags.to_bytes(4, "little") + bytes(4)
            mem[0x100:0x104] = word.to_bytes(4, "little")
            args = {"arg0": 0x1000, "arg1": 1, "arg2": 0, "arg3": 0, "arg4": 0, **kw}
            return self._dispatch(state, syscall_number=LINUX_SYS_FUTEX_WAITV, readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: bytes(mem)}, **args).return_value

        self.assertEqual(run(arg2=1), -LINUX_EINVAL)
        self.assertEqual(run(arg1=0), -LINUX_EINVAL)
        self.assertEqual(run(arg1=129), -LINUX_EINVAL)
        self.assertEqual(run(arg3=0x1800, arg4=5), -LINUX_EINVAL)
        self.assertEqual(run(arg0=0x9000), -LINUX_EFAULT)
        self.assertEqual(run(entry_flags=3), -LINUX_EINVAL)
        self.assertEqual(run(word=8), -LINUX_EAGAIN)
        self.assertEqual(run(), -LINUX_ETIMEDOUT)

    def test_sysv_ipc_has_no_objects(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_MSGGET, arg0=5, arg1=0x200, arg2=0), -LINUX_ENOSPC)
        for n in (LINUX_SYS_SHMGET, LINUX_SYS_SEMGET):
            self.assertEqual(d(n, arg0=0, arg1=1, arg2=0), -LINUX_ENOSPC)
            self.assertEqual(d(n, arg0=5, arg1=1, arg2=0x200), -LINUX_ENOSPC)
            self.assertEqual(d(n, arg0=5, arg1=1, arg2=0), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_SEMGET, arg0=5, arg1=32001, arg2=0), -LINUX_EINVAL)
        for n in (LINUX_SYS_SHMAT, LINUX_SYS_SHMDT, LINUX_SYS_SEMOP, LINUX_SYS_MSGCTL, LINUX_SYS_SEMTIMEDOP):
            self.assertEqual(d(n, arg0=1, arg1=0, arg2=0), -LINUX_EINVAL)

    def test_mqueue_has_no_queues(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/q\0"})
        self.assertEqual(d(LINUX_SYS_MQ_OPEN, arg0=0x1000, arg1=0x40, **mem), -LINUX_ENOSPC)
        self.assertEqual(d(LINUX_SYS_MQ_OPEN, arg0=0x1000, arg1=0, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_MQ_UNLINK, arg0=0x1000, arg1=0, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_MQ_UNLINK, arg0=0x9000, arg1=0, **mem), -LINUX_EFAULT)
        for n in (LINUX_SYS_MQ_TIMEDSEND, LINUX_SYS_MQ_TIMEDRECEIVE, LINUX_SYS_MQ_NOTIFY, LINUX_SYS_MQ_GETSETATTR):
            self.assertEqual(d(n, arg0=1, arg1=0), -LINUX_EBADF)

    def test_socket_calls_without_network_stack(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        for n in (LINUX_SYS_SOCKET, LINUX_SYS_SOCKETPAIR):
            self.assertEqual(d(n, arg0=2, arg1=1 | 0x80800, arg2=0), -LINUX_EAFNOSUPPORT)
            self.assertEqual(d(n, arg0=2, arg1=0, arg2=0), -LINUX_EINVAL)
            self.assertEqual(d(n, arg0=2, arg1=4, arg2=0), -LINUX_EINVAL)
            self.assertEqual(d(n, arg0=2, arg1=0x1001, arg2=0), -LINUX_EINVAL)
        for n in (LINUX_SYS_CONNECT, LINUX_SYS_ACCEPT, LINUX_SYS_SENDTO, LINUX_SYS_RECVFROM, LINUX_SYS_SENDMSG, LINUX_SYS_RECVMSG, LINUX_SYS_SHUTDOWN, LINUX_SYS_BIND, LINUX_SYS_LISTEN, LINUX_SYS_GETSOCKNAME, LINUX_SYS_GETPEERNAME, LINUX_SYS_SETSOCKOPT, LINUX_SYS_GETSOCKOPT, LINUX_SYS_ACCEPT4, LINUX_SYS_RECVMMSG, LINUX_SYS_SENDMMSG):
            self.assertEqual(d(n, arg0=1, arg1=0), -LINUX_ENOTSOCK)
            self.assertEqual(d(n, arg0=99, arg1=0), -LINUX_EBADF)

    def test_iopl_and_ioperm(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_IOPL, arg0=4, arg1=0), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_IOPL, arg0=0, arg1=0), 0)
        self.assertEqual(d(LINUX_SYS_IOPL, arg0=3, arg1=0), -LINUX_EOPNOTSUPP)
        self.assertEqual(d(LINUX_SYS_IOPERM, arg0=0x3F8, arg1=0, arg2=1), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_IOPERM, arg0=65535, arg1=2, arg2=1), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_IOPERM, arg0=0x3F8, arg1=8, arg2=0), 0)
        self.assertEqual(d(LINUX_SYS_IOPERM, arg0=0x3F8, arg1=8, arg2=1), -LINUX_EOPNOTSUPP)
        state.cap_effective &= ~(1 << LINUX_CAP_SYS_RAWIO)
        self.assertEqual(d(LINUX_SYS_IOPL, arg0=3, arg1=0), -LINUX_EPERM)
        self.assertEqual(d(LINUX_SYS_IOPERM, arg0=0x3F8, arg1=8, arg2=1), -LINUX_EPERM)

    def test_legacy_path_mutation_finds_nothing(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/tmp/x\0"})
        for n in (LINUX_SYS_TRUNCATE, LINUX_SYS_RENAME, LINUX_SYS_MKDIR, LINUX_SYS_RMDIR, LINUX_SYS_LINK, LINUX_SYS_UNLINK, LINUX_SYS_CHMOD, LINUX_SYS_CHOWN, LINUX_SYS_LCHOWN):
            self.assertEqual(d(n, arg0=0x1000, arg1=0x1000, **mem), -LINUX_ENOENT)
            self.assertEqual(d(n, arg0=0x9000, arg1=0x1000, **mem), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_SYMLINK, arg0=0x9000, arg1=0x1000, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_SYMLINK, arg0=0x1000, arg1=0x9000, **mem), -LINUX_EFAULT)

    def test_at_path_mutation_finds_nothing(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"x\0"})
        for n in (LINUX_SYS_MKDIRAT, LINUX_SYS_FCHMODAT, LINUX_SYS_RENAMEAT, LINUX_SYS_UNLINKAT, LINUX_SYS_RENAMEAT2, LINUX_SYS_LINKAT, LINUX_SYS_FCHOWNAT):
            self.assertEqual(d(n, arg0=-100, arg1=0x1000, arg2=0, arg4=0, **mem), -LINUX_ENOENT)
            self.assertEqual(d(n, arg0=-100, arg1=0x9000, arg2=0, arg4=0, **mem), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_SYMLINKAT, arg0=0x9000, arg1=-100, arg2=0x1000, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_UNLINKAT, arg0=-100, arg1=0x1000, arg2=1, **mem), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_UNLINKAT, arg0=-100, arg1=0x1000, arg2=0x200, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_RENAMEAT2, arg0=-100, arg1=0x1000, arg2=0, arg4=3, **mem), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_RENAMEAT2, arg0=-100, arg1=0x1000, arg2=0, arg4=8, **mem), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_LINKAT, arg0=-100, arg1=0x1000, arg2=0, arg4=0x100, **mem), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_FCHOWNAT, arg0=-100, arg1=0x1000, arg2=0, arg4=0x400, **mem), -LINUX_EINVAL)

    def test_utime_family(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"x\0"})
        self.assertEqual(d(LINUX_SYS_UTIME, arg0=0x1000, arg1=0, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_UTIMES, arg0=0x9000, arg1=0, **mem), -LINUX_EFAULT)
        self.assertEqual(d(LINUX_SYS_FUTIMESAT, arg0=-100, arg1=0x1000, arg2=0, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_UTIMENSAT, arg0=-100, arg1=0x1000, arg2=0, arg3=0, **mem), -LINUX_ENOENT)
        self.assertEqual(d(LINUX_SYS_UTIMENSAT, arg0=-100, arg1=0x1000, arg2=0, arg3=1, **mem), -LINUX_EINVAL)
        self.assertEqual(d(LINUX_SYS_UTIMENSAT, arg0=1, arg1=0, arg2=0, arg3=0, **mem), 0)
        self.assertEqual(d(LINUX_SYS_UTIMENSAT, arg0=99, arg1=0, arg2=0, arg3=0, **mem), -LINUX_EBADF)

    def test_fchmod_fchown(self) -> None:
        state = BootstrapSyscallState()
        d = lambda n, **kw: self._dispatch(state, syscall_number=n, **kw).return_value
        self.assertEqual(d(LINUX_SYS_FCHMOD, arg0=99, arg1=0o644), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FCHMOD, arg0=1, arg1=0o644), -LINUX_EPERM)
        self.assertEqual(d(LINUX_SYS_FCHOWN, arg0=99, arg1=0, arg2=0), -LINUX_EBADF)
        self.assertEqual(d(LINUX_SYS_FCHOWN, arg0=1, arg1=0xFFFFFFFF, arg2=0xFFFFFFFF), 0)
        self.assertEqual(d(LINUX_SYS_FCHOWN, arg0=1, arg1=0, arg2=0xFFFFFFFF), -LINUX_EPERM)

    def test_creat_finds_nothing(self) -> None:
        state = BootstrapSyscallState()
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/f\0"})
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CREAT, arg0=0x1000, arg1=0o644, **mem).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CREAT, arg0=0x9000, arg1=0o644, **mem).return_value, -LINUX_EFAULT)

    def test_stat_lstat_find_nothing(self) -> None:
        state = BootstrapSyscallState()
        mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/etc/passwd\0"})
        for n in (LINUX_SYS_STAT, LINUX_SYS_LSTAT):
            self.assertEqual(self._dispatch(state, syscall_number=n, arg0=0x1000, arg1=0x1800, **mem).return_value, -LINUX_ENOENT)
            self.assertEqual(self._dispatch(state, syscall_number=n, arg0=0x9000, arg1=0x1800, **mem).return_value, -LINUX_EFAULT)

    def test_open_nofollow_snapshot(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def op(path, flags, dirfd=LINUX_AT_FDCWD):
            return self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT, arg0=dirfd,
                arg1=0x1000, arg2=flags, readable_ranges=((0x1000, 0x2000),),
                user_memory={0x1000: path + b"\0"},
            ).return_value

        root = op(b"/", LINUX_O_NOFOLLOW | LINUX_O_DIRECTORY)
        self.assertEqual(root, 3)
        for path in (b"bin/sh", b"bin/dangling", b"loop", b"usr"):
            self.assertEqual(op(path, LINUX_O_NOFOLLOW, root), -LINUX_ELOOP)
            self.assertEqual(op(path, LINUX_O_NOFOLLOW | LINUX_O_DIRECTORY, root),
                             -LINUX_ENOTDIR)
        self.assertEqual(op(b"bin/sh/", LINUX_O_NOFOLLOW, root), -LINUX_ENOTDIR)
        self.assertEqual(op(b"missing", LINUX_O_NOFOLLOW, root), -LINUX_ENOENT)
        self.assertEqual(set(state.fds), {0, 1, 2, root})

        # An intermediate symlink is still followed. Each successful open
        # records the immutable nofollow flag in its open description.
        fd = op(b"usr/busybox", LINUX_O_NOFOLLOW | LINUX_O_NONBLOCK, root)
        self.assertEqual(fd, 4)
        flags = lambda fd: self._dispatch(
            state, syscall_number=LINUX_SYS_FCNTL, arg0=fd, arg1=LINUX_F_GETFL,
        ).return_value
        self.assertEqual(flags(fd), LINUX_O_LARGEFILE | LINUX_O_NOFOLLOW | LINUX_O_NONBLOCK)
        self.assertEqual(flags(root), LINUX_O_LARGEFILE | LINUX_O_NOFOLLOW | LINUX_O_DIRECTORY)
        duplicate = self._dispatch(state, syscall_number=LINUX_SYS_DUP, arg0=fd).return_value
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_FCNTL, arg0=duplicate, arg1=LINUX_F_SETFL,
            arg2=0,
        ).return_value, 0)
        self.assertEqual(flags(fd), LINUX_O_LARGEFILE | LINUX_O_NOFOLLOW)
        self.assertEqual(flags(duplicate), flags(fd))
        result = self._dispatch(state, syscall_number=LINUX_SYS_READ, arg0=fd,
                                arg1=0x3000, arg2=8, writable_ranges=((0x3000, 0x3010),))
        self.assertEqual((result.return_value, result.output), (5, b"ELF!!"))

    def test_snapshot_open_reuses_lowest_fd_and_independent_offsets(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        def read(fd, count, writable=True):
            result = call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=count,
                          writable_ranges=((0x3000, 0x3010),) if writable else ())
            return result.return_value, result.output

        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=0).return_value, 0)
        self.assertEqual(op(b"/missing"), -LINUX_ENOENT)
        first = op(b"/bin/busybox")
        self.assertEqual(first, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=1).return_value, 0)
        root = op(b"/", LINUX_O_DIRECTORY)
        self.assertEqual(root, 1)
        second = op(b"bin/sh", dirfd=root)
        self.assertEqual(second, 3)
        self.assertNotEqual(state.fd_kind[first], state.fd_kind[second])

        for fd in (first, second):
            result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                          writable_ranges=((0x3000, 0x3200),))
            self.assertEqual(result.return_value, 0)
            self.assertEqual(struct.unpack_from("<Q", result.output, 8)[0], 13)

        self.assertEqual(read(first, 2), (2, b"EL"))
        self.assertEqual(read(second, 5), (5, b"ELF!!"))
        duplicate = call(LINUX_SYS_DUP, arg0=first).return_value
        self.assertEqual(duplicate, 4)
        self.assertEqual(read(duplicate, 8, writable=False)[0], -LINUX_EFAULT)
        self.assertEqual(read(duplicate, 8), (3, b"F!!"))
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=first).return_value, 0)
        reopened = op(b"bin/sh", dirfd=root)
        self.assertEqual(reopened, 0)
        self.assertEqual(read(reopened, 5), (5, b"ELF!!"))
        self.assertEqual(read(duplicate, 1), (0, b""))
        self.assertEqual(read(second, 1), (0, b""))

    def test_open_regular_files_from_snapshot(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        buf = 0x3000
        writable = ((buf, buf + 0x200),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, flags=0, dirfd=-100):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        def read(fd, size):
            result = call(LINUX_SYS_READ, arg0=fd, arg1=buf, arg2=size,
                          writable_ranges=writable)
            return result.return_value, result.output

        root = op(b"/")
        binary = op(b"bin/sh", dirfd=root)
        script = op(b"/tests/run.sh", dirfd=9999)
        self.assertEqual((root, binary, script), (3, 4, 5))
        self.assertEqual(read(binary, 2), (2, b"EL"))
        dup = call(LINUX_SYS_DUP, arg0=binary).return_value
        self.assertEqual(read(dup, 8), (3, b"F!!"))
        self.assertEqual(read(script, 8), (3, b"ok\n"))
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=dup, arg1=0, arg2=2).return_value, 5)
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=script, arg1=0, arg2=2).return_value, 3)
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=binary, arg1=0, arg2=0).return_value, 0)
        self.assertEqual(read(dup, 5), (5, b"ELF!!"))

        for fd, inode, size in ((binary, 13, 5), (script, 15, 3)):
            stat = call(LINUX_SYS_FSTAT, arg0=fd, arg1=buf, writable_ranges=writable)
            self.assertEqual(stat.return_value, 0)
            self.assertEqual(struct.unpack_from("<Q", stat.output, 8)[0], inode)
            self.assertEqual(struct.unpack_from("<Q", stat.output, 48)[0], size)
            empty = call(LINUX_SYS_NEWFSTATAT, arg0=fd, arg1=0, arg2=buf,
                         arg3=LINUX_AT_EMPTY_PATH, writable_ranges=writable)
            self.assertEqual((empty.return_value, empty.output), (0, stat.output))
            statx = call(LINUX_SYS_STATX, arg0=fd, arg1=0x1000, arg2=LINUX_AT_EMPTY_PATH,
                         arg3=0x7FF, arg4=buf, readable_ranges=((0x1000, 0x1001),),
                         user_memory={0x1000: b"\0"}, writable_ranges=writable)
            self.assertEqual(statx.return_value, 0)
            self.assertEqual(struct.unpack_from("<QQ", statx.output, 32), (inode, size))

        self.assertEqual(op(b"/bin/busybox/"), -LINUX_ENOTDIR)
        self.assertEqual(op(b"/bin/dangling"), -LINUX_ENOENT)
        self.assertEqual(op(b"/loop"), -40)
        self.assertEqual(op(b"bin/sh", dirfd=binary), -LINUX_ENOTDIR)
        self.assertEqual(op(b"/bin/busybox", flags=3), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=binary).return_value, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=dup).return_value, 0)
        reopened = op(b"/usr/sh")
        self.assertEqual(reopened, binary)
        self.assertEqual(read(reopened, 5), (5, b"ELF!!"))

    def test_snapshot_stat_timestamps(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        def stamp(ino, atime, mtime, ctime):
            raw = bytearray(records[ino])
            raw.extend(bytes(128))
            struct.pack_into("<iii", raw, 8, atime, ctime, mtime)
            struct.pack_into("<HIII", raw, 130, 0, 7 << 2, 8 << 2, 9 << 2)
            struct.pack_into("<H", raw, 128, 16)
            records[ino] = bytes(raw)
        stamp(13, -5, 200, 300)
        stamp(14, 11, 22, 33)
        stamp(2, 44, 55, 66)
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})
        writable = ((0x3000, 0x4000),)
        def times(result):
            self.assertEqual(result.return_value, 0)
            return struct.unpack_from("<qQqQqQ", result.output, 72)

        expected = (-5, 9, 200, 8, 300, 7)
        self.assertEqual(times(call(LINUX_SYS_STAT, arg0=0x1000, arg1=0x3000,
                                    writable_ranges=writable, **mem(b"/bin/sh"))), expected)
        self.assertEqual(times(call(LINUX_SYS_LSTAT, arg0=0x1000, arg1=0x3000,
                                    writable_ranges=writable, **mem(b"/bin/sh"))),
                         (11, 9, 22, 8, 33, 7))
        fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                  arg2=0, **mem(b"/bin/busybox")).return_value
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(times(call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                                    writable_ranges=writable)), expected)
        self.assertEqual(times(call(LINUX_SYS_NEWFSTATAT, arg0=fd, arg1=0, arg2=0x3000,
                                    arg3=LINUX_AT_EMPTY_PATH, writable_ranges=writable)), expected)
        self.assertEqual(times(call(LINUX_SYS_NEWFSTATAT, arg0=LINUX_AT_FDCWD, arg1=0,
                                    arg2=0x3000, arg3=LINUX_AT_EMPTY_PATH, writable_ranges=writable)),
                         (44, 9, 55, 8, 66, 7))
        for dfd, path, flags in ((fd, b"", LINUX_AT_EMPTY_PATH),
                                 (LINUX_AT_FDCWD, b"/bin/sh", 0)):
            result = call(LINUX_SYS_STATX, arg0=dfd, arg1=0x1000, arg2=flags,
                          arg3=0x7FF, arg4=0x3000, writable_ranges=writable, **mem(path))
            self.assertEqual(result.return_value, 0)
            self.assertEqual(tuple(struct.unpack_from("<qII", result.output, off)
                                   for off in (64, 112, 96)),
                             ((-5, 9, 0), (200, 8, 0), (300, 7, 0)))
        # Reused rows start with zero timestamps, not those of the removed inode.
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(b"/bin/sh")).return_value, 0)
        fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                  arg2=0xC2, arg3=0o600, **mem(b"/bin/reused")).return_value
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(times(call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                                    writable_ranges=writable)), (0, 0, 0, 0, 0, 0))

    def test_snapshot_utimensat(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_SYS_SYNC, LINUX_EACCES
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState(monotonic_ns=2_123_456_789, boot_epoch_seconds=1700000000)
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        current = (1700000002, 123456789)
        now, omit = 0x3fffffff, 0x3ffffffe

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def update(path=b"/bin/sh", stamps=None, flags=0, fd=LINUX_AT_FDCWD):
            memory = {}
            ranges = []
            if path is not None:
                memory[0x1000] = path + b"\0"
                ranges.append((0x1000, 0x2000))
            if stamps is not None:
                memory[0x2000] = struct.pack("<qqqq", *stamps)
                ranges.append((0x2000, 0x2020))
            return call(LINUX_SYS_UTIMENSAT, arg0=fd, arg1=0x1000 if path is not None else 0,
                        arg2=0x2000 if stamps is not None else 0, arg3=flags,
                        readable_ranges=tuple(ranges), user_memory=memory).return_value

        self.assertEqual(update(stamps=(-7, 12, 1 << 33, 999999999)), 0)
        self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime, state.namespace[13].ctime),
                         ((-7, 12), (1 << 33, 999999999), current))
        self.assertEqual(state.namespace[14].mtime, (0, 0))
        self.assertEqual(update(stamps=(0, omit, 0, now)), 0)
        self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime), ((-7, 12), current))
        self.assertEqual(update(stamps=(10, 20, 30, 40), flags=0x100), 0)
        self.assertEqual(state.namespace[14].mtime, (30, 40))
        fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=0,
                  readable_ranges=((0x1000, 0x2000),),
                  user_memory={0x1000: b"/bin/busybox\0"}).return_value
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(update(None, (1, 2, 3, 4), fd=fd), 0)
        self.assertEqual(update(b"", (5, 6, 7, 8), flags=LINUX_AT_EMPTY_PATH, fd=fd), 0)
        result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000, writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(result.return_value, 0)
        self.assertEqual(struct.unpack_from("<qQqQqQ", result.output, 72), (5, 6, 7, 8, *current))
        before = state.namespace.copy()
        self.assertEqual(update(b"/missing", (0, omit, 0, omit)), 0)
        self.assertEqual(update(stamps=(0, -1, 0, now)), -LINUX_EINVAL)
        self.assertEqual(update(stamps=(0, now, 0, 1000000000)), -LINUX_EINVAL)
        self.assertEqual(update(flags=1), -LINUX_EINVAL)
        self.assertEqual(update(None, fd=999), -LINUX_EBADF)
        self.assertEqual(update(None, flags=0x100, fd=fd), -LINUX_EINVAL)
        self.assertEqual(call(LINUX_SYS_UTIMENSAT, arg0=fd, arg1=0, arg2=0x9000).return_value,
                         -LINUX_EFAULT)
        self.assertEqual(state.namespace, before)
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o100666)
        state.fsids = [1001, 3000]
        state.cap_effective = 0
        state.groups = []
        self.assertEqual(update(stamps=(1, 2, 3, 4)), -LINUX_EPERM)
        self.assertEqual(update(stamps=(0, omit, 0, now)), -LINUX_EPERM)
        self.assertEqual(update(), 0)
        self.assertEqual(state.namespace[13].atime, current)
        self.assertEqual(update(stamps=(0, now, 0, now)), 0)
        state.namespace[13] = replace(state.namespace[13], mode=0o100644)
        self.assertEqual(update(), -LINUX_EACCES)
        state.fsids = [1000, 3000]
        self.assertEqual(update(stamps=(1, 2, 3, 4)), 0)
        self.assertEqual(call(LINUX_SYS_SYNC).return_value, -LINUX_EOPNOTSUPP)

    def test_snapshot_legacy_timestamp_setters(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_EACCES, LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState(monotonic_ns=3_123_456_789, boot_epoch_seconds=1700000000)
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        current = (1700000003, 123456789)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def update(number, path=b"/bin/sh", values=None, fd=LINUX_AT_FDCWD, truncate=0):
            ranges, memory = [], {}
            address = 0 if path is None else 0x1000
            if path is not None:
                ranges.append((0x1000, 0x2000))
                memory[0x1000] = path + b"\0"
            times = 0 if values is None else 0x2000
            if values is not None:
                data = struct.pack("<" + "q" * len(values), *values)
                ranges.append((0x2000, 0x2000 + len(data) - truncate))
                memory[0x2000] = data
            args = (fd, address, times) if number == LINUX_SYS_FUTIMESAT else (address, times, 0)
            return call(number, arg0=args[0], arg1=args[1], arg2=args[2],
                        readable_ranges=tuple(ranges), user_memory=memory).return_value

        self.assertEqual(update(LINUX_SYS_UTIME, values=(-9, 1 << 33)), 0)
        self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime, state.namespace[13].ctime),
                         ((-9, 0), (1 << 33, 0), current))
        self.assertEqual(state.namespace[14].mtime, (0, 0))
        self.assertEqual(update(LINUX_SYS_UTIMES, values=(11, 999999, 22, 1)), 0)
        self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime),
                         ((11, 999999000), (22, 1000)))
        dfd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=0,
                   readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/bin\0"}).return_value
        self.assertGreaterEqual(dfd, 0)
        self.assertEqual(update(LINUX_SYS_FUTIMESAT, b"busybox", (3, 4, 5, 6), fd=dfd), 0)
        self.assertEqual(state.namespace[13].mtime, (5, 6000))
        self.assertEqual(update(LINUX_SYS_FUTIMESAT, None, (7, 8, 9, 10), fd=dfd), 0)
        result = call(LINUX_SYS_FSTAT, arg0=dfd, arg1=0x3000, writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(result.return_value, 0)
        self.assertEqual(struct.unpack_from("<qQqQqQ", result.output, 72), (7, 8000, 9, 10000, *current))
        self.assertEqual(update(LINUX_SYS_UTIME), 0)
        self.assertEqual(state.namespace[13].mtime, current)
        before = state.namespace.copy()
        for number in (LINUX_SYS_UTIMES, LINUX_SYS_FUTIMESAT):
            for invalid in (-1, 1000000, 0x3fffffff, 0x3ffffffe):
                self.assertEqual(update(number, values=(0, 0, 0, invalid)), -LINUX_EINVAL)
            self.assertEqual(update(number, values=(1, 2, 3, 4), truncate=1), -LINUX_EFAULT)
        self.assertEqual(update(LINUX_SYS_UTIME, values=(1, 2), truncate=1), -LINUX_EFAULT)
        self.assertEqual(update(LINUX_SYS_UTIME, None), -LINUX_EFAULT)
        self.assertEqual(update(LINUX_SYS_UTIMES, None), -LINUX_EFAULT)
        self.assertEqual(update(LINUX_SYS_FUTIMESAT, None, fd=999), -LINUX_EBADF)
        self.assertEqual(update(LINUX_SYS_UTIMES, b"/absent"), -LINUX_ENOENT)
        self.assertEqual(state.namespace, before)
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o100666)
        state.fsids = [1001, 3000]
        state.cap_effective = 0
        self.assertEqual(update(LINUX_SYS_UTIME, values=(1, 2)), -LINUX_EPERM)
        self.assertEqual(update(LINUX_SYS_UTIMES), 0)
        state.namespace[13] = replace(state.namespace[13], mode=0o100644)
        self.assertEqual(update(LINUX_SYS_UTIMES), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_SYNC).return_value, -LINUX_EOPNOTSUPP)

    def test_snapshot_durable_regular_timestamps(self) -> None:
        from elf64_model import LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        def mounted():
            state = BootstrapSyscallState(monotonic_ns=123456789, boot_epoch_seconds=1700000000)
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {13: (5, (20,)), 15: (3, (21,))}
            state.snapshot_disk_blocks = {20: blocks[13, 0], 21: blocks[15, 0]}
            return state

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def update(path, values):
            return call(LINUX_SYS_UTIMENSAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=0x2000,
                        readable_ranges=((0x1000, 0x2000), (0x2000, 0x2020)),
                        user_memory={0x1000: path + b"\0", 0x2000: struct.pack("<qqqq", *values)})

        def op(path):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=2,
                        readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})

        state = mounted()
        original = state.snapshot_disk_blocks.copy()
        mappings = state.snapshot_disk_files.copy()
        values = (-2147483648, 999999999, 15032385535, 42)
        expected = ((values[0], values[1]), (values[2], values[3]), (1700000000, 123456789))
        fd = op(b"/bin/sh")
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(update(b"/bin/sh", values), 0)
        self.assertEqual(state.snapshot_disk_times[13], ((0, 0), (0, 0), (0, 0)))
        self.assertEqual(state.snapshot_time_dirty_inodes, {13})
        self.assertEqual(state.snapshot_data_dirty_inodes, set())
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_times[13], expected)
        self.assertEqual(state.snapshot_disk_modes[13], 0o100600)
        self.assertEqual(state.snapshot_disk_files, mappings)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(state.snapshot_time_dirty_inodes, set())
        # A rejected second inode must not publish the first.
        for bad_time, extra, xattr in ((-2147483649, 32, False), (15032385536, 32, False),
                                       (1, 12, False), (1, 32, True)):
            state = mounted()
            state.snapshot_disk_time_extra_isize[15] = extra
            if xattr:
                state.snapshot_disk_xattr_inodes.add(15)
            self.assertEqual(update(b"/bin/sh", values), 0)
            self.assertEqual(update(b"/tests/run.sh", (bad_time, 0, 0, 0)), 0)
            self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
            self.assertEqual(state.snapshot_disk_times[13], ((0, 0), (0, 0), (0, 0)))
            self.assertEqual(state.snapshot_disk_blocks, original)
        state = mounted()
        fd = op(b"/bin/sh")
        self.assertEqual(update(b"/bin/sh", values), 0)
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=1,
                              readable_ranges=((0x2000, 0x2001),), user_memory={0x2000: b"X"}), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_disk_times[13], ((0, 0), (0, 0), (0, 0)))

    def test_snapshot_durable_directory_timestamps(self) -> None:
        from elf64_model import LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()

        def mounted():
            state = BootstrapSyscallState(monotonic_ns=123456789, boot_epoch_seconds=1700000000)
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {11: (4096, (90,)), 13: (5, (20,))}
            state.snapshot_disk_blocks = {90: blocks[11, 0], 20: blocks[13, 0]}
            return state

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def update(path, values, fd=LINUX_AT_FDCWD, flags=0):
            return call(LINUX_SYS_UTIMENSAT, arg0=fd, arg1=0x1000, arg2=0x2000, arg3=flags,
                        readable_ranges=((0x1000, 0x2000), (0x2000, 0x2020)),
                        user_memory={0x1000: path + b"\0", 0x2000: struct.pack("<qqqq", *values)})

        def directory_fd():
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=0,
                        readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/bin\0"})

        state = mounted()
        original = state.snapshot_disk_blocks.copy()
        mappings = state.snapshot_disk_files.copy()
        original_node = state.namespace[11]
        dfd = directory_fd()
        self.assertGreaterEqual(dfd, 0)
        values = (-1, 999999999, 4294967296, 42)
        expected = ((-1, 999999999), (4294967296, 42), (1700000000, 123456789))
        self.assertEqual(update(b"/bin", values), 0)
        self.assertEqual(state.snapshot_disk_times[11], (original_node.atime, original_node.mtime, original_node.ctime))
        self.assertEqual(state.snapshot_time_dirty_inodes, {11})
        self.assertEqual(state.snapshot_data_dirty_inodes, set())
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o3775), 0)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=1000, arg2=2000), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_times[11], expected)
        self.assertEqual(state.snapshot_disk_modes[11], 0o043775)
        self.assertEqual(state.snapshot_disk_owners[11], (1000, 2000))
        self.assertEqual(state.snapshot_disk_files, mappings)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.namespace[11].nlink, original_node.nlink)
        self.assertEqual(state.namespace[11].blocks, original_node.blocks)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(update(b"", (0, 0x3ffffffe, 0, 0x3fffffff), fd=dfd, flags=0x1000), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_times[11], (expected[0], expected[2], expected[2]))
        self.assertEqual(state.snapshot_disk_blocks, original)
        # Reject unsupported layouts before publishing any dirty inode.
        for extra, xattr in ((12, False), (32, True)):
            state = mounted()
            state.snapshot_disk_time_extra_isize[11] = extra
            if xattr:
                state.snapshot_disk_xattr_inodes.add(11)
            self.assertEqual(update(b"/bin/busybox", values), 0)
            self.assertEqual(update(b"/bin", values), 0)
            self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
            self.assertEqual(state.snapshot_disk_times[13], ((0, 0), (0, 0), (0, 0)))
            self.assertEqual(state.snapshot_disk_times[11], ((0, 0), (0, 0), (0, 0)))
            self.assertEqual(state.snapshot_disk_blocks, original)
        state = mounted()
        self.assertEqual(update(b"/bin", values), 0)
        self.assertEqual(call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o755,
                              readable_ranges=((0x1000, 0x2000),),
                              user_memory={0x1000: b"/bin/newdir\0"}), 0)
        self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_times[11], ((0, 0), (0, 0), (0, 0)))
        self.assertEqual(state.snapshot_disk_blocks, original)

    def test_snapshot_durable_symlink_timestamps(self) -> None:
        from elf64_model import LINUX_EIO, LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree
        from test_ext4_namespace import inode

        def mounted(external=False):
            records, blocks = tree()
            target = b"./" * 32 + b"busybox" if external else b"busybox"
            if external:
                records[14] = inode(0o120777, len(target), blocks=8)
                blocks[14, 0] = target.ljust(4096, b"\0")
            state = BootstrapSyscallState(monotonic_ns=123456789, boot_epoch_seconds=1700000000)
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {13: (5, (20,))}
            state.snapshot_disk_blocks = {20: blocks[13, 0]}
            if external:
                state.snapshot_disk_files[14] = (len(target), (91,))
                state.snapshot_disk_blocks[91] = blocks[14, 0]
            else:
                state.snapshot_disk_inline_symlinks[14] = target
            return state, target

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def update(values, flags=0x100):
            return call(LINUX_SYS_UTIMENSAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=0x2000, arg3=flags,
                        readable_ranges=((0x1000, 0x2000), (0x2000, 0x2020)),
                        user_memory={0x1000: b"/bin/sh\0", 0x2000: struct.pack("<qqqq", *values)})

        values = (-7, 999999999, 1 << 33, 42)
        current = (1700000000, 123456789)
        expected = ((-7, 999999999), (1 << 33, 42), current)
        for external in (False, True):
            state, target = mounted(external)
            original = state.snapshot_disk_blocks.copy()
            mappings = state.snapshot_disk_files.copy()
            inline = state.snapshot_disk_inline_symlinks.copy()
            old = state.namespace[14]
            target_times = (state.namespace[13].atime, state.namespace[13].mtime, state.namespace[13].ctime)
            self.assertEqual(update(values), 0)
            self.assertEqual(state.snapshot_time_dirty_inodes, {14})
            self.assertEqual(state.snapshot_disk_times[14], (old.atime, old.mtime, old.ctime))
            self.assertEqual(call(LINUX_SYS_SYNC), 0)
            self.assertEqual(state.snapshot_disk_times[14], expected)
            self.assertEqual(state.snapshot_disk_blocks, original)
            self.assertEqual(state.snapshot_disk_files, mappings)
            self.assertEqual(state.snapshot_disk_inline_symlinks, inline)
            self.assertEqual(state.namespace[14].data, target)
            self.assertEqual(state.namespace[14].nlink, old.nlink)
            self.assertEqual(state.namespace[14].blocks, old.blocks)
            self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime, state.namespace[13].ctime),
                             target_times)
            self.assertEqual(update((0, 0x3ffffffe, 0, 0x3fffffff)), 0)
            self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=0x12345678, arg2=1000,
                                  readable_ranges=((0x1000, 0x2000),),
                                  user_memory={0x1000: b"/bin/sh\0"}), 0)
            self.assertEqual(call(LINUX_SYS_SYNC), 0)
            self.assertEqual(state.snapshot_disk_times[14], (expected[0], current, current))
            self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 1000))
            self.assertEqual(update(values, flags=0), 0)
            self.assertEqual(call(LINUX_SYS_SYNC), 0)
            self.assertEqual(state.snapshot_disk_times[13], expected)
            self.assertEqual(state.snapshot_disk_times[14], (expected[0], current, current))
            self.assertEqual(state.snapshot_disk_blocks, original)

            for extra, xattr, seconds in ((12, False, 0), (32, True, 0),
                                         (32, False, 15032385536)):
                state, _ = mounted(external)
                state.snapshot_disk_time_extra_isize[14] = extra
                if xattr:
                    state.snapshot_disk_xattr_inodes.add(14)
                self.assertEqual(update(values, flags=0), 0)
                self.assertEqual(update((seconds, 0, 0, 0)), 0)
                self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
                self.assertEqual(state.snapshot_disk_times[13], target_times)
                self.assertEqual(state.snapshot_disk_times[14], (old.atime, old.mtime, old.ctime))
                self.assertEqual(state.snapshot_disk_blocks, original)

            state, _ = mounted(external)
            if external:
                state.snapshot_disk_blocks[91] = b"!" + original[91][1:]
            else:
                state.snapshot_disk_inline_symlinks[14] = b"!usybox"
            corrupted = state.snapshot_disk_blocks.copy()
            self.assertEqual(update(values, flags=0), 0)
            self.assertEqual(update(values), 0)
            self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_times[13], target_times)
            self.assertEqual(state.snapshot_disk_times[14], (old.atime, old.mtime, old.ctime))
            self.assertEqual(state.snapshot_disk_blocks, corrupted)
            self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EIO)

    def test_snapshot_automatic_metadata_ctime(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        def mounted():
            records, blocks = tree()
            state = BootstrapSyscallState(monotonic_ns=123456789, boot_epoch_seconds=1700000000)
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {11: (4096, (90,)), 13: (5, (20,))}
            state.snapshot_disk_blocks = {90: blocks[11, 0], 20: blocks[13, 0]}
            state.snapshot_disk_inline_symlinks[14] = b"busybox"
            for ino in (11, 13, 14):
                state.namespace[ino] = replace(state.namespace[ino], atime=(-1, 7), mtime=(42, 8), ctime=(9, 10))
                state.snapshot_disk_time_extra_isize[ino] = 8
            return state

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def op(path, flags=0):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=flags,
                        readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})

        def lchown(uid, gid):
            return call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=uid, arg2=gid,
                        readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/bin/sh\0"})

        state = mounted()
        original = state.snapshot_disk_blocks.copy()
        fd, dfd = op(b"/bin/busybox", 2), op(b"/bin")
        self.assertGreaterEqual(fd, 0)
        self.assertGreaterEqual(dfd, 0)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(state.namespace[13].ctime, (1700000000, 123456789))
        self.assertEqual(state.snapshot_disk_times[13], ((-1, 7), (42, 8), (9, 10)))
        self.assertEqual(state.snapshot_time_dirty_inodes, set())
        state.monotonic_ns = 2_987_654_321
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=1000, arg2=2000), 0)
        self.assertEqual(lchown(1000, 2000), 0)
        self.assertEqual(state.snapshot_ctime_dirty_inodes, {11, 13, 14})
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.snapshot_disk_times[13], ((-1, 7), (42, 8), (1700000000, 123456789)))
        for ino in (11, 14):
            self.assertEqual(state.snapshot_disk_times[ino], ((-1, 7), (42, 8), (1700000002, 987654321)))
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_ctime_dirty_inodes, set())
        state.monotonic_ns += 1_000_000_000
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(lchown(-1, -1), 0)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(state.namespace[13].ctime, (1700000000, 123456789))
        self.assertEqual(state.namespace[14].ctime, (1700000002, 987654321))
        # A compatible data write and automatic ctime can share a transaction.
        # Data writes now also update mtime, requiring mtime_extra.
        state.snapshot_disk_time_extra_isize[13] = 12
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o644), 0)
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=1,
                              readable_ranges=((0x2000, 0x2001),), user_memory={0x2000: b"X"}), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"X")
        self.assertEqual(state.snapshot_disk_times[13][2], (1700000003, 987654321))
        # Short ctime extension rejects the whole transaction.
        state = mounted()
        fd = op(b"/bin/busybox")
        state.snapshot_disk_time_extra_isize[14] = 4
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(lchown(1000, 2000), 0)
        self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_times[13][2], (9, 10))
        self.assertEqual(state.snapshot_disk_times[14][2], (9, 10))
        # No clock preserves the previous change time and normal mode writeback.
        state = mounted()
        state.monotonic_ns = None
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.namespace[13].ctime, (9, 10))

    def test_snapshot_automatic_data_times(self) -> None:
        from elf64_model import LINUX_EFAULT, LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()

        def mounted():
            state = BootstrapSyscallState(monotonic_ns=123456789, boot_epoch_seconds=1700000000)
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {13: (5, (20,))}
            state.snapshot_disk_blocks = {20: blocks[13, 0]}
            return state

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def op(flags=2):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=flags,
                        readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/bin/sh\0"})

        def write(fd, count=1, pos=None):
            return call(LINUX_SYS_WRITE if pos is None else 18, arg0=fd, arg1=0x2000,
                        arg2=count, arg3=0 if pos is None else pos,
                        readable_ranges=((0x2000, 0x2001),), user_memory={0x2000: b"X"})

        state = mounted()
        fd = op()
        self.assertGreaterEqual(fd, 0)
        old = state.namespace[13]
        self.assertEqual(write(fd, 0), 0)
        self.assertEqual(write(fd, 2), -LINUX_EFAULT)
        self.assertEqual(state.namespace[13], old)
        self.assertEqual(write(fd), 1)
        first = (1700000000, 123456789)
        self.assertEqual((state.namespace[13].atime, state.namespace[13].mtime, state.namespace[13].ctime),
                         (old.atime, first, first))
        self.assertEqual(state.snapshot_disk_times[13], (old.atime, old.mtime, old.ctime))
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_times[13], (old.atime, first, first))
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"X")
        state.monotonic_ns = 2_000_000_003
        second = (1700000002, 3)
        self.assertEqual(write(fd, pos=7), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_times[13], (old.atime, second, second))
        self.assertEqual(state.snapshot_disk_files[13], (8, (20,)))
        state.monotonic_ns = 3_000_000_004
        third = (1700000003, 4)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=3), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_times[13], (old.atime, third, third))
        state.monotonic_ns = 4_000_000_005
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=3), 0)
        self.assertEqual(state.namespace[13].mtime, third)
        self.assertFalse(state.snapshot_dirty)
        # Truncation to zero releases the last mapped block; provide a bitmap.
        state.snapshot_disk_free_blocks = {80}
        self.assertGreaterEqual(op(0x202), 0)
        fourth = (1700000004, 5)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.snapshot_disk_times[13], (old.atime, fourth, fourth))
        self.assertEqual(state.snapshot_disk_files[13][0], 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 80})
        for extra, xattr in ((8, False), (32, True)):
            state = mounted()
            state.snapshot_disk_time_extra_isize[13] = extra
            if xattr:
                state.snapshot_disk_xattr_inodes.add(13)
            original = state.snapshot_disk_blocks.copy()
            fd = op()
            self.assertEqual(write(fd), 1)
            self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
            self.assertEqual(state.snapshot_disk_blocks, original)
            self.assertEqual(state.snapshot_disk_times[13], (old.atime, old.mtime, old.ctime))
        state = mounted()
        state.monotonic_ns = None
        fd = op()
        self.assertEqual(write(fd), 1)
        self.assertEqual(state.namespace[13].mtime, old.mtime)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)

    def test_snapshot_automatic_namespace_times(self) -> None:
        from dataclasses import replace
        from elf64_model import (LINUX_SYS_LINK, LINUX_SYS_MKDIR, LINUX_SYS_RMDIR,
                                 LINUX_SYS_RENAME, LINUX_SYS_SYMLINK, LINUX_SYS_UNLINK,
                                 LINUX_SYS_SYNC)
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState(boot_epoch_seconds=1700000000, monotonic_ns=1)
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        old = ((-1, 7), (42, 8), (9, 10))
        for ino, node in list(state.namespace.items()):
            state.namespace[ino] = replace(node, atime=old[0], mtime=old[1], ctime=old[2])

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        def times(ino):
            n = state.namespace[ino]
            return n.atime, n.mtime, n.ctime

        def call(number, path, other=None, **kw):
            mem = {0x1000: path + b"\0"}
            if other is not None:
                mem[0x2000] = other + b"\0"
                kw["arg1"] = 0x2000
            return self._dispatch(state, syscall_number=number, arg0=0x1000,
                                  readable_ranges=((0x1000, 0x1100), (0x2000, 0x2100)),
                                  user_memory=mem, **kw).return_value

        def create(path):
            return self._dispatch(state, syscall_number=LINUX_SYS_OPENAT,
                                  arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=0xC2, arg3=0o600,
                                  readable_ranges=((0x1000, 0x1100),),
                                  user_memory={0x1000: path + b"\0"}).return_value

        def advance(n):
            state.monotonic_ns = n * 1_000_000_000 + n
            return (1700000000 + n, n)

        stamp = advance(1)
        fd = create(b"/bin/new")
        self.assertGreaterEqual(fd, 0)
        new = lookup(b"/bin/new")
        self.assertEqual(times(new), (stamp,) * 3)
        self.assertEqual(times(11), (old[0], stamp, stamp))
        self.assertEqual(times(13), old)
        stamp2 = advance(2)
        self.assertEqual(call(LINUX_SYS_MKDIR, b"/tests/dir", arg1=0o755), 0)
        directory = lookup(b"/tests/dir")
        self.assertEqual(times(directory), (stamp2,) * 3)
        self.assertEqual(times(12), (old[0], stamp2, stamp2))
        stamp3 = advance(3)
        self.assertEqual(call(LINUX_SYS_SYMLINK, b"new", b"/bin/sym"), 0)
        self.assertEqual(times(lookup(b"/bin/sym")), (stamp3,) * 3)
        self.assertEqual(times(11), (old[0], stamp3, stamp3))
        stamp4 = advance(4)
        self.assertEqual(call(LINUX_SYS_LINK, b"/bin/new", b"/tests/alias"), 0)
        self.assertEqual(times(new), (stamp, stamp, stamp4))
        self.assertEqual(times(12), (old[0], stamp4, stamp4))
        self.assertEqual(times(11), (old[0], stamp3, stamp3))
        advance(5)
        before = dict(state.namespace)
        self.assertEqual(call(LINUX_SYS_RENAME, b"/bin/new", b"/tests/alias"), 0)
        self.assertEqual(create(b"/bin/new"), -LINUX_EEXIST)
        self.assertEqual(call(LINUX_SYS_UNLINK, b"/missing"), -LINUX_ENOENT)
        self.assertEqual(state.namespace, before)
        stamp6 = advance(6)
        self.assertEqual(call(LINUX_SYS_RENAME, b"/bin/new", b"/tests/run.sh"), 0)
        self.assertEqual(times(new), (stamp, stamp, stamp6))
        self.assertEqual(times(15), (old[0], old[1], stamp6))
        self.assertEqual(times(11), (old[0], stamp6, stamp6))
        self.assertEqual(times(12), (old[0], stamp6, stamp6))
        stamp7 = advance(7)
        self.assertEqual(call(LINUX_SYS_UNLINK, b"/tests/alias"), 0)
        self.assertEqual(times(new), (stamp, stamp, stamp7))
        self.assertEqual(times(12), (old[0], stamp7, stamp7))
        stamp8 = advance(8)
        self.assertEqual(call(LINUX_SYS_RMDIR, b"/tests/dir"), 0)
        self.assertEqual(times(directory), (stamp2, stamp2, stamp8))
        self.assertEqual(times(12), (old[0], stamp8, stamp8))
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_SYNC).return_value,
                         -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_ctime_dirty_inodes, set())
        self.assertEqual(state.snapshot_mtime_dirty_inodes, set())
        state.monotonic_ns = None
        self.assertEqual(call(LINUX_SYS_MKDIR, b"/tests/reused", arg1=0o755), 0)
        self.assertEqual(times(lookup(b"/tests/reused")), ((0, 0),) * 3)
        self.assertEqual(times(12), (old[0], stamp8, stamp8))

    def test_snapshot_automatic_access_times(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_SYS_PREAD64, LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState(boot_epoch_seconds=1700000000, monotonic_ns=1)
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.snapshot_disk_files = {13: (5, (20,))}
        state.snapshot_disk_blocks = {20: blocks[13, 0]}
        old = ((-1, 7), (42, 8), (9, 10))
        for ino, node in list(state.namespace.items()):
            state.namespace[ino] = replace(node, atime=old[0], mtime=old[1], ctime=old[2])

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x1100),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=flags, **mem(path)).return_value

        def times(ino):
            n = state.namespace[ino]
            return n.atime, n.mtime, n.ctime

        def advance(n):
            state.monotonic_ns = n * 1_000_000_000 + n
            return (1700000000 + n, n)

        writable = ((0x3000, 0x4000),)
        fd = op(b"/bin/busybox", 2)
        alias = call(LINUX_SYS_DUP, arg0=fd).return_value
        dfd = op(b"/bin", 0x10000)
        self.assertGreaterEqual(min(fd, alias, dfd), 0)
        self.assertEqual(call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=0).return_value, 0)
        self.assertLess(call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=1).return_value, 0)
        self.assertEqual(times(13), old)
        stamp = advance(1)
        self.assertEqual(call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=1,
                              writable_ranges=writable).output, b"E")
        stat = call(LINUX_SYS_FSTAT, arg0=alias, arg1=0x3000, writable_ranges=writable)
        self.assertEqual(stat.return_value, 0)
        self.assertEqual(struct.unpack_from("<qQqQqQ", stat.output, 72), (*stamp, *old[1], *old[2]))
        stamp2 = advance(2)
        self.assertEqual(call(LINUX_SYS_PREAD64, arg0=alias, arg1=0x3000, arg2=1,
                              arg3=2, writable_ranges=writable).output, b"F")
        self.assertEqual(times(13), (stamp2, old[1], old[2]))
        advance(3)
        self.assertEqual(call(LINUX_SYS_PREAD64, arg0=fd, arg1=0x3000, arg2=1,
                              arg3=99, writable_ranges=writable).return_value, 0)
        self.assertEqual(times(13), (stamp2, old[1], old[2]))
        self.assertLess(call(LINUX_SYS_GETDENTS64, arg0=dfd, arg1=0x3000, arg2=1,
                             writable_ranges=writable).return_value, 0)
        self.assertEqual(times(11), old)
        stamp4 = advance(4)
        self.assertGreater(call(LINUX_SYS_GETDENTS64, arg0=dfd, arg1=0x3000, arg2=4096,
                                writable_ranges=writable).return_value, 0)
        self.assertEqual(times(11), (stamp4, old[1], old[2]))
        advance(5)
        self.assertEqual(call(LINUX_SYS_GETDENTS64, arg0=dfd, arg1=0x3000, arg2=4096,
                              writable_ranges=writable).return_value, 0)
        self.assertEqual(times(11), (stamp4, old[1], old[2]))
        self.assertLess(call(89, arg0=0x1000, arg1=0x3000, arg2=2,
                             **mem(b"/bin/sh")).return_value, 0)
        self.assertEqual(times(14), old)
        stamp6 = advance(6)
        self.assertEqual(call(89, arg0=0x1000, arg1=0x3000, arg2=2,
                              writable_ranges=writable, **mem(b"/bin/sh")).output, b"bu")
        self.assertEqual(times(14), (stamp6, old[1], old[2]))
        self.assertEqual(times(13), (stamp2, old[1], old[2]))
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(call(LINUX_SYS_SYNC).return_value, 0)
        self.assertEqual(state.snapshot_disk_times[13], old)
        # Later durable writes must not silently publish RAM-only atime.
        stamp7 = advance(7)
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x1000, arg2=1,
                              readable_ranges=((0x1000, 0x1001),),
                              user_memory={0x1000: b"X"}).return_value, 1)
        self.assertEqual(call(LINUX_SYS_SYNC).return_value, 0)
        self.assertEqual(state.snapshot_disk_times[13], (old[0], stamp7, stamp7))
        self.assertEqual(times(13), (stamp2, stamp7, stamp7))
        state.monotonic_ns = None
        self.assertEqual(call(LINUX_SYS_PREAD64, arg0=fd, arg1=0x3000, arg2=1,
                              arg3=0, writable_ranges=writable).output, b"E")
        self.assertEqual(times(13), (stamp2, stamp7, stamp7))

    def test_snapshot_bounded_writes(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        buf = 0x3000
        writable = ((buf, buf + 512),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, flags=0):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=flags, readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        def write(fd, data, pos=None, valid=True):
            return call(LINUX_SYS_WRITE if pos is None else 18,
                        arg0=fd, arg1=buf, arg2=len(data), arg3=0 if pos is None else pos,
                        readable_ranges=((buf, buf + len(data)),) if valid else (),
                        user_memory={buf: data}).return_value

        def pread(fd, pos, count):
            result = call(LINUX_SYS_PREAD64, arg0=fd, arg1=buf, arg2=count,
                          arg3=pos, writable_ranges=writable)
            return result.return_value, result.output

        def tell(fd):
            return call(LINUX_SYS_LSEEK, arg0=fd, arg1=0, arg2=1).return_value

        reader = op(b"/bin/busybox")
        writer = op(b"/bin/sh", 2)
        only = op(b"/usr/busybox", 1)
        duplicate = call(LINUX_SYS_DUP, arg0=writer).return_value
        self.assertEqual((reader, writer, only, duplicate), (3, 4, 5, 6))
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=reader).return_value, 0)
        self.assertEqual(call(LINUX_SYS_FCNTL, arg0=writer, arg1=LINUX_F_GETFL).return_value & 3, 2)
        self.assertEqual(write(reader, b"X"), -LINUX_EBADF)
        self.assertEqual(write(reader, b""), -LINUX_EBADF)
        self.assertEqual(pread(only, 0, 1)[0], -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_READ, arg0=only, arg1=buf, arg2=0).return_value, -LINUX_EBADF)
        self.assertEqual(write(writer, b"X", valid=False), -LINUX_EFAULT)
        self.assertEqual(tell(duplicate), 0)
        self.assertEqual(pread(reader, 0, 5), (5, b"ELF!!"))
        self.assertEqual(write(duplicate, b"ab"), 2)
        self.assertEqual(tell(writer), 2)
        self.assertEqual(pread(reader, 0, 5), (5, b"abF!!"))
        self.assertEqual(write(writer, b"XYZ", 4), 3)
        self.assertEqual(tell(duplicate), 2)
        self.assertEqual(write(writer, b"12345"), 5)
        self.assertEqual(tell(duplicate), 7)
        self.assertEqual(write(writer, b"!", 1 << 22), -LINUX_ENOSPC)
        self.assertEqual(write(writer, b""), 0)
        self.assertEqual(write(writer, b"!", (1 << 64) - 1), -LINUX_EINVAL)
        self.assertEqual(pread(reader, 0, 9), (7, b"ab12345"))
        self.assertEqual(write(only, b"Q", 0), 1)
        self.assertEqual(pread(reader, 0, 9), (7, b"Qb12345"))
        self.assertEqual(tell(only), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=reader).return_value, -LINUX_EOPNOTSUPP)
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=writer).return_value, -LINUX_EOPNOTSUPP)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=only).return_value, 0)
        reopened = op(b"/bin/sh")
        self.assertEqual(reopened, only)
        self.assertEqual(pread(reopened, 0, 9), (7, b"Qb12345"))
        stat = call(LINUX_SYS_FSTAT, arg0=reopened, arg1=buf, writable_ranges=writable)
        self.assertEqual((stat.return_value, struct.unpack_from("<Q", stat.output, 48)[0]), (0, 7))
        self.assertEqual(state.namespace[13].data, b"Qb12345")

    def test_snapshot_in_place_writeback(self) -> None:
        from elf64_model import LINUX_EIO, LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree
        from test_ext4_namespace import inode

        records, blocks = tree()
        records[13] = inode(0o100755, 8195, blocks=24)
        blocks[13, 0] = b"A" * 4096
        blocks[13, 1] = b"B" * 4096
        blocks[13, 2] = b"end" + b"T" * 4093

        def mounted():
            state = BootstrapSyscallState()
            state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
            state.snapshot_disk_files = {13: (8195, (20, 42, 31)), 15: (3, (70,))}
            state.snapshot_disk_blocks = {20: blocks[13, 0], 42: blocks[13, 1],
                                          31: blocks[13, 2], 70: blocks[15, 0]}
            return state

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs).return_value

        def op(path):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=2, readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def write(fd, value, offset=0):
            return call(18, arg0=fd, arg1=0x2000, arg2=len(value), arg3=offset,
                        readable_ranges=((0x2000, 0x3000),), user_memory={0x2000: value})

        state = mounted()
        fd, other = op(b"/bin/sh"), op(b"/tests/run.sh")
        self.assertGreaterEqual(fd, 0)
        self.assertGreaterEqual(other, 0)
        self.assertEqual(write(fd, b"XY123", 8190), 5)
        self.assertEqual(write(other, b"Q"), 1)
        self.assertEqual(state.snapshot_dirty_inodes, {13, 15})
        self.assertEqual(state.snapshot_disk_blocks[42], b"B" * 4096)
        self.assertEqual(call(LINUX_SYS_FDATASYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_blocks[42], b"B" * 4094 + b"XY")
        self.assertEqual(state.snapshot_disk_blocks[31], b"123" + b"T" * 4093)
        self.assertEqual(state.snapshot_disk_blocks[70][:3], b"Qk\n")
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(state.snapshot_dirty_inodes, set())
        self.assertEqual(write(fd, b"Z"), 1)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"Z")
        self.assertEqual(write(fd, b"G", 8197), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8198, (20, 42, 31)))
        self.assertEqual(state.snapshot_disk_blocks[31][:6], b"123\0\0G")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8194), 0)
        self.assertEqual(call(LINUX_SYS_FDATASYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8194, (20, 42, 31)))
        self.assertEqual(state.snapshot_disk_blocks[31], b"12" + b"\0" * 4094)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8198), 0)
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_blocks[31][:6], b"12\0\0\0\0")
        # Grow beyond EOF without allocating disk blocks. The old partial
        # block must be zero-filled and every new logical block stays a hole.
        original_blocks = set(state.snapshot_disk_blocks)
        original_count = state.namespace[13].blocks
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16387), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16387, (20, 42, 31, None, None)))
        self.assertEqual(set(state.snapshot_disk_blocks), original_blocks)
        self.assertEqual(state.namespace[13].blocks, original_count)
        self.assertEqual(state.snapshot_disk_blocks[31], b"12" + b"\0" * 4094)
        self.assertEqual(state.namespace[13].data[8194:], b"\0" * (16387 - 8194))
        # Zero writes in a hole require no allocation, but nonzero writes do.
        self.assertEqual(write(fd, b"\0", 12288), 1)
        self.assertEqual(call(LINUX_SYS_FDATASYNC, arg0=fd), 0)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(write(fd, b"G", 12288), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertTrue(state.snapshot_dirty)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8198), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_files[13], (16387, (20, 42, 31, None, None)))

        # M449: ordinary permission-only and combined data/permission sync.
        state = mounted()
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o640), 0)
        self.assertEqual(state.snapshot_disk_modes[13], 0o100755)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_modes[13], 0o100640)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o600), 0)
        self.assertEqual(write(fd, b"Z"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_modes[13], 0o100600)
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"Z")
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o4600), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_modes[13], 0o100600)
        # M450: owner-only sync preserves data and the full 32-bit IDs.
        state = mounted()
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        old_owner = (state.namespace[13].uid, state.namespace[13].gid)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=fd, arg1=0x12345678, arg2=0x23456789), 0)
        self.assertEqual(state.snapshot_disk_owners[13], old_owner)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_owners[13], (0x12345678, 0x23456789))
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=fd, arg1=-1, arg2=0x34567890), 0)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o640), 0)
        self.assertEqual(write(fd, b"X"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_owners[13], (0x12345678, 0x34567890))
        self.assertEqual(state.snapshot_disk_modes[13], 0o100640)
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"X")
        self.assertFalse(state.snapshot_dirty)
        # Reject an inode with xattrs before publishing even another dirty file.
        state = mounted()
        fd, other = op(b"/bin/busybox"), op(b"/tests/run.sh")
        state.snapshot_disk_xattr_inodes.add(13)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=fd, arg1=1000, arg2=-1), 0)
        self.assertEqual(write(other, b"Y"), 1)
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_owners[13], old_owner)
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M451: directory chmod publishes only the inode, alongside file writes.
        state = mounted()
        state.snapshot_disk_files[11] = (4096, (90,))
        state.snapshot_disk_blocks[90] = blocks[11, 0]
        dfd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                   arg2=0, readable_ranges=((0x1000, 0x2000),),
                   user_memory={0x1000: b"/bin\0"})
        self.assertGreaterEqual(dfd, 0)
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o750), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040755)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040750)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_disk_files[11], (4096, (90,)))
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o700), 0)
        self.assertEqual(write(fd, b"X"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040700)
        self.assertEqual(state.snapshot_disk_blocks[90], original[90])
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"X")
        state.snapshot_disk_xattr_inodes.add(11)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o755), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040700)
        self.assertEqual(state.snapshot_disk_blocks[90], original[90])
        # M452: directory ownership-only and combined metadata publication.
        state = mounted()
        state.snapshot_disk_files[11] = (4096, (90,))
        state.snapshot_disk_blocks[90] = blocks[11, 0]
        dfd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                   arg2=0, readable_ranges=((0x1000, 0x2000),),
                   user_memory={0x1000: b"/bin\0"})
        self.assertGreaterEqual(dfd, 0)
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        old_owner = (state.namespace[11].uid, state.namespace[11].gid)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=0x12345678, arg2=0x87654321), 0)
        self.assertEqual(state.snapshot_disk_owners[11], old_owner)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_owners[11], (0x12345678, 0x87654321))
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=-1, arg2=1000), 0)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o750), 0)
        self.assertEqual(write(fd, b"W"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_owners[11], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_modes[11], 0o040750)
        self.assertEqual(state.snapshot_disk_files[11], (4096, (90,)))
        self.assertEqual(state.snapshot_disk_blocks[90], original[90])
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"W")
        self.assertFalse(state.snapshot_dirty)
        state.snapshot_disk_xattr_inodes.add(11)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=1001, arg2=-1), 0)
        self.assertEqual(write(fd, b"Y"), 1)
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=dfd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_owners[11], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M453: lchown updates an original fast symlink, not its target.
        state = mounted()
        state.snapshot_disk_inline_symlinks[14] = b"busybox"
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        old_owner = (state.namespace[14].uid, state.namespace[14].gid)
        target_owner = (state.namespace[13].uid, state.namespace[13].gid)
        link_mem = dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: b"/bin/sh\0"})
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=0x12345678,
                              arg2=0x87654321, **link_mem), 0)
        self.assertEqual(state.snapshot_disk_owners[14], old_owner)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 0x87654321))
        self.assertEqual((state.namespace[13].uid, state.namespace[13].gid), target_owner)
        self.assertEqual(state.namespace[14].data, b"busybox")
        self.assertEqual(state.snapshot_disk_inline_symlinks[14], b"busybox")
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=-1,
                              arg2=1000, **link_mem), 0)
        self.assertEqual(write(fd, b"L"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"L")
        state.snapshot_disk_xattr_inodes.add(14)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=1001,
                              arg2=-1, **link_mem), 0)
        self.assertEqual(write(fd, b"Q"), 1)
        self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M454: block-backed symlink ownership never rewrites target data.
        old_record = records[14]
        target = b"./" * 32 + b"busybox"
        records[14] = inode(0o120777, len(target), blocks=8)
        blocks[14, 0] = target.ljust(4096, b"\0")
        state = mounted()
        records[14] = old_record
        del blocks[14, 0]
        state.snapshot_disk_files[14] = (len(target), (91,))
        state.snapshot_disk_blocks[91] = target.ljust(4096, b"\0")
        fd = op(b"/bin/busybox")
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=0x12345678,
                              arg2=0x87654321, **link_mem), 0)
        self.assertEqual(call(LINUX_SYS_SYNC), 0)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 0x87654321))
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.namespace[14].data, target)
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=-1,
                              arg2=1000, **link_mem), 0)
        self.assertEqual(write(fd, b"K"), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_blocks[91], original[91])
        self.assertEqual(state.snapshot_disk_blocks[20][:1], b"K")
        state.snapshot_disk_blocks[91] = b"!" + original[91][1:]
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_LCHOWN, arg0=0x1000, arg1=1001,
                              arg2=-1, **link_mem), 0)
        self.assertEqual(write(fd, b"J"), 1)
        self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EIO)
        self.assertEqual(state.snapshot_disk_owners[14], (0x12345678, 1000))
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M455: sticky directory mode and ownership are durable without data writes.
        state = mounted()
        state.snapshot_disk_files[11] = (4096, (90,))
        state.snapshot_disk_blocks[90] = blocks[11, 0]
        dfd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                   arg2=0, readable_ranges=((0x1000, 0x2000),),
                   user_memory={0x1000: b"/bin\0"})
        self.assertGreaterEqual(dfd, 0)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o1777), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040755)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o041777)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=1000, arg2=1001), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_owners[11], (1000, 1001))
        self.assertEqual(state.snapshot_disk_modes[11], 0o041777)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o755), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040755)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o4755), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040755)
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M456: remove existing set-ID bits with metadata-only chmod/chown.
        old_record = records[13]
        records[13] = inode(0o106755, 8195, blocks=24)
        for change_owner in (False, True):
            state = mounted()
            fd = op(b"/bin/busybox")
            self.assertGreaterEqual(fd, 0)
            original = state.snapshot_disk_blocks.copy()
            if change_owner:
                self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=fd, arg1=1000, arg2=1001), 0)
            else:
                self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o755), 0)
            self.assertEqual(state.snapshot_disk_modes[13], 0o106755)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_modes[13], 0o100755)
            if change_owner:
                self.assertEqual(state.snapshot_disk_owners[13], (1000, 1001))
            self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
            self.assertEqual(state.snapshot_disk_blocks, original)
        for obstruction in ("data", "xattr", "remaining-setid"):
            state = mounted()
            fd = op(b"/bin/busybox")
            original = state.snapshot_disk_blocks.copy()
            if obstruction == "xattr":
                state.snapshot_disk_xattr_inodes.add(13)
            self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd,
                                  arg1=0o2755 if obstruction == "remaining-setid" else 0o755), 0)
            if obstruction == "data":
                self.assertEqual(write(fd, b"Z"), 1)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EOPNOTSUPP)
            self.assertEqual(state.snapshot_disk_modes.get(13, 0o106755), 0o106755)
            self.assertEqual(state.snapshot_disk_blocks, original)
        records[13] = old_record
        # M458: setgid directory mode/owner updates preserve directory data.
        state = mounted()
        state.snapshot_disk_files[11] = (4096, (90,))
        state.snapshot_disk_blocks[90] = blocks[11, 0]
        dfd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                   arg2=0, readable_ranges=((0x1000, 0x2000),),
                   user_memory={0x1000: b"/bin\0"})
        self.assertGreaterEqual(dfd, 0)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o3775), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040755)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o043775)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=dfd, arg1=1000, arg2=0x12345678), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_owners[11], (1000, 0x12345678))
        self.assertEqual(state.snapshot_disk_modes[11], 0o043775)
        # A nonmember owner without CAP_FSETID cannot retain setgid on chmod.
        state.fsids = [1000, 2000]
        state.cap_effective = 0
        state.groups = []
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o2750), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o040750)
        state.groups = [0x12345678]
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o2750), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), 0)
        self.assertEqual(state.snapshot_disk_modes[11], 0o042750)
        self.assertEqual(state.snapshot_disk_files[11], (4096, (90,)))
        self.assertEqual(state.snapshot_disk_blocks, original)
        state.snapshot_disk_xattr_inodes.add(11)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o750), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=dfd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_modes[11], 0o042750)
        self.assertEqual(state.snapshot_disk_blocks, original)
        # M426: allocate one block beyond old EOF, preserving prior mappings,
        # zeroing stale tail bytes, and consuming precisely one free bit.
        state = mounted()
        state.snapshot_disk_free_blocks = {80, 81}
        fd = op(b"/bin/busybox")
        count = state.namespace[13].blocks
        self.assertEqual(write(fd, b"X", 12290), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (12291, (20, 42, 31, 80)))
        self.assertEqual(state.snapshot_disk_free_blocks, {81})
        self.assertEqual(state.snapshot_disk_blocks[80], b"\0\0X" + b"\0" * 4093)
        self.assertEqual(state.namespace[13].blocks, count + 8)
        self.assertFalse(state.snapshot_dirty)
        # M427: two adjacent logical/physical blocks share the fourth
        # inline extent slot, and both reservations publish together.
        state = mounted()
        state.snapshot_disk_free_blocks = {80, 81, 90}
        fd = op(b"/bin/busybox")
        count = state.namespace[13].blocks
        self.assertEqual(write(fd, b"XY12", 16382), 4)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16386, (20, 42, 31, 80, 81)))
        self.assertEqual(state.snapshot_disk_free_blocks, {90})
        self.assertEqual(state.snapshot_disk_blocks[80], b"\0" * 4094 + b"XY")
        self.assertEqual(state.snapshot_disk_blocks[81], b"12" + b"\0" * 4094)
        self.assertEqual(state.namespace[13].blocks, count + 16)
        self.assertFalse(state.snapshot_dirty)
        # M428: shorten a coalesced run, preserve the retained block,
        # zero its discarded tail and return precisely one block to the pool.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16383), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16383, (20, 42, 31, 80)))
        self.assertEqual(state.snapshot_disk_free_blocks, {81, 90})
        self.assertNotIn(81, state.snapshot_disk_blocks)
        self.assertEqual(state.snapshot_disk_blocks[80], b"\0" * 4094 + b"X\0")
        self.assertEqual(state.namespace[13].blocks, count + 8)
        # The returned block is eligible for a later allocation, with no
        # stale bytes exposed even when the new write is partial.
        self.assertEqual(write(fd, b"R", 16385), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16386, (20, 42, 31, 80, 81)))
        self.assertEqual(state.snapshot_disk_blocks[81], b"\0R" + b"\0" * 4094)
        self.assertEqual(state.snapshot_disk_free_blocks, {90})
        # M429: drop both coalesced tail blocks in one synchronization.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8194), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8194, (20, 42, 31)))
        self.assertEqual(state.snapshot_disk_free_blocks, {80, 81, 90})
        self.assertEqual(state.snapshot_disk_blocks[31], b"en" + b"\0" * 4094)
        self.assertEqual(state.namespace[13].blocks, count)
        self.assertNotIn(80, state.snapshot_disk_blocks)
        self.assertNotIn(81, state.snapshot_disk_blocks)
        # M430: remove a hole-only suffix without changing allocation counts,
        # then release a sparse file to zero and allocate from its empty leaf.
        state = mounted()
        state.snapshot_disk_free_blocks = {80, 81}
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16384), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8195), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {80, 81})
        self.assertEqual(write(fd, b"XY12", 20478), 4)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (20482, (20, 42, 31, None, 80, 81)))
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (0, ()))
        self.assertEqual(state.namespace[13].blocks, 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 42, 31, 80, 81})
        self.assertEqual(write(fd, b"Z", 1), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (2, (20,)))
        self.assertEqual(state.snapshot_disk_blocks[20], b"\0Z" + b"\0" * 4094)
        self.assertEqual(state.namespace[13].blocks, 8)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8192, (None, None)))
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (0, ()))
        self.assertEqual(state.namespace[13].blocks, 0)
        # M431: an existing single external leaf permits a fifth run,
        # preserves its metadata block and charges only appended data.
        from dataclasses import replace
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], blocks=32)
        state.snapshot_disk_index_leaves = {13: 60}
        state.snapshot_disk_blocks[60] = b"L" * 4096
        state.snapshot_disk_free_blocks = {80, 82}
        fd = op(b"/bin/busybox")
        self.assertEqual(write(fd, b"XY12", 20478), 4)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (20482, (20, 42, 31, None, 80, 82)))
        self.assertEqual(state.namespace[13].blocks, 48)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        self.assertEqual(state.snapshot_disk_free_blocks, set())
        self.assertEqual(state.snapshot_disk_blocks[80][-2:], b"XY")
        self.assertEqual(state.snapshot_disk_blocks[82][:2], b"12")
        # M432: release across sparse and fragmented extents, retain the leaf.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4097), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (4097, (20, 42)))
        self.assertEqual(state.namespace[13].blocks, 24)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82})
        self.assertEqual(state.snapshot_disk_blocks[42], b"B" + b"\0" * 4095)
        self.assertTrue(all(b not in state.snapshot_disk_blocks for b in (31, 80, 82)))
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16384), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4097), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82})
        # M433: remove the last two data blocks and the external leaf,
        # then allocate through the resulting empty inline root.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (0, ()))
        self.assertEqual(state.namespace[13].blocks, 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {})
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 42, 31, 60, 80, 82})
        self.assertNotIn(60, state.snapshot_disk_blocks)
        self.assertEqual(write(fd, b"Z", 1), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (2, (20,)))
        self.assertEqual(state.namespace[13].blocks, 8)
        self.assertEqual(state.snapshot_disk_blocks[20], b"\0Z" + b"\0" * 4094)
        # The last extent can also disappear while retaining a sparse prefix.
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], data=b"\0" * 8192 + b"end", blocks=16)
        state.snapshot_disk_files[13] = (8195, (None, None, 31))
        state.snapshot_disk_index_leaves = {13: 60}
        state.snapshot_disk_blocks[60] = b"L" * 4096
        del state.snapshot_disk_blocks[20], state.snapshot_disk_blocks[42]
        state.snapshot_disk_free_blocks = {20, 42, 80}
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (4096, (None,)))
        self.assertEqual(state.namespace[13].blocks, 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {})
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 42, 31, 60, 80})
        self.assertNotIn(60, state.snapshot_disk_blocks)
        # A bad reservation must leave the old root and disk mappings intact.
        for leaf, free in ((60, {60, 80}), (31, {80})):
            state = mounted()
            state.namespace[13] = replace(state.namespace[13], blocks=32)
            state.snapshot_disk_index_leaves = {13: leaf}
            state.snapshot_disk_blocks.setdefault(leaf, b"L" * 4096)
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_blocks, before)
            self.assertEqual(state.snapshot_disk_index_leaves, {13: leaf})
            self.assertEqual(state.snapshot_disk_free_blocks, free)
        # Reject a free external leaf or a free tail block before publishing.
        for free in ({60, 80}, {31, 80}):
            state = mounted()
            state.namespace[13] = replace(state.namespace[13], blocks=32)
            state.snapshot_disk_index_leaves = {13: 60}
            state.snapshot_disk_blocks[60] = b"L" * 4096
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4097), 0)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_blocks, before)
            self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
        # A free or aliased external leaf fails before any disk mutation.
        for leaf, free in ((60, {60, 80}), (20, {80, 82})):
            state = mounted()
            state.snapshot_disk_index_leaves = {13: leaf}
            state.snapshot_disk_blocks.setdefault(leaf, b"L" * 4096)
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", 20478), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_blocks, before)
            self.assertEqual(state.snapshot_disk_free_blocks, free)
        # M434: append to the rightmost of two existing external leaves.
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], blocks=40)
        children = ((0, 60), (1, 61))
        state.snapshot_disk_index_leaves = {13: children}
        state.snapshot_disk_blocks.update({60: b"L" * 4096, 61: b"R" * 4096})
        state.snapshot_disk_free_blocks = {80, 82}
        fd = op(b"/bin/busybox")
        self.assertEqual(write(fd, b"XY12", 20478), 4)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (20482, (20, 42, 31, None, 80, 82)))
        self.assertEqual(state.namespace[13].blocks, 56)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
        self.assertEqual(state.snapshot_disk_blocks[60], b"L" * 4096)
        self.assertEqual(state.snapshot_disk_blocks[80][-2:], b"XY")
        self.assertEqual(state.snapshot_disk_blocks[82][:2], b"12")
        self.assertEqual(state.snapshot_disk_free_blocks, set())
        # M435: release across a hole inside the rightmost child, retaining
        # the root keys, sibling leaf and first mapping of the rightmost leaf.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4098), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (4098, (20, 42)))
        self.assertEqual(state.namespace[13].blocks, 32)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
        self.assertEqual(state.snapshot_disk_blocks[60], b"L" * 4096)
        self.assertEqual(state.snapshot_disk_blocks[42], b"BB" + b"\0" * 4094)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82})
        self.assertTrue(all(b not in state.snapshot_disk_blocks for b in (31, 80, 82)))
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16384), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4098), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82})
        # M436: remove the rightmost child and retain the earlier leaf.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (4096, (20,)))
        self.assertEqual(state.namespace[13].blocks, 16)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        self.assertEqual(state.snapshot_disk_blocks[60], b"L" * 4096)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 42, 61, 80, 82})
        self.assertNotIn(61, state.snapshot_disk_blocks)
        self.assertEqual(write(fd, b"Z", 8192), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8193, (20, None, 31)))
        self.assertEqual(state.namespace[13].blocks, 24)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        # M437: release both children in a single sync and regrow.
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], blocks=40)
        children = ((0, 60), (1, 61))
        state.snapshot_disk_index_leaves = {13: children}
        state.snapshot_disk_blocks.update({60: b"L" * 4096, 61: b"R" * 4096})
        state.snapshot_disk_free_blocks = {80, 82}
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (0, ()))
        self.assertEqual(state.namespace[13].blocks, 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {})
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 31, 42, 60, 61, 80, 82})
        self.assertTrue(all(b not in state.snapshot_disk_blocks for b in (20, 31, 42, 60, 61)))
        self.assertEqual(write(fd, b"Z", 8192), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8193, (None, None, 20)))
        # A three-child tree retains its first two root entries when the
        # final child is unlinked; a subsequent sync can remove another.
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], blocks=48)
        children = ((0, 60), (1, 61), (2, 62))
        state.snapshot_disk_index_leaves = {13: children}
        state.snapshot_disk_blocks.update({60: b"L" * 4096, 61: b"M" * 4096, 62: b"R" * 4096})
        state.snapshot_disk_free_blocks = {80}
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: children[:2]})
        self.assertEqual(state.namespace[13].blocks, 32)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 62, 80})
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        self.assertEqual(state.namespace[13].blocks, 16)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 42, 61, 62, 80})
        # Remove the rightmost child and shorten the preceding leaf in
        # one transaction, retaining its first mapping and metadata.
        state = mounted()
        state.namespace[13] = replace(state.namespace[13], blocks=40)
        state.snapshot_disk_index_leaves = {13: ((0, 60), (2, 61))}
        state.snapshot_disk_blocks.update({60: b"L" * 4096, 61: b"R" * 4096})
        state.snapshot_disk_free_blocks = {80}
        fd = op(b"/bin/busybox")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (4096, (20,)))
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
        self.assertEqual(state.namespace[13].blocks, 16)
        self.assertEqual(state.snapshot_disk_free_blocks, {31, 42, 61, 80})
        self.assertEqual(state.snapshot_disk_blocks[60], b"L" * 4096)
        for children, free in (
                (((0, 60), (1, 61)), {60, 80, 82}),
                (((0, 20), (1, 61)), {80, 82}),
                (((0, 60), (1, 60)), {80, 82}),
                (((1, 60), (0, 61)), {80, 82})):
            state = mounted()
            state.namespace[13] = replace(state.namespace[13], blocks=40)
            state.snapshot_disk_index_leaves = {13: children}
            for _, leaf in children:
                state.snapshot_disk_blocks.setdefault(leaf, b"L" * 4096)
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", 20478), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_blocks, before)
            self.assertEqual(state.snapshot_disk_free_blocks, free)
        # Invalid sibling reservation, tail reservation or alias must not
        # publish any part of a multi-child release transaction.
        for children, free in (
                (((0, 60), (1, 61)), {60, 80}),
                (((0, 60), (1, 61)), {31, 80}),
                (((0, 31), (1, 61)), {80}),
                (((0, 60), (1, 60)), {80})):
            state = mounted()
            state.namespace[13] = replace(state.namespace[13], blocks=40)
            state.snapshot_disk_index_leaves = {13: children}
            for _, leaf in children:
                state.snapshot_disk_blocks.setdefault(leaf, b"L" * 4096)
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
            self.assertEqual(state.snapshot_disk_blocks, before)
            self.assertEqual(state.snapshot_disk_free_blocks, free)
            self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
        # The second reservation may fail: neither data nor free bits are
        # published on ENOSPC, including when promotion needs a metadata block.
        for free, second_hole, error in ((set(), False, -LINUX_ENOSPC),
                                         ({80}, True, -LINUX_ENOSPC),
                                         ({80, 82}, True, -LINUX_ENOSPC)):
            state = mounted()
            state.snapshot_disk_free_blocks = free
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"X", 12290), 1)
            if second_hole:
                self.assertEqual(write(fd, b"Y", 16384), 1)
            original = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), error)
            self.assertEqual(state.snapshot_disk_blocks, original)
            self.assertEqual(state.snapshot_disk_free_blocks, free)
            self.assertTrue(state.snapshot_dirty)

        # M438: a fifth fragmented run promotes the inline root. A later
        # append in the same sync uses the staged external leaf.
        state = mounted()
        state.snapshot_disk_free_blocks = {80, 82, 84, 86}
        fd = op(b"/bin/busybox")
        count = state.namespace[13].blocks
        self.assertEqual(write(fd, b"XY12", 20478), 4)
        self.assertEqual(write(fd, b"Z", 28672), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (28673, (20, 42, 31, None, 80, 82, None, 86)))
        self.assertEqual(state.snapshot_disk_index_leaves, {13: 84})
        self.assertEqual(state.namespace[13].blocks, count + 32)
        self.assertEqual(state.snapshot_disk_free_blocks, set())
        self.assertEqual(state.snapshot_disk_blocks[86], b"Z" + b"\0" * 4095)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_index_leaves, {})
        self.assertEqual(state.namespace[13].blocks, 0)
        self.assertEqual(state.snapshot_disk_free_blocks, {20, 42, 31, 80, 82, 84, 86})
        # M439: a full 340-run external leaf receives a new rightmost
        # sibling. Additional appends use that staged leaf.
        for count, free, expected in ((340, {1000, 1002, 1004}, 0),
                                      (340, {1000}, -LINUX_ENOSPC),
                                      (339, {1000, 1002, 1004}, 0)):
            state = mounted()
            mapped = tuple(100 + 2 * i for i in range(count))
            payload = b"A" * (4096 * count)
            state.namespace[13] = replace(state.namespace[13], data=payload, blocks=8 * (count + 1))
            state.snapshot_disk_files[13] = (len(payload), mapped)
            state.snapshot_disk_index_leaves = {13: 60}
            state.snapshot_disk_blocks = {b: b"A" * 4096 for b in mapped}
            state.snapshot_disk_blocks.update({60: b"L" * 4096, 70: b"ok\n" + bytes(4093)})
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", len(payload) + 4094), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
                continue
            new_leaf = 1002 if count == 340 else 1004
            second_data = 1004 if count == 340 else 1002
            self.assertEqual(state.snapshot_disk_files[13], (len(payload) + 4098, mapped + (1000, second_data)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: ((0, 60), (340, new_leaf))})
            self.assertEqual(state.snapshot_disk_blocks[60], before[60])
            self.assertEqual(state.namespace[13].blocks, 8 * (count + 4))
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[second_data][:2], b"12")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=340 * 4096), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_index_leaves, {13: 60})
            self.assertEqual(state.namespace[13].blocks, 8 * 341)
        # M440: a fifth child needs a new external parent as well as a leaf.
        for free, expected in (({1000, 1002, 1004, 1006, 1008}, 0),
                               ({1000, 1002, 1004}, -LINUX_ENOSPC)):
            state = mounted()
            mapped = tuple(100 + 2 * i for i in range(342))
            payload = b"A" * (4096 * len(mapped))
            state.namespace[13] = replace(state.namespace[13], data=payload, blocks=8 * 346)
            state.snapshot_disk_files[13] = (len(payload), mapped)
            children = ((0, 60), (1, 61), (2, 62), (3, 63))
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_blocks = {b: b"A" * 4096 for b in mapped}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in children})
            state.snapshot_disk_blocks[70] = bytes(4096)
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            # Reserve the complete RAM backing once: repeated large-file
            # relocations would exhaust the bounded snapshot before fsync.
            if not expected:
                self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd,
                                      arg1=len(payload) + 8193), 0)
            self.assertEqual(write(fd, b"XY12", len(payload) + 4094), 4)
            if not expected:
                self.assertEqual(write(fd, b"Z", len(payload) + 8192), 1)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
                self.assertFalse(state.snapshot_disk_index_parents)
                continue
            self.assertEqual(state.snapshot_disk_files[13],
                             (len(payload) + 8193, mapped + (1000, 1002, 1008)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children + ((343, 1004),)})
            self.assertEqual(state.snapshot_disk_index_parents, {13: 1006})
            self.assertEqual(state.namespace[13].blocks, 8 * 351)
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[1008][:1], b"Z")
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b] for _, b in children))
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=len(payload)), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
            self.assertEqual(state.snapshot_disk_index_parents, {13: 1006})
            self.assertEqual(state.snapshot_disk_free_blocks, {1000, 1002, 1004, 1008})
            self.assertEqual(state.namespace[13].blocks, 8 * 347)
        # M441: append to an existing depth-two tree without changing indexes.
        for parent, free, expected in ((66, {80, 82}, 0),
                                       (66, {66, 80, 82}, -LINUX_EIO),
                                       (31, {80, 82}, -LINUX_EIO),
                                       (60, {80, 82}, -LINUX_EIO),
                                       (66, {61, 80, 82}, -LINUX_EIO)):
            state = mounted()
            state.namespace[13] = replace(state.namespace[13], blocks=8 * 7)
            children = ((0, 60), (1, 61), (2, 62))
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: parent}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in children})
            state.snapshot_disk_blocks.setdefault(parent, bytes(4096))
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", 20478), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
            self.assertEqual(state.snapshot_disk_index_parents, {13: parent})
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                continue
            self.assertEqual(state.snapshot_disk_files[13], (20482, (20, 42, 31, None, 80, 82)))
            self.assertEqual(state.namespace[13].blocks, 8 * 9)
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[80][-2:], b"XY")
            self.assertEqual(state.snapshot_disk_blocks[82][:2], b"12")
            self.assertEqual(state.snapshot_disk_blocks[parent], before[parent])
            self.assertEqual(state.snapshot_disk_blocks[60], before[60])
        # M442: the fifth child is nearly full; one append fills it,
        # the next adds a sixth child to the existing external parent.
        for free, expected in (({1000, 1002, 1004}, 0),
                               ({1000, 1002}, -LINUX_ENOSPC)):
            state = mounted()
            mapped = tuple(100 + 2 * i for i in range(343))
            payload = b"A" * (4096 * len(mapped))
            state.namespace[13] = replace(state.namespace[13], data=payload, blocks=8 * 349)
            state.snapshot_disk_files[13] = (len(payload), mapped)
            children = tuple((i, 60 + i) for i in range(5))
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: 66}
            state.snapshot_disk_blocks = {b: b"A" * 4096 for b in mapped}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in children})
            state.snapshot_disk_blocks.update({66: bytes(4096), 70: bytes(4096)})
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", len(payload) + 4094), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            self.assertEqual(state.snapshot_disk_index_parents, {13: 66})
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
                continue
            self.assertEqual(state.snapshot_disk_files[13],
                             (len(payload) + 4098, mapped + (1000, 1002)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children + ((344, 1004),)})
            self.assertEqual(state.namespace[13].blocks, 8 * 352)
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[1000][-2:], b"XY")
            self.assertEqual(state.snapshot_disk_blocks[1002][:2], b"12")
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b] for _, b in children))
        # M443: release across several depth-two leaves; keep one leaf
        # and the parent, then remove the entire tree on truncation to zero.
        for parent, free, expected in ((66, {80, 82}, 0),
                                       (66, {66, 80, 82}, -LINUX_EIO),
                                       (31, {80, 82}, -LINUX_EIO),
                                       (60, {80, 82}, -LINUX_EIO),
                                       (66, {61, 80, 82}, -LINUX_EIO)):
            state = mounted()
            children = ((0, 60), (1, 61), (2, 62))
            state.namespace[13] = replace(state.namespace[13], blocks=56)
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: parent}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in children})
            state.snapshot_disk_blocks.setdefault(parent, bytes(4096))
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
                self.assertEqual(state.snapshot_disk_index_parents, {13: parent})
                continue
            self.assertEqual(state.snapshot_disk_files[13], (4096, (20,)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: ((0, 60),)})
            self.assertEqual(state.snapshot_disk_index_parents, {13: parent})
            self.assertEqual(state.namespace[13].blocks, 24)
            self.assertEqual(state.snapshot_disk_free_blocks, free | {42, 31, 61, 62})
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_files[13], (0, ()))
            self.assertFalse(state.snapshot_disk_index_leaves)
            self.assertFalse(state.snapshot_disk_index_parents)
            self.assertEqual(state.namespace[13].blocks, 0)
            self.assertEqual(state.snapshot_disk_free_blocks, free | {20, 42, 31, 60, 61, 62, parent})
        # M444: append within a multi-parent depth-two tree and reject
        # aliases/unallocated metadata in earlier parents before writeback.
        for parents, free, expected in (
                (((0, 66), (1, 67)), {80, 82}, 0),
                (((0, 66), (1, 67)), {66, 80, 82}, -LINUX_EIO),
                (((0, 66), (1, 67)), {60, 80, 82}, -LINUX_EIO),
                (((0, 66), (1, 66)), {80, 82}, -LINUX_EIO),
                (((0, 60), (1, 67)), {80, 82}, -LINUX_EIO),
                (((0, 20), (1, 67)), {80, 82}, -LINUX_EIO)):
            state = mounted()
            children = ((0, 60), (1, 61), (2, 62))
            state.namespace[13] = replace(state.namespace[13], blocks=64)
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: parents}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in children})
            for _, b in parents:
                state.snapshot_disk_blocks.setdefault(b, bytes(4096))
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(write(fd, b"XY12", 20478), 4)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
            self.assertEqual(state.snapshot_disk_index_parents, {13: parents})
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                continue
            self.assertEqual(state.snapshot_disk_files[13], (20482, (20, 42, 31, None, 80, 82)))
            self.assertEqual(state.namespace[13].blocks, 80)
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[80][-2:], b"XY")
            self.assertEqual(state.snapshot_disk_blocks[82][:2], b"12")
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b]
                                for _, b in parents + children))
            # M446: remove the final leaf and its data while retaining
            # both parents and the first child of the last parent.
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_files[13], (8192, (20, 42)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children[:2]})
            self.assertEqual(state.snapshot_disk_index_parents, {13: parents})
            self.assertEqual(state.namespace[13].blocks, 48)
            self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82, 62})
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b]
                                for _, b in parents + children[:2]))
            # M447: remove the entire final parent, retaining the earlier
            # parent, and then collapse the remaining single-parent tree.
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_files[13], (4096, (20,)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children[:1]})
            self.assertEqual(state.snapshot_disk_index_parents, {13: 66})
            self.assertEqual(state.namespace[13].blocks, 24)
            self.assertEqual(state.snapshot_disk_free_blocks, {31, 80, 82, 62, 42, 61, 67})
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=0), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertFalse(state.snapshot_disk_index_leaves)
            self.assertFalse(state.snapshot_disk_index_parents)
            self.assertEqual(state.namespace[13].blocks, 0)
        # M447: cross two parent boundaries in a single transaction.
        for target in (4096, 0):
            state = mounted()
            children = ((0, 60), (1, 61), (2, 62))
            parents = ((0, 66), (1, 67), (2, 68))
            state.namespace[13] = replace(state.namespace[13], blocks=72)
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: parents}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in parents + children})
            state.snapshot_disk_free_blocks = {80, 82}
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=target), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            freed = {80, 82, 42, 31, 61, 62, 67, 68}
            if target:
                self.assertEqual(state.snapshot_disk_files[13], (4096, (20,)))
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children[:1]})
                self.assertEqual(state.snapshot_disk_index_parents, {13: 66})
                self.assertEqual(state.namespace[13].blocks, 24)
            else:
                freed.update({20, 60, 66})
                self.assertEqual(state.snapshot_disk_files[13], (0, ()))
                self.assertFalse(state.snapshot_disk_index_leaves)
                self.assertFalse(state.snapshot_disk_index_parents)
                self.assertEqual(state.namespace[13].blocks, 0)
            self.assertEqual(state.snapshot_disk_free_blocks, freed)
        # M445: grow the rightmost parent by one leaf, preserving earlier
        # parents; include an append after the new leaf is staged.
        for free, expected in (({1000, 1002, 1004, 1006}, 0),
                               ({1000, 1002}, -LINUX_ENOSPC)):
            state = mounted()
            mapped = tuple(100 + 2 * i for i in range(343))
            payload = b"A" * (4096 * len(mapped))
            state.namespace[13] = replace(state.namespace[13], data=payload, blocks=8 * 350)
            state.snapshot_disk_files[13] = (len(payload), mapped)
            children = tuple((i, 60 + i) for i in range(5))
            parents = ((0, 66), (2, 67))
            state.snapshot_disk_index_leaves = {13: children}
            state.snapshot_disk_index_parents = {13: parents}
            state.snapshot_disk_blocks = {b: b"A" * 4096 for b in mapped}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in parents + children})
            state.snapshot_disk_blocks[70] = bytes(4096)
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            if not expected:
                self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd,
                                      arg1=len(payload) + 8193), 0)
            self.assertEqual(write(fd, b"XY12", len(payload) + 4094), 4)
            if not expected:
                self.assertEqual(write(fd, b"Z", len(payload) + 8192), 1)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            self.assertEqual(state.snapshot_disk_index_parents, {13: parents})
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
                continue
            self.assertEqual(state.snapshot_disk_files[13],
                             (len(payload) + 8193, mapped + (1000, 1002, 1006)))
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children + ((344, 1004),)})
            self.assertEqual(state.namespace[13].blocks, 8 * 354)
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertEqual(state.snapshot_disk_blocks[1000][-2:], b"XY")
            self.assertEqual(state.snapshot_disk_blocks[1002][:2], b"12")
            self.assertEqual(state.snapshot_disk_blocks[1006][:1], b"Z")
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b]
                                for _, b in parents + children))
        # M448: a full parent can gain a rightmost sibling, but a full
        # inode root cannot grow to depth three. Stage a subsequent append.
        for nparents, free, expected in ((1, {3000, 3002, 3004, 3006}, 0),
                                         (2, {3000, 3002, 3004, 3006}, 0),
                                         (2, {3000, 3002}, -LINUX_ENOSPC),
                                         (4, {3000, 3002, 3004, 3006}, -LINUX_EOPNOTSUPP)):
            state = mounted()
            count = 679 + nparents - 1
            mapped = tuple(1000 + 2 * i for i in range(count))
            payload = b"A" * (4096 * count)
            children = tuple((i, 100 + i) for i in range(340 + nparents - 1))
            parents = tuple((i, 500 + i) for i in range(nparents))
            # A mounted large sparse file can retain cache capacity after
            # truncating its trailing holes. Avoid requiring a second
            # multi-megabyte contiguous cache allocation for this test.
            state.namespace[13] = replace(state.namespace[13], data=payload + bytes(8192),
                                          blocks=8 * (count + len(children) + nparents))
            state.snapshot_disk_files[13] = (len(payload) + 8192, mapped + (None, None))
            state.snapshot_disk_index_leaves = {13: children}
            original_parent = parents[0][1] if nparents == 1 else parents
            state.snapshot_disk_index_parents = {13: original_parent}
            state.snapshot_disk_blocks = {b: b"A" * 4096 for b in mapped}
            state.snapshot_disk_blocks.update({b: bytes(4096) for _, b in parents + children})
            state.snapshot_disk_blocks[70] = bytes(4096)
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=len(payload)), 0)
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
            self.assertEqual(state.snapshot_disk_files[13], (len(payload), mapped))
            self.assertEqual(state.snapshot_disk_free_blocks, free)
            self.assertEqual(write(fd, b"X", len(payload)), 1)
            if not expected:
                self.assertEqual(write(fd, b"Y", len(payload) + 4096), 1)
            before = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), expected)
            if expected:
                self.assertEqual(state.snapshot_disk_blocks, before)
                self.assertEqual(state.snapshot_disk_free_blocks, free)
                self.assertEqual(state.snapshot_disk_index_parents, {13: original_parent})
                self.assertEqual(state.snapshot_disk_index_leaves, {13: children})
                continue
            self.assertEqual(state.snapshot_disk_index_parents, {13: parents + ((count, 3004),)})
            self.assertEqual(state.snapshot_disk_index_leaves, {13: children + ((count, 3002),)})
            self.assertEqual(state.snapshot_disk_files[13], (len(payload) + 4097, mapped + (3000, 3006)))
            self.assertEqual(state.namespace[13].blocks, 8 * (count + len(children) + nparents + 4))
            self.assertEqual(state.snapshot_disk_free_blocks, set())
            self.assertTrue(all(state.snapshot_disk_blocks[b] == before[b] for _, b in parents + children))
        # A separate run is valid when the original inode has spare slots.
        state = mounted()
        state.snapshot_disk_files[13] = (8195, (20, 21, 22))
        state.snapshot_disk_blocks[21] = state.snapshot_disk_blocks.pop(42)
        state.snapshot_disk_blocks[22] = state.snapshot_disk_blocks.pop(31)
        state.snapshot_disk_free_blocks = {80, 82}
        fd = op(b"/bin/busybox")
        self.assertEqual(write(fd, b"XY12", 16382), 4)
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16386, (20, 21, 22, 80, 82)))
        self.assertFalse(state.snapshot_disk_free_blocks)
        # A singleton final extent is removed entirely.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16384), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (16384, (20, 21, 22, 80)))
        self.assertEqual(state.snapshot_disk_free_blocks, {82})
        self.assertNotIn(82, state.snapshot_disk_blocks)
        # Reallocate the singleton, then remove it and its predecessor
        # together across a fragmented physical extent boundary.
        self.assertEqual(write(fd, b"Y", 16384), 1)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8195), 0)
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), 0)
        self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 21, 22)))
        self.assertEqual(state.snapshot_disk_free_blocks, {80, 82})
        # Reject a corrupt bitmap even after a prior staged release.
        for size, free, error in ((4096, {42, 80}, -LINUX_EIO),
                                  (8192, {31, 80}, -LINUX_EIO)):
            state = mounted()
            state.snapshot_disk_free_blocks = free.copy()
            fd = op(b"/bin/busybox")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=size), 0)
            original = state.snapshot_disk_blocks.copy()
            self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), error)
            self.assertEqual(state.snapshot_disk_files[13], (8195, (20, 42, 31)))
            self.assertEqual(state.snapshot_disk_blocks, original)
            self.assertEqual(state.snapshot_disk_free_blocks, free)
        # A second growing inode in the same sync remains unsupported.
        state = mounted()
        state.snapshot_disk_free_blocks = {80, 81}
        fd, other = op(b"/bin/busybox"), op(b"/tests/run.sh")
        self.assertEqual(write(fd, b"X", 12290), 1)
        self.assertEqual(write(other, b"Y", 4096), 1)
        original = state.snapshot_disk_blocks.copy()
        self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=fd), -LINUX_EOPNOTSUPP)
        self.assertEqual(state.snapshot_disk_blocks, original)
        self.assertEqual(state.snapshot_disk_free_blocks, {80, 81})

        for mapping, expected in (
            ((20, 42, None), -LINUX_EOPNOTSUPP),
            ((20, 42, 20), -LINUX_EIO),
            ((20, 42), -LINUX_EIO),
            ((20, 42, 70), -LINUX_EIO),
        ):
            with self.subTest(mapping=mapping):
                state = mounted()
                state.snapshot_disk_files[13] = (8195, mapping)
                fd, other = op(b"/bin/busybox"), op(b"/tests/run.sh")
                self.assertEqual(write(other, b"Q"), 1)
                self.assertEqual(write(fd, b"Z"), 1)
                original = state.snapshot_disk_blocks.copy()
                self.assertEqual(call(LINUX_SYS_SYNCFS, arg0=fd), expected)
                self.assertEqual(state.snapshot_disk_blocks, original)
                self.assertTrue(state.snapshot_dirty)

        state = mounted()
        fd = op(b"/bin/busybox")
        self.assertEqual(write(fd, b"XY123", 8190), 5)
        del state.snapshot_disk_blocks[31]
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
        self.assertTrue(state.snapshot_dirty)
        self.assertEqual(state.snapshot_disk_blocks[42][-2:], b"XY")
        state.snapshot_disk_blocks[31] = blocks[13, 2]
        self.assertEqual(call(LINUX_SYS_FSYNC, arg0=fd), -LINUX_EIO)
        self.assertEqual(state.snapshot_disk_blocks[31][:3], b"end")

    def test_snapshot_create_regular_file(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD, mode=0o666):
            return self._dispatch(state, syscall_number=LINUX_SYS_OPENAT, arg0=dirfd,
                                  arg1=0x1000, arg2=flags, arg3=mode,
                                  readable_ranges=((0x1000, 0x2000),),
                                  user_memory={0x1000: path + b"\0"}).return_value

        def close(fd):
            return self._dispatch(state, syscall_number=LINUX_SYS_CLOSE, arg0=fd).return_value

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=True)

        directory = op(b"/tests", 0x10000)
        self.assertEqual(directory, 3)
        self.assertEqual(op(b"missing/x", 0x42, directory), -LINUX_ENOENT)
        self.assertEqual(op(b"/bin/dangling", 0x42), -LINUX_ENOENT)
        self.assertEqual(op(b"/bin/dangling", 0xC2), -17)
        writer = op(b"created", 0xC2, directory)
        self.assertEqual(writer, 4)
        ino = lookup(b"/tests/created")
        self.assertGreater(ino, 0)
        self.assertEqual(state.namespace[ino].mode, 0o100644)
        self.assertEqual(state.namespace[ino].data, b"")
        self.assertEqual(op(b"created", 0xC2, directory), -17)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_WRITE, arg0=writer,
                                       arg1=0x2000, arg2=3,
                                       readable_ranges=((0x2000, 0x2003),),
                                       user_memory={0x2000: b"new"}).return_value, 3)
        self.assertEqual(close(writer), 0)
        reader = op(b"/tests/created")
        self.assertEqual(reader, writer)
        self.assertEqual(state.namespace[ino].data, b"new")
        other = [op(b"/tests/created") for _ in range(3)]
        self.assertTrue(all(fd >= 0 for fd in other))
        self.assertEqual(op(b"/tests/no-slot", 0x42), -LINUX_EMFILE)
        self.assertEqual(lookup(b"/tests/no-slot"), -LINUX_ENOENT)
        for fd in other + [reader]:
            self.assertEqual(close(fd), 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_CREAT,
                                       arg0=0x1000, arg1=0o600,
                                       readable_ranges=((0x1000, 0x2000),),
                                       user_memory={0x1000: b"/tests/created\0"}).return_value, 4)
        self.assertEqual(state.namespace[ino].data, b"")
        self.assertTrue(state.snapshot_dirty)

    def test_snapshot_setgid_parent_creation(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_SYS_SYNC
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.namespace[12] = replace(state.namespace[12], mode=0o042777, gid=0x12345678)
        state.namespace[11] = replace(state.namespace[11], mode=0o040777, gid=0x12345678)
        state.fsids = [1001, 2002]
        state.cap_effective = 0
        state.groups = []
        state.umask = 0o027

        def call(number, **kw):
            return self._dispatch(state, syscall_number=number, **kw).return_value

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def create(path):
            fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                      arg2=0xC2, arg3=0o666, **mem(path))
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd), 0)

        def mkdir(path):
            self.assertEqual(call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o777, **mem(path)), 0)

        def symlink(path):
            self.assertEqual(call(LINUX_SYS_SYMLINK, arg0=0x1000, arg1=0x2000,
                                  readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                                  user_memory={0x1000: b"missing\0", 0x2000: path + b"\0"}), 0)

        def metadata(path):
            ino = ext4_namespace_lookup(state.namespace, 2, path, follow=False)
            self.assertGreater(ino, 0)
            node = state.namespace[ino]
            return node.uid, node.gid, node.mode

        create(b"/tests/inherited")
        mkdir(b"/tests/sub")
        create(b"/tests/sub/nested")
        mkdir(b"/tests/sub/deeper")
        symlink(b"/tests/link")
        create(b"/bin/ordinary")
        mkdir(b"/bin/sub")
        symlink(b"/bin/link")
        self.assertEqual(metadata(b"/tests/inherited"), (1001, 0x12345678, 0o100640))
        self.assertEqual(metadata(b"/tests/sub"), (1001, 0x12345678, 0o042750))
        self.assertEqual(metadata(b"/tests/sub/nested"), (1001, 0x12345678, 0o100640))
        self.assertEqual(metadata(b"/tests/sub/deeper"), (1001, 0x12345678, 0o042750))
        self.assertEqual(metadata(b"/tests/link"), (1001, 0x12345678, 0o120777))
        self.assertEqual(metadata(b"/bin/ordinary"), (1001, 2002, 0o100640))
        self.assertEqual(metadata(b"/bin/sub"), (1001, 2002, 0o040750))
        self.assertEqual(metadata(b"/bin/link"), (1001, 2002, 0o120777))
        self.assertEqual(state.namespace[12].mode, 0o042777)
        self.assertTrue(state.snapshot_dirty)
        self.assertEqual(call(LINUX_SYS_SYNC), -LINUX_EOPNOTSUPP)

    def test_snapshot_unlink_lifetime_and_aliases(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory

        records, blocks = tree()
        blocks[(12, 0)] = directory(12, 2, (15, b"run.sh", 1), (13, b"alias", 1))
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path)).return_value

        def unlink(path, dirfd=LINUX_AT_FDCWD, flags=0):
            return call(LINUX_SYS_UNLINKAT, arg0=dirfd, arg1=0x1000,
                        arg2=flags, **mem(path)).return_value

        def stat(fd):
            result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                          writable_ranges=((0x3000, 0x4000),))
            self.assertEqual(result.return_value, 0)
            return struct.unpack_from("<QQ", result.output, 8)

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        d = op(b"/tests", 0x10000)
        fd = op(b"alias", 2, d)
        self.assertEqual(stat(fd), (13, 2))
        self.assertEqual(unlink(b"alias", d), 0)
        self.assertEqual(lookup(b"/tests/alias"), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/bin/busybox"), 13)
        self.assertEqual(stat(fd), (13, 1))
        self.assertEqual(state.namespace[13].references, 1)
        self.assertEqual(unlink(b"/bin/sh"), 0)
        self.assertEqual(lookup(b"/bin/sh"), -LINUX_ENOENT)
        self.assertEqual(stat(fd), (13, 1))
        self.assertEqual(unlink(b"/bin/busybox/"), -LINUX_ENOTDIR)
        self.assertEqual(unlink(b"/tests"), -LINUX_EISDIR)
        self.assertEqual(unlink(b"alias", d, 1), -LINUX_EINVAL)
        self.assertEqual(unlink(b"alias", d), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(b"/bin/busybox")).return_value, 0)
        self.assertEqual(stat(fd), (13, 0))
        self.assertEqual(state.namespace[13].references, 0)
        result = call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=5,
                      writable_ranges=((0x3000, 0x4000),))
        self.assertEqual((result.return_value, result.output), (5, b"ELF!!"))
        new = op(b"alias", 0xC2, d)
        self.assertGreaterEqual(new, 0)
        self.assertNotEqual(stat(new)[0], 13)
        self.assertEqual(stat(new)[1], 1)
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=1,
                              readable_ranges=((0x2000, 0x2001),),
                              user_memory={0x2000: b"!"}).return_value, 1)
        self.assertEqual(state.namespace[13].data, b"ELF!!!")
        self.assertEqual(state.namespace[stat(new)[0]].data, b"")
        self.assertTrue(state.snapshot_dirty)

    def test_snapshot_rename_names_and_open_inode_lifetime(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory

        records, blocks = tree()
        blocks[(12, 0)] = directory(12, 2, (15, b"run.sh", 1), (13, b"alias", 1))
        record = bytearray(records[15])
        struct.pack_into("<H", record, 26, 1)
        records[15] = bytes(record)
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw).return_value
        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags, arg3=0o600,
                        readable_ranges=((0x1000, 0x1100),), user_memory={0x1000: path + b"\0"})
        def rename(old, new, oldfd=LINUX_AT_FDCWD, newfd=LINUX_AT_FDCWD, flags=None, legacy=False):
            mem = dict(readable_ranges=((0x1000, 0x1100), (0x2000, 0x2100)),
                       user_memory={0x1000: old + b"\0", 0x2000: new + b"\0"})
            if legacy:
                return call(LINUX_SYS_RENAME, arg0=0x1000, arg1=0x2000, **mem)
            return call(LINUX_SYS_RENAMEAT if flags is None else LINUX_SYS_RENAMEAT2,
                        arg0=oldfd, arg1=0x1000, arg2=newfd, arg3=0x2000, arg4=flags or 0, **mem)
        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        fd = op(b"/bin/busybox")
        replaced = op(b"/tests/run.sh")
        d1 = op(b"/bin", 0x10000)
        d2 = op(b"/tests", 0x10000)
        self.assertGreaterEqual(min(fd, replaced, d1, d2), 0)
        self.assertEqual(rename(b"busybox", b"alias", d1, d2), 0)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(rename(b"busybox", b"run.sh", d1, d2, flags=1), -LINUX_EEXIST)
        self.assertEqual(rename(b"busybox", b"run.sh", d1, d2), 0)
        self.assertEqual(lookup(b"/bin/busybox"), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/tests/run.sh"), 13)
        self.assertEqual(lookup(b"/tests/alias"), 13)
        self.assertEqual(state.namespace[13].nlink, 2)
        self.assertEqual(state.namespace[13].references, 2)
        self.assertEqual(state.namespace[15].nlink, 0)
        self.assertEqual(state.namespace[15].references, 0)
        result = self._dispatch(state, syscall_number=LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=5,
                                writable_ranges=((0x3000, 0x4000),))
        self.assertEqual((result.return_value, result.output), (5, b"ELF!!"))
        result = self._dispatch(state, syscall_number=LINUX_SYS_FSTAT, arg0=replaced, arg1=0x3000,
                                writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(struct.unpack_from("<QQ", result.output, 8), (15, 0))
        self.assertEqual(rename(b"/bin/sh", b"/tests/moved", legacy=True), 0)
        self.assertEqual(lookup(b"/bin/sh"), -LINUX_ENOENT)
        self.assertEqual(state.namespace[lookup(b"/tests/moved")].kind, 7)
        self.assertEqual(rename(b"/tests/moved", b"/tests/renamed", flags=0), 0)
        self.assertEqual(lookup(b"/tests/moved"), -LINUX_ENOENT)
        self.assertEqual(state.namespace[lookup(b"/tests/renamed")].kind, 7)
        before = dict(state.namespace)
        self.assertEqual(rename(b"/tests/alias", b"/bin"), -LINUX_EISDIR)
        self.assertEqual(rename(b"/tests/alias", b"/tests/alias/"), -LINUX_ENOTDIR)
        self.assertEqual(rename(b"/tests", b"/tests/elsewhere"), -LINUX_EINVAL)
        self.assertEqual(rename(b"/tests/alias", b"/missing/alias"), -LINUX_ENOENT)
        self.assertEqual(rename(b"alias", b"new", d2, -1), -LINUX_EBADF)
        self.assertEqual(state.namespace, before)

    def test_snapshot_rename_directory_ancestry_and_pins(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_directory_records, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x1200),), user_memory={0x1000: path + b"\0"})
        def mkdir(path):
            return call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o755, **mem(path)).return_value
        def op(path, flags=0x10000, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags, **mem(path)).return_value
        def rename(old, new, oldfd=LINUX_AT_FDCWD, newfd=LINUX_AT_FDCWD, flags=0):
            return call(LINUX_SYS_RENAMEAT2, arg0=oldfd, arg1=0x1000, arg2=newfd,
                        arg3=0x2000, arg4=flags, readable_ranges=((0x1000, 0x1200), (0x2000, 0x2200)),
                        user_memory={0x1000: old + b"\0", 0x2000: new + b"\0"}).return_value
        def lookup(path, start=2):
            return ext4_namespace_lookup(state.namespace, start, path)
        def cwd():
            return call(LINUX_SYS_GETCWD, arg0=0x3000, arg1=512,
                        writable_ranges=((0x3000, 0x4000),))
        def stat(fd):
            result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                          writable_ranges=((0x3000, 0x4000),))
            self.assertEqual(result.return_value, 0)
            return struct.unpack_from("<QQ", result.output, 8)

        for path in (b"/bin/moving", b"/bin/moving/child", b"/tests/target", b"/tests/empty"):
            self.assertEqual(mkdir(path), 0)
        moving = lookup(b"/bin/moving")
        child = lookup(b"/bin/moving/child")
        target = lookup(b"/tests/target")
        moving_fd = op(b"/bin/moving")
        child_fd = op(b"/bin/moving/child")
        self.assertGreaterEqual(min(moving_fd, child_fd), 0)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=child_fd).return_value, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=child_fd).return_value, 0)
        target_fd = op(b"/tests/target")
        bin_fd = op(b"/bin")
        tests_fd = op(b"/tests")
        self.assertGreaterEqual(min(target_fd, bin_fd, tests_fd), 0)
        self.assertEqual(cwd().output, b"/bin/moving/child\0")
        before = dict(state.namespace)
        self.assertEqual(rename(b"/bin/moving", b"/bin/moving/child/cycle"), -LINUX_EINVAL)
        self.assertEqual(rename(b"/bin/moving", b"/bin/moving/self"), -LINUX_EINVAL)
        self.assertEqual(rename(b"/bin/moving", b"/tests"), -39)
        self.assertEqual(rename(b"/bin/moving", b"/tests/run.sh"), -LINUX_ENOTDIR)
        self.assertEqual(rename(b"/bin/moving", b"/tests/target", flags=1), -LINUX_EEXIST)
        self.assertEqual(rename(b"/", b"/other"), -16)
        self.assertEqual(rename(b"/bin/moving", b"/bin/moving"), 0)
        self.assertEqual(state.namespace, before)

        old_links = state.namespace[11].nlink
        new_links = state.namespace[12].nlink
        moved_links = state.namespace[moving].nlink
        self.assertEqual(rename(b"moving/", b"target/", bin_fd, tests_fd), 0)
        self.assertEqual(lookup(b"/bin/moving"), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/tests/target/child"), child)
        self.assertEqual(lookup(b"..", moving), 12)
        self.assertEqual(state.namespace[moving].parent, 12)
        self.assertEqual(ext4_directory_records(state.namespace[moving].data,
                         len(state.namespace[moving].data))[1][1::2], (12, b".."))
        self.assertEqual(stat(moving_fd), (moving, moved_links))
        self.assertEqual(stat(target_fd), (target, 0))
        self.assertEqual(stat(bin_fd), (11, old_links - 1))
        self.assertEqual(stat(tests_fd), (12, new_links))
        self.assertEqual(cwd().output, b"/tests/target/child\0")
        self.assertEqual(call(LINUX_SYS_GETDENTS64, arg0=target_fd, arg1=0x3000, arg2=512,
                              writable_ranges=((0x3000, 0x4000),)).return_value, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=target_fd).return_value, 0)
        child_fd = op(b"child", dirfd=moving_fd)
        self.assertGreaterEqual(child_fd, 0)
        self.assertEqual(stat(child_fd)[0], child)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=child_fd).return_value, 0)

        self.assertEqual(rename(b"/tests/target", b"/tests/empty"), 0)
        self.assertEqual(stat(tests_fd), (12, new_links - 1))
        self.assertEqual(cwd().output, b"/tests/empty/child\0")
        self.assertEqual(rename(b"/tests/empty", b"/bin/back"), 0)
        self.assertEqual(stat(tests_fd), (12, new_links - 2))
        self.assertEqual(stat(bin_fd), (11, old_links))
        self.assertEqual(cwd().output, b"/bin/back/child\0")
        self.assertEqual(lookup(b"..", moving), 11)

    def test_snapshot_namespace_mutation_permissions(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_EACCES, LINUX_CAP_DAC_OVERRIDE, LINUX_CAP_DAC_READ_SEARCH, LINUX_CAP_FOWNER
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw).return_value

        def one(n, path, **kw):
            return call(n, arg0=0x1000, readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}, **kw)

        def two(n, old, new):
            return call(n, arg0=0x1000, arg1=0x2000,
                        readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                        user_memory={0x1000: old + b"\0", 0x2000: new + b"\0"})

        self.assertEqual(one(LINUX_SYS_MKDIR, b"/tests/empty", arg1=0o755), 0)
        empty = ext4_namespace_lookup(state.namespace, 2, b"/tests/empty")
        self.assertGreater(empty, 0)
        state.namespace[11] = replace(state.namespace[11], uid=1000, mode=0o040755)
        state.namespace[12] = replace(state.namespace[12], uid=1000, mode=0o040755)
        state.namespace[13] = replace(state.namespace[13], uid=2000)
        state.namespace[15] = replace(state.namespace[15], uid=2000)
        state.namespace[empty] = replace(state.namespace[empty], uid=2000, mode=0o040755)
        state.fsids = [3000, 3000]
        state.cap_effective = 0
        state.snapshot_dirty = False
        before = dict(state.namespace)
        for caps in (0, 1 << LINUX_CAP_DAC_READ_SEARCH, 1 << LINUX_CAP_FOWNER):
            state.cap_effective = caps
            self.assertEqual(one(LINUX_SYS_MKDIR, b"/tests/new", arg1=0o755), -LINUX_EACCES)
            self.assertEqual(two(LINUX_SYS_SYMLINK, b"opaque", b"/tests/new"), -LINUX_EACCES)
            self.assertEqual(two(LINUX_SYS_LINK, b"/bin/busybox", b"/tests/new"), -LINUX_EACCES)
            self.assertEqual(one(LINUX_SYS_UNLINK, b"/bin/busybox"), -LINUX_EACCES)
            self.assertEqual(one(LINUX_SYS_RMDIR, b"/tests/empty"), -LINUX_EACCES)
            self.assertEqual(two(LINUX_SYS_RENAME, b"/bin/busybox", b"/tests/new"), -LINUX_EACCES)
            self.assertEqual(state.namespace, before)
            self.assertFalse(state.snapshot_dirty)

        state.namespace[11] = replace(state.namespace[11], mode=0o041777)
        state.namespace[12] = replace(state.namespace[12], mode=0o041777)
        before = dict(state.namespace)
        for caps in (0, 1 << LINUX_CAP_DAC_OVERRIDE):
            state.cap_effective = caps
            self.assertEqual(one(LINUX_SYS_UNLINK, b"/bin/busybox"), -LINUX_EPERM)
            self.assertEqual(one(LINUX_SYS_RMDIR, b"/tests/empty"), -LINUX_EPERM)
            self.assertEqual(two(LINUX_SYS_RENAME, b"/bin/busybox", b"/tests/new"), -LINUX_EPERM)
            self.assertEqual(state.namespace, before)
            self.assertFalse(state.snapshot_dirty)
        state.cap_effective = 0
        # Creation in a sticky directory is permitted; replacing another
        # owner's existing entry is not, even if the source is ours.
        self.assertEqual(two(LINUX_SYS_SYMLINK, b"opaque", b"/bin/ours"), 0)
        ours = ext4_namespace_lookup(state.namespace, 2, b"/bin/ours")
        state.namespace[ours] = replace(state.namespace[ours], uid=3000)
        before = dict(state.namespace)
        state.snapshot_dirty = False
        self.assertEqual(two(LINUX_SYS_RENAME, b"/bin/ours", b"/tests/run.sh"), -LINUX_EPERM)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)
        # The destination owner, victim owner, or CAP_FOWNER can remove.
        state.fsids[0] = 2000
        self.assertEqual(two(LINUX_SYS_RENAME, b"/tests/empty", b"/bin/moved"), 0)
        self.assertEqual(one(LINUX_SYS_UNLINK, b"/bin/busybox"), 0)
        state.fsids[0] = 1000
        self.assertEqual(one(LINUX_SYS_UNLINK, b"/bin/ours"), 0)
        state.fsids[0] = 3000
        state.cap_effective = 1 << LINUX_CAP_FOWNER
        self.assertEqual(one(LINUX_SYS_UNLINK, b"/tests/run.sh"), 0)
        self.assertTrue(state.snapshot_dirty)

    def test_snapshot_path_search_permissions(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_EACCES, LINUX_CAP_DAC_READ_SEARCH
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw).return_value
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})
        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path))
        def stat(path, dirfd=LINUX_AT_FDCWD, flags=0):
            return call(LINUX_SYS_NEWFSTATAT, arg0=dirfd, arg1=0x1000, arg2=0x3000,
                        arg3=flags, writable_ranges=((0x3000, 0x4000),), **mem(path))
        def access(path, flags=0):
            return call(LINUX_SYS_FACCESSAT2, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=0, arg3=flags, **mem(path))
        def symlink(target, path):
            return call(LINUX_SYS_SYMLINK, arg0=0x1000, arg1=0x2000,
                        readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                        user_memory={0x1000: target + b"\0", 0x2000: path + b"\0"})
        self.assertEqual(symlink(b"/bin/busybox", b"/tests/absolute"), 0)
        self.assertEqual(symlink(b"../bin/busybox", b"/tests/relative"), 0)
        fd = op(b"/bin/busybox")
        dfd = op(b"/bin", 0x10000)
        self.assertGreaterEqual(min(fd, dfd), 0)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=dfd), 0)
        state.namespace[11] = replace(state.namespace[11], uid=1000, gid=2000, mode=0o040744)
        state.namespace[13] = replace(state.namespace[13], mode=0o100666)
        state.fsids = [1001, 3000]
        state.uids[0], state.gids[0] = 1001, 3000
        state.cap_effective = 0
        state.snapshot_dirty = False
        before = dict(state.namespace)
        for path in (b"/bin/busybox", b"/bin/missing", b"/bin/./busybox",
                     b"/bin/../tests", b"/tests/absolute", b"/tests/relative",
                     b"busybox", b".", b".."):
            self.assertEqual(stat(path), -LINUX_EACCES, path)
        self.assertEqual(stat(b"/bin"), 0)
        self.assertEqual(stat(b"/tests/absolute", flags=0x100), 0)
        self.assertEqual(stat(b"busybox", dirfd=dfd), -LINUX_EACCES)
        self.assertEqual(stat(b"", dirfd=fd, flags=0x1000), 0)
        self.assertEqual(stat(b"/tests", dirfd=dfd), 0)
        self.assertEqual(op(b"/bin/new", 0x40 | 2), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o755, **mem(b"/bin/new")), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(b"/bin/busybox")), -LINUX_EACCES)
        self.assertEqual(access(b"/bin/busybox"), -LINUX_EACCES)
        self.assertEqual(access(b"/bin/busybox", 0x200), -LINUX_EACCES)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)
        state.fsids[0] = 1000
        self.assertEqual(stat(b"/bin/busybox"), 0)
        self.assertEqual(access(b"/bin/busybox"), -LINUX_EACCES)
        self.assertEqual(access(b"/bin/busybox", 0x200), 0)
        state.fsids[0] = 1001
        state.uids[0] = 1000
        self.assertEqual(access(b"/bin/busybox"), 0)
        self.assertEqual(access(b"/bin/busybox", 0x200), -LINUX_EACCES)
        state.uids[0] = 1001
        state.cap_effective = 1 << LINUX_CAP_DAC_READ_SEARCH
        self.assertEqual(stat(b"/tests/relative"), 0)
        self.assertEqual(access(b"/bin/busybox"), -LINUX_EACCES)
        self.assertEqual(access(b"/bin/busybox", 0x200), 0)
        state.cap_effective = 0
        state.namespace[11] = replace(state.namespace[11], mode=0o040754)
        state.groups = [2000]
        self.assertEqual(stat(b"/bin/busybox"), 0)
        self.assertEqual(stat(b"/bin/../tests"), 0)

    def test_snapshot_open_and_truncate_enforce_permissions(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_EACCES, LINUX_CAP_DAC_OVERRIDE, LINUX_CAP_DAC_READ_SEARCH
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o100640)
        state.namespace[11] = replace(state.namespace[11], uid=1000, gid=2000, mode=0o040740)
        state.namespace[12] = replace(state.namespace[12], uid=1000, gid=2000, mode=0o040750)

        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})
        def op(path, flags=0, mode=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=mode, **mem(path)).return_value
        def close(fd):
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)
        def chdir(path):
            return call(LINUX_SYS_CHDIR, arg0=0x1000, **mem(path)).return_value

        fd = op(b"/bin/busybox", 2)
        dfd = op(b"/bin", 0x10000)
        self.assertGreaterEqual(min(fd, dfd), 0)
        state.fsids = [1001, 2000]
        state.cap_effective = 0
        before = dict(state.namespace)
        fds_before = dict(state.fds)
        self.assertEqual(op(b"/bin/sh", 1), -LINUX_EACCES)
        self.assertEqual(op(b"/bin/busybox", 2 | 0x200), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_TRUNCATE, arg0=0x1000, arg1=0,
                              **mem(b"/bin/busybox")).return_value, -LINUX_EACCES)
        self.assertEqual(op(b"/tests/new", 0x40 | 2, 0o600), -LINUX_EACCES)
        self.assertEqual(chdir(b"/bin"), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=dfd).return_value, -LINUX_EACCES)
        self.assertEqual(state.cwd_inode, 2)
        self.assertEqual(state.namespace, before)
        self.assertEqual(state.fds, fds_before)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(op(b"/bin/busybox"), -LINUX_EACCES)
        # Directory read alone permits enumeration, not lookup of children.
        close(op(b"/bin", 0x10000))
        state.namespace[11] = replace(state.namespace[11], mode=0o040750)
        close(op(b"/bin/busybox"))
        # A prior open grants ongoing I/O even after credentials change.
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=2).return_value, 0)
        self.assertEqual(state.namespace[13].data, before[13].data[:2])
        state.fsids = [1001, 3000]
        self.assertEqual(op(b"/bin/busybox"), -LINUX_EACCES)
        self.assertEqual(op(b"/bin", 0x10000), -LINUX_EACCES)
        state.groups = [2000]
        close(op(b"/bin/busybox"))
        state.groups = []
        state.cap_effective = 1 << LINUX_CAP_DAC_READ_SEARCH
        close(op(b"/bin/busybox"))
        self.assertEqual(op(b"/bin/busybox", 1), -LINUX_EACCES)
        self.assertEqual(chdir(b"/bin"), 0)
        self.assertEqual(state.cwd_inode, 11)
        self.assertEqual(op(b"/tests/new", 0x40 | 2, 0), -LINUX_EACCES)
        state.cap_effective = 1 << LINUX_CAP_DAC_OVERRIDE
        close(op(b"/bin/busybox", 2))
        state.cap_effective = 0
        state.fsids = [1000, 2000]
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=dfd).return_value, 0)
        close(op(b"busybox", 2, dirfd=dfd))
        self.assertEqual(call(LINUX_SYS_TRUNCATE, arg0=0x1000, arg1=1,
                              **mem(b"/bin/busybox")).return_value, 0)
        created = op(b"/tests/new", 0x40 | 2, 0)
        self.assertGreaterEqual(created, 0)
        new_inode = ext4_namespace_lookup(state.namespace, 2, b"/tests/new")
        self.assertEqual(state.namespace[new_inode].mode, 0o100000)
        self.assertEqual(op(b"/tests/new"), -LINUX_EACCES)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=created, arg1=1).return_value, 0)
        close(created)
        close(fd)
        close(dfd)

    def test_snapshot_chown_credentials_and_shared_metadata(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_CAP_CHOWN
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o106750)
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})
        def chown(path, uid=-1, gid=-1, dirfd=None, flags=None, nofollow=False):
            if dirfd is None and flags is None:
                return call(LINUX_SYS_LCHOWN if nofollow else LINUX_SYS_CHOWN,
                            arg0=0x1000, arg1=uid, arg2=gid, **mem(path)).return_value
            return call(LINUX_SYS_FCHOWNAT, arg0=LINUX_AT_FDCWD if dirfd is None else dirfd,
                        arg1=0x1000, arg2=uid, arg3=gid, arg4=flags or 0, **mem(path)).return_value
        def op(path, flags=0):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000, arg2=flags,
                        **mem(path)).return_value
        def stat(fd):
            r = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000, writable_ranges=((0x3000, 0x4000),))
            self.assertEqual(r.return_value, 0)
            return struct.unpack_from("<III", r.output, 24)
        def attrs(inode):
            n = state.namespace[inode]
            return n.mode, n.uid, n.gid

        fd = op(b"/bin/busybox")
        dfd = op(b"/bin", 0x10000)
        self.assertGreaterEqual(min(fd, dfd), 0)
        self.assertEqual(call(LINUX_SYS_LINK, arg0=0x1000, arg1=0x2000,
                              readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                              user_memory={0x1000: b"/bin/busybox\0", 0x2000: b"/tests/alias\0"}).return_value, 0)
        alias_fd = op(b"/tests/alias")
        self.assertGreaterEqual(alias_fd, 0)
        original = state.namespace[13]
        state.snapshot_dirty = False
        self.assertEqual(chown(b"/bin/busybox"), 0)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(chown(b"/bin/sh", 1001, 2001), 0)
        self.assertEqual(attrs(13), (0o100750, 1001, 2001))
        self.assertEqual(stat(fd), attrs(13))
        self.assertEqual(stat(alias_fd), attrs(13))
        self.assertEqual(state.namespace[13], replace(original, uid=1001, gid=2001, mode=0o100750))
        self.assertTrue(state.snapshot_dirty)
        self.assertEqual(chown(b"/bin/sh", 123, 456, nofollow=True), 0)
        link_inode = next(n.inode for n in state.namespace.values() if n.name == b"sh")
        self.assertEqual(attrs(link_inode)[1:], (123, 456))
        self.assertEqual(attrs(13)[1:], (1001, 2001))
        self.assertEqual(chown(b"/bin/sh", -1, 789, flags=0x100), 0)
        self.assertEqual(attrs(link_inode)[1:], (123, 789))
        self.assertEqual(chown(b"busybox", -1, 2002, dfd), 0)
        self.assertEqual(chown(b"", 1002, -1, fd, 0x1000), 0)
        self.assertEqual(stat(fd), (0o100750, 1002, 2002))
        self.assertEqual(chown(b"", 55, 66, dfd, 0x1000), 0)
        self.assertEqual(stat(dfd)[1:], (55, 66))
        self.assertEqual(chown(b"", 77, 88, LINUX_AT_FDCWD, 0x1000), 0)
        self.assertEqual(attrs(2)[1:], (77, 88))
        self.assertEqual(chown(b"/bin/busybox", flags=0x400), -LINUX_EINVAL)
        self.assertEqual(chown(b"busybox", dirfd=-1), -LINUX_EBADF)
        self.assertEqual(chown(b"/bin/busybox", dirfd=-1), 0)
        self.assertEqual(chown(b"/bin/absent"), -LINUX_ENOENT)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=99, arg1=-1, arg2=-1).return_value, -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=1, arg1=-1, arg2=-1).return_value, 0)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=1, arg1=1, arg2=1).return_value, -LINUX_EPERM)

        state.cap_effective = 0
        state.fsids = [1003, 3000]
        state.snapshot_dirty = False
        before = dict(state.namespace)
        self.assertEqual(chown(b"/bin/busybox", 1002, -1), -LINUX_EPERM)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)
        state.fsids[0] = 1002
        self.assertEqual(chown(b"/bin/busybox", 1003, -1), -LINUX_EPERM)
        self.assertEqual(chown(b"/bin/busybox", -1, 3001), -LINUX_EPERM)
        self.assertEqual(chown(b"/bin/busybox", -1, 2002), 0)
        self.assertEqual(chown(b"/bin/busybox", -1, 3000), 0)
        state.groups = [3001]
        self.assertEqual(chown(b"/bin/busybox", -1, 3001), 0)
        self.assertEqual(stat(alias_fd), (0o100750, 1002, 3001))
        state.cap_effective = 1 << LINUX_CAP_CHOWN
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=(1 << 32) | fd, arg1=1004, arg2=4000).return_value, 0)
        self.assertEqual(stat(fd), (0o100750, 1004, 4000))

        # Non-executable setgid is preserved; directory special bits survive.
        state.cap_effective = (1 << 32) - 1
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=fd, arg1=0o2640).return_value, 0)
        self.assertEqual(chown(b"/bin/busybox", -1, 4001), 0)
        self.assertEqual(stat(fd), (0o102640, 1004, 4001))
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=dfd, arg1=0o2770).return_value, 0)
        self.assertEqual(chown(b"/bin", 1, 2), 0)
        self.assertEqual(stat(dfd), (0o042770, 1, 2))
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(b"/tests/alias")).return_value, 0)
        self.assertEqual(call(LINUX_SYS_FCHOWN, arg0=alias_fd, arg1=1005, arg2=-1).return_value, 0)
        self.assertEqual(stat(fd), (0o102640, 1005, 4001))
        self.assertEqual(stat(alias_fd), stat(fd))

    def test_snapshot_chmod_modes_credentials_and_aliases(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_CAP_FOWNER, LINUX_CAP_FSETID, LINUX_EACCES
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o100640)
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})
        def chmod(path, mode, dirfd=None, flags=None):
            if dirfd is None and flags is None:
                return call(LINUX_SYS_CHMOD, arg0=0x1000, arg1=mode, **mem(path)).return_value
            return call(LINUX_SYS_FCHMODAT if flags is None else LINUX_SYS_FCHMODAT2,
                        arg0=LINUX_AT_FDCWD if dirfd is None else dirfd, arg1=0x1000,
                        arg2=mode, arg3=flags or 0, **mem(path)).return_value
        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags, **mem(path)).return_value
        def stat(fd):
            r = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000, writable_ranges=((0x3000, 0x4000),))
            self.assertEqual(r.return_value, 0)
            return struct.unpack_from("<QIIII", r.output, 16)
        def mode(inode):
            return state.namespace[inode].mode
        fd = op(b"/bin/busybox")
        dfd = op(b"/bin", 0x10000)
        self.assertGreaterEqual(min(fd, dfd), 0)
        self.assertEqual(call(LINUX_SYS_LINK, arg0=0x1000, arg1=0x2000,
                              readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                              user_memory={0x1000: b"/bin/busybox\0", 0x2000: b"/tests/alias\0"}).return_value, 0)
        alias_fd = op(b"/tests/alias")
        self.assertGreaterEqual(alias_fd, 0)
        old_node = state.namespace[13]
        state.snapshot_dirty = False
        self.assertEqual(chmod(b"/bin/busybox", 0o640), 0)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(chmod(b"/bin/sh", 0o040755), 0)
        self.assertEqual(mode(13), 0o100755)
        self.assertEqual(stat(fd)[1], 0o100755)
        self.assertEqual(stat(alias_fd)[1], 0o100755)
        self.assertEqual(state.namespace[13], replace(old_node, mode=0o100755))
        self.assertTrue(state.snapshot_dirty)
        self.assertEqual(chmod(b"busybox", 0o600, dfd), 0)
        self.assertEqual(mode(13), 0o100600)
        self.assertEqual(chmod(b"/bin/sh", 0o777, flags=0x100), -LINUX_EOPNOTSUPP)
        self.assertEqual(chmod(b"/bin/busybox", 0o755, flags=0x200), -LINUX_EINVAL)
        self.assertEqual(chmod(b"/bin/absent", 0o755), -LINUX_ENOENT)
        self.assertEqual(chmod(b"busybox", 0o755, -1), -LINUX_EBADF)
        self.assertEqual(chmod(b"/bin/busybox", 0o640, -1), 0)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=1, arg1=0o777).return_value, -LINUX_EPERM)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=99, arg1=0o777).return_value, -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=LINUX_AT_FDCWD, arg1=0o777).return_value, -LINUX_EBADF)
        self.assertEqual(chmod(b"", 0o700, fd, 0x1000), 0)
        self.assertEqual(mode(13), 0o100700)
        self.assertEqual(chmod(b"", 0o750, dfd, 0x1000), 0)
        self.assertEqual(mode(11), 0o040750)
        self.assertEqual(stat(dfd)[1], 0o040750)
        self.assertEqual(chmod(b"", 0o755, LINUX_AT_FDCWD, 0x1000), 0)
        self.assertEqual(mode(2), 0o040755)
        # Keep search available while testing ownership of the final inode.
        self.assertEqual(chmod(b"/bin", 0o751), 0)
        # The alias-removal case also needs write/search on its parent.
        self.assertEqual(chmod(b"/tests", 0o777), 0)
        state.fsids = [1001, 3000]
        state.cap_effective = 0
        state.snapshot_dirty = False
        before = dict(state.namespace)
        self.assertEqual(chmod(b"/bin/busybox", 0o777), -LINUX_EPERM)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)
        state.fsids[0] = 1000
        self.assertEqual(chmod(b"/bin/busybox", 0o6750), 0)
        self.assertEqual(mode(13), 0o104750)
        state.groups = [2000]
        self.assertEqual(chmod(b"/bin/busybox", 0o2750), 0)
        self.assertEqual(mode(13), 0o102750)
        state.groups = []
        state.cap_effective = 1 << LINUX_CAP_FSETID
        self.assertEqual(chmod(b"/bin/busybox", 0o2751), 0)
        self.assertEqual(mode(13), 0o102751)
        state.fsids[0] = 1001
        self.assertEqual(chmod(b"/bin/busybox", 0o600), -LINUX_EPERM)
        state.cap_effective = 1 << LINUX_CAP_FOWNER
        self.assertEqual(chmod(b"/bin/busybox", 0o2750), 0)
        self.assertEqual(mode(13), 0o100750)
        state.cap_effective = 0
        state.fsids[0] = 1000
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(b"/tests/alias")).return_value, 0)
        self.assertEqual(call(LINUX_SYS_FCHMOD, arg0=(1 << 32) | alias_fd, arg1=0o644).return_value, 0)
        self.assertEqual(stat(fd)[1], 0o100644)
        self.assertEqual(stat(alias_fd)[1], 0o100644)
        self.assertEqual(call(21, arg0=0x1000, arg1=1, **mem(b"/bin/busybox")).return_value, -LINUX_EACCES)

    def test_snapshot_access_credentials_and_descriptors(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_EACCES, LINUX_CAP_DAC_OVERRIDE, LINUX_CAP_DAC_READ_SEARCH
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.namespace[13] = replace(state.namespace[13], uid=1000, gid=2000, mode=0o100640)
        state.namespace[11] = replace(state.namespace[11], uid=1000, gid=2000, mode=0o040000)

        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw).return_value
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})
        def access(path, mode=0, dirfd=None, flags=None):
            if dirfd is None and flags is None:
                return call(21, arg0=0x1000, arg1=mode, **mem(path))
            dirfd = LINUX_AT_FDCWD if dirfd is None else dirfd
            return call(269 if flags is None else LINUX_SYS_FACCESSAT2,
                        arg0=dirfd, arg1=0x1000, arg2=mode, arg3=flags or 0, **mem(path))

        fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                  arg2=0, **mem(b"/bin/busybox"))
        directory = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                         arg2=0x10000, **mem(b"/bin"))
        self.assertGreaterEqual(min(fd, directory), 0)
        before = dict(state.namespace)
        self.assertEqual(access(b"/bin/busybox", 6), 0)
        self.assertEqual(access(b"/bin/busybox", 1), -LINUX_EACCES)
        self.assertEqual(access(b"/bin", 7), 0)
        self.assertEqual(access(b"/bin/sh", 4), 0)
        self.assertEqual(access(b"/bin/sh", 1), -LINUX_EACCES)
        self.assertEqual(access(b"/bin/sh", 1, flags=0x100), 0)
        self.assertEqual(access(b"/bin/absent"), -LINUX_ENOENT)
        self.assertEqual(access(b"/bin/busybox", 8), -LINUX_EINVAL)
        self.assertEqual(access(b"/bin/busybox", flags=0x400), -LINUX_EINVAL)
        self.assertEqual(access(b"/bin/busybox", dirfd=-1), 0)
        self.assertEqual(access(b"busybox", dirfd=-1), -LINUX_EBADF)
        self.assertEqual(access(b"busybox", dirfd=fd), -LINUX_ENOTDIR)
        self.assertEqual(access(b"busybox", dirfd=directory), 0)
        self.assertEqual(access(b"", dirfd=fd), -LINUX_ENOENT)
        self.assertEqual(access(b"", 4, fd, 0x1000), 0)
        self.assertEqual(access(b"", 1, directory, 0x1000), 0)
        self.assertEqual(access(b"", 0, LINUX_AT_FDCWD, 0x1000), 0)
        self.assertEqual(access(b"", 0, -1, 0x1000), -LINUX_EBADF)
        self.assertEqual(call(LINUX_SYS_FACCESSAT2, arg0=fd, arg1=0x9000,
                              arg2=4, arg3=0x1000), -LINUX_EFAULT)

        # Permit owner/group search for the final-inode permission cases.
        state.namespace[11] = replace(state.namespace[11], mode=0o040110)
        before = dict(state.namespace)
        # Real IDs ignore effective DAC caps for a nonroot real UID.
        state.uids[0], state.gids[0] = 1000, 3000
        self.assertEqual(access(b"/bin/busybox", 6), 0)
        self.assertEqual(access(b"/bin/busybox", 1), -LINUX_EACCES)
        state.uids[0], state.gids[0] = 1001, 2000
        self.assertEqual(access(b"/bin/busybox", 4), 0)
        self.assertEqual(access(b"/bin/busybox", 2), -LINUX_EACCES)
        state.gids[0] = 3000
        self.assertEqual(access(b"/bin/busybox", 4), -LINUX_EACCES)
        state.groups = [2000]
        self.assertEqual(access(b"/bin/busybox", 4), 0)
        self.assertEqual(access(b"/bin/busybox", 2), -LINUX_EACCES)

        # AT_EACCESS uses filesystem IDs and effective capabilities.
        state.fsids = [1000, 3000]
        state.cap_effective = 0
        self.assertEqual(access(b"/bin/busybox", 2, flags=0x200), 0)
        self.assertEqual(access(b"/bin/busybox", 2), -LINUX_EACCES)
        state.fsids = [1001, 3000]
        state.groups = []
        self.assertEqual(access(b"/bin/busybox", 4, flags=0x200), -LINUX_EACCES)
        state.cap_effective = 1 << LINUX_CAP_DAC_READ_SEARCH
        self.assertEqual(access(b"/bin/busybox", 4, flags=0x200), 0)
        self.assertEqual(access(b"/bin/busybox", 2, flags=0x200), -LINUX_EACCES)
        self.assertEqual(access(b"/bin", 5, flags=0x200), 0)
        self.assertEqual(access(b"/bin", 2, flags=0x200), -LINUX_EACCES)
        state.cap_effective = 1 << LINUX_CAP_DAC_OVERRIDE
        self.assertEqual(access(b"/bin/busybox", 6, flags=0x200), 0)
        self.assertEqual(access(b"/bin/busybox", 1, flags=0x200), -LINUX_EACCES)
        state.uids[0] = 0
        state.cap_permitted = 0
        self.assertEqual(access(b"/bin/busybox", 4), -LINUX_EACCES)
        state.cap_permitted = 1 << LINUX_CAP_DAC_OVERRIDE
        self.assertEqual(access(b"/bin/busybox", 4), 0)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)

    def test_snapshot_symlink_create_read_and_resolve(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"})
        def create(target, path, dirfd=None):
            args = dict(readable_ranges=((0x1000, 0x2000), (0x2000, 0x3000)),
                        user_memory={0x1000: target + b"\0", 0x2000: path + b"\0"})
            if dirfd is None:
                return call(LINUX_SYS_SYMLINK, arg0=0x1000, arg1=0x2000, **args).return_value
            return call(LINUX_SYS_SYMLINKAT, arg0=0x1000, arg1=dirfd, arg2=0x2000, **args).return_value
        def readlink(path, count=4096, dirfd=None, buffer=0x3000):
            args = dict(writable_ranges=((0x3000, 0x4000),), **mem(path))
            if dirfd is None:
                return call(89, arg0=0x1000, arg1=buffer, arg2=count, **args)
            return call(267, arg0=dirfd, arg1=0x1000, arg2=buffer, arg3=count, **args)
        def lookup(path, follow=False):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=follow)

        directory = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                         arg2=0x10000, **mem(b"/tests")).return_value
        self.assertGreaterEqual(directory, 0)
        self.assertEqual(create(b"../bin/busybox", b"relative", directory), 0)
        self.assertEqual(create(b"/bin", b"/tests/absolute"), 0)
        self.assertEqual(create(b"missing", b"/tests/dangling"), 0)
        self.assertEqual(create(b"cycle", b"/tests/cycle"), 0)
        ino = lookup(b"/tests/relative")
        self.assertGreater(ino, 0)
        node = state.namespace[ino]
        self.assertEqual((node.kind, node.mode, node.nlink, node.data),
                         (7, 0o120777, 1, b"../bin/busybox"))
        self.assertEqual(lookup(b"/tests/relative", True), 13)
        self.assertEqual(lookup(b"/tests/absolute/busybox", True), 13)
        self.assertEqual(lookup(b"/tests/dangling", True), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/tests/cycle", True), -40)
        result = readlink(b"relative", 4, directory)
        self.assertEqual((result.return_value, result.output), (4, b"../b"))
        result = readlink(b"/tests/dangling")
        self.assertEqual((result.return_value, result.output), (7, b"missing"))
        result = readlink(b"/bin/sh")
        self.assertEqual((result.return_value, result.output), (7, b"busybox"))
        self.assertEqual(readlink(b"/tests/relative", 0).return_value, -LINUX_EINVAL)
        self.assertEqual(readlink(b"/bin/busybox").return_value, -LINUX_EINVAL)
        self.assertEqual(readlink(b"/tests/relative", buffer=0x4000).return_value, -LINUX_EFAULT)
        before = dict(state.namespace)
        self.assertEqual(create(b"other", b"/tests/dangling"), -LINUX_EEXIST)
        self.assertEqual(create(b"", b"/tests/empty"), -LINUX_ENOENT)
        self.assertEqual(create(b"a" * 4096, b"/tests/long"), -LINUX_ENAMETOOLONG)
        self.assertEqual(create(b"x", b"/tests/trailing/"), -LINUX_ENOENT)
        self.assertEqual(create(b"x", b"new", -1), -LINUX_EBADF)
        self.assertEqual(state.namespace, before)
        self.assertEqual(call(LINUX_SYS_UNLINK, arg0=0x1000,
                              **mem(b"/tests/relative")).return_value, 0)
        self.assertEqual(lookup(b"/tests/relative"), -LINUX_ENOENT)
        self.assertEqual(create(b"x", b"/tests/reused"), 0)
        self.assertEqual(lookup(b"/tests/reused"), ino)
        result = readlink(b"/tests/reused")
        self.assertEqual((result.return_value, result.output), (1, b"x"))

    def test_snapshot_symlink_creation_transactional_growth(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory

        records, blocks = tree()
        record = bytearray(records[15])
        struct.pack_into("<H", record, 26, 15)
        records[15] = bytes(record)
        blocks[(12, 0)] = directory(12, 2, *((15, bytes([65 + i]) * 255, 1) for i in range(15)))
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        name = b"z" * 255
        target = b"a" * 4095
        def create():
            return self._dispatch(state, syscall_number=LINUX_SYS_SYMLINK, arg0=0x1000, arg1=0x2000,
                                  readable_ranges=((0x1000, 0x2000), (0x2000, 0x2200)),
                                  user_memory={0x1000: target + b"\0",
                                               0x2000: b"/tests/" + name + b"\0"}).return_value
        before = dict(state.namespace)
        # Complete exhaustion prevents parent relocation.
        state.snapshot_used = EXT4_CACHE_BYTES
        self.assertEqual(create(), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, before)
        self.assertFalse(state.snapshot_dirty)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        state.snapshot_used = EXT4_CACHE_BYTES - 8192
        # Pin realistic original offsets before simulating a full arena.
        state.snapshot_offsets = state._snapshot_layout()
        old_parent_offset = state.snapshot_offsets[12]
        self.assertEqual(create(), 0)
        self.assertEqual(len(state.namespace[12].data), 8192)
        ino = ext4_namespace_lookup(state.namespace, 2, b"/tests/" + name)
        self.assertEqual(state.namespace[ino].data, target)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertEqual(state.snapshot_capacities[ino], 4096)
        self.assertEqual(state.snapshot_offsets[ino], old_parent_offset)

    def test_snapshot_hard_links_share_inode_and_lifetime(self) -> None:
        from dataclasses import replace
        from elf64_model import LINUX_CAP_DAC_READ_SEARCH, LINUX_EMLINK, LINUX_EXDEV
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        def call(n, **kw):
            return self._dispatch(state, syscall_number=n, **kw)
        def mem(path):
            return dict(readable_ranges=((0x1000, 0x1200),), user_memory={0x1000: path + b"\0"})
        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path)).return_value
        def link(old, new, oldfd=LINUX_AT_FDCWD, newfd=LINUX_AT_FDCWD, flags=None):
            args = dict(readable_ranges=((0x1000, 0x1200), (0x2000, 0x2200)),
                        user_memory={0x1000: old + b"\0", 0x2000: new + b"\0"})
            if flags is None:
                return call(LINUX_SYS_LINK, arg0=0x1000, arg1=0x2000, **args).return_value
            return call(LINUX_SYS_LINKAT, arg0=oldfd, arg1=0x1000, arg2=newfd,
                        arg3=0x2000, arg4=flags, **args).return_value
        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)
        def stat(fd):
            result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=0x3000,
                          writable_ranges=((0x3000, 0x4000),))
            self.assertEqual(result.return_value, 0)
            return struct.unpack_from("<QQ", result.output, 8)
        def unlink(path):
            return call(LINUX_SYS_UNLINK, arg0=0x1000, **mem(path)).return_value

        src_fd = op(b"/bin/busybox", 2)
        src_dir = op(b"/bin", 0x10000)
        dst_dir = op(b"/tests", 0x10000)
        self.assertGreaterEqual(min(src_fd, src_dir, dst_dir), 0)
        nodes = len(state.namespace)
        links = state.namespace[13].nlink
        self.assertEqual(link(b"/bin/busybox", b"/tests/alias"), 0)
        self.assertEqual(link(b"busybox", b"second", src_dir, dst_dir, 0), 0)
        self.assertEqual(link(b"", b"third", src_fd, dst_dir, 0x1000), 0)
        self.assertEqual(len(state.namespace), nodes)
        self.assertEqual(stat(src_fd), (13, links + 3))
        alias_fd = op(b"alias", dirfd=dst_dir)
        self.assertGreaterEqual(alias_fd, 0)
        self.assertEqual(stat(alias_fd), (13, links + 3))
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=src_fd, arg1=0x1000, arg2=1,
                              readable_ranges=((0x1000, 0x1001),),
                              user_memory={0x1000: b"Z"}).return_value, 1)
        result = call(LINUX_SYS_READ, arg0=alias_fd, arg1=0x3000, arg2=5,
                      writable_ranges=((0x3000, 0x4000),))
        self.assertEqual((result.return_value, result.output), (5, b"ZLF!!"))
        self.assertEqual(unlink(b"/bin/busybox"), 0)
        self.assertEqual(lookup(b"/bin/busybox"), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/tests/second"), 13)
        self.assertEqual(stat(src_fd), (13, links + 2))
        self.assertEqual(stat(alias_fd), (13, links + 2))

        # link leaves final symlinks intact unless AT_SYMLINK_FOLLOW is set.
        self.assertEqual(link(b"/bin/sh", b"/tests/symlink-alias"), 0)
        self.assertEqual(lookup(b"/tests/symlink-alias"), 14)
        self.assertEqual(link(b"/bin/sh", b"/tests/dangling-follow", flags=0x400), -LINUX_ENOENT)
        self.assertEqual(link(b"/tests/alias", b"/bin/busybox"), 0)
        self.assertEqual(link(b"/bin/sh", b"/tests/followed", flags=0x400), 0)
        self.assertEqual(lookup(b"/tests/followed"), 13)

        before = dict(state.namespace)
        self.assertEqual(link(b"/tests/alias", b"/tests/second"), -LINUX_EEXIST)
        self.assertEqual(link(b"/bin", b"/tests/dir-link"), -LINUX_EPERM)
        self.assertEqual(link(b"/tests/alias", b"/tests/new/"), -LINUX_ENOENT)
        self.assertEqual(link(b"/tests/alias", b"/"), -LINUX_EEXIST)
        self.assertEqual(link(b"alias", b"new", dst_dir, -1, 0), -LINUX_EBADF)
        self.assertEqual(link(b"", b"/tests/new", -1, flags=0x1000), -LINUX_EBADF)
        self.assertEqual(link(b"", b"/tests/new", 0, flags=0x1000), -LINUX_EXDEV)
        self.assertEqual(link(b"", b"/tests/new", dst_dir, flags=0x1000), -LINUX_EPERM)
        self.assertEqual(link(b"/tests/alias", b"/tests/new", flags=1), -LINUX_EINVAL)
        self.assertEqual(state.namespace, before)
        saved_cap = state.cap_effective
        state.cap_effective &= ~(1 << LINUX_CAP_DAC_READ_SEARCH)
        self.assertEqual(link(b"", b"/tests/new", src_fd, flags=0x1000), -LINUX_ENOENT)
        state.cap_effective = saved_cap
        state.namespace[13] = replace(state.namespace[13], nlink=65000)
        self.assertEqual(link(b"/tests/alias", b"/tests/new"), -LINUX_EMLINK)
        self.assertEqual(lookup(b"/tests/new"), -LINUX_ENOENT)
        state.namespace[13] = before[13]

        fresh_fd = op(b"/tests/fresh", 0xC2)
        self.assertGreaterEqual(fresh_fd, 0)
        fresh_inode = stat(fresh_fd)[0]
        self.assertEqual(unlink(b"/tests/fresh"), 0)
        self.assertEqual(stat(fresh_fd), (fresh_inode, 0))
        self.assertEqual(link(b"", b"/tests/resurrected", fresh_fd, flags=0x1000), -LINUX_ENOENT)
        self.assertEqual(lookup(b"/tests/resurrected"), -LINUX_ENOENT)

    def test_snapshot_hard_link_growth_and_enospc(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory

        records, blocks = tree()
        record = bytearray(records[15])
        struct.pack_into("<H", record, 26, 15)
        records[15] = bytes(record)
        blocks[(12, 0)] = directory(12, 2, *((15, bytes([65 + i]) * 255, 1) for i in range(15)))
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        name = b"z" * 255
        def link():
            return self._dispatch(state, syscall_number=LINUX_SYS_LINK, arg0=0x1000, arg1=0x2000,
                                  readable_ranges=((0x1000, 0x1200), (0x2000, 0x2200)),
                                  user_memory={0x1000: b"/bin/busybox\0",
                                               0x2000: b"/tests/" + name + b"\0"}).return_value
        state.snapshot_used = EXT4_CACHE_BYTES
        before = dict(state.namespace)
        self.assertEqual(link(), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, before)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertFalse(state.snapshot_dirty)
        state.snapshot_used = None
        self.assertEqual(link(), 0)
        self.assertEqual(len(state.namespace[12].data), 8192)
        self.assertEqual(len(state.namespace), len(before))
        self.assertEqual(state.namespace[13].nlink, before[13].nlink + 1)
        self.assertEqual(ext4_namespace_lookup(state.namespace, 2, b"/tests/" + name), 13)
        self.assertEqual(ext4_namespace_lookup(state.namespace, 2, b"/bin/busybox"), 13)

    def test_snapshot_rename_growth_and_enospc(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory

        records, blocks = tree()
        # Fill the destination directory with long hard-link names.
        record = bytearray(records[15])
        struct.pack_into("<H", record, 26, 15)
        records[15] = bytes(record)
        entries = [(15, bytes([65 + i]) * 255, 1) for i in range(15)]
        blocks[(12, 0)] = directory(12, 2, *entries)
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        def move(name):
            return self._dispatch(state, syscall_number=LINUX_SYS_RENAME, arg0=0x1000, arg1=0x2000,
                                  readable_ranges=((0x1000, 0x1100), (0x2000, 0x2200)),
                                  user_memory={0x1000: b"/bin/busybox\0",
                                               0x2000: b"/tests/" + name + b"\0"}).return_value
        name = b"z" * 255
        state.snapshot_used = EXT4_CACHE_BYTES
        before = dict(state.namespace)
        self.assertEqual(move(name), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, before)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertFalse(state.snapshot_dirty)
        state.snapshot_used = None
        self.assertEqual(move(name), 0)
        self.assertEqual(len(state.namespace[12].data), 8192)
        self.assertEqual(ext4_namespace_lookup(state.namespace, 2, b"/tests/" + name), 13)
        self.assertEqual(ext4_namespace_lookup(state.namespace, 2, b"/bin/busybox"), -LINUX_ENOENT)

    def test_snapshot_reclaims_adjacent_relocation_ranges(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path):
            fd = call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                      arg2=0xC2, arg3=0o600,
                      readable_ranges=((0x1000, 0x2000),),
                      user_memory={0x1000: path + b"\0"}).return_value
            self.assertGreaterEqual(fd, 0)
            return fd, ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        def trunc(fd, size):
            return call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=size).return_value

        first, a = op(b"/m410-a")
        second, b = op(b"/m410-b")
        for fd in (first, second):
            self.assertEqual(trunc(fd, 8192), 0)
            self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=3,
                                  readable_ranges=((0x2000, 0x2003),),
                                  user_memory={0x2000: b"old"}).return_value, 3)
        original = state.snapshot_offsets[a]
        self.assertEqual(state.snapshot_offsets[b], original + 8192)
        self.assertEqual(trunc(first, 16384), 0)
        self.assertEqual(trunc(second, 16384), 0)
        self.assertEqual(state.snapshot_free_blocks,
                         set(range(original // 4096, original // 4096 + 4)))
        for inode in (a, b):
            self.assertEqual(state.namespace[inode].data, b"old" + bytes(16381))
        third, c = op(b"/m410-c")
        state.snapshot_used = EXT4_CACHE_BYTES
        before = (state.snapshot_offsets.copy(), state.snapshot_free_blocks.copy(),
                  state.snapshot_capacities.copy(), state.namespace.copy())
        self.assertEqual(trunc(third, 20480), -LINUX_ENOSPC)
        self.assertEqual((state.snapshot_offsets, state.snapshot_free_blocks,
                          state.snapshot_capacities, state.namespace), before)
        self.assertEqual(trunc(third, 16384), 0)
        self.assertEqual(state.snapshot_offsets[c], original)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertFalse(state.snapshot_free_blocks)
        self.assertEqual(state.namespace[c].data, bytes(16384))
        for inode in (a, b):
            self.assertEqual(state.namespace[inode].data, b"old" + bytes(16381))

    def test_snapshot_reuses_backing_without_exposing_stale_data(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0xC2):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=flags, arg3=0o600, **mem(path)).return_value

        def remove(path, directory=False):
            return call(LINUX_SYS_UNLINKAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=0x200 if directory else 0, **mem(path)).return_value

        def close(fd):
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        fd = op(b"/m409")
        ino = lookup(b"/m409")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192).return_value, 0)
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=3,
                              readable_ranges=((0x2000, 0x2003),),
                              user_memory={0x2000: b"old"}).return_value, 3)
        self.assertEqual(remove(b"/m409"), 0)
        close(fd)
        # No room for another reservation, yet the old 8 KiB is reusable.
        state.snapshot_used = EXT4_CACHE_BYTES
        for _ in range(3):
            fd = op(b"/m409")
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(lookup(b"/m409"), ino)
            self.assertEqual(state.namespace[ino].data, b"")
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192).return_value, 0)
            self.assertEqual(state.namespace[ino].data, bytes(8192))
            self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8193).return_value, -LINUX_ENOSPC)
            self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
            close(fd)
            self.assertEqual(remove(b"/m409"), 0)
        self.assertEqual(call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o755,
                              **mem(b"/m409")).return_value, 0)
        self.assertEqual(lookup(b"/m409"), ino)
        self.assertEqual(lookup(b"/m409/.."), 2)
        self.assertEqual(state.snapshot_capacities[ino], 8192)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertEqual(remove(b"/m409", True), 0)
        fd = op(b"/m409")
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192).return_value, 0)
        self.assertEqual(state.namespace[ino].data, bytes(8192))
        close(fd)

    def test_snapshot_reuse_unpinned_inode_rows(self) -> None:
        from ext4_model import EXT4_CACHE_MAX_NODES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path)).return_value

        def remove(path, directory=False):
            return call(LINUX_SYS_UNLINKAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=0x200 if directory else 0, **mem(path)).return_value

        def mkdir(path):
            return call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o755, **mem(path)).return_value

        def close(fd):
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        fd = op(b"/old", 0xC2)
        old = lookup(b"/old")
        self.assertEqual(call(LINUX_SYS_WRITE, arg0=fd, arg1=0x2000, arg2=3,
                              readable_ranges=((0x2000, 0x2003),),
                              user_memory={0x2000: b"old"}).return_value, 3)
        duplicate = call(LINUX_SYS_DUP, arg0=fd).return_value
        self.assertEqual(remove(b"/old"), 0)
        close(fd)
        newfd = op(b"/new", 0xC2)
        new = lookup(b"/new")
        self.assertNotEqual(new, old)
        close(newfd)
        self.assertEqual(state.namespace[old].data, b"old")
        close(duplicate)
        used = state.snapshot_used
        for _ in range(EXT4_CACHE_MAX_NODES + 10):
            fd = op(b"/m408-reuse", 0xC2)
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(lookup(b"/m408-reuse"), old)
            self.assertEqual(state.namespace[old].data, b"")
            self.assertEqual(state.snapshot_capacities[old], 4096)
            close(fd)
            self.assertEqual(remove(b"/m408-reuse"), 0)
        self.assertEqual(state.snapshot_used, used)
        self.assertEqual(lookup(b"/new"), new)

        # A detached descendant's ".." still references its parent, even
        # after both names are gone. Neither row may be overwritten.
        self.assertEqual(mkdir(b"/parent"), 0)
        parent = lookup(b"/parent")
        self.assertEqual(mkdir(b"/parent/child"), 0)
        child = lookup(b"/parent/child")
        childfd = op(b"/parent/child", 0x10000)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=childfd).return_value, 0)
        self.assertEqual(remove(b"/parent/child", True), 0)
        self.assertEqual(remove(b"/parent", True), 0)
        close(childfd)
        fd = op(b"/other", 0xC2)
        self.assertNotIn(lookup(b"/other"), (parent, child))
        close(fd)
        self.assertEqual(ext4_namespace_lookup(state.namespace, child, b".."), parent)
        self.assertEqual(call(LINUX_SYS_CHDIR, arg0=0x1000, **mem(b"/")).return_value, 0)
        fd = op(b"/reuse-child", 0xC2)
        self.assertEqual(lookup(b"/reuse-child"), child)
        close(fd)
        fd = op(b"/reuse-parent", 0xC2)
        self.assertEqual(lookup(b"/reuse-parent"), parent)
        close(fd)

    def test_snapshot_rmdir_detaches_empty_directory(self) -> None:
        from ext4_model import ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path)).return_value

        def mkdir(path, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_MKDIRAT, arg0=dirfd, arg1=0x1000,
                        arg2=0o755, **mem(path)).return_value

        def rmdir(path, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_UNLINKAT, arg0=dirfd, arg1=0x1000,
                        arg2=0x200, **mem(path)).return_value

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        parent = op(b"/tests", 0x10000)
        links = state.namespace[12].nlink
        self.assertEqual(rmdir(b"/"), -16)
        self.assertEqual(rmdir(b"/tests/."), -LINUX_EINVAL)
        self.assertEqual(rmdir(b"/tests/.."), -39)
        self.assertEqual(rmdir(b"/tests"), -39)
        self.assertEqual(rmdir(b"/bin/sh/"), -LINUX_ENOTDIR)
        self.assertEqual(rmdir(b"run.sh", parent), -LINUX_ENOTDIR)
        self.assertEqual(mkdir(b"remove", parent), 0)
        ino = lookup(b"/tests/remove")
        child = op(b"remove", 0x10000, parent)
        self.assertGreaterEqual(child, 0)
        fd = op(b"file", 0xC2, child)
        self.assertGreaterEqual(fd, 0)
        before = state.namespace.copy()
        self.assertEqual(rmdir(b"remove", parent), -39)
        self.assertEqual(state.namespace, before)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)
        self.assertEqual(call(LINUX_SYS_UNLINKAT, arg0=child, arg1=0x1000,
                              arg2=0, **mem(b"file")).return_value, 0)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=child).return_value, 0)
        self.assertEqual(rmdir(b"remove///", parent), 0)
        self.assertEqual(lookup(b"/tests/remove"), -LINUX_ENOENT)
        self.assertEqual(state.namespace[12].nlink, links)
        stat = call(LINUX_SYS_FSTAT, arg0=child, arg1=0x3000,
                    writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(struct.unpack_from("<QQ", stat.output, 8), (ino, 0))
        self.assertEqual(call(LINUX_SYS_GETDENTS64, arg0=child, arg1=0x3000, arg2=512,
                              writable_ranges=((0x3000, 0x4000),)).return_value, 0)
        self.assertEqual(call(LINUX_SYS_GETCWD, arg0=0x3000, arg1=512,
                              writable_ranges=((0x3000, 0x4000),)).return_value, -LINUX_ENOENT)
        self.assertEqual(mkdir(b"forbidden", child), -LINUX_ENOENT)
        self.assertEqual(op(b"forbidden", 0xC2, child), -LINUX_ENOENT)
        self.assertEqual(mkdir(b"remove", parent), 0)
        self.assertNotEqual(lookup(b"/tests/remove"), ino)
        self.assertEqual(call(LINUX_SYS_RMDIR, arg0=0x1000,
                              **mem(b"/tests/remove")).return_value, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=child).return_value, 0)
        self.assertTrue(state.snapshot_dirty)

    def test_snapshot_mkdir_nested_and_atomic_capacity(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_directory_records, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def mkdir(path, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_MKDIRAT, arg0=dirfd, arg1=0x1000, arg2=0o777,
                        **mem(path)).return_value

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, **mem(path)).return_value

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        parent = op(b"/tests", 0x10000)
        before = state.namespace[12].nlink
        self.assertEqual(mkdir(b"new///", parent), 0)
        self.assertEqual(mkdir(b"new", parent), -17)
        self.assertEqual(mkdir(b"/"), -17)
        self.assertEqual(mkdir(b"/bin/sh"), -17)
        self.assertEqual(mkdir(b"/missing/child"), -LINUX_ENOENT)
        self.assertEqual(mkdir(b"/tests/run.sh/child"), -LINUX_ENOTDIR)
        ino = lookup(b"/tests/new")
        node = state.namespace[ino]
        self.assertEqual((node.mode, node.nlink, node.blocks), (0o040755, 2, 8))
        self.assertEqual(state.namespace[12].nlink, before + 1)
        self.assertEqual([(i, typ, name) for _, i, typ, name in
                          ext4_directory_records(node.data, len(node.data))],
                         [(ino, 2, b"."), (12, 2, b"..")])
        stat = call(LINUX_SYS_FSTAT, arg0=parent, arg1=0x3000,
                    writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(struct.unpack_from("<Q", stat.output, 16)[0], before + 1)
        child = op(b"new", 0x10000, parent)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=child).return_value, 0)
        self.assertEqual(call(LINUX_SYS_MKDIR, arg0=0x1000, arg1=0o700,
                              **mem(b"nested")).return_value, 0)
        self.assertGreater(lookup(b"/tests/new/nested"), 0)
        self.assertEqual(lookup(b"/tests/new/.."), 12)
        self.assertGreaterEqual(op(b"file", 0xC2, child), 0)
        self.assertGreater(lookup(b"/tests/new/file"), 0)
        snapshot = state.namespace.copy()
        state.snapshot_used = EXT4_CACHE_BYTES
        self.assertEqual(mkdir(b"no-space", child), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, snapshot)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)

        # Fill a separate one-block directory so mkdir would need both
        # a relocated parent (8 KiB) and the child's first block (4 KiB).
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        parent = op(b"/tests", 0x10000)
        for i in range(15):
            fd = op(bytes([65+i]) + b"x"*254, 0xC1, parent)
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)
        name = b"z"*255
        snapshot = state.namespace.copy()
        state.snapshot_used = EXT4_CACHE_BYTES - 4096
        self.assertEqual(mkdir(name, parent), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, snapshot)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES - 4096)
        # The old parent block becomes the child's first block after growth.
        state.snapshot_used = EXT4_CACHE_BYTES - 8192
        self.assertEqual(mkdir(name, parent), 0)
        self.assertEqual(len(state.namespace[12].data), 8192)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)

    def test_snapshot_mkdir_reuses_abandoned_ranges_transactionally(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0xC2, dirfd=LINUX_AT_FDCWD):
            fd = call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                      arg3=0o600, **mem(path)).return_value
            self.assertGreaterEqual(fd, 0)
            return fd

        def mkdir(path, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_MKDIRAT, arg0=dirfd, arg1=0x1000, arg2=0o755,
                        **mem(path)).return_value

        def close(fd):
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)

        def lookup(path):
            return ext4_namespace_lookup(state.namespace, 2, path, follow=False)

        # Leave an abandoned 8 KiB run while retaining the relocated file.
        fd = op(b"/m411-backing")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192).return_value, 0)
        backing = lookup(b"/m411-backing")
        original = state.snapshot_offsets[backing]
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=16384).return_value, 0)
        close(fd)
        parent = op(b"/tests", 0x10000)
        for i in range(15):
            close(op(bytes([65+i]) + b"x"*254, 0xC1, parent))
        old_parent = state.snapshot_offsets[12]
        state.snapshot_used = EXT4_CACHE_BYTES
        # A single free block cannot satisfy the 8 KiB parent reservation.
        state.snapshot_free_blocks.remove(original // 4096 + 1)
        before = (state.namespace.copy(), state.snapshot_offsets.copy(),
                  state.snapshot_capacities.copy(), state.snapshot_free_blocks.copy())
        name = b"z"*255
        self.assertEqual(mkdir(name, parent), -LINUX_ENOSPC)
        self.assertEqual((state.namespace, state.snapshot_offsets,
                          state.snapshot_capacities, state.snapshot_free_blocks), before)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        # Restoring the adjacent block lets the parent move into the run;
        # its released old block is then used for the child.
        state.snapshot_free_blocks.add(original // 4096 + 1)
        self.assertEqual(mkdir(name, parent), 0)
        child = lookup(b"/tests/" + name)
        self.assertEqual(state.snapshot_offsets[12], original)
        self.assertEqual(state.snapshot_offsets[child], old_parent)
        self.assertEqual(state.namespace[child].nlink, 2)
        self.assertEqual(lookup(b"/tests/" + name + b"/.."), 12)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        self.assertFalse(state.snapshot_free_blocks)
        self.assertEqual(state.namespace[backing].data, bytes(16384))
        self.assertEqual(mkdir(b"/no-space"), -LINUX_ENOSPC)

        # A separate relocation makes one block available to a mkdir
        # whose parent needs no growth, even with the tail exhausted.
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        fd = op(b"/m411-single")
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=4096).return_value, 0)
        original = state.snapshot_offsets[lookup(b"/m411-single")]
        self.assertEqual(call(LINUX_SYS_FTRUNCATE, arg0=fd, arg1=8192).return_value, 0)
        close(fd)
        state.snapshot_used = EXT4_CACHE_BYTES
        self.assertEqual(mkdir(b"/m411-child"), 0)
        self.assertEqual(state.snapshot_offsets[lookup(b"/m411-child")], original)
        self.assertFalse(state.snapshot_free_blocks)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)

    def test_snapshot_directory_growth(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace, ext4_namespace_lookup
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        arg3=0o600, readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        directory = op(b"/tests", 0x10000)
        dup = call(LINUX_SYS_DUP, arg0=directory).return_value
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=directory, arg1=0, arg2=2).return_value, 4096)
        names = [bytes([65+i]) + b"x"*254 for i in range(16)]
        for name in names[:15]:
            fd = op(name, 0xC1, directory)
            self.assertGreaterEqual(fd, 0)
            self.assertEqual(call(LINUX_SYS_CLOSE, arg0=fd).return_value, 0)
        self.assertEqual(len(state.namespace[12].data), 4096)
        before = state.namespace.copy()
        state.snapshot_used = EXT4_CACHE_BYTES
        self.assertEqual(op(names[15], 0xC1, directory), -LINUX_ENOSPC)
        self.assertEqual(state.namespace, before)
        self.assertEqual(state.snapshot_used, EXT4_CACHE_BYTES)
        state.snapshot_used = None
        fd = op(names[15], 0xC1, directory)
        self.assertGreaterEqual(fd, 0)
        self.assertEqual(len(state.namespace[12].data), 8192)
        self.assertEqual(ext4_namespace_lookup(state.namespace, 2, b"/tests/run.sh"), 15)
        self.assertGreater(ext4_namespace_lookup(state.namespace, 12, names[15]), 0)
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=dup, arg1=0, arg2=1).return_value, 4096)
        result = call(LINUX_SYS_GETDENTS64, arg0=dup, arg1=0x3000, arg2=288,
                      writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(result.return_value, 280)
        self.assertEqual(result.output[19:274], names[15])
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=directory, arg1=0, arg2=1).return_value, 8192)
        stat = call(LINUX_SYS_FSTAT, arg0=directory, arg1=0x3000,
                    writable_ranges=((0x3000, 0x4000),))
        self.assertEqual(struct.unpack_from("<Q", stat.output, 48)[0], 8192)
        self.assertEqual(struct.unpack_from("<Q", stat.output, 64)[0], 16)

    def test_snapshot_resize_and_truncate(self) -> None:
        from ext4_model import EXT4_CACHE_BYTES, ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        buf = 0x3000
        writable = ((buf, buf + 512),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def op(path, flags=0):
            return call(LINUX_SYS_OPENAT, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                        arg2=flags, **mem(path)).return_value

        def trunc(fd, size):
            return call(77, arg0=fd, arg1=size).return_value

        def pwrite(fd, pos, data, valid=True):
            return call(18, arg0=fd, arg1=buf, arg2=len(data), arg3=pos,
                        readable_ranges=((buf, buf+len(data)),) if valid else (),
                        user_memory={buf: data}).return_value

        def pread(fd, pos, count):
            result = call(LINUX_SYS_PREAD64, arg0=fd, arg1=buf, arg2=count,
                          arg3=pos, writable_ranges=writable)
            return result.return_value, result.output

        def seek(fd, pos=0, whence=1):
            return call(LINUX_SYS_LSEEK, arg0=fd, arg1=pos, arg2=whence).return_value

        writer = op(b"/bin/sh", 2)
        reader = op(b"/bin/busybox")
        self.assertEqual((writer, reader), (3, 4))
        self.assertEqual(seek(writer, 20, 0), 20)
        self.assertEqual(trunc(reader, 2), -LINUX_EINVAL)
        self.assertEqual(trunc(writer, (1 << 64) - 1), -LINUX_EINVAL)
        self.assertEqual(pwrite(writer, 4097, b"X", False), -LINUX_EFAULT)
        self.assertEqual(pread(reader, 0, 10), (5, b"ELF!!"))
        self.assertEqual(pwrite(writer, 4097, b"X"), 1)
        self.assertEqual(pread(reader, 4094, 8), (4, b"\0\0\0X"))
        self.assertEqual(seek(writer), 20)
        self.assertEqual(seek(reader, 0, 2), 4098)
        used = state.snapshot_used
        self.assertEqual(trunc(writer, EXT4_CACHE_BYTES), -LINUX_ENOSPC)
        self.assertEqual(state.snapshot_used, used)
        self.assertEqual(pread(reader, 4097, 1), (1, b"X"))
        self.assertEqual(trunc(writer, 2), 0)
        self.assertEqual(seek(writer), 20)
        self.assertEqual(pread(reader, 0, 8), (2, b"EL"))
        self.assertEqual(trunc(writer, 4098), 0)
        self.assertEqual(state.snapshot_used, used)
        self.assertEqual(pread(reader, 4094, 8), (4, bytes(4)))
        self.assertEqual(call(LINUX_SYS_TRUNCATE, arg0=0x1000, arg1=3,
                              **mem(b"/usr/busybox")).return_value, 0)
        self.assertEqual(pread(reader, 0, 8), (3, b"EL\0"))
        extra = op(b"/tests/run.sh", 2)
        last = op(b"/bin/busybox")
        self.assertEqual(op(b"/bin/sh", 0x202), -LINUX_EMFILE)
        self.assertEqual(pread(reader, 0, 8), (3, b"EL\0"))
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=last).return_value, 0)
        self.assertEqual(op(b"/bin/sh", 0x202), last)
        self.assertEqual(pread(reader, 0, 8), (0, b""))
        self.assertEqual(seek(writer), 20)
        self.assertEqual(call(LINUX_SYS_FCNTL, arg0=last, arg1=LINUX_F_GETFL).return_value & 0x203, 2)
        self.assertEqual(trunc(extra, 0), 0)
        self.assertEqual(pwrite(extra, 3, b"Z"), 1)
        self.assertEqual(pread(extra, 0, 8), (4, b"\0\0\0Z"))
        stat = call(LINUX_SYS_FSTAT, arg0=reader, arg1=buf, writable_ranges=writable)
        self.assertEqual(struct.unpack_from("<Q", stat.output, 48)[0], 0)

    def test_snapshot_pread64_preserves_shared_offset(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory, inode

        records, blocks = tree()
        records[20] = inode(0o100644, 8195, blocks=16)
        blocks[12, 0] = directory(12, 2, (15, b"run.sh", 1), (20, b"sparse", 1))
        blocks[20, 0] = b"A" * 4096
        # Logical block one is a sparse hole; block two is only three bytes.
        blocks[20, 2] = b"end".ljust(4096, b"\0")
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, flags=0):
            return call(LINUX_SYS_OPEN, arg0=0x1000, arg1=flags,
                        readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        fd = op(b"/bin/sh")
        self.assertEqual(fd, 3)
        dup = call(LINUX_SYS_DUP, arg0=fd).return_value
        root = op(b"/", LINUX_O_DIRECTORY)
        script = op(b"/tests/run.sh")
        sparse = op(b"/tests/sparse")
        self.assertGreaterEqual(sparse, 3)

        def pread(fd, offset, count, writable=True):
            result = call(LINUX_SYS_PREAD64, arg0=fd, arg1=0x3000,
                          arg2=count, arg3=offset,
                          writable_ranges=((0x3000, 0x3010),) if writable else ())
            return result.return_value, result.output

        def tell(fd):
            return call(LINUX_SYS_LSEEK, arg0=fd, arg1=0, arg2=1).return_value

        read = call(LINUX_SYS_READ, arg0=fd, arg1=0x3000, arg2=2,
                    writable_ranges=((0x3000, 0x3010),))
        self.assertEqual((read.return_value, read.output), (2, b"EL"))
        self.assertEqual(pread(dup, 1, 3), (3, b"LF!"))
        self.assertEqual(pread(fd, 3, 8), (2, b"!!"))
        self.assertEqual(pread(script, 0, 8), (3, b"ok\n"))
        self.assertEqual(pread(fd, 5, 8, writable=False), (0, b""))
        self.assertEqual(pread(fd, (1 << 63) - 1, 1), (0, b""))
        self.assertEqual(pread(fd, 0, 0, writable=False), (0, b""))
        self.assertEqual(pread(fd, 0, 1, writable=False)[0], -LINUX_EFAULT)
        self.assertEqual(pread(fd, 1 << 63, 1)[0], -LINUX_EINVAL)
        self.assertEqual(pread(9999, (1 << 64) - 1, 1)[0], -LINUX_EINVAL)
        self.assertEqual(pread(9999, 0, 1)[0], -LINUX_EBADF)
        self.assertEqual(pread(1, 0, 1)[0], -LINUX_ESPIPE)
        self.assertEqual(pread(root, 0, 1)[0], -LINUX_EISDIR)
        self.assertEqual(pread(fd | (1 << 32), 0, 1), (1, b"E"))
        self.assertEqual(pread(sparse, 4094, 6), (6, b"AA" + bytes(4)))
        self.assertEqual(pread(sparse, 8190, 8), (5, bytes(2) + b"end"))
        self.assertEqual(pread(sparse, 8195, 1), (0, b""))
        self.assertEqual((tell(fd), tell(dup), tell(script), tell(sparse)), (2, 2, 0, 0))
        read = call(LINUX_SYS_READ, arg0=dup, arg1=0x3000, arg2=8,
                    writable_ranges=((0x3000, 0x3010),))
        self.assertEqual((read.return_value, read.output), (3, b"F!!"))

    def test_nested_directory_descriptors(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        buf = 0x3000
        writable = ((buf, buf + 512),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def op(path, dirfd=LINUX_AT_FDCWD, flags=LINUX_O_DIRECTORY):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"}).return_value

        def stat(fd):
            result = call(LINUX_SYS_FSTAT, arg0=fd, arg1=buf, writable_ranges=writable)
            self.assertEqual(result.return_value, 0)
            return result.output

        def dents(fd, count=512):
            return call(LINUX_SYS_GETDENTS64, arg0=fd, arg1=buf, arg2=count,
                        writable_ranges=writable)

        directory = op(b"/usr")
        self.assertEqual(directory, 3)
        self.assertEqual(struct.unpack_from("<Q", stat(directory), 8)[0], 11)
        dot = dents(directory, 24)
        self.assertEqual((dot.return_value, dot.output[19:21]), (24, b".\0"))
        duplicate = call(LINUX_SYS_DUP, arg0=directory).return_value
        self.assertEqual(call(LINUX_SYS_LSEEK, arg0=duplicate, arg1=0, arg2=1).return_value, 12)
        result = dents(duplicate)
        names = []
        at = 0
        while at < len(result.output):
            _, cookie, reclen, dtype = struct.unpack_from("<QqHB", result.output, at)
            names.append((result.output[at+19:at+reclen].split(b"\0", 1)[0], dtype))
            at += reclen
        self.assertEqual(names, [(b"..", 4), (b"busybox", 8), (b"sh", 10),
                                 (b"up", 10), (b"dangling", 10)])
        self.assertEqual(cookie, 4096)
        self.assertEqual(dents(directory).return_value, 0)
        parent = op(b"..", directory)
        self.assertEqual(struct.unpack_from("<Q", stat(parent), 8)[0], 2)
        sibling = op(b"../tests", directory)
        self.assertEqual(struct.unpack_from("<Q", stat(sibling), 8)[0], 12)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=directory).return_value, 0)
        fd = op(b"sh", duplicate, 0)
        self.assertEqual(struct.unpack_from("<Q", stat(fd), 8)[0], 13)
        self.assertEqual(op(b"run.sh", sibling, 0), 7)
        pathstat = call(LINUX_SYS_NEWFSTATAT, arg0=duplicate, arg1=0x1000, arg2=buf,
                        readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: b"sh\0"}, writable_ranges=writable)
        self.assertEqual((pathstat.return_value, pathstat.output), (0, stat(fd)))
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=duplicate).return_value, 0)

    def test_snapshot_working_directory(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree

        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        buf = 0x3000
        writable = ((buf, buf + 512),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        def mem(path):
            return dict(readable_ranges=((0x1000, 0x2000),),
                        user_memory={0x1000: path + b"\0"})

        def cwd(size=512, valid=True):
            result = call(79, arg0=buf, arg1=size,
                          writable_ranges=writable if valid else ())
            return result.return_value, result.output

        def chdir(path):
            return call(LINUX_SYS_CHDIR, arg0=0x1000, **mem(path)).return_value

        def op(path, flags=0, dirfd=LINUX_AT_FDCWD):
            return call(LINUX_SYS_OPENAT, arg0=dirfd, arg1=0x1000, arg2=flags,
                        **mem(path)).return_value

        self.assertEqual(cwd(), (2, b"/\0"))
        root = op(b"/", LINUX_O_DIRECTORY)
        self.assertEqual(chdir(b"/usr"), 0)
        self.assertEqual(cwd(5), (5, b"/bin\0"))
        self.assertEqual(cwd(4)[0], -34)
        self.assertEqual(cwd(5, False)[0], -LINUX_EFAULT)
        fd = op(b"sh")
        data = call(LINUX_SYS_READ, arg0=fd, arg1=buf, arg2=5, writable_ranges=writable)
        self.assertEqual((data.return_value, data.output), (5, b"ELF!!"))
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=fd).return_value, -LINUX_ENOTDIR)
        self.assertEqual(chdir(b"sh"), -LINUX_ENOTDIR)
        self.assertEqual(chdir(b"missing"), -LINUX_ENOENT)
        self.assertEqual(chdir(b"/loop"), -LINUX_ELOOP)
        self.assertEqual(cwd(), (5, b"/bin\0"))
        empty = call(LINUX_SYS_NEWFSTATAT, arg0=LINUX_AT_FDCWD, arg1=0,
                     arg2=buf, arg3=LINUX_AT_EMPTY_PATH, writable_ranges=writable)
        self.assertEqual((empty.return_value, struct.unpack_from("<Q", empty.output, 8)[0]), (0, 11))
        sx = call(LINUX_SYS_STATX, arg0=LINUX_AT_FDCWD, arg1=0x1000,
                  arg2=LINUX_AT_EMPTY_PATH, arg3=0x7FF, arg4=buf,
                  writable_ranges=writable, **mem(b""))
        self.assertEqual((sx.return_value, struct.unpack_from("<Q", sx.output, 32)[0]), (0, 11))
        tests = op(b"tests", LINUX_O_DIRECTORY, root)
        self.assertGreaterEqual(tests, 3)
        self.assertEqual(call(LINUX_SYS_FCHDIR, arg0=tests).return_value, 0)
        self.assertEqual(call(LINUX_SYS_CLOSE, arg0=tests).return_value, 0)
        self.assertEqual(cwd(), (7, b"/tests\0"))
        self.assertGreaterEqual(op(b"run.sh"), 3)
        relative_stat = call(LINUX_SYS_STAT, arg0=0x1000, arg1=buf,
                             writable_ranges=writable, **mem(b"run.sh"))
        self.assertEqual((relative_stat.return_value, struct.unpack_from("<Q", relative_stat.output, 8)[0]), (0, 15))
        self.assertEqual(chdir(b"../bin/up"), 0)
        self.assertEqual(cwd(), (7, b"/tests\0"))
        self.assertEqual(chdir(b".."), 0)
        self.assertEqual(cwd(), (2, b"/\0"))
        self.assertEqual(chdir(b"../../.."), 0)
        self.assertEqual(cwd(), (2, b"/\0"))

    def test_snapshot_root_fd_uses_mounted_directory(self) -> None:
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree
        from test_ext4_namespace import directory, inode

        records, blocks = tree()
        # Keep the default legacy fixture deliberately different from the
        # mounted root: real ownership, mode, and two directory blocks.
        records[2] = inode(0o040750, 8192, blocks=16)
        blocks[2, 0] = directory(2, 2, (11, b"bin", 2), (16, b"usr", 7),
                                  (17, b"loop", 7))
        blocks[2, 1] = (struct.pack("<IHBB", 12, 4096, 5, 2) + b"tests").ljust(4096, b"\0")
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        path = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: b"/\0"})
        writable = ((0x3000, 0x3400),)

        def call(number, **kwargs):
            return self._dispatch(state, syscall_number=number, **kwargs)

        root = call(LINUX_SYS_OPEN, arg0=0x1000, arg1=LINUX_O_DIRECTORY, **path).return_value
        self.assertEqual(root, 3)
        fdstat = call(LINUX_SYS_FSTAT, arg0=root, arg1=0x3000, writable_ranges=writable)
        pathstat = call(LINUX_SYS_STAT, arg0=0x1000, arg1=0x3000,
                        writable_ranges=writable, **path)
        self.assertEqual((fdstat.return_value, fdstat.output), (0, pathstat.output))
        self.assertEqual(struct.unpack_from("<Q", fdstat.output, 48)[0], 8192)
        self.assertEqual(struct.unpack_from("<Q", fdstat.output, 64)[0], 16)
        for dirfd in (root, LINUX_AT_FDCWD):
            empty = call(LINUX_SYS_NEWFSTATAT, arg0=dirfd, arg1=0, arg2=0x3000,
                         arg3=LINUX_AT_EMPTY_PATH, writable_ranges=writable)
            self.assertEqual((empty.return_value, empty.output), (0, pathstat.output))

        def seek(fd, offset, whence):
            return call(LINUX_SYS_LSEEK, arg0=fd, arg1=offset, arg2=whence).return_value

        def dents(fd, count=512):
            return call(LINUX_SYS_GETDENTS64, arg0=fd, arg1=0x3000, arg2=count,
                        writable_ranges=writable)

        self.assertEqual(seek(root, 0, 2), 8192)
        self.assertEqual(seek(root, 0, 0), 0)
        self.assertEqual(dents(root, 24).return_value, 24)
        duplicate = call(LINUX_SYS_DUP, arg0=root).return_value
        self.assertEqual(seek(duplicate, 0, 1), 12)
        result = dents(duplicate)
        names = []
        at = 0
        while at < len(result.output):
            _, cookie, reclen, dtype = struct.unpack_from("<QqHB", result.output, at)
            name = result.output[at + 19:at + reclen].split(b"\0", 1)[0]
            names.append((name, dtype))
            at += reclen
        self.assertGreater(result.return_value, 0)
        self.assertEqual(names, [(b"..", 4), (b"bin", 4), (b"usr", 10),
                                 (b"loop", 10), (b"tests", 4)])
        self.assertEqual(cookie, 8192)
        self.assertEqual(seek(root, 0, 1), 8192)
        self.assertEqual(dents(root).return_value, 0)
        self.assertEqual(seek(root, 4096, 0), 4096)
        self.assertEqual(dents(root).output[19:25], b"tests\0")

    def test_path_stat_resolves_snapshot(self) -> None:
        # M397: stat-family paths walk the mounted ext4 snapshot.
        from ext4_model import ext4_build_namespace
        from test_ext4_lookup import tree
        records, blocks = tree()
        state = BootstrapSyscallState()
        state.namespace = ext4_build_namespace(records.get, lambda i, n: blocks.get((i, n)))
        state.root_block_size = 4096

        def call(number, path, *, flags=0):
            mem = dict(readable_ranges=((0x1000, 0x2000),), user_memory={0x1000: path + b"\0"},
                       writable_ranges=((0x3000, 0x3200),))
            if number in (LINUX_SYS_STAT, LINUX_SYS_LSTAT):
                result = self._dispatch(state, syscall_number=number, arg0=0x1000, arg1=0x3000, **mem)
            elif number == LINUX_SYS_NEWFSTATAT:
                result = self._dispatch(state, syscall_number=number, arg0=-100, arg1=0x1000,
                                        arg2=0x3000, arg3=flags, **mem)
            else:
                result = self._dispatch(state, syscall_number=number, arg0=-100, arg1=0x1000,
                                        arg2=flags, arg3=0x7FF, arg4=0x3000, **mem)
            return result.return_value, result.output

        rv, out = call(LINUX_SYS_STAT, b"/bin/sh")
        self.assertEqual((rv, int.from_bytes(out[8:16], "little")), (0, 13))
        self.assertEqual(int.from_bytes(out[48:56], "little"), 5)
        self.assertEqual(int.from_bytes(out[24:28], "little") & 0o170000, 0o100000)
        rv, out = call(LINUX_SYS_LSTAT, b"/bin/sh")
        self.assertEqual(int.from_bytes(out[8:16], "little"), 14)
        self.assertEqual(int.from_bytes(out[24:28], "little") & 0o170000, 0o120000)
        rv, out = call(LINUX_SYS_NEWFSTATAT, b"usr/sh", flags=0x100)
        self.assertEqual(int.from_bytes(out[8:16], "little"), 14)
        rv, out = call(LINUX_SYS_NEWFSTATAT, b"usr/sh")
        self.assertEqual(int.from_bytes(out[8:16], "little"), 13)
        rv, out = call(LINUX_SYS_STATX, b"/tests/../tests/run.sh")
        self.assertEqual((rv, int.from_bytes(out[32:40], "little")), (0, 15))
        self.assertEqual(int.from_bytes(out[40:48], "little"), 3)
        rv, out = call(LINUX_SYS_STATX, b"/usr", flags=0x100)
        self.assertEqual(int.from_bytes(out[32:40], "little"), 16)
        self.assertEqual(call(LINUX_SYS_STAT, b"/bin/busybox/")[0], -LINUX_ENOTDIR)
        self.assertEqual(call(LINUX_SYS_STAT, b"/loop")[0], -40)
        self.assertEqual(call(LINUX_SYS_LSTAT, b"/bin/dangling")[0], 0)
        self.assertEqual(call(LINUX_SYS_STAT, b"/bin/dangling")[0], -LINUX_ENOENT)

    def test_getitimer_reads_disarmed(self) -> None:
        state = BootstrapSyscallState()
        d = lambda **kw: self._dispatch(state, syscall_number=LINUX_SYS_GETITIMER, writable_ranges=((0x1000, 0x2000),), **kw).return_value
        self.assertEqual(d(arg0=0, arg1=0x1000), 0)
        self.assertEqual(d(arg0=2, arg1=0x1FE0), 0)
        self.assertEqual(d(arg0=3, arg1=0x1000), -LINUX_EINVAL)
        self.assertEqual(d(arg0=0, arg1=0x1FE8), -LINUX_EFAULT)

    def test_unknown_syscall_is_enosys(self) -> None:
        for number in (400, 9999):
            with self.subTest(number=number):
                result = self._dispatch(BootstrapSyscallState(), syscall_number=number)
                self.assertEqual(result.return_value, -LINUX_ENOSYS)

    def test_identity_calls_describe_the_single_init_process(self) -> None:
        expected = {39: 1, 186: 1, 110: 0, 102: 0, 104: 0, 107: 0, 108: 0}
        for number, value in expected.items():
            with self.subTest(number=number):
                state = BootstrapSyscallState()
                result = self._dispatch(state, syscall_number=number)
                self.assertEqual(result.return_value, value)
                self.assertFalse(state.exited)

    def test_brk_moves_only_inside_the_heap_reserve(self) -> None:
        state = BootstrapSyscallState(initial_break=0x402000)
        brk = lambda address: self._dispatch(state, syscall_number=12, arg0=address).return_value
        self.assertEqual(brk(0), 0x402000)
        self.assertEqual(brk(0x403000), 0x403000)
        self.assertEqual(brk(0x412000), 0x412000)
        self.assertEqual(brk(0x412001), 0x412000)
        self.assertEqual(brk(0x401000), 0x412000)
        self.assertEqual(brk(0x402800), 0x402800)
        self.assertEqual(brk(2**64 - 1), 0x402800)

    def test_anonymous_mmap_bump_allocates_from_the_reserve(self) -> None:
        state = BootstrapSyscallState()
        mmap = lambda length, prot=3, flags=0x22, offset=0: self._dispatch(
            state, syscall_number=9, arg0=0, arg1=length, arg2=prot, arg3=flags, arg5=offset).return_value
        self.assertEqual(mmap(1), 0x10000000)
        self.assertEqual(mmap(0x2000), 0x10001000)
        self.assertEqual(mmap(0x1000, prot=7), -22)
        self.assertEqual(mmap(0x1000, flags=0x02), -22)
        self.assertEqual(mmap(0x1000, flags=0x32), -22)
        self.assertEqual(mmap(0x1000, offset=0x1000), -22)
        self.assertEqual(mmap(0), -22)
        self.assertEqual(mmap(0x40000), -12)
        self.assertEqual(mmap(0x40000 - 0x3000), 0x10003000)
        self.assertEqual(mmap(1), -12)
        munmap = lambda address, length: self._dispatch(state, syscall_number=11, arg0=address, arg1=length).return_value
        self.assertEqual(munmap(0x10001000, 0x2000), 0)
        self.assertEqual(munmap(0x10001001, 0x1000), -22)
        self.assertEqual(munmap(0x400000, 0x1000), -22)
        self.assertEqual(munmap(0x1003F000, 0x2000), -22)

    def test_writev_gathers_validated_iovecs(self) -> None:
        import struct
        hello = ELF64_BOOTSTRAP_TEST_HELLO_VA
        stack_base = 0x70000000
        def iovecs(*pairs):
            return b"".join(struct.pack("<QQ", base, length) for base, length in pairs)
        def call(table, count, fd=1):
            stack = bytes(0x3000) + table.ljust(0x1000, b"\0")
            state = BootstrapSyscallState()
            return self._dispatch(
                state, syscall_number=20, arg0=fd, arg1=stack_base + 0x3000, arg2=count,
                readable_ranges=((self.TEXT_START, self.TEXT_END), (stack_base, stack_base + 0x4000)),
                user_memory={self.TEXT_START: self.TEXT, stack_base: stack})
        both = call(iovecs((hello, 3), (hello + 3, 4)), 2)
        self.assertEqual(both.return_value, 7)
        self.assertEqual(both.output, ELF64_BOOTSTRAP_TEST_HELLO_OUTPUT)
        self.assertEqual(call(iovecs((hello, 0)), 1).return_value, 0)
        self.assertEqual(call(b"", 0).return_value, 0)
        self.assertEqual(call(iovecs((hello, 7)), 1, fd=0).return_value, 7)
        self.assertEqual(call(iovecs((hello, 7)), 1, fd=3).return_value, -9)
        self.assertEqual(call(iovecs((hello, 7)), 1025).return_value, -22)
        bad = call(iovecs((hello, 3), (0x900000, 4)), 2)
        self.assertEqual((bad.return_value, bad.output), (-14, b""))

    def test_console_is_a_terminal(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        raw = bytes(range(36))
        memory[0x3100:0x3124] = raw
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(fd, request, pointer):
            return self._dispatch(state, syscall_number=16, arg0=fd, arg1=request, arg2=pointer, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        got = call(1, 0x5401, 0x70003000)
        self.assertEqual(got.return_value, 0)
        self.assertEqual(int.from_bytes(got.output[12:16], "little") & 2, 2)  # ICANON
        self.assertEqual(len(got.output), 36)
        self.assertEqual(call(0, 0x5401, 0x10).return_value, -LINUX_EFAULT)
        win = call(2, 0x5413, 0x70003000)
        self.assertEqual((win.return_value, win.output[:4]), (0, (24).to_bytes(2, "little") + (80).to_bytes(2, "little")))
        self.assertEqual(call(1, 0x540F, 0x70003000).output, (1).to_bytes(4, "little"))
        self.assertEqual(call(1, 0x5403, 0x70003100).return_value, 0)
        self.assertEqual(call(1, 0x5401, 0x70003000).output, raw)
        self.assertEqual(call(1, 0x5402, 0x10).return_value, -LINUX_EFAULT)
        self.assertEqual(call(1, 0x1234, 0x70003000).return_value, -25)
        self.assertEqual(call(5, 0x5401, 0x70003000).return_value, -9)

    def test_terminal_window_group_and_input_ioctls(self) -> None:
        low, high = 0x70000000, 0x70004000
        memory = bytearray(high - low)
        memory[0x3100:0x3108] = (50).to_bytes(2, "little") + (132).to_bytes(2, "little") + bytes(4)
        memory[0x3200:0x3204] = (1).to_bytes(4, "little")
        memory[0x3204:0x3208] = (7).to_bytes(4, "little")
        memory[0x3208:0x320C] = (-2 & 0xFFFFFFFF).to_bytes(4, "little")
        stack = ((low, high),)
        state = BootstrapSyscallState()
        def call(request, pointer, fd=1):
            return self._dispatch(state, syscall_number=16, arg0=fd, arg1=request, arg2=pointer, readable_ranges=stack, writable_ranges=stack, user_memory={low: bytes(memory)})
        self.assertEqual(call(0x5414, 0x70003100).return_value, 0)
        self.assertEqual(call(0x5413, 0x70003000).output, bytes(memory[0x3100:0x3108]))
        self.assertEqual(call(0x5414, 0x10).return_value, -LINUX_EFAULT)
        self.assertEqual(call(0x5410, 0x70003200).return_value, 0)
        self.assertEqual(call(0x5410, 0x70003204).return_value, -1)
        self.assertEqual(call(0x5410, 0x70003208).return_value, -22)
        self.assertEqual(call(0x541B, 0x70003000, fd=0).output, bytes(4))
        self.assertEqual(call(0x5429, 0x70003000).output, (1).to_bytes(4, "little"))
        self.assertEqual(call(0x5429, 0x10).return_value, -LINUX_EFAULT)

    def test_ioctl_unknown_request_is_not_a_tty_ioctl(self) -> None:
        for fd, expected in ((0, -25), (1, -25), (2, -25), (3, -9)):
            with self.subTest(fd=fd):
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=16, arg0=fd).return_value, expected)

    def test_signal_state_is_recorded_without_delivery(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        act = lambda sig, new, old=0, size=8: self._dispatch(
            state, syscall_number=13, arg0=sig, arg1=new, arg2=old, arg3=size, writable_ranges=stack)
        self.assertEqual(act(2, (0x401000, 0x04000000, 0x401010, 0)).return_value, 0)
        old = act(2, None, old=0x70003000)
        self.assertEqual(old.output[:8], (0x401000).to_bytes(8, "little"))
        self.assertEqual(act(9, (1, 0, 0, 0)).return_value, -22)
        self.assertEqual(act(19, (1, 0, 0, 0)).return_value, -22)
        self.assertEqual(act(9, None, old=0x70003000).return_value, 0)
        self.assertEqual(act(0, None).return_value, -22)
        self.assertEqual(act(65, None).return_value, -22)
        self.assertEqual(act(2, None, size=4).return_value, -22)
        self.assertEqual(act(2, None, old=0x400000).return_value, -14)
        mask = lambda how, new, old=0: self._dispatch(
            state, syscall_number=14, arg0=how, arg1=new, arg2=old, arg3=8, writable_ranges=stack)
        self.assertEqual(mask(0, (1 << 1) | (1 << 8) | (1 << 18)).return_value, 0)
        self.assertEqual(state.sigmask, 1 << 1)
        self.assertEqual(mask(0, 1 << 14).return_value, 0)
        self.assertEqual(mask(1, 1 << 1).return_value, 0)
        self.assertEqual(state.sigmask, 1 << 14)
        self.assertEqual(mask(2, 1 << 3, old=0x70003000).output, (1 << 14).to_bytes(8, "little"))
        self.assertEqual(state.sigmask, 1 << 3)
        self.assertEqual(mask(7, 0).return_value, -22)
        self.assertEqual(mask(7, None, old=0x70003000).return_value, 0)

    def test_sched_yield_and_nanosleep(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=0)
        self.assertEqual(self._dispatch(state, syscall_number=24).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=35, arg0=(1, 500)).return_value, 0)
        self.assertEqual(state.monotonic_ns, 1_000_000_500)
        for bad in ((-1, 0), (0, -1), (0, 1_000_000_000), (1_000_000_001, 0)):
            with self.subTest(timespec=bad):
                self.assertEqual(self._dispatch(state, syscall_number=35, arg0=bad).return_value, -22)

    def test_uname_fills_a_writable_buffer_or_faults(self) -> None:
        stack = (0x70000000, 0x70004000)
        ok = self._dispatch(BootstrapSyscallState(), syscall_number=63, arg0=0x70003000, writable_ranges=(stack,))
        self.assertEqual(ok.return_value, 0)
        self.assertEqual(len(ok.output), 390)
        self.assertEqual(ok.output[:6], b"Linux\0")
        self.assertEqual(ok.output[4 * 65:4 * 65 + 7], b"x86_64\0")
        for address in (0x70004000 - 389, self.TEXT_START, 0):
            with self.subTest(address=address):
                bad = self._dispatch(BootstrapSyscallState(), syscall_number=63, arg0=address, writable_ranges=(stack,))
                self.assertEqual(bad.return_value, -LINUX_EFAULT)

    def test_kill_family_probes_the_single_process(self) -> None:
        def call(number, *args):
            names = ("arg0", "arg1", "arg2")
            return self._dispatch(BootstrapSyscallState(), syscall_number=number, **dict(zip(names, args))).return_value
        minus_one = (1 << 64) - 1
        for pid in (0, 1):
            with self.subTest(pid=pid):
                self.assertEqual(call(62, pid, 0, 0), 0)
        self.assertEqual(call(62, minus_one, 0, 0), -3)  # -1 excludes the caller
        self.assertEqual(call(62, 2, 0, 0), -3)
        self.assertEqual(call(62, 1, 65, 0), -22)
        self.assertEqual(call(200, 1, 0, 0), 0)
        self.assertEqual(call(200, 0, 0, 0), -3)
        self.assertEqual(call(234, 1, 1, 0), 0)
        self.assertEqual(call(234, 1, 2, 0), -3)

    def test_self_signals_take_their_default_action(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=62, arg0=1, arg1=17).return_value, 0)  # SIGCHLD ignored
        self.assertEqual(self._dispatch(state, syscall_number=62, arg0=1, arg1=20).return_value, 0)  # SIGTSTP: no job control
        state.sigactions[15] = (1, 0, 0, 0)
        self.assertEqual(self._dispatch(state, syscall_number=62, arg0=1, arg1=15).return_value, 0)  # SIG_IGN
        state.sigactions[10] = (0x401000, 0, 0, 0)
        self.assertEqual(self._dispatch(state, syscall_number=62, arg0=1, arg1=10).return_value, -38)  # handler: no delivery yet
        self.assertFalse(state.exited)
        killed = self._dispatch(state, syscall_number=234, arg0=1, arg1=1, arg2=6)  # SIGABRT
        self.assertEqual(killed.exit_status, 134)
        self.assertTrue(state.exited)

    def test_positional_io_and_readv_on_the_terminal(self) -> None:
        for number in (17, 18):
            with self.subTest(number=number):
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=1, arg1=0, arg2=0).return_value, -29)
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=5, arg1=0, arg2=0).return_value, -9)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=19, arg0=0, arg1=0, arg2=2).return_value, -14)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=19, arg0=0, arg1=self.TEXT_START, arg2=2).return_value, 0)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=19, arg0=0, arg1=0, arg2=1025).return_value, -22)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=19, arg0=4, arg1=0, arg2=1).return_value, -9)

    def test_clock_nanosleep_relative_and_absolute(self) -> None:
        state = BootstrapSyscallState(monotonic_ns=1_000_000_000, boot_epoch_seconds=1_800_000_000)
        def sleep(clock, flags, sec, nsec):
            return self._dispatch(state, syscall_number=230, arg0=clock, arg1=flags, arg2=(sec, nsec)).return_value
        self.assertEqual(sleep(1, 0, 0, 500_000_000), 0)
        self.assertEqual(state.monotonic_ns, 1_500_000_000)
        self.assertEqual(sleep(1, 1, 3, 0), 0)
        self.assertEqual(state.monotonic_ns, 3_000_000_000)
        self.assertEqual(sleep(1, 1, 2, 0), 0)  # deadline already passed
        self.assertEqual(state.monotonic_ns, 3_000_000_000)
        self.assertEqual(sleep(0, 1, 1_800_000_004, 0), 0)
        self.assertEqual(state.monotonic_ns, 4_000_000_000)
        self.assertEqual(sleep(2, 0, 0, 1), -22)
        self.assertEqual(sleep(1, 2, 0, 1), -22)
        self.assertEqual(sleep(1, 0, 0, 1_000_000_000), -22)

    def test_gettimeofday_reports_epoch_microseconds(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=3_700_123_456, boot_epoch_seconds=1_800_000_000)
        got = self._dispatch(state, syscall_number=96, arg0=0x70003000, arg1=0x70003100, writable_ranges=stack)
        self.assertEqual(got.return_value, 0)
        self.assertEqual(got.output, (1_800_000_003).to_bytes(8, "little") + (700_123).to_bytes(8, "little") + bytes(8))
        self.assertEqual(self._dispatch(state, syscall_number=96, arg0=0, arg1=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=96, arg0=0x10, arg1=0, writable_ranges=stack).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=96, arg0=0, arg1=0x10, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_clock_getres_and_time(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=3_700_000_000, boot_epoch_seconds=1_800_000_000)
        res = self._dispatch(state, syscall_number=229, arg0=1, arg1=0x70003000, writable_ranges=stack)
        self.assertEqual((res.return_value, res.output), (0, bytes(8) + (1).to_bytes(8, "little")))
        self.assertEqual(self._dispatch(state, syscall_number=229, arg0=0, arg1=0).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=229, arg0=2, arg1=0).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=229, arg0=1, arg1=0x10, writable_ranges=stack).return_value, -LINUX_EFAULT)
        now = self._dispatch(state, syscall_number=201, arg0=0x70003000, writable_ranges=stack)
        self.assertEqual((now.return_value, now.output), (1_800_000_003, (1_800_000_003).to_bytes(8, "little")))
        self.assertEqual(self._dispatch(state, syscall_number=201, arg0=0).return_value, 1_800_000_003)
        self.assertEqual(self._dispatch(state, syscall_number=201, arg0=0x10, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_times_and_process_group_ids(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=2_345_000_000)
        got = self._dispatch(state, syscall_number=100, arg0=0x70003000, writable_ranges=stack)
        self.assertEqual((got.return_value, got.output), (234, bytes(32)))
        self.assertEqual(self._dispatch(state, syscall_number=100, arg0=0).return_value, 234)
        self.assertEqual(self._dispatch(state, syscall_number=100, arg0=0x10, writable_ranges=stack).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=111).return_value, 1)
        for number in (121, 124):
            with self.subTest(number=number):
                self.assertEqual(self._dispatch(state, syscall_number=number, arg0=0).return_value, 1)
                self.assertEqual(self._dispatch(state, syscall_number=number, arg0=1).return_value, 1)
                self.assertEqual(self._dispatch(state, syscall_number=number, arg0=7).return_value, -3)

    def test_sysinfo_reports_uptime_and_page_counts(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=5_500_000_000, total_pages=4000, free_pages=3000)
        got = self._dispatch(state, syscall_number=99, arg0=0x70003000, writable_ranges=stack)
        self.assertEqual(got.return_value, 0)
        self.assertEqual(int.from_bytes(got.output[0:8], "little"), 5)
        self.assertEqual(int.from_bytes(got.output[32:40], "little"), 4000)
        self.assertEqual(int.from_bytes(got.output[40:48], "little"), 3000)
        self.assertEqual(int.from_bytes(got.output[80:82], "little"), 1)
        self.assertEqual(int.from_bytes(got.output[104:108], "little"), 4096)
        self.assertEqual(self._dispatch(state, syscall_number=99, arg0=0x70003FA0, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_fcntl_on_standard_fds_and_umask(self) -> None:
        def fcntl(fd, cmd):
            return self._dispatch(BootstrapSyscallState(), syscall_number=72, arg0=fd, arg1=cmd, arg2=0).return_value
        self.assertEqual(fcntl(1, 3), 2)
        self.assertEqual(fcntl(0, 1), 0)
        self.assertEqual(fcntl(2, 2), 0)
        self.assertEqual(fcntl(1, 1030), 3)
        self.assertEqual(fcntl(1, 1031), -22)
        self.assertEqual(fcntl(3, 3), -9)
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=95, arg0=0o7077).return_value, 0o022)
        self.assertEqual(self._dispatch(state, syscall_number=95, arg0=0o022).return_value, 0o077)

    def test_getrusage_and_sched_getaffinity(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        usage = self._dispatch(BootstrapSyscallState(), syscall_number=98, arg0=0, arg1=0x70003000, writable_ranges=stack)
        self.assertEqual((usage.return_value, usage.output), (0, bytes(144)))
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=98, arg0=2, arg1=0x70003000, writable_ranges=stack).return_value, -22)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=98, arg0=0, arg1=0x70003F80, writable_ranges=stack).return_value, -LINUX_EFAULT)
        mask = self._dispatch(BootstrapSyscallState(), syscall_number=204, arg0=0, arg1=128, arg2=0x70003000, writable_ranges=stack)
        self.assertEqual((mask.return_value, mask.output), (8, (1).to_bytes(8, "little")))
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=204, arg0=0, arg1=4, arg2=0x70003000, writable_ranges=stack).return_value, -22)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=204, arg0=9, arg1=8, arg2=0x70003000, writable_ranges=stack).return_value, -3)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=204, arg0=0, arg1=8, arg2=0x10, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_poll_reports_output_ready_and_no_input(self) -> None:
        stack = (0x70000000, 0x70004000)
        def pollfd(fd, events):
            return (fd & 0xFFFFFFFF).to_bytes(4, "little") + events.to_bytes(2, "little") + b"\xff\xff"
        fds = pollfd(0, 1) + pollfd(1, 4) + pollfd(-1, 4) + pollfd(9, 1) + pollfd(2, 1)
        memory = {0x70000000: bytes(0x3000) + fds + bytes(0x1000 - len(fds))}
        got = self._dispatch(BootstrapSyscallState(), syscall_number=7, arg0=0x70003000, arg1=5, arg2=-1 & 0xFFFFFFFFFFFFFFFF, writable_ranges=(stack,), user_memory=memory)
        self.assertEqual(got.return_value, 2)
        revents = [int.from_bytes(got.output[i * 8 + 6:i * 8 + 8], "little") for i in range(5)]
        self.assertEqual(revents, [0, 4, 0, 0x20, 0])
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=7, arg0=0, arg1=0, arg2=10).return_value, 0)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=7, arg0=0x70003000, arg1=1025).return_value, -22)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=7, arg0=0x70003FFC, arg1=1, writable_ranges=(stack,)).return_value, -LINUX_EFAULT)

    def test_sigaltstack_records_and_reports_the_alternate_stack(self) -> None:
        stack = (0x70000000, 0x70004000)
        def stack_t(sp, flags, size):
            return sp.to_bytes(8, "little") + flags.to_bytes(4, "little") + bytes(4) + size.to_bytes(8, "little")
        state = BootstrapSyscallState()
        memory = {0x70000000: bytes(0x3000) + stack_t(0x10000000, 0, 0x2000) + bytes(0x1000 - 24)}
        common = {"readable_ranges": (stack,), "writable_ranges": (stack,), "user_memory": memory}
        first = self._dispatch(state, syscall_number=131, arg0=0x70003000, arg1=0x70003100, **common)
        self.assertEqual((first.return_value, first.output), (0, stack_t(0, 2, 0)))
        second = self._dispatch(state, syscall_number=131, arg0=0, arg1=0x70003100, **common)
        self.assertEqual(second.output, stack_t(0x10000000, 0, 0x2000))
        aliased = self._dispatch(state, syscall_number=131, arg0=0x70003000, arg1=0x70003000, **common)
        self.assertEqual(aliased.output, stack_t(0x10000000, 0, 0x2000))
        self.assertEqual(state.altstack, (0x10000000, 0, 0x2000))
        small = {0x70000000: bytes(0x3000) + stack_t(0x10000000, 0, 1024) + bytes(0x1000 - 24)}
        self.assertEqual(self._dispatch(state, syscall_number=131, arg0=0x70003000, arg1=0, readable_ranges=(stack,), user_memory=small).return_value, -12)
        bad = {0x70000000: bytes(0x3000) + stack_t(0, 7, 0x2000) + bytes(0x1000 - 24)}
        self.assertEqual(self._dispatch(state, syscall_number=131, arg0=0x70003000, arg1=0, readable_ranges=(stack,), user_memory=bad).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=131, arg0=0x10, arg1=0, **common).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(state, syscall_number=131, arg0=0, arg1=0x10, **common).return_value, -LINUX_EFAULT)

    def test_futex_with_a_single_thread(self) -> None:
        bss = (0x401000, 0x402000)
        memory = {0x401000: (7).to_bytes(4, "little") + bytes(0xFFC)}

        def futex(**kw):
            args = {"arg0": 0x401000, "arg1": 0, "arg2": 0, "readable_ranges": (bss,), "user_memory": memory}
            args.update(kw)
            return self._dispatch(BootstrapSyscallState(), syscall_number=202, **args).return_value
        self.assertEqual(futex(arg1=1 | 128, arg2=1), 0)
        self.assertEqual(futex(arg2=6), -11)
        self.assertEqual(futex(arg1=128, arg2=7), -110)
        self.assertEqual(futex(arg0=0x401002, arg2=7), -22)
        self.assertEqual(futex(arg0=0x10, arg2=7), -LINUX_EFAULT)
        self.assertEqual(futex(arg1=5), -LINUX_ENOSYS)

    def test_read_reports_end_of_input_and_memory_hints_succeed(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=0, arg0=0, arg1=0x70003000, arg2=64, writable_ranges=stack).return_value, 0)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=0, arg0=0, arg1=0x10, arg2=64, writable_ranges=stack).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=0, arg0=0, arg1=0x10, arg2=0).return_value, 0)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=0, arg0=4, arg1=0x70003000, arg2=1).return_value, -9)
        for number in (10, 28):
            with self.subTest(number=number):
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=0x10000000, arg1=0x1000).return_value, 0)
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=number, arg0=0x10000001, arg1=0x1000).return_value, -22)

    def test_fstat_reports_standard_fds_as_a_terminal(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        ok = self._dispatch(BootstrapSyscallState(), syscall_number=5, arg0=1, arg1=0x70003000, writable_ranges=stack)
        self.assertEqual(ok.return_value, 0)
        self.assertEqual(len(ok.output), 144)
        self.assertEqual(int.from_bytes(ok.output[24:28], "little"), 0o020620)
        self.assertEqual(int.from_bytes(ok.output[56:64], "little"), 1024)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=5, arg0=3, arg1=0x70003000, writable_ranges=stack).return_value, -9)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=5, arg0=1, arg1=0x70003FA0, writable_ranges=stack).return_value, -LINUX_EFAULT)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=8, arg0=1).return_value, -29)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=8, arg0=5).return_value, -9)

    def test_fstat_reports_cached_ext4_inode_metadata(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory={0x70000000: b"/hello.txt\0"},
        )
        self.assertEqual(opened.return_value, 3)
        stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(stat.return_value, 0)
        self.assertEqual(len(stat.output), 144)
        self.assertNotEqual(int.from_bytes(stat.output[8:16], "little"), 0)
        self.assertEqual(int.from_bytes(stat.output[16:24], "little"), 1)
        self.assertEqual(int.from_bytes(stat.output[24:28], "little"), 0o100644)
        self.assertEqual(int.from_bytes(stat.output[28:32], "little"), 0)
        self.assertEqual(int.from_bytes(stat.output[32:36], "little"), 0)
        self.assertEqual(int.from_bytes(stat.output[48:56], "little"), len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA))
        self.assertEqual(int.from_bytes(stat.output[56:60], "little"), 4096)
        self.assertEqual(int.from_bytes(stat.output[64:72], "little"), 8)
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FSTAT, arg0=3, arg1=0x70003FA0, writable_ranges=stack).return_value,
            -LINUX_EFAULT,
        )
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FSTAT, arg0=3, arg1=0x70003000, writable_ranges=stack).return_value, -LINUX_EBADF)

    def test_ext4_hello_open_read_shared_offset_and_close(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory = {0x70000000: b"/hello.txt\0"}
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN, arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 3)
        self.assertEqual(state.fd_kind[3], ("f", LINUX_EXT4_FILE_FD_BASE))
        self.assertEqual(self._dispatch(state, syscall_number=72, arg0=3, arg1=3).return_value, LINUX_O_LARGEFILE)
        first = self._dispatch(state, syscall_number=0, arg0=3, arg1=0x70001000, arg2=5, writable_ranges=stack)
        self.assertEqual((first.return_value, first.output), (5, ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA[:5]))
        duplicate = self._dispatch(state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate.return_value, 4)
        rest = self._dispatch(state, syscall_number=0, arg0=4, arg1=0x70001000, arg2=64, writable_ranges=stack)
        self.assertEqual(rest.return_value, len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA) - 5)
        self.assertEqual(rest.output, ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA[5:])
        self.assertEqual(self._dispatch(state, syscall_number=0, arg0=4, arg1=0x70001000, arg2=1, writable_ranges=stack).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        self.assertIn(LINUX_EXT4_FILE_FD_BASE, state.regular_files)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=4).return_value, 0)
        self.assertNotIn(LINUX_EXT4_FILE_FD_BASE, state.regular_files)
        self.assertEqual(self._dispatch(state, syscall_number=0, arg0=4, arg1=0x70001000, arg2=1, writable_ranges=stack).return_value, -LINUX_EBADF)

        # The high-index regular-file slot (row 4) is released and reused.
        reopened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN, arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(reopened.return_value, 3)
        self.assertEqual(state.fd_kind[3], ("f", LINUX_EXT4_FILE_FD_BASE))
        self.assertIn(LINUX_EXT4_FILE_FD_BASE, state.regular_files)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        self.assertNotIn(LINUX_EXT4_FILE_FD_BASE, state.regular_files)

    def test_ext4_lseek_set_current_end_negative_and_overflow(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory={0x70000000: b"/hello.txt\0"},
        )
        self.assertEqual(opened.return_value, 3)

        def seek(offset, whence, fd=3):
            return self._dispatch(
                state, syscall_number=LINUX_SYS_LSEEK, arg0=fd,
                arg1=offset & ((1 << 64) - 1), arg2=whence,
            ).return_value

        length = len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA)
        self.assertEqual(seek(5, 0), 5)
        self.assertEqual(seek(3, 1), 8)
        self.assertEqual(seek(-1, 2), length - 1)
        self.assertEqual(seek(-length, 2), 0)
        self.assertEqual(seek(-length - 1, 2), -LINUX_EINVAL)
        self.assertEqual(seek(0, 3), -LINUX_EINVAL)
        self.assertEqual(seek((1 << 63) - 1, 0), (1 << 63) - 1)
        self.assertEqual(seek(1, 1), -LINUX_EOVERFLOW)
        self.assertEqual(seek(0, 0, fd=1), -LINUX_ESPIPE)
        self.assertEqual(seek(0, 0, fd=5), -LINUX_EBADF)
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_PREAD64, arg0=3, arg1=0, arg2=1).return_value,
            -LINUX_EFAULT,
        )

    def test_ext4_lseek_directory_cookies_rewind_and_share_across_dup(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory = {0x70000000: b"/\0"}
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN, arg0=0x70000000,
            arg1=LINUX_O_DIRECTORY, readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)

        def seek(offset, whence, fd=3):
            return self._dispatch(
                state, syscall_number=LINUX_SYS_LSEEK, arg0=fd,
                arg1=offset & ((1 << 64) - 1), arg2=whence,
            ).return_value

        first = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(first.return_value, 24)
        self.assertEqual(state.directories[0].offset, 12)

        self.assertEqual(seek(0, LINUX_SEEK_SET), 0)
        self.assertEqual(state.directories[0].offset, 0)
        rewound = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(rewound.return_value, 24)
        self.assertEqual(rewound.output[19:21], b".\0")

        duplicate = self._dispatch(state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate.return_value, 4)
        self.assertEqual(seek(12, LINUX_SEEK_SET, fd=4), 12)
        self.assertEqual(seek(0, LINUX_SEEK_CUR, fd=3), 12)
        self.assertEqual(seek(12, LINUX_SEEK_CUR), 24)
        self.assertEqual(state.directories[0].offset, 24)

        self.assertEqual(seek(0, LINUX_SEEK_END), 4096)
        eof = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=4, arg1=0x70001000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(eof.return_value, 0)

        for offset in (-1, 13, 4097):
            with self.subTest(offset=offset):
                self.assertEqual(
                    seek(offset, LINUX_SEEK_SET),
                    -LINUX_EINVAL,
                )
        self.assertEqual(seek(0, 3), -LINUX_EINVAL)
        self.assertEqual(seek((1 << 63) - 1, LINUX_SEEK_END), -LINUX_EOVERFLOW)
        self.assertEqual(
            self._dispatch(
                state, syscall_number=LINUX_SYS_LSEEK,
                arg0=1, arg1=0, arg2=LINUX_SEEK_SET,
            ).return_value,
            -LINUX_ESPIPE,
        )
        self.assertEqual(
            self._dispatch(
                state, syscall_number=LINUX_SYS_LSEEK,
                arg0=1, arg1=0, arg2=99,
            ).return_value,
            -LINUX_ESPIPE,
        )

        corrupt_state = BootstrapSyscallState()
        corrupt_root = self._dispatch(
            corrupt_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(corrupt_root.return_value, 3)
        malformed_tail = bytearray(4096)
        struct.pack_into("<IHB", malformed_tail, 0, 2, 12, 1)
        malformed_tail[7] = 2
        malformed_tail[8] = ord(".")
        struct.pack_into("<IHB", malformed_tail, 12, 2, 0, 1)
        malformed_tail[19] = ord("x")
        corrupt_state.root_directory_block = bytes(malformed_tail)
        corrupt_seek = self._dispatch(
            corrupt_state, syscall_number=LINUX_SYS_LSEEK,
            arg0=3, arg1=0, arg2=LINUX_SEEK_SET,
        )
        self.assertEqual(corrupt_seek.return_value, -LINUX_EIO)
        self.assertEqual(corrupt_state.directories[0].offset, 0)

        # Linux's fd and whence parameters are unsigned int even on x86-64;
        # upper register bits are discarded before descriptor/whence checks.
        abi_state = BootstrapSyscallState()
        abi_root = self._dispatch(
            abi_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(abi_root.return_value, 3)
        abi_seek = self._dispatch(
            abi_state, syscall_number=LINUX_SYS_LSEEK,
            arg0=(1 << 32) | 3, arg1=0, arg2=(1 << 32) | LINUX_SEEK_SET,
        )
        self.assertEqual(abi_seek.return_value, 0)

    def test_multiblock_directory_seek_lookup_and_shared_cookie(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory = {0x70000000: b"/\0".ljust(16, b"\0") + b"/hello.txt\0"}
        data = bytearray(8192)
        struct.pack_into("<IHBB1s", data, 0, 2, 4084, 1, 2, b".")
        struct.pack_into("<IHBB", data, 4084, 0, 12, 0, 0xDE)
        struct.pack_into("<IHBB", data, 4096, 0, 16, 0, 0)
        struct.pack_into("<IHBB9s", data, 4112, 12, 4080, 9, 1, b"hello.txt")
        state = BootstrapSyscallState(root_directory_block=bytes(data), root_directory_size=8192)

        def call(nr, a, b=0, c=0):
            return self._dispatch(state, syscall_number=nr, arg0=a, arg1=b, arg2=c,
                                  readable_ranges=stack, writable_ranges=stack, user_memory=memory)

        self.assertEqual(call(LINUX_SYS_OPEN, 0x70000000, LINUX_O_DIRECTORY).return_value, 3)
        self.assertEqual(call(32, 3).return_value, 4)  # dup
        self.assertEqual(call(LINUX_SYS_OPEN, 0x70000010).return_value, 5)
        stat = call(LINUX_SYS_FSTAT, 3, 0x70001000)
        self.assertEqual(struct.unpack_from("<Q", stat.output, 48)[0], 8192)
        first = call(LINUX_SYS_GETDENTS64, 3, 0x70001000, 24)
        self.assertEqual(struct.unpack_from("<QqHB", first.output), (2, 4112, 24, 4))
        self.assertEqual(call(LINUX_SYS_LSEEK, 4, 0, LINUX_SEEK_CUR).return_value, 4112)
        self.assertEqual(call(LINUX_SYS_LSEEK, 4, 4097, LINUX_SEEK_SET).return_value, -LINUX_EINVAL)
        second = call(LINUX_SYS_GETDENTS64, 4, 0x70001000, 32)
        self.assertEqual(struct.unpack_from("<QqHB", second.output), (12, 8192, 32, 8))
        self.assertEqual(second.output[19:29], b"hello.txt\0")
        self.assertEqual(call(LINUX_SYS_GETDENTS64, 3, 0x70001000, 128).return_value, 0)
        self.assertEqual(call(LINUX_SYS_LSEEK, 3, -4096, LINUX_SEEK_END).return_value, 4096)
        self.assertEqual(call(LINUX_SYS_GETDENTS64, 4, 0x70001000, 32).output, second.output)
        self.assertEqual(call(LINUX_SYS_LSEEK, 3, 0, LINUX_SEEK_SET).return_value, 0)

        # A fake rec_len consumes the next deleted entry. The total size and
        # remaining records are still valid if the block boundary is ignored.
        struct.pack_into("<H", data, 4088, 28)
        state.root_directory_block = bytes(data)
        self.assertEqual(call(LINUX_SYS_OPEN, 0x70000010).return_value, -LINUX_EIO)
        self.assertEqual(call(LINUX_SYS_LSEEK, 3, 0, LINUX_SEEK_SET).return_value, -LINUX_EIO)
        corrupt = call(LINUX_SYS_GETDENTS64, 4, 0x70001000, 24)
        self.assertEqual(corrupt.return_value, -LINUX_EIO)
        self.assertFalse(corrupt.output)
        self.assertEqual(state.directories[0].offset, 0)

    def test_ext4_getdents64_root_directory_shared_cursor_and_errors(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory = {0x70000000: b"/\0".ljust(0x10, b"\0") + b"/hello.txt\0"}
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN, arg0=0x70000000,
            arg1=LINUX_O_DIRECTORY, readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)

        # fd and count are unsigned-int syscall parameters: upper 32 bits
        # are ignored, while the low 32 bits still name fd 3 and count 24.
        abi_state = BootstrapSyscallState()
        abi_root = self._dispatch(
            abi_state, syscall_number=LINUX_SYS_OPEN, arg0=0x70000000,
            arg1=LINUX_O_DIRECTORY, readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(abi_root.return_value, 3)
        abi_result = self._dispatch(
            abi_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=(1 << 32) | 3, arg1=0x70001000,
            arg2=(1 << 32) | 24, writable_ranges=stack,
        )
        self.assertEqual(abi_result.return_value, 24)
        self.assertEqual(abi_state.directories[0].offset, 12)

        # A too-small buffer and an invalid destination do not advance the
        # shared directory cursor.
        too_small = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=23, writable_ranges=stack,
        )
        self.assertEqual(too_small.return_value, -LINUX_EINVAL)
        self.assertEqual(state.directories[0].offset, 0)
        bad_buffer = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x71000000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(bad_buffer.return_value, -LINUX_EFAULT)
        self.assertEqual(state.directories[0].offset, 0)

        first = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(first.return_value, 24)
        self.assertEqual(len(first.output), 24)
        ino, cookie, reclen, dtype = struct.unpack_from("<QqHB", first.output)
        self.assertEqual((ino, cookie, reclen, dtype), (2, 12, 24, 4))
        self.assertEqual(first.output[19:21], b".\0")

        # If a later record crosses the writable-segment boundary, Linux
        # returns the earlier complete record rather than discarding it.
        partial_range_state = BootstrapSyscallState()
        partial_range_root = self._dispatch(
            partial_range_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(partial_range_root.return_value, 3)
        first_only = self._dispatch(
            partial_range_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=56,
            writable_ranges=((0x70001000, 0x70001018),),
        )
        self.assertEqual(first_only.return_value, 24)
        self.assertEqual(first_only.output[19:21], b".\0")
        self.assertEqual(partial_range_state.directories[0].offset, 12)
        remaining = self._dispatch(
            partial_range_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(remaining.return_value, 56)
        self.assertEqual(remaining.output[19:22], b"..\0")

        # dup shares the open description and therefore its directory cursor.
        duplicate = self._dispatch(state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate.return_value, 4)
        second = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=4, arg1=0x70001000, arg2=56, writable_ranges=stack,
        )
        self.assertEqual(second.return_value, 56)
        records = []
        offset = 0
        while offset < len(second.output):
            ino, cookie, reclen, dtype = struct.unpack_from(
                "<QqHB", second.output, offset,
            )
            name = second.output[offset + 19:offset + reclen].split(b"\0", 1)[0]
            records.append((ino, cookie, reclen, dtype, name))
            offset += reclen
        self.assertEqual(records, [
            (2, 24, 24, 4, b".."),
            (12, 4096, 32, 8, b"hello.txt"),
        ])
        eof = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(eof.return_value, 0)

        # Partial reads leave the next entry pending when it does not fit.
        partial_state = BootstrapSyscallState()
        partial_root = self._dispatch(
            partial_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(partial_root.return_value, 3)
        for expected_name, expected_cookie in ((b".", 12), (b"..", 24)):
            partial = self._dispatch(
                partial_state, syscall_number=LINUX_SYS_GETDENTS64,
                arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
            )
            self.assertEqual(partial.return_value, 24)
            self.assertEqual(partial.output[19:20 + len(expected_name)], expected_name + b"\0")
            self.assertEqual(
                struct.unpack_from("<q", partial.output, 8)[0],
                expected_cookie,
            )
        no_room = self._dispatch(
            partial_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=31, writable_ranges=stack,
        )
        self.assertEqual(no_room.return_value, -LINUX_EINVAL)
        self.assertEqual(partial_state.directories[0].offset, 24)
        last = self._dispatch(
            partial_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=32, writable_ranges=stack,
        )
        self.assertEqual(last.return_value, 32)
        self.assertEqual(last.output[19:29], b"hello.txt\0")

        # Other descriptors are rejected according to their object type.
        file = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000010, arg1=0, readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(file.return_value, 5)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=5, arg1=0x70001000, arg2=128, writable_ranges=stack,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=99, arg1=0x70001000, arg2=128, writable_ranges=stack,
        ).return_value, -LINUX_EBADF)

    def test_ext4_getdents64_rejects_corrupt_directory_and_legacy_filetype(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory={0x70000000: b"/\0"},
        )
        self.assertEqual(root.return_value, 3)
        state.root_directory_block = bytes(4096)
        corrupt = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(corrupt.return_value, -LINUX_EIO)
        self.assertEqual(state.directories[0].offset, 0)

        # An internally corrupted cursor must not be rounded into a valid entry.
        state.root_directory_block = linux_ext4_fixture_root_directory()
        state.directories[0].offset = 13
        bad_cursor = self._dispatch(
            state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=128, writable_ranges=stack,
        )
        self.assertEqual(bad_cursor.return_value, -LINUX_EIO)
        self.assertEqual(state.directories[0].offset, 13)

        legacy = bytearray(4096)
        struct.pack_into("<IHH", legacy, 0, 2, 4096, 1)
        legacy[8] = ord(".")
        records = linux_ext4_dirent64_entries(
            bytes(legacy), 4096, has_filetype=False, inode_count=2,
        )
        self.assertEqual(len(records), 1)
        record = records[0][2]
        self.assertEqual(struct.unpack_from("<QqHB", record), (2, 4096, 24, 0))
        self.assertEqual(record[19:21], b".\0")

        # ext4 file types 0..7 map to Linux DT_UNKNOWN/REG/DIR/CHR/BLK/FIFO/SOCK/LNK.
        expected_types = (0, 8, 4, 2, 6, 1, 12, 10)
        for ext4_type, linux_type in enumerate(expected_types):
            typed = bytearray(4096)
            struct.pack_into("<IHB", typed, 0, 2, 4096, 1)
            typed[7] = ext4_type
            typed[8] = ord("x")
            rows = linux_ext4_dirent64_entries(
                bytes(typed), 4096, has_filetype=True, inode_count=2,
            )
            self.assertEqual(rows[0][2][18], linux_type)
        invalid_type = bytearray(4096)
        struct.pack_into("<IHB", invalid_type, 0, 2, 4096, 1)
        invalid_type[7] = 8
        invalid_type[8] = ord("x")
        with self.assertRaises(ValueError):
            linux_ext4_dirent64_entries(
                bytes(invalid_type), 4096, has_filetype=True, inode_count=2,
            )

        # d_off must skip deleted ext4 records between visible entries.
        deleted_block = bytearray(4096)
        struct.pack_into("<IHB", deleted_block, 0, 2, 12, 1)
        deleted_block[7] = 2
        deleted_block[8] = ord(".")
        struct.pack_into("<IHB", deleted_block, 12, 0, 12, 0)
        struct.pack_into("<IHB", deleted_block, 24, 3, 4072, 1)
        deleted_block[31] = 1
        deleted_block[32] = ord("x")
        deleted_state = BootstrapSyscallState(
            root_directory_block=bytes(deleted_block),
            root_inode_count=3,
        )
        deleted_root = self._dispatch(
            deleted_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory={0x70000000: b"/\0"},
        )
        self.assertEqual(deleted_root.return_value, 3)
        visible = self._dispatch(
            deleted_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(visible.return_value, 24)
        self.assertEqual(struct.unpack_from("<q", visible.output, 8)[0], 24)
        self.assertEqual(visible.output[19:21], b".\0")
        self.assertEqual(deleted_state.directories[0].offset, 24)
        # A duplicate must observe that same next-visible-entry cookie.
        # SEEK_CUR and the next getdents64 call both run through the duplicate.
        duplicate = self._dispatch(deleted_state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate.return_value, 4)
        position = self._dispatch(
            deleted_state, syscall_number=LINUX_SYS_LSEEK,
            arg0=duplicate.return_value, arg1=0, arg2=LINUX_SEEK_CUR,
        )
        self.assertEqual(position.return_value, 24)
        next_visible = self._dispatch(
            deleted_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=duplicate.return_value, arg1=0x70001000, arg2=24,
            writable_ranges=stack,
        )
        self.assertEqual(next_visible.return_value, 24)
        self.assertEqual(
            struct.unpack_from("<QqHB", next_visible.output),
            (3, 4096, 24, 8),
        )
        self.assertEqual(next_visible.output[19:21], b"x\0")
        self.assertEqual(deleted_state.directories[0].offset, 4096)
        # The original descriptor shares the duplicate's EOF position.
        eof = self._dispatch(
            deleted_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(eof.return_value, 0)

        # When deleted entries precede the first visible entry, a first-record
        # EINVAL consumes the deleted records but leaves the live record pending.
        leading_deleted = bytearray(4096)
        struct.pack_into("<IHB", leading_deleted, 0, 0, 12, 0)
        struct.pack_into("<IHB", leading_deleted, 12, 3, 4084, 1)
        leading_deleted[19] = 1
        leading_deleted[20] = ord("x")
        small_state = BootstrapSyscallState(
            root_directory_block=bytes(leading_deleted),
            root_inode_count=3,
        )
        small_root = self._dispatch(
            small_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory={0x70000000: b"/\0"},
        )
        self.assertEqual(small_root.return_value, 3)
        too_small = self._dispatch(
            small_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=23, writable_ranges=stack,
        )
        self.assertEqual(too_small.return_value, -LINUX_EINVAL)
        self.assertEqual(small_state.directories[0].offset, 12)
        retry = self._dispatch(
            small_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(retry.return_value, 24)
        self.assertEqual(struct.unpack_from("<QqHB", retry.output), (3, 4096, 24, 8))
        self.assertEqual(retry.output[19:21], b"x\0")
        self.assertEqual(small_state.directories[0].offset, 4096)

        # A first-record EFAULT has identical position handling; retrying with
        # a valid destination must return the same pending live entry.
        fault_state = BootstrapSyscallState(
            root_directory_block=bytes(leading_deleted),
            root_inode_count=3,
        )
        fault_root = self._dispatch(
            fault_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory={0x70000000: b"/\0"},
        )
        self.assertEqual(fault_root.return_value, 3)
        bad_buffer = self._dispatch(
            fault_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x71000000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(bad_buffer.return_value, -LINUX_EFAULT)
        self.assertEqual(fault_state.directories[0].offset, 12)
        retry = self._dispatch(
            fault_state, syscall_number=LINUX_SYS_GETDENTS64,
            arg0=3, arg1=0x70001000, arg2=24, writable_ranges=stack,
        )
        self.assertEqual(retry.return_value, 24)
        self.assertEqual(retry.output[19:21], b"x\0")
        self.assertEqual(fault_state.directories[0].offset, 4096)

    def test_ext4_fd_syscalls_use_linux_unsigned_int_argument_widths(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory={0x70000000: b"/hello.txt\0"},
        )
        self.assertEqual(opened.return_value, 3)
        high_fd = (1 << 32) | 3

        stdout_write = self._dispatch(
            state, syscall_number=LINUX_SYS_WRITE,
            arg0=(1 << 32) | 1, arg1=0x70003000, arg2=1,
            readable_ranges=((0x70003000, 0x70004000),), user_memory={0x70003000: b"w"},
        )
        self.assertEqual((stdout_write.return_value, stdout_write.output), (1, b"w"))

        stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT,
            arg0=high_fd, arg1=0x70001000, writable_ranges=stack,
        )
        self.assertEqual(stat.return_value, 0)
        self.assertEqual(int.from_bytes(stat.output[8:16], "little"), 12)

        flags = self._dispatch(
            state, syscall_number=LINUX_SYS_FCNTL,
            arg0=high_fd, arg1=(1 << 32) | LINUX_F_GETFL,
        )
        self.assertEqual(flags.return_value, LINUX_O_LARGEFILE)
        read = self._dispatch(
            state, syscall_number=LINUX_SYS_READ,
            arg0=high_fd, arg1=0x70002000, arg2=1, writable_ranges=stack,
        )
        self.assertEqual((read.return_value, read.output), (1, ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA[:1]))

        duplicate = self._dispatch(
            state, syscall_number=LINUX_SYS_DUP, arg0=high_fd,
        )
        self.assertEqual(duplicate.return_value, 4)
        duplicate2 = self._dispatch(
            state, syscall_number=LINUX_SYS_DUP2,
            arg0=(1 << 32) | 4, arg1=(1 << 32) | 5,
        )
        self.assertEqual(duplicate2.return_value, 5)
        duplicate3 = self._dispatch(
            state, syscall_number=LINUX_SYS_DUP3,
            arg0=(1 << 32) | 5, arg1=(1 << 32) | 6,
            arg2=(1 << 32) | LINUX_O_CLOEXEC,
        )
        self.assertEqual(duplicate3.return_value, 6)
        close_on_exec = self._dispatch(
            state, syscall_number=LINUX_SYS_FCNTL,
            arg0=(1 << 32) | 6, arg1=(1 << 32) | LINUX_F_GETFD,
        )
        self.assertEqual(close_on_exec.return_value, LINUX_FD_CLOEXEC)

        ioctl = self._dispatch(
            state, syscall_number=LINUX_SYS_IOCTL,
            arg0=(1 << 32) | 3, arg1=LINUX_FIONREAD, arg2=0x70003000,
            writable_ranges=stack,
        )
        self.assertEqual(ioctl.return_value, -LINUX_ENOTTY)

        closed = self._dispatch(state, syscall_number=LINUX_SYS_CLOSE, arg0=high_fd)
        self.assertEqual(closed.return_value, 0)
        closed_again = self._dispatch(
            state, syscall_number=LINUX_SYS_CLOSE, arg0=high_fd,
        )
        self.assertEqual(closed_again.return_value, -LINUX_EBADF)
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FSTAT, arg0=high_fd, arg1=0x70001000, writable_ranges=stack).return_value,
            -LINUX_EBADF,
        )

    def test_ext4_path_stat_and_newfstatat(self) -> None:
        base = 0x70000000
        stack = ((base, base + 0x5000),)
        memory = bytearray(0x5000)
        paths = {
            0x00: b"/\0",
            0x10: b"hello.txt\0",
            0x30: b".\0",
            0x40: b"/hello.txt\0",
            0x60: b"missing\0",
            0x80: b"hello.txt/\0",
            0xA0: b"missing/..\0",
        }
        for offset, path in paths.items():
            memory[offset:offset + len(path)] = path
        user_memory = {base: bytes(memory)}
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=base, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(root.return_value, 3)
        file = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=base + 0x10, arg2=0,
            readable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(file.return_value, 4)

        root_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_STAT,
            arg0=base, arg1=base + 0x1000,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(root_stat.return_value, 0)
        self.assertEqual(int.from_bytes(root_stat.output[8:16], "little"), 2)
        self.assertEqual(int.from_bytes(root_stat.output[24:28], "little") & 0o170000, 0o040000)
        self.assertEqual(int.from_bytes(root_stat.output[48:56], "little"), 4096)

        file_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_LSTAT,
            arg0=base + 0x10, arg1=base + 0x1000,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(file_stat.return_value, 0)
        self.assertEqual(int.from_bytes(file_stat.output[8:16], "little"), 12)
        self.assertEqual(int.from_bytes(file_stat.output[24:28], "little") & 0o170000, 0o100000)
        self.assertEqual(int.from_bytes(file_stat.output[48:56], "little"), len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA))

        relative = self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=3, arg1=base + 0x10, arg2=base + 0x1000, arg3=0,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(relative.return_value, 0)
        self.assertEqual(int.from_bytes(relative.output[8:16], "little"), 12)

        empty_cwd = self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=LINUX_AT_FDCWD, arg1=base + 0xC0,
            arg2=base + 0x1000, arg3=LINUX_AT_EMPTY_PATH,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(empty_cwd.return_value, 0)
        self.assertEqual(int.from_bytes(empty_cwd.output[8:16], "little"), 2)
        self.assertEqual(int.from_bytes(empty_cwd.output[24:28], "little") & 0o170000, 0o040000)
        statx_cwd = self._dispatch(
            state, syscall_number=LINUX_SYS_STATX,
            arg0=LINUX_AT_FDCWD, arg1=base + 0xC0,
            arg2=LINUX_AT_EMPTY_PATH, arg3=0x7FF, arg4=base + 0x2000,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(statx_cwd.return_value, 0)
        self.assertEqual(int.from_bytes(statx_cwd.output[32:40], "little"), 2)
        statx_relative_file = self._dispatch(
            state, syscall_number=LINUX_SYS_STATX,
            arg0=3, arg1=base + 0x10, arg2=0, arg3=0x7FF, arg4=base + 0x2000,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(statx_relative_file.return_value, 0)
        self.assertEqual(int.from_bytes(statx_relative_file.output[32:40], "little"), 12)
        self.assertEqual(int.from_bytes(statx_relative_file.output[28:30], "little") & 0o170000, 0o100000)

        absolute_bad_dirfd = self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=99, arg1=base + 0x40, arg2=base + 0x1000, arg3=0,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        )
        self.assertEqual(absolute_bad_dirfd.return_value, 0)
        self.assertEqual(int.from_bytes(absolute_bad_dirfd.output[8:16], "little"), 12)

        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=4, arg1=base + 0x10, arg2=base + 0x1000, arg3=0,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=3, arg1=base + 0x60, arg2=base + 0x1000, arg3=0,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        ).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=3, arg1=base + 0x80, arg2=base + 0x1000, arg3=0,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_NEWFSTATAT,
            arg0=3, arg1=base + 0x10, arg2=base + 0x1000, arg3=0x200,
            readable_ranges=stack, writable_ranges=stack, user_memory=user_memory,
        ).return_value, -LINUX_EINVAL)

    def test_ext4_chdir_root_path_semantics(self) -> None:
        base = 0x70000000
        stack = ((base, base + 0x6000),)
        memory = bytearray(0x6000)
        paths = {
            0x00: b"/\0",
            0x10: b".\0",
            0x20: b"..\0",
            0x30: b"////\0",
            0x40: b"hello.txt\0",
            0x60: b"hello.txt/\0",
            0x80: b"missing\0",
            0xA0: b"missing/..\0",
            0xC0: b"\0",
            0xE0: b"x" * (LINUX_NAME_MAX + 1) + b"\0",
        }
        for offset, path in paths.items():
            memory[offset:offset + len(path)] = path
        memory[0x200:0x200 + LINUX_PATH_MAX] = b"x" * LINUX_PATH_MAX
        user_memory = {base: bytes(memory)}
        state = BootstrapSyscallState()

        def chdir(offset):
            return self._dispatch(
                state, syscall_number=LINUX_SYS_CHDIR, arg0=base + offset,
                readable_ranges=stack, user_memory=user_memory,
            ).return_value

        self.assertEqual(chdir(0x00), 0)
        self.assertEqual(chdir(0x10), 0)
        self.assertEqual(chdir(0x20), 0)
        self.assertEqual(chdir(0x30), 0)
        self.assertEqual(chdir(0x40), -LINUX_ENOTDIR)
        self.assertEqual(chdir(0x60), -LINUX_ENOTDIR)
        self.assertEqual(chdir(0x80), -LINUX_ENOENT)
        self.assertEqual(chdir(0xA0), -LINUX_ENOENT)
        self.assertEqual(chdir(0xC0), -LINUX_ENOENT)
        self.assertEqual(chdir(0xE0), -LINUX_ENAMETOOLONG)
        self.assertEqual(
            self._dispatch(
                state, syscall_number=LINUX_SYS_CHDIR, arg0=0x71000000,
                readable_ranges=stack, user_memory=user_memory,
            ).return_value,
            -LINUX_EFAULT,
        )
        self.assertEqual(
            self._dispatch(
                BootstrapSyscallState(root_directory_block=bytes(4096)),
                syscall_number=LINUX_SYS_CHDIR, arg0=base + 0x80,
                readable_ranges=stack, user_memory=user_memory,
            ).return_value,
            -LINUX_EIO,
        )
        self.assertEqual(
            self._dispatch(
                state, syscall_number=LINUX_SYS_FCHDIR, arg0=3,
            ).return_value,
            -LINUX_EBADF,
        )

    def test_fd_index_bits_do_not_alias_ext4_directory_type(self) -> None:
        # Eventfd index 4 sets bit 0x04, which is also the ext4-directory tag.
        event_state = BootstrapSyscallState()
        event_fds = [
            self._dispatch(event_state, syscall_number=290, arg0=0, arg1=0).return_value
            for _ in range(5)
        ]
        self.assertEqual(event_fds, [3, 4, 5, 6, 7])
        event_fd = event_fds[4]
        self.assertEqual(self._dispatch(
            event_state, syscall_number=LINUX_SYS_FCHDIR, arg0=event_fd,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            event_state, syscall_number=LINUX_SYS_FSYNC, arg0=event_fd,
        ).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(
            event_state, syscall_number=LINUX_SYS_FADVISE64,
            arg0=event_fd, arg1=0, arg2=0, arg3=0,
        ).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(
            event_state, syscall_number=LINUX_SYS_FCHMOD,
            arg0=event_fd, arg1=0o644,
        ).return_value, -LINUX_EPERM)
        self.assertEqual(self._dispatch(
            event_state, syscall_number=LINUX_SYS_FCHOWN,
            arg0=event_fd, arg1=1000, arg2=1000,
        ).return_value, -LINUX_EPERM)

        # Pipe index 4 has the same overlapping bit; it remains a FIFO.
        pipe_state = BootstrapSyscallState()
        pipe_fds = []
        writable = ((0x70000000, 0x70001000),)
        for _ in range(5):
            result = self._dispatch(
                pipe_state, syscall_number=22, arg0=0x70000000,
                writable_ranges=writable,
            )
            self.assertEqual(result.return_value, 0)
            pipe_fds = [
                int.from_bytes(result.output[:4], "little"),
                int.from_bytes(result.output[4:8], "little"),
            ]
        self.assertEqual(pipe_fds, [11, 12])
        pipe_fd = pipe_fds[0]
        self.assertEqual(self._dispatch(
            pipe_state, syscall_number=LINUX_SYS_FCHDIR, arg0=pipe_fd,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            pipe_state, syscall_number=LINUX_SYS_FSYNC, arg0=pipe_fd,
        ).return_value, -LINUX_EINVAL)
        self.assertEqual(self._dispatch(
            pipe_state, syscall_number=LINUX_SYS_FADVISE64,
            arg0=pipe_fd, arg1=0, arg2=0, arg3=0,
        ).return_value, -LINUX_ESPIPE)
        self.assertEqual(self._dispatch(
            pipe_state, syscall_number=LINUX_SYS_FCHMOD,
            arg0=pipe_fd, arg1=0o644,
        ).return_value, -LINUX_EPERM)
        self.assertEqual(self._dispatch(
            pipe_state, syscall_number=LINUX_SYS_FCHOWN,
            arg0=pipe_fd, arg1=1000, arg2=1000,
        ).return_value, -LINUX_EPERM)

    def test_ext4_root_directory_openat_relative_and_fstat(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:2] = b"/\0"
        memory_buffer[0x10:0x1A] = b"hello.txt\0"
        memory_buffer[0x30:0x32] = b".\0"
        memory_buffer[0x40:0x43] = b"..\0"
        for address, path in (
            (0x50, b"./hello.txt\0"),
            (0x70, b"../hello.txt\0"),
            (0x90, b"///hello.txt\0"),
            (0xB0, b"hello.txt/\0"),
            (0xC0, b"missing/../hello.txt\0"),
            (0xE0, b"./\0"),
            (0xF0, b"////\0"),
            (0x110, b"\0"),
        ):
            memory_buffer[address:address + len(path)] = path
        name_at_limit = b"x" * LINUX_NAME_MAX + b"\0"
        name_over_limit = b"x" * (LINUX_NAME_MAX + 1) + b"\0"
        memory_buffer[0x500:0x500 + len(name_at_limit)] = name_at_limit
        memory_buffer[0x610:0x610 + len(name_over_limit)] = name_over_limit
        memory_buffer[0x200:0x208] = (
            (3).to_bytes(4, "little", signed=True)
            + (0x0005).to_bytes(2, "little")
            + bytes(2)
        )
        memory = {0x70000000: bytes(memory_buffer)}
        state = BootstrapSyscallState()

        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)
        self.assertEqual(state.fd_kind[3], ("d", 0))
        # fchdir accepts the live root directory descriptor. Its cwd is already
        # "/", and Linux's unsigned-int fd ABI ignores upper register bits.
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHDIR, arg0=(1 << 32) | 3).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHDIR, arg0=1).return_value,
            -LINUX_ENOTDIR,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHDIR, arg0=5).return_value,
            -LINUX_EBADF,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHMOD, arg0=(1 << 32) | 3, arg1=0o755).return_value,
            -LINUX_EROFS,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHOWN, arg0=(1 << 32) | 3, arg1=0xFFFFFFFF, arg2=0xFFFFFFFF).return_value,
            -LINUX_EROFS,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FSYNC, arg0=(1 << 32) | 3).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FDATASYNC, arg0=(1 << 32) | 3).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_SYNCFS, arg0=(1 << 32) | 3).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FLOCK, arg0=(1 << 32) | 3, arg1=2).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=3, arg1=0, arg2=0, arg3=0).return_value,
            0,
        )
        root_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(root_stat.return_value, 0)
        self.assertEqual(int.from_bytes(root_stat.output[8:16], "little"), 2)
        self.assertEqual(int.from_bytes(root_stat.output[16:24], "little"), 5)
        self.assertEqual(int.from_bytes(root_stat.output[24:28], "little") & 0o170000, 0o040000)
        self.assertEqual(int.from_bytes(root_stat.output[48:56], "little"), 4096)
        self.assertEqual(int.from_bytes(root_stat.output[56:60], "little"), 4096)
        self.assertEqual(int.from_bytes(root_stat.output[64:72], "little"), 8)
        directory_statx = self._dispatch(
            state, syscall_number=332, arg0=3, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(directory_statx.return_value, 0)
        self.assertEqual(int.from_bytes(directory_statx.output[32:40], "little"), 2)
        self.assertEqual(int.from_bytes(directory_statx.output[28:30], "little") & 0o170000, 0o040000)
        self.assertEqual(int.from_bytes(directory_statx.output[16:20], "little"), 5)
        self.assertEqual(int.from_bytes(directory_statx.output[4:8], "little"), 4096)
        self.assertEqual(int.from_bytes(directory_statx.output[40:48], "little"), 4096)
        self.assertEqual(int.from_bytes(directory_statx.output[48:56], "little"), 8)
        for dot_path in (0x70000030, 0x70000040, 0x700000E0, 0x700000F0):
            dot = self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT,
                arg0=3, arg1=dot_path, arg2=LINUX_O_DIRECTORY,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertEqual(dot.return_value, 4)
            self.assertEqual(state.fd_kind[4][0], "d")
            self.assertEqual(self._dispatch(state, syscall_number=3, arg0=4).return_value, 0)

        # Dot components and repeated leading slashes stay rooted at inode 2.
        for normalized_path in (0x70000050, 0x70000070, 0x70000090):
            normalized = self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT,
                arg0=3, arg1=normalized_path, arg2=0,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertEqual(normalized.return_value, 4)
            self.assertEqual(self._dispatch(state, syscall_number=3, arg0=4).return_value, 0)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x700000B0, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x700000C0, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOENT)
        # openat scans an empty path before validating a relative dirfd.
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=5, arg1=0x70000110, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000500, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOENT)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000610, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENAMETOOLONG)
        self.assertEqual(self._dispatch(
            state, syscall_number=72, arg0=3, arg1=3,
        ).return_value, LINUX_O_LARGEFILE | LINUX_O_DIRECTORY)
        self.assertEqual(self._dispatch(
            state, syscall_number=72, arg0=3, arg1=4, arg2=0x800,
        ).return_value, 0)
        polled = self._dispatch(
            state, syscall_number=7, arg0=0x70000200, arg1=1, arg2=0,
            writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(polled.return_value, 1)
        self.assertEqual(int.from_bytes(polled.output[6:8], "little"), 5)
        self.assertEqual(self._dispatch(
            state, syscall_number=16, arg0=3, arg1=0x541B,
            arg2=0x70003000, writable_ranges=stack,
        ).return_value, -25)

        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 4)
        self.assertEqual(state.fd_kind[4], ("f", LINUX_EXT4_FILE_FD_BASE))
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHDIR, arg0=4).return_value,
            -LINUX_ENOTDIR,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHMOD, arg0=4, arg1=0o644).return_value,
            -LINUX_EROFS,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FCHOWN, arg0=4, arg1=1000, arg2=1000).return_value,
            -LINUX_EROFS,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=(1 << 32) | 4, arg1=0, arg2=0, arg3=1).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=4, arg1=(1 << 63), arg2=0, arg3=0).return_value,
            -LINUX_EINVAL,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_FADVISE64, arg0=4, arg1=0, arg2=0, arg3=6).return_value,
            -LINUX_EINVAL,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=(1 << 32) | 4, arg1=0, arg2=4096).return_value,
            0,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=4, arg1=(1 << 63), arg2=4096).return_value,
            -LINUX_EINVAL,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=4, arg1=0, arg2=1 << 63).return_value,
            -LINUX_EINVAL,
        )
        self.assertEqual(
            self._dispatch(state, syscall_number=LINUX_SYS_READAHEAD, arg0=3, arg1=0, arg2=4096).return_value,
            -LINUX_EINVAL,
        )
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FSYNC, arg0=4).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FDATASYNC, arg0=4).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=LINUX_SYS_FLOCK, arg0=4, arg1=2).return_value, 0)
        file_statx = self._dispatch(
            state, syscall_number=332, arg0=4, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(file_statx.return_value, 0)
        self.assertEqual(int.from_bytes(file_statx.output[32:40], "little"), 12)
        self.assertEqual(int.from_bytes(file_statx.output[28:30], "little") & 0o170000, 0o100000)
        self.assertEqual(self._dispatch(
            state, syscall_number=0, arg0=3, arg1=0x70001000,
            arg2=1, writable_ranges=stack,
        ).return_value, -LINUX_EISDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_READV, arg0=3,
            arg1=0x70002000, arg2=1, writable_ranges=stack,
        ).return_value, -LINUX_EISDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=4, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOTDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=5, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EBADF)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000010, arg2=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_ENOTDIR)
        duplicate_root = self._dispatch(state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate_root.return_value, 5)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        reopened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=5, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(reopened.return_value, 3)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=5).return_value, 0)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=1,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EISDIR)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3,
            arg1=0x70003000, writable_ranges=stack,
        ).return_value, -LINUX_EBADF)
        first = self._dispatch(
            state, syscall_number=0, arg0=4, arg1=0x70001000,
            arg2=5, writable_ranges=stack,
        )
        self.assertEqual((first.return_value, first.output), (5, ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA[:5]))

    def test_ext4_nvme_namespace_format_and_capacity(self) -> None:
        def namespace(
            *,
            nsze: int = 32768,
            ncap: int = 32768,
            nuse: int = 0,
            maximum_format: int = 0,
            format_index: int = 0,
            extended_metadata: bool = False,
            metadata_size: int = 0,
            data_size_shift: int = 9,
            reserved_bits: int = 0,
            thin_provisioning: bool = False,
            namespace_features: int = 0,
        ) -> bytes:
            data = bytearray(4096)
            struct.pack_into("<QQQ", data, 0, nsze, ncap, nuse)
            data[24] = int(thin_provisioning) | namespace_features
            data[25] = maximum_format
            flbas = format_index & 0x0F
            if extended_metadata:
                flbas |= 0x10
            flbas |= reserved_bits & 0xE0
            data[26] = flbas
            offset = 128 + format_index * 4
            struct.pack_into("<HBB", data, offset, metadata_size, data_size_shift, 0)
            return bytes(data)

        self.assertEqual(linux_ext4_validate_nvme_namespace(namespace(), 4096, 8), 32768)
        # QEMU 10 reports DAE | OPTPERF_ALL (0x34) even with VS=1.4.
        for features in (0x14, 0x34):
            identify = namespace(nuse=32768, maximum_format=7, namespace_features=features)
            self.assertEqual(linux_ext4_validate_nvme_namespace(identify, 4096, 8), 32768)
            self.assertEqual(linux_ext4_validate_nvme_namespace(identify, 4097, 8), -LINUX_EIO)
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000, thin_provisioning=True), 2000, 8
            ),
            32768,
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(maximum_format=7, format_index=7), 4096, 8
            ),
            32768,
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(nsze=32768), 4096, 8),
            32768,
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(nsze=32767), 4096, 8),
            -LINUX_EIO,
        )
        # NCAP is an allocation ceiling, not the addressable LBA range.
        # A thin-provisioned filesystem may span more logical blocks than NCAP.
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000, thin_provisioning=True), 2001, 8
            ),
            32768,
        )
        # Namespace utilization must not exceed its allocatable capacity.
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000, nuse=16001, thin_provisioning=True),
                2001, 8,
            ),
            -LINUX_EIO,
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000, nuse=16000, thin_provisioning=True),
                2001, 8,
            ),
            32768,
        )
        # The addressable NSZE still bounds the complete ext4 block range.
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000, thin_provisioning=True), 4097, 8
            ),
            -LINUX_EIO,
        )
        # A smaller NCAP is inconsistent unless the THINP feature is set.
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(
                namespace(nsze=32768, ncap=16000), 2000, 8
            ),
            -LINUX_EIO,
        )
        invalid_namespaces = (
            namespace(nsze=0),
            namespace(ncap=0),
            namespace(nsze=100, ncap=101),
            namespace(maximum_format=16),
            namespace(maximum_format=0, format_index=1),
            namespace(extended_metadata=True),
            namespace(reserved_bits=0x20),
            namespace(reserved_bits=0x40),
            namespace(reserved_bits=0x80),
            namespace(namespace_features=0x20),
            namespace(namespace_features=0x40),
            namespace(namespace_features=0x80),
            namespace(namespace_features=0x34, ncap=32767),
            namespace(namespace_features=0x34, data_size_shift=12),
            namespace(namespace_features=0x34, metadata_size=8),
            namespace(metadata_size=8),
            namespace(data_size_shift=12),
        )
        for identify in invalid_namespaces:
            with self.subTest(identify=identify[:32]):
                self.assertEqual(
                    linux_ext4_validate_nvme_namespace(identify, 4096, 8),
                    -LINUX_EIO,
                )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(), 4096, 4), 32768
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(), 4096, 2), 32768
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(), 4096, 1), -LINUX_EIO
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(), 0, 8), -LINUX_EIO
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace(), 1 << 63, 8), -LINUX_EIO
        )
        self.assertEqual(
            linux_ext4_validate_nvme_namespace(namespace()[:-1], 4096, 8), -LINUX_EIO
        )

    def test_ext4_block_to_lba_checks_filesystem_and_integer_bounds(self) -> None:
        self.assertEqual(linux_ext4_block_to_lba(0, 1, 3), 0)
        self.assertEqual(linux_ext4_block_to_lba(15, 16, 3), 120)
        self.assertEqual(linux_ext4_block_to_lba(15, 16, 0), -LINUX_EIO)
        self.assertEqual(linux_ext4_block_to_lba(15, 16, 1), 30)
        self.assertEqual(linux_ext4_block_to_lba(15, 16, 2), 60)
        self.assertEqual(
            linux_ext4_block_to_lba(16, 16, 3),
            -LINUX_EIO,
        )
        self.assertEqual(linux_ext4_block_to_lba(-1, 16, 3), -LINUX_EIO)
        self.assertEqual(linux_ext4_block_to_lba(1 << 64, 1 << 64, 3), -LINUX_EIO)
        self.assertEqual(linux_ext4_block_to_lba(0, 0, 3), -LINUX_EIO)
        self.assertEqual(linux_ext4_block_to_lba(0, 1, -1), -LINUX_EIO)
        self.assertEqual(linux_ext4_block_to_lba(0, 1, 4), -LINUX_EIO)

        maximum_block = 0xFFFFFFFFFFFFFFFF >> 3
        self.assertEqual(
            linux_ext4_block_to_lba(maximum_block, maximum_block + 1, 3),
            maximum_block << 3,
        )
        self.assertEqual(
            linux_ext4_block_to_lba(maximum_block + 1, maximum_block + 2, 3),
            -LINUX_EIO,
        )

    def test_ext4_inline_first_extent_validation(self) -> None:
        def extent_tree(*, entries: int = 1, maximum: int = 4, depth: int = 0,
                        logical_start: int = 0, extent_length: int = 1,
                        physical_start: int = 100) -> bytes:
            data = bytearray(60)
            struct.pack_into("<HHHHI", data, 0, 0xF30A, entries, maximum, depth, 0)
            for index in range(entries):
                logical = logical_start if index == 0 else index * 10
                length = extent_length if index == 0 else 1
                physical = physical_start if index == 0 else 100 + index
                struct.pack_into(
                    "<IHHI", data, 12 + index * 12, logical, length,
                    (physical >> 32) & 0xFFFF, physical & 0xFFFFFFFF,
                )
            return bytes(data)

        valid = extent_tree()
        self.assertEqual(linux_ext4_first_extent_block(valid), 100)
        self.assertEqual(linux_ext4_first_extent_block(extent_tree(entries=4)), 100)
        self.assertEqual(linux_ext4_first_extent_block(extent_tree(extent_length=0x8000)), 100)

        # The exclusive extent end may equal s_blocks_count, but may not exceed it.
        self.assertEqual(linux_ext4_first_extent_block(valid, block_count=101), 100)
        self.assertEqual(
            linux_ext4_first_extent_block(valid, block_count=100),
            -LINUX_EIO,
        )
        self.assertEqual(
            linux_ext4_first_extent_block(
                extent_tree(extent_length=2), block_count=101
            ),
            -LINUX_EIO,
        )
        self.assertEqual(
            linux_ext4_first_extent_block(valid, block_count=0),
            -LINUX_EIO,
        )
        self.assertEqual(
            linux_ext4_first_extent_block(valid, block_count=1 << 64),
            -LINUX_EIO,
        )

        invalid_trees = (
            extent_tree(entries=0),
            extent_tree(entries=2, maximum=1),
            extent_tree(entries=1, maximum=5),
            extent_tree(depth=1),
            extent_tree(logical_start=1),
            extent_tree(extent_length=0),
            extent_tree(extent_length=0x8001),  # unwritten extent
            extent_tree(physical_start=0),
            b"short",
        )
        for tree in invalid_trees:
            with self.subTest(tree=tree):
                self.assertEqual(linux_ext4_first_extent_block(tree), -LINUX_EIO)

    def test_ext4_requires_linux_creator_for_uid_gid_osd2(self) -> None:
        self.assertEqual(linux_ext4_validate_creator_os(0), 0)
        for creator_os in (1, 2, 3, 4, 0xFFFFFFFF):
            with self.subTest(creator_os=creator_os):
                self.assertEqual(linux_ext4_validate_creator_os(creator_os), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_creator_os(-1), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_creator_os(1 << 32), -LINUX_EIO)

    def test_ext4_rejects_unsupported_superblock_features(self) -> None:
        # CSUM_SEED changes metadata checksum seeding, not data layout.
        supported = (0x02, 0x40, 0x80, 0x200, 0x2000)
        for mask in range(1 << len(supported)):
            features = 0
            for bit, flag in enumerate(supported):
                if mask & (1 << bit):
                    features |= flag
            expected = 0 if features & 0x40 else -LINUX_EIO
            ro_compat = 0x400 if features & 0x2000 else 0
            self.assertEqual(
                linux_ext4_validate_incompat_features(features, ro_compat), expected,
            )
        # e2fsprogs may enable metadata_csum_seed by default.
        self.assertEqual(linux_ext4_validate_incompat_features(0x40 | 0x2000, 0x400), 0)
        self.assertEqual(linux_ext4_validate_incompat_features(0x40 | 0x2000), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_incompat_features(0x40, -1), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_incompat_features(0x40, 1 << 32), -LINUX_EIO)
        # BIGALLOC makes extents cluster-addressed, not block-addressed.
        self.assertEqual(linux_ext4_validate_incompat_features(0x40, 0x200), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_incompat_features(0x40 | 0x2000, 0x600), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_incompat_features(0x40, 0x408), 0)
        for unsupported in (0x01, 0x04, 0x08, 0x10, 0x100, 0x400, 0x1000,
                            0x4000, 0x8000, 0x10000, 0x20000,
                            0x80000000):
            self.assertEqual(
                linux_ext4_validate_incompat_features(0x40 | unsupported),
                -LINUX_EIO,
            )
        self.assertEqual(linux_ext4_validate_incompat_features(-1), -LINUX_EIO)
        self.assertEqual(linux_ext4_validate_incompat_features(1 << 32), -LINUX_EIO)

    def test_ext4_i_blocks_uses_full_48_bits_and_huge_file_units(self) -> None:
        raw_inode = bytearray(128)
        struct.pack_into("<I", raw_inode, 0x1C, 0x12345678)
        struct.pack_into("<H", raw_inode, 0x74, 0xABCD)
        expected_sectors = 0xABCD12345678
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(raw_inode), 4096, 0), expected_sectors)

        # The huge-file inode flag changes i_blocks units from sectors to
        # filesystem blocks, which stat reports as 512-byte sectors.
        struct.pack_into("<I", raw_inode, 0x20, 0x00040000)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(raw_inode), 4096, 0x8), expected_sectors * 8)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(raw_inode), 1024, 0x8), expected_sectors * 2)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(raw_inode), 4096, 0), -LINUX_EIO)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(127), 4096, 0), -LINUX_EIO)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(128), 512, 0), -LINUX_EIO)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(128), 4096, -1), -LINUX_EIO)

        normal = bytearray(128)
        struct.pack_into("<I", normal, 0x1C, 8)
        self.assertEqual(linux_ext4_inode_blocks_512(bytes(normal), 4096, 0x8), 8)

        # The decoded 48-bit value is what fstat/statx must expose for both
        # cached object classes, not a truncated 32-bit low word.
        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:2] = b"/\0"
        memory_buffer[0x10:0x1A] = b"hello.txt\0"
        memory = {0x70000000: bytes(memory_buffer)}
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)
        state.directories[0].blocks = expected_sectors
        root_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(root_stat.return_value, 0)
        self.assertEqual(int.from_bytes(root_stat.output[64:72], "little"), expected_sectors)
        root_statx = self._dispatch(
            state, syscall_number=332, arg0=3, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root_statx.return_value, 0)
        self.assertEqual(int.from_bytes(root_statx.output[48:56], "little"), expected_sectors)
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 4)
        state.regular_files[LINUX_EXT4_FILE_FD_BASE].blocks = expected_sectors
        file_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=4,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(file_stat.return_value, 0)
        self.assertEqual(int.from_bytes(file_stat.output[64:72], "little"), expected_sectors)
        file_statx = self._dispatch(
            state, syscall_number=332, arg0=4, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(file_statx.return_value, 0)
        self.assertEqual(int.from_bytes(file_statx.output[48:56], "little"), expected_sectors)

    def test_ext4_inode_owner_ids_preserve_high_halves_in_stat(self) -> None:
        raw_inode = bytearray(128)
        struct.pack_into("<H", raw_inode, 0x02, 0x5678)
        struct.pack_into("<H", raw_inode, 0x18, 0xDEF0)
        struct.pack_into("<H", raw_inode, 0x78, 0x1234)
        struct.pack_into("<H", raw_inode, 0x7A, 0x9ABC)
        uid, gid = linux_ext4_inode_owner_ids(bytes(raw_inode))
        self.assertEqual((uid, gid), (0x12345678, 0x9ABCDEF0))
        self.assertEqual(linux_ext4_inode_owner_ids(bytes(128)), (0, 0))
        self.assertEqual(linux_ext4_inode_owner_ids(bytes(127)), -LINUX_EIO)

        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:2] = b"/\0"
        memory_buffer[0x10:0x1A] = b"hello.txt\0"
        memory = {0x70000000: bytes(memory_buffer)}
        state = BootstrapSyscallState()
        root = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)
        root_description = state.directories[0]
        root_description.uid = uid
        root_description.gid = gid

        root_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(root_stat.return_value, 0)
        self.assertEqual(int.from_bytes(root_stat.output[28:32], "little"), uid)
        self.assertEqual(int.from_bytes(root_stat.output[32:36], "little"), gid)
        root_statx = self._dispatch(
            state, syscall_number=332, arg0=3, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root_statx.return_value, 0)
        self.assertEqual(int.from_bytes(root_statx.output[20:24], "little"), uid)
        self.assertEqual(int.from_bytes(root_statx.output[24:28], "little"), gid)

        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=3, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 4)
        file_description = state.regular_files[LINUX_EXT4_FILE_FD_BASE]
        file_description.uid = uid
        file_description.gid = gid
        file_stat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=4,
            arg1=0x70003000, writable_ranges=stack,
        )
        self.assertEqual(file_stat.return_value, 0)
        self.assertEqual(int.from_bytes(file_stat.output[28:32], "little"), uid)
        self.assertEqual(int.from_bytes(file_stat.output[32:36], "little"), gid)
        file_statx = self._dispatch(
            state, syscall_number=332, arg0=4, arg1=0x70000020,
            arg2=0x1000, arg3=0x7FF, arg4=0x70003000,
            readable_ranges=stack, writable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(file_statx.return_value, 0)
        self.assertEqual(int.from_bytes(file_statx.output[20:24], "little"), uid)
        self.assertEqual(int.from_bytes(file_statx.output[24:28], "little"), gid)

    def test_ext4_inode_table_location_uses_bounded_wide_offsets(self) -> None:
        locate = linux_ext4_inode_location
        # Group zero: exact inode offsets and the next inode-table block.
        self.assertEqual(locate(1, 4096, 128, 256, 4096, 64, 100, 1000), (100, 0))
        self.assertEqual(locate(16, 4096, 128, 256, 4096, 64, 100, 1000), (100, 3840))
        self.assertEqual(locate(17, 4096, 128, 256, 4096, 64, 100, 1000), (101, 0))
        # A later group uses its own descriptor slot and inode-table base.
        self.assertEqual(locate(129, 4096, 128, 256, 4096, 64, 200, 1000), (200, 0))
        # The final descriptor fits exactly; the next would cross the cached
        # one-block GDT buffer.
        self.assertEqual(locate(1009, 4096, 16, 256, 4096, 64, 100, 1000), (100, 0))
        self.assertEqual(locate(1025, 4096, 16, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        # Linux ext4 accepts power-of-two descriptors up to 1024 bytes.
        self.assertEqual(locate(1, 4096, 16, 256, 4096, 1024, 100, 1000), (100, 0))
        self.assertEqual(locate(1, 4096, 16, 256, 4096, 2048, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 4096, 16, 256, 4096, 96, 100, 1000), -LINUX_EIO)
        # Descriptor offset + full descriptor size must remain in the cache.
        self.assertEqual(locate(497, 4096, 16, 256, 4096, 128, 100, 1000), (100, 0))
        self.assertEqual(locate(513, 4096, 16, 256, 4096, 128, 100, 1000), -LINUX_EIO)
        # A 32-bit group*descriptor_size multiplication would wrap this group
        # to descriptor zero. The wide calculation must reject it instead.
        self.assertEqual(
            locate((1 << 30) + 1, 0xFFFFFFFF, 16, 256, 4096, 64, 100, 1000),
            -LINUX_EIO,
        )
        # Reject arithmetic wrap and invalid inode/record geometry.
        self.assertEqual(
            locate(64, 100, 128, 256, 4096, 64, 0xFFFFFFFFFFFFFFFE, 0xFFFFFFFFFFFFFFFF),
            -LINUX_EIO,
        )
        self.assertEqual(locate(0, 4096, 128, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 4096, 128, 256, 4096, 64, 0, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 0, 128, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 4096, 0, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(4097, 4096, 128, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(2, 4096, 128, 192, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(2, 4096, 128, 256, 4096, 96, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 4096, 15, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(1, 4096, 32769, 256, 4096, 64, 100, 1000), -LINUX_EIO)
        self.assertEqual(locate(2, 4096, 128, 256, 4096, 64, 100, 101), (100, 256))
        self.assertEqual(locate(17, 4096, 128, 256, 4096, 64, 100, 101), -LINUX_EIO)

    def test_ext4_root_dirent_lookup_reports_corruption_separately(self) -> None:
        def dirent(inode: int, record_length: int, name: bytes) -> bytes:
            record = bytearray(record_length)
            struct.pack_into("<IHB", record, 0, inode, record_length, len(name))
            record[8:8 + len(name)] = name
            return bytes(record)

        deleted = dirent(0, 12, b"gone")
        hello = dirent(12, 20, b"hello.txt")
        valid_block = deleted + hello
        self.assertEqual(linux_ext4_root_lookup(valid_block, len(valid_block), b"hello.txt"), 12)
        self.assertEqual(linux_ext4_root_lookup(valid_block, len(valid_block), b"missing"), -LINUX_ENOENT)
        self.assertEqual(linux_ext4_root_lookup(valid_block, 0, b"hello.txt"), -LINUX_ENOENT)

        # A hit is not returned until later records have also been validated.
        malformed_tail = valid_block + bytes(4)
        self.assertEqual(
            linux_ext4_root_lookup(malformed_tail, len(malformed_tail), b"hello.txt"),
            -LINUX_EIO,
        )

        malformed_records = (
            struct.pack("<IHB", 12, 4, 0) + bytes(1),       # record shorter than header
            struct.pack("<IHB", 12, 10, 0) + bytes(5),    # unaligned record length
            struct.pack("<IHB", 12, 20, 0) + bytes(9),    # extends past directory size
            struct.pack("<IHB", 12, 12, 5) + bytes(5),    # name exceeds record payload
            bytes(4),                                     # trailing fragment shorter than header
        )
        for malformed in malformed_records:
            with self.subTest(record=malformed):
                self.assertEqual(
                    linux_ext4_root_lookup(malformed, len(malformed), b"hello.txt"),
                    -LINUX_EIO,
                )
        self.assertEqual(linux_ext4_root_lookup(valid_block, len(valid_block) + 1, b"hello.txt"), -LINUX_EIO)

        # With FILETYPE enabled, values above DT_SOCK are corrupt, including
        # when the requested name would otherwise be a valid directory miss.
        invalid_type = bytearray(valid_block)
        invalid_type[12 + 7] = 8
        self.assertEqual(
            linux_ext4_root_lookup(bytes(invalid_type), len(invalid_type), b"missing"),
            -LINUX_EIO,
        )
        # The legacy layout stores name_len as a 16-bit field at bytes 6-7.
        legacy = bytearray(16)
        struct.pack_into("<IHH", legacy, 0, 12, 16, 4)
        legacy[8:12] = b"test"
        self.assertEqual(
            linux_ext4_root_lookup(bytes(legacy), len(legacy), b"test", has_filetype=False),
            12,
        )
        struct.pack_into("<H", legacy, 6, 0x100)
        self.assertEqual(
            linux_ext4_root_lookup(bytes(legacy), len(legacy), b"test", has_filetype=False),
            -LINUX_EIO,
        )

        # Live directory entries must have a non-empty name. Deleted entries
        # (inode zero) may retain an empty name and are ignored.
        empty_name = bytearray(12)
        struct.pack_into("<IHB", empty_name, 0, 12, 12, 0)
        self.assertEqual(
            linux_ext4_root_lookup(bytes(empty_name), len(empty_name), b"missing"),
            -LINUX_EIO,
        )
        deleted_empty_name = bytearray(empty_name)
        struct.pack_into("<I", deleted_empty_name, 0, 0)
        self.assertEqual(
            linux_ext4_root_lookup(bytes(deleted_empty_name), len(deleted_empty_name), b"missing"),
            -LINUX_ENOENT,
        )

        # Active ext4 names cannot contain path separators or NUL bytes.
        for invalid_name in (b"bad/name", b"bad\0name"):
            with self.subTest(invalid_name=invalid_name):
                invalid_entry = bytearray(16)
                struct.pack_into("<IHB", invalid_entry, 0, 12, 16, len(invalid_name))
                invalid_entry[8:8 + len(invalid_name)] = invalid_name
                self.assertEqual(
                    linux_ext4_root_lookup(bytes(invalid_entry), len(invalid_entry), b"missing"),
                    -LINUX_EIO,
                )
                # The same name bytes in a deleted entry are ignored.
                struct.pack_into("<I", invalid_entry, 0, 0)
                self.assertEqual(
                    linux_ext4_root_lookup(bytes(invalid_entry), len(invalid_entry), b"missing"),
                    -LINUX_ENOENT,
                )

        # A live entry cannot reference an inode beyond s_inodes_count.
        self.assertEqual(
            linux_ext4_root_lookup(valid_block, len(valid_block), b"hello.txt", inode_count=11),
            -LINUX_EIO,
        )
        self.assertEqual(
            linux_ext4_root_lookup(valid_block, len(valid_block), b"hello.txt", inode_count=12),
            12,
        )
        # ext4 dirent inode numbers are unsigned 32-bit values. The assembly
        # lookup must not confuse a valid inode with bit 31 set for -EIO.
        high_inode = dirent(0x80000001, 12, b"x")
        self.assertEqual(
            linux_ext4_root_lookup(high_inode, len(high_inode), b"x", inode_count=0x80000001),
            0x80000001,
        )
        maximum_inode = dirent(0xFFFFFFFF, 12, b"x")
        self.assertEqual(
            linux_ext4_root_lookup(maximum_inode, len(maximum_inode), b"x", inode_count=0xFFFFFFFF),
            0xFFFFFFFF,
        )
        self.assertEqual(
            linux_ext4_root_lookup(valid_block, len(valid_block), b"hello.txt", inode_count=-1),
            -LINUX_EIO,
        )

    def test_openat_validates_root_dirents_before_reporting_name_miss(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:2] = b"/\0"
        memory_buffer[0x10:0x18] = b"missing\0"
        memory = {0x70000000: bytes(memory_buffer)}

        def open_missing(state: BootstrapSyscallState) -> int:
            root = self._dispatch(
                state, syscall_number=LINUX_SYS_OPEN,
                arg0=0x70000000, arg1=0,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertEqual(root.return_value, 3)
            missing = self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT,
                arg0=root.return_value, arg1=0x70000010, arg2=0,
                readable_ranges=stack, user_memory=memory,
            )
            return missing.return_value

        # A well-formed root directory with no such entry remains ENOENT.
        self.assertEqual(open_missing(BootstrapSyscallState()), -LINUX_ENOENT)

        # Corrupt the first record length. Even a lookup for an unrelated
        # missing name must report EIO rather than bypassing the dirent scan.
        corrupt = bytearray(linux_ext4_fixture_root_directory())
        struct.pack_into("<H", corrupt, 4, 10)
        corrupt_state = BootstrapSyscallState(root_directory_block=bytes(corrupt))
        self.assertEqual(open_missing(corrupt_state), -LINUX_EIO)

        # A malformed file_type on a later entry must not be hidden by a miss.
        corrupt_type = bytearray(linux_ext4_fixture_root_directory())
        corrupt_type[24 + 7] = 8
        corrupt_type_state = BootstrapSyscallState(root_directory_block=bytes(corrupt_type))
        self.assertEqual(open_missing(corrupt_type_state), -LINUX_EIO)

        # Active entries containing path separators or NUL are also corrupt,
        # even when the requested component is unrelated.
        for invalid_byte in (ord("/"), 0):
            invalid_name = bytearray(linux_ext4_fixture_root_directory())
            invalid_name[24 + 8] = invalid_byte
            invalid_name_state = BootstrapSyscallState(root_directory_block=bytes(invalid_name))
            self.assertEqual(open_missing(invalid_name_state), -LINUX_EIO)

        # A live entry with an empty name is corrupt even when the requested
        # path component is unrelated.
        empty_name = bytearray(linux_ext4_fixture_root_directory())
        empty_name[6] = 0
        empty_name_state = BootstrapSyscallState(root_directory_block=bytes(empty_name))
        self.assertEqual(open_missing(empty_name_state), -LINUX_EIO)

        # A live dirent that exceeds the superblock inode count is corruption,
        # even when its name is not the component being requested.
        inode_range_state = BootstrapSyscallState(root_inode_count=11)
        self.assertEqual(open_missing(inode_range_state), -LINUX_EIO)

        # A valid target followed by a truncated dirent header must still fail
        # closed when reached through the real openat dispatch path.
        matching = bytearray(20)
        struct.pack_into("<IHB", matching, 0, 12, 20, len(b"hello.txt"))
        matching[8:17] = b"hello.txt"
        malformed_directory = (bytes(matching) + bytes(4)).ljust(
            LINUX_EXT4_ROOT_DIRECTORY_SIZE, bytes([0])
        )
        malformed_tail_state = BootstrapSyscallState(
            root_directory_block=malformed_directory,
            root_directory_size=24,
        )
        path_buffer = bytearray(0x4000)
        path_buffer[:2] = b"/" + bytes([0])
        path_buffer[0x10:0x1A] = b"hello.txt" + bytes([0])
        path_memory = {0x70000000: bytes(path_buffer)}
        root = self._dispatch(
            malformed_tail_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory=path_memory,
        )
        self.assertEqual(root.return_value, 3)
        opened = self._dispatch(
            malformed_tail_state, syscall_number=LINUX_SYS_OPENAT,
            arg0=root.return_value, arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=path_memory,
        )
        self.assertEqual(opened.return_value, -LINUX_EIO)

    def test_ext4_open_description_status_flags_and_fcntl(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:11] = b"/hello.txt\0"
        memory_buffer[0x20:0x22] = b"/\0"
        memory = {0x70000000: bytes(memory_buffer)}

        # x86-64 forces O_LARGEFILE; O_NONBLOCK is retained and shared by dup.
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_NONBLOCK,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 3)
        duplicate = self._dispatch(state, syscall_number=32, arg0=3)
        self.assertEqual(duplicate.return_value, 4)
        self.assertEqual(
            self._dispatch(state, syscall_number=72, arg0=4, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE | LINUX_O_NONBLOCK,
        )
        self.assertEqual(self._dispatch(
            state, syscall_number=72, arg0=4, arg1=LINUX_F_SETFL, arg2=0,
        ).return_value, 0)
        self.assertEqual(
            self._dispatch(state, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE,
        )
        self.assertEqual(self._dispatch(
            state, syscall_number=72, arg0=3, arg1=LINUX_F_SETFL, arg2=LINUX_O_NONBLOCK,
        ).return_value, 0)
        self.assertEqual(
            self._dispatch(state, syscall_number=72, arg0=4, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE | LINUX_O_NONBLOCK,
        )
        # Closing the final references frees the row; a later open must not
        # inherit the previous description's O_NONBLOCK state.
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=3).return_value, 0)
        self.assertEqual(self._dispatch(state, syscall_number=3, arg0=4).return_value, 0)
        reopened_file = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(reopened_file.return_value, 3)
        self.assertEqual(
            self._dispatch(state, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE,
        )

        # O_DIRECTORY is retained only when requested; F_SETFL changes only
        # O_NONBLOCK and does not clear O_DIRECTORY or O_LARGEFILE.
        directory_state = BootstrapSyscallState()
        directory = self._dispatch(
            directory_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000020, arg1=LINUX_O_DIRECTORY | LINUX_O_NONBLOCK,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(directory.return_value, 3)
        directory_dup = self._dispatch(directory_state, syscall_number=32, arg0=3)
        self.assertEqual(directory_dup.return_value, 4)
        expected = LINUX_O_LARGEFILE | LINUX_O_DIRECTORY | LINUX_O_NONBLOCK
        self.assertEqual(
            self._dispatch(directory_state, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            expected,
        )
        self.assertEqual(self._dispatch(
            directory_state, syscall_number=72, arg0=4, arg1=LINUX_F_SETFL, arg2=0,
        ).return_value, 0)
        self.assertEqual(
            self._dispatch(directory_state, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE | LINUX_O_DIRECTORY,
        )
        self.assertEqual(self._dispatch(directory_state, syscall_number=3, arg0=3).return_value, 0)
        self.assertEqual(self._dispatch(directory_state, syscall_number=3, arg0=4).return_value, 0)
        reopened_directory = self._dispatch(
            directory_state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000020, arg1=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(reopened_directory.return_value, 3)
        self.assertEqual(
            self._dispatch(directory_state, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE,
        )

        plain_root = BootstrapSyscallState()
        root = self._dispatch(
            plain_root, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000020, arg1=0,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(root.return_value, 3)
        self.assertEqual(
            self._dispatch(plain_root, syscall_number=72, arg0=3, arg1=LINUX_F_GETFL).return_value,
            LINUX_O_LARGEFILE,
        )

    def test_ext4_directory_and_file_descriptors_share_eight_open_slots(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory_buffer = bytearray(0x4000)
        memory_buffer[:2] = b"/\0"
        memory_buffer[0x10:0x1A] = b"hello.txt\0"
        memory = {0x70000000: bytes(memory_buffer)}
        state = BootstrapSyscallState()

        directories = []
        for _ in range(4):
            opened = self._dispatch(
                state, syscall_number=LINUX_SYS_OPEN,
                arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertGreaterEqual(opened.return_value, 3)
            directories.append(opened.return_value)

        files = []
        for _ in range(4):
            opened = self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT,
                arg0=directories[0], arg1=0x70000010, arg2=0,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertGreaterEqual(opened.return_value, 3)
            files.append(opened.return_value)

        self.assertEqual(directories, [3, 4, 5, 6])
        self.assertEqual(files, [7, 8, 9, 10])
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EMFILE)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=directories[0], arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EMFILE)
        self.assertEqual(len(state.fds), 11)

        self.assertEqual(self._dispatch(
            state, syscall_number=3, arg0=directories[0],
        ).return_value, 0)
        reopened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(reopened.return_value, directories[0])
        self.assertEqual(state.fd_kind[reopened.return_value][0], "d")

        # The reverse allocation order must preserve the same 4+4 capacity:
        # regular files occupy rows 4-7, leaving directory rows 0-3 available.
        state = BootstrapSyscallState()
        files = []
        for _ in range(4):
            opened = self._dispatch(
                state, syscall_number=LINUX_SYS_OPENAT,
                arg0=LINUX_AT_FDCWD & ((1 << 64) - 1),
                arg1=0x70000010, arg2=0,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertGreaterEqual(opened.return_value, 3)
            files.append(opened.return_value)
        directories = []
        for _ in range(4):
            opened = self._dispatch(
                state, syscall_number=LINUX_SYS_OPEN,
                arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
                readable_ranges=stack, user_memory=memory,
            )
            self.assertGreaterEqual(opened.return_value, 3)
            directories.append(opened.return_value)
        self.assertEqual(files, [3, 4, 5, 6])
        self.assertEqual(directories, [7, 8, 9, 10])
        self.assertEqual([state.fd_kind[fd][0] for fd in files], ["f"] * 4)
        self.assertEqual([state.fd_kind[fd][0] for fd in directories], ["d"] * 4)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=LINUX_AT_FDCWD & ((1 << 64) - 1),
            arg1=0x70000010, arg2=0,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EMFILE)
        self.assertEqual(self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=0x70000000, arg1=LINUX_O_DIRECTORY,
            readable_ranges=stack, user_memory=memory,
        ).return_value, -LINUX_EMFILE)
        self.assertEqual(len(state.fds), 11)

    def test_openat_cwd_cloexec_and_read_only_error_paths(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        memory = {0x70000000: b"/hello.txt\0"}
        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPENAT,
            arg0=LINUX_AT_FDCWD & ((1 << 64) - 1),
            arg1=0x70000000, arg2=0x80000,
            readable_ranges=stack, user_memory=memory,
        )
        self.assertEqual(opened.return_value, 3)
        self.assertTrue(state.fds[3])
        for flags in (1, 2):
            self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=LINUX_SYS_OPEN, arg0=0x70000000, arg1=flags, readable_ranges=stack, user_memory=memory).return_value, -LINUX_EROFS)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=LINUX_SYS_OPEN, arg0=0x70000000, arg1=0x40, readable_ranges=stack, user_memory=memory).return_value, -LINUX_EINVAL)
        # Absolute openat paths ignore dirfd, including an otherwise-invalid fd.
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=LINUX_SYS_OPENAT, arg0=5, arg1=0x70000000, arg2=0, readable_ranges=stack, user_memory=memory).return_value, 3)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=LINUX_SYS_OPEN, arg0=0x70000000, readable_ranges=stack, user_memory={0x70000000: b"/missing\0"}).return_value, -LINUX_ENOENT)
        relative = self._dispatch(
            BootstrapSyscallState(), syscall_number=LINUX_SYS_OPENAT,
            arg0=0xFFFFFF9C, arg1=0x70000000, arg2=0,
            readable_ranges=stack, user_memory={0x70000000: b"hello.txt\0"},
        )
        self.assertEqual(relative.return_value, 3)

    def test_path_lookups_fail_without_a_filesystem(self) -> None:
        for number in (LINUX_SYS_OPEN, 21, 89, LINUX_SYS_OPENAT, 267, 269):
            with self.subTest(number=number):
                if number == LINUX_SYS_OPEN:
                    path = {"arg0": 0x9000, "arg1": 0}
                elif number == LINUX_SYS_OPENAT:
                    path = {"arg0": LINUX_AT_FDCWD & ((1 << 64) - 1), "arg1": 0x9000, "arg2": 0}
                else:
                    path = {"arg0": 0x9000, "arg1": 0x9000}
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=number, readable_ranges=((0x9000, 0x9004),), user_memory={0x9000: b"/x\0\0"}, **path).return_value, -2)
        for fd, expected in ((0, 0), (1, 0), (2, 0), (3, -9), (-1 & 0xFFFFFFFFFFFFFFFF, -9)):
            with self.subTest(fd=fd):
                self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=3, arg0=fd).return_value, expected)

    def test_getcwd_reports_the_root_directory(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        ok = self._dispatch(BootstrapSyscallState(), syscall_number=79, arg0=0x70003000, arg1=256, writable_ranges=stack)
        self.assertEqual((ok.return_value, ok.output), (2, b"/\0"))
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=79, arg0=0x70003000, arg1=1, writable_ranges=stack).return_value, -34)
        self.assertEqual(self._dispatch(BootstrapSyscallState(), syscall_number=79, arg0=0x70003FFF, arg1=256, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_prlimit64_reports_fixed_limits(self) -> None:
        stack = ((0x70000000, 0x70004000),)

        def _prlimit(**kw):
            args = {"arg0": 0, "arg1": 0, "arg2": 0, "arg3": 0}
            args.update(kw)
            return self._dispatch(BootstrapSyscallState(), syscall_number=302, **args)
        self._prlimit = _prlimit
        got = self._prlimit(arg1=3, arg3=0x70003000, writable_ranges=stack)
        self.assertEqual(got.return_value, 0)
        self.assertEqual(got.output, (0x4000).to_bytes(8, "little") * 2)
        nofile = self._prlimit(arg0=1, arg1=7, arg3=0x70003000, writable_ranges=stack)
        self.assertEqual(nofile.output[:8], (1024).to_bytes(8, "little"))
        cpu = self._prlimit(arg1=0, arg3=0x70003000, writable_ranges=stack)
        self.assertEqual(cpu.output, b"\xff" * 16)
        self.assertEqual(self._prlimit(arg0=2).return_value, -3)
        self.assertEqual(self._prlimit(arg1=16).return_value, -22)
        self.assertEqual(self._prlimit(arg2=0x70003000).return_value, -1)
        self.assertEqual(self._prlimit(arg3=0x70003FF8, writable_ranges=stack).return_value, -LINUX_EFAULT)

    def test_arch_prctl_sets_and_reports_the_fs_base(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=158, arg0=0x1002, arg1=0x70003F00).return_value, 0)
        got = self._dispatch(state, syscall_number=158, arg0=0x1003, arg1=0x70003000, writable_ranges=stack)
        self.assertEqual(got.output, (0x70003F00).to_bytes(8, "little"))
        self.assertEqual(self._dispatch(state, syscall_number=158, arg0=0x1002, arg1=0x0000800000000000).return_value, -1)
        self.assertEqual(state.fs_base, 0x70003F00)
        self.assertEqual(self._dispatch(state, syscall_number=158, arg0=0x1003, arg1=self.TEXT_START, writable_ranges=stack).return_value, -14)
        self.assertEqual(self._dispatch(state, syscall_number=158, arg0=0x1001).return_value, -22)

    def test_clock_gettime_reports_monotonic_timespec(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=3_250_000_007)
        for clock in (1, 4, 7):
            with self.subTest(clock=clock):
                got = self._dispatch(state, syscall_number=228, arg0=clock, arg1=0x70003000, writable_ranges=stack)
                self.assertEqual(got.output, (3).to_bytes(8, "little") + (250_000_007).to_bytes(8, "little"))
        self.assertEqual(self._dispatch(state, syscall_number=228, arg0=0, arg1=0x70003000, writable_ranges=stack).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=228, arg0=2, arg1=0x70003000, writable_ranges=stack).return_value, -22)
        self.assertEqual(self._dispatch(state, syscall_number=228, arg0=1, arg1=0x70004000 - 8, writable_ranges=stack).return_value, -14)
        uncalibrated = BootstrapSyscallState()
        self.assertEqual(self._dispatch(uncalibrated, syscall_number=228, arg0=1, arg1=0x70003000, writable_ranges=stack).return_value, -22)

    def test_realtime_adds_the_rtc_epoch(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState(monotonic_ns=1_500_000_000, boot_epoch_seconds=1_765_000_000)
        got = self._dispatch(state, syscall_number=228, arg0=0, arg1=0x70003000, writable_ranges=stack)
        self.assertEqual(got.output, (1_765_000_001).to_bytes(8, "little") + (500_000_000).to_bytes(8, "little"))

    def test_rtc_decoding_matches_python_datetime(self) -> None:
        import datetime
        def epoch(*args):
            return int(datetime.datetime(*args, tzinfo=datetime.timezone.utc).timestamp())
        bcd = lambda v: ((v // 10) << 4) | (v % 10)
        cases = [(2026, 12, 15, 2, 51, 7), (2000, 1, 1, 0, 0, 0), (2024, 2, 29, 23, 59, 59), (2099, 12, 31, 12, 30, 0), (2001, 3, 1, 12, 0, 0)]
        for y, mo, d, h, mi, se in cases:
            with self.subTest(date=(y, mo, d, h, mi, se)):
                self.assertEqual(rtc_to_epoch(second=se, minute=mi, hour=h, day=d, month=mo, year2=y - 2000, status_b=0x06), epoch(y, mo, d, h, mi, se))
                self.assertEqual(rtc_to_epoch(second=bcd(se), minute=bcd(mi), hour=bcd(h), day=bcd(d), month=bcd(mo), year2=bcd(y - 2000), status_b=0x02), epoch(y, mo, d, h, mi, se))
                h12 = h % 12 or 12
                hour_byte = bcd(h12) | (0x80 if h >= 12 else 0)
                self.assertEqual(rtc_to_epoch(second=bcd(se), minute=bcd(mi), hour=hour_byte, day=bcd(d), month=bcd(mo), year2=bcd(y - 2000), status_b=0x00), epoch(y, mo, d, h, mi, se))
        self.assertEqual(rtc_to_epoch(second=0, minute=0, hour=0, day=0, month=1, year2=0, status_b=0x06), 0)

    def test_thread_startup_calls_record_their_pointers(self) -> None:
        state = BootstrapSyscallState()
        self.assertEqual(self._dispatch(state, syscall_number=218, arg0=0x70003F00).return_value, 1)
        self.assertEqual(state.clear_child_tid, 0x70003F00)
        self.assertEqual(self._dispatch(state, syscall_number=273, arg0=0x70003E00, arg1=24).return_value, 0)
        self.assertEqual(state.robust_list_head, 0x70003E00)
        self.assertEqual(self._dispatch(state, syscall_number=273, arg0=0x70003D00, arg1=16).return_value, -22)
        self.assertEqual(state.robust_list_head, 0x70003E00)

    def test_getrandom_counts_flags_and_buffers(self) -> None:
        stack = ((0x70000000, 0x70004000),)
        state = BootstrapSyscallState()
        call = lambda **kw: self._dispatch(state, syscall_number=318, writable_ranges=stack, **kw).return_value
        self.assertEqual(call(arg0=0x70003000, arg1=16, arg2=0), 16)
        self.assertEqual(call(arg0=0x70000000, arg1=10000, arg2=1), 4096)
        self.assertEqual(call(arg0=0x70003000, arg1=0, arg2=0), 0)
        self.assertEqual(call(arg0=0x70003000, arg1=16, arg2=8), -22)
        self.assertEqual(call(arg0=0x70003FF8, arg1=16, arg2=0), -14)
        state.rdrand_available = False
        self.assertEqual(call(arg0=0x70003000, arg1=16, arg2=0), -38)

    def test_exit_and_exit_group_keep_the_low_eight_bits(self) -> None:
        for number in (LINUX_SYS_EXIT, LINUX_SYS_EXIT_GROUP):
            with self.subTest(number=number):
                state = BootstrapSyscallState()
                result = self._dispatch(state, syscall_number=number, arg0=0x12B)
                self.assertEqual(result.exit_status, 0x2B)

    def test_wrong_root_or_exited_process_is_rejected(self) -> None:
        self.assertFalse(self._dispatch(BootstrapSyscallState(), live_cr3=self.PROCESS_ROOT_PA | 1).accepted)
        self.assertFalse(self._dispatch(BootstrapSyscallState(), process_root_pa=0).accepted)
        state = BootstrapSyscallState()
        self._dispatch(state, syscall_number=LINUX_SYS_EXIT, arg0=0)
        self.assertFalse(self._dispatch(state).accepted)


class Ext4ExtentLeafMappingTests(unittest.TestCase):
    @staticmethod
    def _leaf(entries, *, maximum: int = 4, depth: int = 0, magic: int = 0xF30A) -> bytes:
        data = bytearray(60)
        struct.pack_into("<HHHHI", data, 0, magic, len(entries), maximum, depth, 0)
        for index, (logical, length, physical_hi, physical_lo) in enumerate(entries):
            struct.pack_into("<IHHI", data, 12 + index * 12, logical, length, physical_hi, physical_lo)
        return bytes(data)

    def test_maps_blocks_from_multiple_leaf_extents_and_holes(self) -> None:
        leaf = self._leaf(((0, 2, 0, 100), (5, 3, 1, 20)))
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 0), 100)
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 1), 101)
        self.assertIsNone(ext4_map_extent_leaf_block(leaf, 2))
        self.assertIsNone(ext4_map_extent_leaf_block(leaf, 4))
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 5), (1 << 32) + 20)
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 7), (1 << 32) + 22)
        self.assertIsNone(ext4_map_extent_leaf_block(leaf, 8))

    def test_maps_final_32_bit_logical_block_to_final_48_bit_physical_block(self) -> None:
        # A maximum-sized initialized extent may end exactly at 2^32 logical
        # blocks and at the final representable 48-bit physical block.
        leaf = self._leaf(((0xFFFF8000, 0x8000, 0xFFFF, 0xFFFF8000),))
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 0xFFFF8000), 0xFFFFFFFF8000)
        self.assertEqual(ext4_map_extent_leaf_block(leaf, 0xFFFFFFFF), 0xFFFFFFFFFFFF)

    def test_empty_inline_extent_tree_is_a_sparse_hole(self) -> None:
        empty_leaf = self._leaf(())
        self.assertIsNone(ext4_map_extent_leaf_block(empty_leaf, 0))
        self.assertIsNone(ext4_map_extent_leaf_block(empty_leaf, 0xFFFFFFFF))

    def test_filesystem_block_to_lba_checks_bounds_and_overflow(self) -> None:
        self.assertEqual(ext4_filesystem_block_to_lba(101, 102, 3), 808)
        self.assertEqual(ext4_filesystem_block_to_lba(0, 1, 0), 0)

        for count in (0, -1, True, 1 << 64):
            with self.subTest(count=count):
                with self.assertRaises(ValueError):
                    ext4_filesystem_block_to_lba(0, count, 0)

        for block in (-1, 102, True):
            with self.subTest(block=block):
                with self.assertRaises(ValueError):
                    ext4_filesystem_block_to_lba(block, 102, 0)

        for shift in (-1, 4, True):
            with self.subTest(shift=shift):
                with self.assertRaises(ValueError):
                    ext4_filesystem_block_to_lba(0, 102, shift)

        overflowing_block = (0xFFFFFFFFFFFFFFFF >> 3) + 1
        with self.assertRaises(ValueError):
            ext4_filesystem_block_to_lba(overflowing_block, 0xFFFFFFFFFFFFFFFF, 3)

    def test_filesystem_block_count_bounds_complete_extent_ranges(self) -> None:
        # The exclusive end may equal s_blocks_count; the final included block
        # is then the last addressable filesystem block.
        leaf = self._leaf(((0, 2, 0, 100),))
        self.assertEqual(
            ext4_map_extent_leaf_block(leaf, 1, filesystem_block_count=102),
            101,
        )
        with self.assertRaises(ValueError):
            ext4_map_extent_leaf_block(leaf, 0, filesystem_block_count=101)

        # A requested early mapping must not hide a later extent that exceeds
        # the filesystem's declared block count.
        trailing = self._leaf(((0, 1, 0, 100), (4, 2, 0, 200)))
        with self.assertRaises(ValueError):
            ext4_map_extent_leaf_block(
                trailing, 0, filesystem_block_count=201,
            )
        self.assertEqual(
            ext4_map_extent_leaf_block(
                trailing, 0, filesystem_block_count=202,
            ),
            100,
        )

    def test_rejects_invalid_filesystem_block_counts(self) -> None:
        leaf = self._leaf(((0, 1, 0, 100),))
        for count in (0, -1, True, 1 << 64):
            with self.subTest(count=count):
                with self.assertRaises(ValueError):
                    ext4_map_extent_leaf_block(
                        leaf, 0, filesystem_block_count=count,
                    )

    def test_rejects_invalid_inline_extent_headers(self) -> None:
        cases = (
            ("bad magic", self._leaf(((0, 1, 0, 10),), magic=0)),
            ("zero maximum capacity", self._leaf((), maximum=0)),
            ("entries exceed maximum", self._leaf(((0, 1, 0, 10), (1, 1, 0, 20)), maximum=1)),
            ("maximum exceeds inline capacity", self._leaf(((0, 1, 0, 10),), maximum=5)),
            ("indexed extent tree", self._leaf(((0, 1, 0, 10),), depth=1)),
        )
        for label, leaf in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    ext4_map_extent_leaf_block(leaf, 0)

    def test_rejects_corrupt_or_unsupported_extent_entries(self) -> None:
        cases = (
            ("zero length", ((0, 0, 0, 10),)),
            ("unwritten extent", ((0, 0x8001, 0, 10),)),
            ("logical overflow", ((0xFFFFFFFF, 2, 0, 10),)),
            ("overlap", ((0, 3, 0, 10), (2, 2, 0, 20))),
            ("out of order", ((5, 1, 0, 10), (3, 1, 0, 20))),
            ("physical block zero", ((0, 1, 0, 0),)),
            ("physical overflow", ((0, 2, 0xFFFF, 0xFFFFFFFF),)),
        )
        for label, entries in cases:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    ext4_map_extent_leaf_block(self._leaf(entries), 0)

    def test_valid_match_does_not_hide_corrupt_trailing_extent(self) -> None:
        leaf = self._leaf(((0, 1, 0, 100), (1, 0, 0, 200)))
        with self.assertRaises(ValueError):
            ext4_map_extent_leaf_block(leaf, 0)

    def test_rejects_bad_input_bounds(self) -> None:
        for logical in (-1, 0x100000000, True):
            with self.subTest(logical=logical):
                with self.assertRaises(ValueError):
                    ext4_map_extent_leaf_block(self._leaf(((0, 1, 0, 100),)), logical)
        with self.assertRaises(ValueError):
            ext4_map_extent_leaf_block(bytes(59), 0)
        with self.assertRaises(ValueError):
            ext4_map_extent_leaf_block(bytes(61), 0)
class Ext4PathStatTests(unittest.TestCase):
    PROCESS_ROOT_PA = 0x900000

    def _dispatch(self, state, **overrides):
        args = {
            "syscall_number": LINUX_SYS_STAT,
            "process_root_pa": self.PROCESS_ROOT_PA,
            "live_cr3": self.PROCESS_ROOT_PA,
        }
        args.update(overrides)
        return state.dispatch(**args)

    def setUp(self) -> None:
        self.low = 0x70000000
        self.high = self.low + 0x4000
        memory = bytearray(self.high - self.low)
        memory[0:11] = b"/hello.txt\0"
        memory[0x100:0x10A] = b"hello.txt\0"
        memory[0x200:0x209] = b"/missing\0"
        self.stack = ((self.low, self.high),)
        self.memory = {self.low: bytes(memory)}

    def test_stat_lstat_and_newfstatat_report_cached_inode_metadata(self) -> None:
        state = BootstrapSyscallState()
        calls = (
            self._dispatch(
                state, syscall_number=LINUX_SYS_STAT,
                arg0=self.low, arg1=0x70002000,
                readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
            ),
            self._dispatch(
                state, syscall_number=LINUX_SYS_LSTAT,
                arg0=self.low, arg1=0x70002000,
                readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
            ),
            self._dispatch(
                state, syscall_number=262,
                arg0=LINUX_AT_FDCWD & ((1 << 64) - 1),
                arg1=self.low, arg2=0x70002000, arg3=0,
                readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
            ),
            self._dispatch(
                state, syscall_number=262,
                arg0=LINUX_AT_FDCWD & ((1 << 64) - 1),
                arg1=self.low + 0x100, arg2=0x70002000, arg3=0x100,
                readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
            ),
        )
        self.assertTrue(all(call.return_value == 0 for call in calls))
        self.assertTrue(all(call.output == calls[0].output for call in calls))
        stat = calls[0].output
        self.assertEqual(len(stat), 144)
        self.assertEqual(int.from_bytes(stat[8:16], "little"), 12)
        self.assertEqual(int.from_bytes(stat[24:28], "little"), 0o100644)
        self.assertEqual(int.from_bytes(stat[48:56], "little"), len(ELF64_BOOTSTRAP_TEST_EXT4_FILE_DATA))
        self.assertEqual(int.from_bytes(stat[56:60], "little"), 4096)

    def test_newfstatat_absolute_path_ignores_dirfd_but_relative_checks_it(self) -> None:
        absolute = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=99, arg1=self.low, arg2=0x70002000,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(absolute.return_value, 0)
        closed_relative = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=99, arg1=self.low + 0x100, arg2=0x70002000,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(closed_relative.return_value, -LINUX_EBADF)
        non_directory_relative = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=1, arg1=self.low + 0x100, arg2=0x70002000,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(non_directory_relative.return_value, -20)

    def test_path_stat_missing_bad_pointer_and_bad_stat_buffer(self) -> None:
        missing = self._dispatch(
            BootstrapSyscallState(), syscall_number=LINUX_SYS_STAT,
            arg0=self.low + 0x200, arg1=0x70002000,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(missing.return_value, -LINUX_ENOENT)
        unreadable = self._dispatch(
            BootstrapSyscallState(), syscall_number=LINUX_SYS_STAT,
            arg0=self.high, arg1=0x70002000,
            readable_ranges=self.stack, writable_ranges=self.stack,
        )
        self.assertEqual(unreadable.return_value, -LINUX_EFAULT)
        bad_output = self._dispatch(
            BootstrapSyscallState(), syscall_number=LINUX_SYS_STAT,
            arg0=self.low, arg1=0x70003FA0,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(bad_output.return_value, -LINUX_EFAULT)

    def test_path_without_nul_within_path_max_returns_enametoolong(self) -> None:
        long_path = {self.low: b"x" * 4096}
        result = self._dispatch(
            BootstrapSyscallState(), syscall_number=LINUX_SYS_STAT,
            arg0=self.low, arg1=0x70002000,
            readable_ranges=((self.low, self.low + 4096),),
            writable_ranges=self.stack, user_memory=long_path,
        )
        self.assertEqual(result.return_value, -LINUX_ENAMETOOLONG)

    def test_newfstatat_flags_and_empty_path_behavior(self) -> None:
        bad_flags = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=LINUX_AT_FDCWD & ((1 << 64) - 1), arg1=self.low,
            arg2=0x70002000, arg3=0x2,
            readable_ranges=self.stack, writable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(bad_flags.return_value, -22)
        empty = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=1, arg1=self.low + 0x300, arg2=0x70002000, arg3=0x1000,
            readable_ranges=self.stack, writable_ranges=self.stack,
            user_memory={self.low: bytes(self.high - self.low)},
        )
        self.assertEqual(empty.return_value, 0)
        self.assertEqual(empty.output[24:28], (0o020620).to_bytes(4, "little"))

        null_empty = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=1, arg1=0, arg2=0x70002000, arg3=0x1000,
            readable_ranges=self.stack, writable_ranges=self.stack,
            user_memory=self.memory,
        )
        self.assertEqual((null_empty.return_value, null_empty.output), (0, empty.output))
        null_without_flag = self._dispatch(
            BootstrapSyscallState(), syscall_number=262,
            arg0=1, arg1=0, arg2=0x70002000, arg3=0,
            readable_ranges=self.stack, writable_ranges=self.stack,
            user_memory=self.memory,
        )
        self.assertEqual(null_without_flag.return_value, -LINUX_EFAULT)

        state = BootstrapSyscallState()
        opened = self._dispatch(
            state, syscall_number=LINUX_SYS_OPEN,
            arg0=self.low, arg1=0,
            readable_ranges=self.stack, user_memory=self.memory,
        )
        self.assertEqual(opened.return_value, 3)
        ext4_empty = self._dispatch(
            state, syscall_number=262,
            arg0=3, arg1=self.low + 0x300, arg2=0x70002000, arg3=0x1000,
            readable_ranges=self.stack, writable_ranges=self.stack,
            user_memory=self.memory,
        )
        fstat = self._dispatch(
            state, syscall_number=LINUX_SYS_FSTAT, arg0=3, arg1=0x70002000,
            writable_ranges=self.stack,
        )
        self.assertEqual((ext4_empty.return_value, ext4_empty.output), (0, fstat.output))

class Ext4DirectoryEntryTests(unittest.TestCase):
    @staticmethod
    def _entry(inode: int, name: bytes, rec_len: int | None = None) -> bytes:
        minimum = (8 + len(name) + 3) & ~3
        length = minimum if rec_len is None else rec_len
        return struct.pack("<IHBB", inode, length, len(name), 1) + name + bytes(length - 8 - len(name))

    def test_finds_exact_name_after_unrelated_and_deleted_entries(self) -> None:
        block = b"".join((
            self._entry(2, b"."),
            self._entry(2, b".."),
            self._entry(0, b"stale.txt"),
            self._entry(17, b"hello.txt.bak"),
            self._entry(23, b"hello.txt"),
        ))
        self.assertEqual(ext4_lookup_dirent_inode(block, b"hello.txt"), 23)
        self.assertIsNone(ext4_lookup_dirent_inode(block, b"missing"))
        self.assertIsNone(ext4_lookup_dirent_inode(self._entry(0, b"hello.txt"), b"hello.txt"))

    def test_valid_size_limits_the_visible_directory_bytes(self) -> None:
        first = self._entry(2, b".")
        second = self._entry(9, b"target")
        block = first + second
        self.assertIsNone(ext4_lookup_dirent_inode(block, b"target", valid_size=len(first)))
        self.assertEqual(ext4_lookup_dirent_inode(block, b"target"), 9)

    def test_rejects_malformed_record_chains(self) -> None:
        malformed = (
            ("zero record length", struct.pack("<IHBB", 4, 0, 1, 1) + b"x" + bytes(8), 16),
            ("short record length", struct.pack("<IHBB", 4, 4, 0, 1) + bytes(8), 12),
            ("record shorter than ext4 minimum", struct.pack("<IHBB", 4, 8, 0, 1), 8),
            ("unaligned record length", struct.pack("<IHBB", 4, 10, 1, 1) + b"x" + bytes(1), 10),
            ("record beyond directory size", self._entry(4, b"x", rec_len=16), 12),
            ("name beyond record", struct.pack("<IHBB", 4, 12, 5, 1) + b"abcde" + bytes(3), 12),
            ("truncated header", bytes(7), 7),
            ("trailing fragment", self._entry(4, b"x") + bytes(3), 15),
        )
        for label, block, valid_size in malformed:
            with self.subTest(label=label):
                with self.assertRaises(ValueError):
                    ext4_lookup_dirent_inode(block, b"x", valid_size=valid_size)

    def test_rejects_invalid_component_names_and_sizes(self) -> None:
        block = self._entry(3, b"file")
        for name in (b"", b"with/slash", b"nul\0byte", b"x" * 256):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    ext4_lookup_dirent_inode(block, name)
        for size in (0, -1, len(block) + 1):
            with self.subTest(size=size):
                with self.assertRaises(ValueError):
                    ext4_lookup_dirent_inode(block, b"file", valid_size=size)
        with self.assertRaises(ValueError):
            ext4_lookup_dirent_inode(bytes(4097), b"file")


class DynamicElfMetadataTests(unittest.TestCase):
    @staticmethod
    def _dynamic_image(*, elf_type=ELF64_ET_EXEC, interpreter=b"/lib64/ld-linux-x86-64.so.2\x00"):
        # Keep PT_DYNAMIC and PT_INTERP inside the file-backed PT_LOAD range,
        # with matching file/virtual offsets as required by ELF program headers.
        loads = [dict(
            DEFAULT_LOAD, p_type=ELF64_PT_LOAD, p_flags=ELF64_PF_R | ELF64_PF_X,
            p_offset=0, p_vaddr=0x400000, p_filesz=0x1300, p_memsz=0x1300,
            p_align=0x1000,
        )]
        if interpreter is not None:
            loads.append(dict(
                DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
                p_offset=0x1100, p_vaddr=0x401100,
                p_filesz=len(interpreter), p_memsz=len(interpreter), p_align=1,
            ))
        loads.append(dict(
            DEFAULT_LOAD, p_type=ELF64_PT_DYNAMIC,
            p_flags=ELF64_PF_R | ELF64_PF_W,
            p_offset=0x1200, p_vaddr=0x401200,
            p_filesz=16, p_memsz=16, p_align=8,
        ))
        image = make_elf(loads=loads, image_size=0x1300)
        struct.pack_into("<H", image, 16, elf_type)
        if interpreter is not None:
            image[0x1100:0x1100 + len(interpreter)] = interpreter
        image[0x1200:0x1210] = bytes(16)
        return image

    def test_copies_validated_interpreter_path_with_nul_and_capacity(self):
        metadata = inspect_elf64_metadata(self._dynamic_image())
        copied = copy_interpreter_path(metadata, 4096)
        self.assertEqual(copied, b"/lib64/ld-linux-x86-64.so.2\0")
        with self.assertRaisesRegex(ValueError, "capacity"):
            copy_interpreter_path(metadata, len(copied) - 1)

    def test_inspects_debian_style_et_exec_interpreter_and_dynamic_segment(self):
        metadata = inspect_elf64_metadata(self._dynamic_image())
        self.assertEqual(metadata.elf_type, ELF64_ET_EXEC)
        self.assertEqual(metadata.machine, ELF64_EM_X86_64)
        self.assertEqual(metadata.interpreter_path, b"/lib64/ld-linux-x86-64.so.2")
        self.assertTrue(metadata.has_dynamic_segment)
        self.assertEqual(metadata.load_segment_count, 1)

        # The execution validator deliberately remains static-only.
        with self.assertRaises(ElfPlanError) as caught:
            build_load_plan(self._dynamic_image())
        self.assertEqual(caught.exception.status, ELF64_STATUS_UNSUPPORTED)

    def test_inspects_dynamic_linker_et_dyn_without_nested_interpreter(self):
        metadata = inspect_elf64_metadata(
            self._dynamic_image(elf_type=ELF64_ET_DYN, interpreter=None)
        )
        self.assertEqual(metadata.elf_type, ELF64_ET_DYN)
        self.assertIsNone(metadata.interpreter_path)
        self.assertTrue(metadata.has_dynamic_segment)

    def test_rejects_relative_unterminated_and_embedded_nul_interpreter_paths(self):
        cases = (
            ("relative", b"lib64/ld.so\x00"),
            ("unterminated", b"/lib64/ld.so"),
            ("embedded NUL", b"/lib\x00evil\x00"),
            ("dot component", b"/lib/../evil\x00"),
        )
        for label, interpreter in cases:
            with self.subTest(label=label):
                with self.assertRaises(ElfPlanError):
                    inspect_elf64_metadata(self._dynamic_image(interpreter=interpreter))

    def test_rejects_duplicate_interpreter_and_missing_dynamic_segment(self):
        second = dict(
            DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
            p_offset=0x1140, p_vaddr=0x401140,
            p_filesz=8, p_memsz=8, p_align=1,
        )
        duplicate = make_elf(loads=[
            DEFAULT_LOAD,
            dict(DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
                 p_offset=0x1100, p_vaddr=0x401100, p_filesz=8, p_memsz=8, p_align=1),
            second,
        ], image_size=0x1300)
        duplicate[0x1100:0x1108] = b"/ld.so2\x00"
        duplicate[0x1140:0x1148] = b"/ld.so2\x00"
        with self.assertRaises(ElfPlanError):
            inspect_elf64_metadata(duplicate)

        without_dynamic = make_elf(loads=[
            DEFAULT_LOAD,
            dict(DEFAULT_LOAD, p_type=ELF64_PT_INTERP, p_flags=ELF64_PF_R,
                 p_offset=0x1100, p_vaddr=0x401100,
                 p_filesz=8, p_memsz=8, p_align=1),
        ], image_size=0x1200)
        without_dynamic[0x1100:0x1108] = b"/ld.so2\x00"
        with self.assertRaises(ElfPlanError):
            inspect_elf64_metadata(without_dynamic)

    def test_rejects_interpreter_file_range_outside_image(self):
        image = self._dynamic_image()
        struct.pack_into("<Q", image, ELF64_EHDR_SIZE + ELF64_PHDR_SIZE + 8, 0x2000)
        with self.assertRaises(ElfPlanError) as caught:
            inspect_elf64_metadata(image)
        self.assertEqual(caught.exception.status, ELF64_STATUS_BOUNDS)

    def test_debian_root_inspector_rejects_interpreter_symlink_escape(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temporary:
            parent = Path(temporary)
            root = parent / "root"
            outside = parent / "outside"
            (root / "sbin").mkdir(parents=True)
            (root / "lib64").mkdir()
            outside.write_bytes(self._dynamic_image(elf_type=ELF64_ET_DYN, interpreter=None))
            (root / "sbin" / "init").write_bytes(self._dynamic_image(elf_type=ELF64_ET_DYN))
            (root / "lib64" / "ld-linux-x86-64.so.2").symlink_to("../../outside")
            with self.assertRaises(ValueError):
                inspect_debian_root(root)

    def test_debian_root_inspector_resolves_interpreter_symlink_inside_root(self):
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "sbin").mkdir()
            (root / "lib64").mkdir()
            (root / "lib" / "x86_64-linux-gnu").mkdir(parents=True)
            (root / "sbin" / "init").write_bytes(self._dynamic_image(elf_type=ELF64_ET_DYN))
            loader = self._dynamic_image(elf_type=ELF64_ET_DYN, interpreter=None)
            target = root / "lib" / "x86_64-linux-gnu" / "ld-linux-x86-64.so.2"
            target.write_bytes(loader)
            (root / "lib64" / "ld-linux-x86-64.so.2").symlink_to(
                "/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2"
            )
            reports = inspect_debian_root(root)
        self.assertIn("ET_DYN", reports[0])
        self.assertIn("PT_INTERP=/lib64/ld-linux-x86-64.so.2", reports[0])
        self.assertIn("ET_DYN", reports[1])
        self.assertIn("PT_INTERP=none", reports[1])



class _UserBreakSegment(ctypes.Structure):
    _fields_ = [
        ("file_offset", ctypes.c_uint64),
        ("virtual_address", ctypes.c_uint64),
        ("file_size", ctypes.c_uint64),
        ("memory_size", ctypes.c_uint64),
        ("flags", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("alignment", ctypes.c_uint64),
    ]


class _UserBreakPlan(ctypes.Structure):
    _fields_ = [
        ("image_size", ctypes.c_uint64),
        ("entry_point", ctypes.c_uint64),
        ("segment_count", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("image_type", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("load_bias", ctypes.c_uint64),
        ("interpreter_offset", ctypes.c_uint64),
        ("interpreter_size", ctypes.c_uint64),
        ("dynamic_offset", ctypes.c_uint64),
        ("dynamic_size", ctypes.c_uint64),
        ("dynamic_virtual_address", ctypes.c_uint64),
        ("segments", _UserBreakSegment * 16),
    ]


class RustMappingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.mmap = cls.library.kernel_user_mmap
        cls.mmap.argtypes = [
            ctypes.POINTER(_SyscallFrame), ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64),
        ]
        cls.mmap.restype = ctypes.c_int64
        cls.munmap = cls.library.kernel_user_munmap
        cls.munmap.argtypes = [ctypes.c_uint64] * 4
        cls.munmap.restype = ctypes.c_int64

    def setUp(self):
        self.arena = ctypes.create_string_buffer(0x4002)
        ctypes.memset(ctypes.addressof(self.arena), 0xA5, len(self.arena))
        self.base = (ctypes.addressof(self.arena) + 0x1000) & ~0xFFF
        self.limit = self.base + 0x3000
        self.cursor = ctypes.c_uint64()

    def allocate(self, length, prot=3, flags=0x22, offset=0):
        # Nonzero hint and fd have no effect for the anonymous allocator.
        frame = _SyscallFrame(rax=9, rdi=0xDEAD, rsi=length, rdx=prot,
                              r10=flags, r8=0xFFFFFFFFFFFFFFFF, r9=offset)
        return self.mmap(frame, self.base, self.limit, self.cursor)

    def test_new_process_allocates_from_its_own_arena_base(self):
        reset = self.library.kernel_user_process_reset
        reset.argtypes = []
        reset.restype = None
        dispatch = self.library.kernel_user_mapping_dispatch
        dispatch.argtypes = [ctypes.POINTER(_SyscallFrame)]
        dispatch.restype = ctypes.c_int64
        base = ctypes.c_uint64.in_dll(self.library, "kernel_user_mmap_base")
        limit = ctypes.c_uint64.in_dll(self.library, "kernel_user_mmap_limit")
        self.addCleanup(setattr, base, "value", base.value)
        self.addCleanup(setattr, limit, "value", limit.value)
        self.addCleanup(reset)
        frame = _SyscallFrame(rax=9, rsi=4096, rdx=3, r10=0x22, r8=-1)
        for start in (self.base, self.base + 0x2000):
            reset()
            base.value, limit.value = start, start + 4096
            self.assertEqual(dispatch(frame), start)
            self.assertEqual(dispatch(frame), -12)

    def test_page_rounding_zeroes_only_new_pages_and_preserves_guards(self):
        self.assertEqual(self.allocate(1, prot=0), self.base)
        self.assertEqual(self.cursor.value, self.base + 0x1000)
        self.assertEqual(ctypes.string_at(self.base - 1, 0x1002),
                         b"\xa5" + bytes(0x1000) + b"\xa5")
        ctypes.c_ubyte.from_address(self.base).value = 42
        self.assertEqual(self.allocate(0x1001, prot=1), self.base + 0x1000)
        self.assertEqual(self.cursor.value, self.limit)
        self.assertEqual(ctypes.string_at(self.base - 1, 0x3002),
                         b"\xa5*" + bytes(0x2FFF) + b"\xa5")
        self.assertEqual(self.munmap(self.base, 0x3000, self.base, self.limit), 0)
        self.assertEqual(self.allocate(1), -12)
        self.assertEqual(self.cursor.value, self.limit)

    def test_rejected_mappings_do_not_consume_or_clear_pages(self):
        before = bytes(self.arena)
        for args, error in (
            ((0,), -22), ((1, 7), -22), ((1, 1 << 32), -22),
            ((1, 3, 2), -22), ((1, 3, 0x32), -22),
            ((1, 3, (1 << 32) | 0x22), -22), ((1, 3, 0x22, 1), -22),
            ((0x3001,), -12), ((2**64 - 1,), -12), ((2**64 - 4096,), -12),
        ):
            with self.subTest(args=args):
                self.assertEqual(self.allocate(*args), error)
                self.assertEqual(self.cursor.value, 0)
                self.assertEqual(bytes(self.arena), before)
        self.assertEqual(self.allocate(0x3000, prot=2), self.base)
        self.assertEqual(self.cursor.value, self.limit)

    def test_unmap_checks_alignment_overflow_and_the_whole_reserve(self):
        for address, length, expected in (
            (self.base, 1, 0), (self.limit - 4096, 4096, 0),
            (self.base, 0, -22), (self.base + 1, 1, -22),
            (self.base - 4096, 1, -22), (self.limit, 1, -22),
            (self.limit - 4096, 4097, -22), (self.base, 2**64 - 1, -22),
        ):
            with self.subTest(address=address, length=length):
                self.assertEqual(self.munmap(address, length, self.base, self.limit), expected)


class RustBrkSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.brk = cls.library.kernel_user_brk
        cls.brk.argtypes = [ctypes.c_uint64] * 4
        cls.brk.restype = ctypes.c_uint64

    def setUp(self):
        self.heap = (ctypes.c_uint8 * 34)(*([0xAB] * 34))
        self.base = ctypes.addressof(self.heap) + 1
        self.limit = self.base + 32

    def test_shrink_then_regrow_clears_only_exposed_bytes(self):
        base, limit = self.base, self.limit
        self.assertEqual(self.brk(limit, base + 3, base, limit), base + 3)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)
        self.assertEqual(self.brk(base + 3, base + 11, base, limit), base + 11)
        self.assertEqual(bytes(self.heap), b"\xab" * 4 + bytes(8) + b"\xab" * 22)
        self.assertEqual(self.brk(base + 11, base, base, limit), base)
        self.assertEqual(self.brk(base, limit, base, limit), limit)
        self.assertEqual(bytes(self.heap), b"\xab" + bytes(32) + b"\xab")

    def test_queries_and_rejected_requests_leave_heap_unchanged(self):
        current = self.base + 7
        for address in (0, current, self.base - 1, self.limit + 1, 2**64 - 1):
            with self.subTest(address=address):
                self.assertEqual(self.brk(current, address, self.base, self.limit), current)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)

    def test_invalid_current_break_cannot_extend_the_write_range(self):
        for current in (self.base - 1, self.limit + 1):
            self.assertEqual(self.brk(current, self.limit, self.base, self.limit), current)
        self.assertEqual(bytes(self.heap), b"\xab" * 34)


class RustUserInitialBreakTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.plan = _UserBreakPlan.in_dll(cls.library, "kernel_elf64_test_plan")
        cls.image_segments = ctypes.c_uint32.in_dll(
            cls.library, "kernel_user_image_segments"
        )
        cls.initial_break = cls.library.kernel_user_initial_break
        cls.initial_break.argtypes = []
        cls.initial_break.restype = ctypes.c_uint64
        cls.range_readable = cls.library.kernel_user_range_readable
        cls.range_writable = cls.library.kernel_user_range_writable
        for function in (cls.range_readable, cls.range_writable):
            function.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
            function.restype = ctypes.c_uint32

    def setUp(self):
        ctypes.memset(ctypes.addressof(self.plan), 0, ctypes.sizeof(self.plan))
        self.plan.flags = 1
        self.image_segments.value = 0

    def test_exports_page_rounded_break_for_only_the_image_segments(self):
        self.plan.segment_count = 3
        self.image_segments.value = 2
        self.plan.segments[0].virtual_address = 0x400123
        self.plan.segments[0].memory_size = 0x1A00
        self.plan.segments[1].virtual_address = 0x200000
        self.plan.segments[1].memory_size = 0x234
        self.plan.segments[2].virtual_address = 0x7FFF00000000
        self.plan.segments[2].memory_size = 0x1000
        self.assertEqual(self.initial_break(), 0x402000)

    def test_exports_zero_for_invalid_plan_or_segment_counts(self):
        self.plan.segment_count = 1
        self.image_segments.value = 2
        self.assertEqual(self.initial_break(), 0)
        self.image_segments.value = 0
        self.plan.flags = 0
        self.assertEqual(self.initial_break(), 0)
        self.plan.flags = 1
        self.plan.segment_count = 17
        self.assertEqual(self.initial_break(), 0)

    def test_exports_zero_when_segment_end_overflows(self):
        self.plan.segment_count = 1
        self.image_segments.value = 1
        self.plan.segments[0].virtual_address = (1 << 64) - 101
        self.plan.segments[0].memory_size = 200
        self.assertEqual(self.initial_break(), 0)

    def test_exports_readable_and_writable_single_segment_checks(self):
        self.plan.segment_count = 3
        self.plan.segments[0].virtual_address = 0x400000
        self.plan.segments[0].memory_size = 0x1000
        self.plan.segments[0].flags = 4
        self.plan.segments[1].virtual_address = 0x600000
        self.plan.segments[1].memory_size = 0x1000
        self.plan.segments[1].flags = 2
        self.plan.segments[2].virtual_address = 0x401000
        self.plan.segments[2].memory_size = 0x1000
        self.plan.segments[2].flags = 4
        self.assertEqual(self.range_readable(0x400100, 0x20), 1)
        self.assertEqual(self.range_readable(0x400FF0, 0x10), 1)
        self.assertEqual(self.range_readable(0x400FF0, 0x20), 0)
        self.assertEqual(self.range_readable(0x600100, 0x20), 0)
        self.assertEqual(self.range_writable(0x600100, 0x20), 1)
        self.assertEqual(self.range_writable(0x400100, 0x20), 0)
        self.assertEqual(self.range_readable((1 << 64) - 8, 16), 0)
        self.plan.segments[0].virtual_address = (1 << 64) - 9
        self.plan.segments[0].memory_size = 16
        self.assertEqual(self.range_readable((1 << 64) - 5, 0), 0)



class RustMincoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.mincore = cls.library.kernel_user_mincore
        cls.mincore.argtypes = [ctypes.c_uint64] * 3
        cls.mincore.restype = ctypes.c_int64

    def setUp(self):
        self.storage = ctypes.create_string_buffer(0x4000)
        self.address = (ctypes.addressof(self.storage) + 0xFFF) & ~0xFFF
        self.plan = _install_user_plan(self, (self.address, 0x3000, 4), (0, 0, 2))

    def map_vector(self, vector):
        self.plan.segments[1].virtual_address = ctypes.addressof(vector)
        self.plan.segments[1].memory_size = ctypes.sizeof(vector)

    def test_marks_every_rounded_page_resident_in_native_buffer(self):
        address = self.address
        vector = (ctypes.c_ubyte * 4)(0xA5, 0xA5, 0xA5, 0xA5)
        self.map_vector(vector)
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), 0)
        self.assertEqual(list(vector), [1, 1, 1, 0xA5])

    def test_unaligned_address_and_unwritable_vector_keep_linux_errors(self):
        address = self.address
        vector = (ctypes.c_ubyte * 1)(0xA5)
        self.assertEqual(self.mincore(address + 1, 1, ctypes.addressof(vector)), -22)
        self.assertEqual(self.mincore(address, 0x1000, 0), -14)
        self.assertEqual(vector[0], 0xA5)

    def test_partial_ranges_fail_without_writing_a_prefix(self):
        address = self.address
        vector = (ctypes.c_ubyte * 3)(0xA5, 0xA5, 0xA5)
        self.map_vector(vector)
        self.plan.segments[0].memory_size = 0x2001
        self.plan.segments[1].memory_size = 2
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), -14)
        self.plan.segments[1].memory_size = 3
        self.assertEqual(self.mincore(address, 0x2001, ctypes.addressof(vector)), -12)
        self.assertEqual(list(vector), [0xA5] * 3)

    def test_zero_length_and_range_overflow(self):
        self.assertEqual(self.mincore(0x400000, 0, 0), 0)
        self.assertEqual(self.mincore(0xFFFFFFFFFFFFF000, 0x1000, 0), -12)


class RustUserFdTableTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.table = (ctypes.c_uint8 * 1024).in_dll(
            cls.library, "kernel_user_fd_xor"
        )
        cls.state = cls.library.kernel_user_fd_state
        cls.state.argtypes = [ctypes.c_uint64]
        cls.state.restype = ctypes.c_uint32
        cls.store = cls.library.kernel_user_fd_store
        cls.store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.store.restype = None
        cls.lowest_free = cls.library.kernel_user_fd_lowest_free
        cls.lowest_free.argtypes = [ctypes.c_uint64]
        cls.lowest_free.restype = ctypes.c_uint64
        cls.acquire = cls.library.kernel_user_fd_acquire
        cls.acquire.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.acquire.restype = None
        cls.release = cls.library.kernel_user_fd_release
        cls.release.argtypes = [ctypes.c_uint64]
        cls.release.restype = None
        cls.pipes = (ctypes.c_uint8 * (8 * 4112)).in_dll(
            cls.library, "kernel_user_pipes"
        )
        cls.eventfds = (ctypes.c_uint8 * (8 * 16)).in_dll(
            cls.library, "kernel_user_eventfds"
        )
        cls.ext4_files = (ctypes.c_uint8 * (8 * 32)).in_dll(
            cls.library, "kernel_user_ext4_files"
        )

    def setUp(self):
        for table in (self.table, self.pipes, self.eventfds, self.ext4_files):
            ctypes.memset(ctypes.addressof(table), 0, ctypes.sizeof(table))

    def test_zero_table_keeps_console_descriptors_open(self):
        self.assertEqual([self.state(fd) for fd in range(4)], [1, 1, 1, 0])
        self.assertEqual(self.lowest_free(0), 3)

    def test_store_round_trips_state_and_console_xor(self):
        self.store(0, 0)
        self.store(1, 0x81)
        self.store(2, 0x80)
        self.store(3, 0x81)
        self.assertEqual([self.state(fd) for fd in range(4)], [0, 0x81, 0x80, 0x81])
        self.assertEqual(self.lowest_free(0), 0)

    def test_lowest_free_honors_start_limit_and_full_table(self):
        for fd in range(3, 1024):
            self.store(fd, 1)
        self.assertEqual(self.lowest_free(0), (1 << 64) - 1)
        self.store(1021, 0)
        self.assertEqual(self.lowest_free(1000), 1021)
        self.assertEqual(self.lowest_free(1024), (1 << 64) - 1)

    def test_out_of_range_reads_and_writes_are_closed_and_ignored(self):
        self.store(1024, 1)
        self.store((1 << 64) - 1, 1)
        self.assertEqual(self.state(1024), 0)
        self.assertEqual(self.state((1 << 64) - 1), 0)
        self.assertEqual(self.lowest_free((1 << 64) - 1), (1 << 64) - 1)


    def test_resource_acquire_release_reclaims_only_last_reference(self):
        ext4_file_fd = 20
        ext4_file_state = 0x08 | 2
        ext4_file_offset = 2 * 32
        self.ext4_files[ext4_file_offset + 12] = 1
        self.store(ext4_file_fd, ext4_file_state)
        self.store(ext4_file_fd + 1, ext4_file_state)
        self.acquire(ext4_file_fd, ext4_file_state)
        self.acquire(ext4_file_fd + 1, ext4_file_state)
        refs = ctypes.c_uint32.from_buffer(
            self.ext4_files, ext4_file_offset + 8
        )
        in_use = ctypes.c_uint32.from_buffer(
            self.ext4_files, ext4_file_offset + 12
        )
        self.assertEqual(refs.value, 2)
        self.release(ext4_file_fd)
        self.assertEqual((refs.value, in_use.value), (1, 1))
        self.release(ext4_file_fd + 1)
        self.assertEqual((refs.value, in_use.value), (0, 0))

        directory_fd = 22
        directory_state = 0x04 | 3
        directory_offset = 3 * 32
        ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 12
        ).value = 1
        self.store(directory_fd, directory_state)
        self.acquire(directory_fd, directory_state)
        self.release(directory_fd)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 8
        ).value, 0)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.ext4_files, directory_offset + 12
        ).value, 0)

        event_fd = 23
        event_state = 0x40 | 5
        event_offset = 5 * 16
        self.eventfds[event_offset + 13] = 1
        self.store(event_fd, event_state)
        self.acquire(event_fd, event_state)
        self.release(event_fd)
        self.assertEqual(ctypes.c_uint32.from_buffer(
            self.eventfds, event_offset + 8
        ).value, 0)
        self.assertEqual(self.eventfds[event_offset + 13], 0)

        pipe_read_fd, pipe_write_fd = 24, 25
        pipe_offset = 6 * 4112
        pipe_state_read, pipe_state_write = 0x10 | 6, 0x20 | 6
        self.pipes[pipe_offset + 4107] = 1
        self.store(pipe_read_fd, pipe_state_read)
        self.store(pipe_write_fd, pipe_state_write)
        self.acquire(pipe_read_fd, pipe_state_read)
        self.acquire(pipe_write_fd, pipe_state_write)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105]),
            (1, 1),
        )
        self.release(pipe_read_fd)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105],
             self.pipes[pipe_offset + 4107]),
            (0, 1, 1),
        )
        self.release(pipe_write_fd)
        self.assertEqual(
            (self.pipes[pipe_offset + 4104], self.pipes[pipe_offset + 4105],
             self.pipes[pipe_offset + 4107]),
            (0, 0, 0),
        )

class RustScriptParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.parse = cls.library.kernel_init_parse_script
        cls.parse.argtypes = [ctypes.c_void_p]
        cls.parse.restype = ctypes.c_uint32
        cls.interpreter = ctypes.c_uint64.in_dll(cls.library, "kernel_init_interp_name")
        cls.argument = ctypes.c_uint64.in_dll(cls.library, "kernel_init_interp_arg")
        cls.script = (ctypes.c_uint8 * LINUX_BINPRM_BUF_SIZE).in_dll(
            cls.library, "kernel_init_script"
        )

    def run_parser(self, data: bytes):
        file_buffer = ctypes.create_string_buffer(data, len(data) + 1)
        row = (ctypes.c_uint8 * 40)()
        ctypes.c_uint32.from_buffer(row, 20).value = len(data)
        ctypes.c_uint64.from_buffer(row, 32).value = ctypes.addressof(file_buffer)
        status = self.parse(ctypes.addressof(row))
        name = ctypes.string_at(self.interpreter.value) if self.interpreter.value else None
        argument = ctypes.string_at(self.argument.value) if self.argument.value else None
        return status, name, argument

    def test_rust_ffi_matches_the_script_reference_model(self):
        cases = (
            b"",
            b"#",
            b"# !/bin/sh\n",
            b"\x7fELF\x02\x01\x01\x03",
            b"#!/bin/sh\necho hi\n",
            b"#! /bin/sh -e \n",
            b"#!\t/bin/sh\t-x\t\n",
            b"#!/usr/bin/env  python3  -u\n",
            b"#!/bin/sh\r\n",
            b"#!/bin/sh",
            b"#!/bin/sh -x",
            b"#!/bin/sh ",
            b"#!/bin/sh\x00junk\n",
            b"#!",
            b"#!\n",
            b"#!   \n",
            b"#!\t \t\n",
            b"#!"+b" " * (LINUX_BINPRM_BUF_SIZE - 2),
            b"#!"+b"a" * (LINUX_BINPRM_BUF_SIZE - 2),
            b"#!"+b"a" * (LINUX_BINPRM_BUF_SIZE - 3)+b" ",
            b"#!/bin/sh "+b"a" * 300+b"\n",
        )
        for data in cases:
            with self.subTest(data=data[:32]):
                try:
                    expected = parse_script_interpreter(data)
                    expected_status = 0
                except ScriptError as error:
                    expected = None
                    expected_status = error.errno
                status, name, argument = self.run_parser(data)
                self.assertEqual(status, expected_status)
                if expected_status:
                    self.assertIsNone(name)
                    self.assertIsNone(argument)
                elif expected is None:
                    self.assertIsNone(name)
                    self.assertIsNone(argument)
                else:
                    self.assertEqual((name, argument), expected)

    def test_script_bss_buffer_is_zero_padded_and_nul_terminated(self):
        data = b"#! /bin/sh -e \n"
        status, name, argument = self.run_parser(data)
        self.assertEqual((status, name, argument), (0, b"/bin/sh", b"-e"))
        buffer = bytes(self.script)
        self.assertEqual(buffer[:len(data)], b"#! /bin/sh\0-e\0\n")
        self.assertTrue(all(byte == 0 for byte in buffer[len(data):]))

class RustUserProcessResetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.reset = cls.library.kernel_user_process_reset
        cls.reset.argtypes = []
        cls.reset.restype = None
        cls.state_block = (ctypes.c_uint8 * 512).in_dll(
            cls.library, "kernel_user_process_state_host"
        )
        cls.fd_table = (ctypes.c_uint8 * 1024).in_dll(
            cls.library, "kernel_user_fd_xor"
        )
        cls.pipes = (ctypes.c_uint8 * (8 * 4112)).in_dll(
            cls.library, "kernel_user_pipes"
        )
        cls.eventfds = (ctypes.c_uint8 * (8 * 16)).in_dll(
            cls.library, "kernel_user_eventfds"
        )
        cls.ext4_files = (ctypes.c_uint8 * (8 * 32)).in_dll(
            cls.library, "kernel_user_ext4_files"
        )
        cls.fd_state = cls.library.kernel_user_fd_state
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fd_acquire = cls.library.kernel_user_fd_acquire
        cls.fd_acquire.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_acquire.restype = None
        cls.exit_status = ctypes.c_uint64.in_dll(cls.library, "kernel_user_exit_status")
        cls.exit_count = ctypes.c_uint64.in_dll(cls.library, "kernel_user_exit_count")
        cls.write_count = ctypes.c_uint64.in_dll(cls.library, "kernel_user_write_count")

    def setUp(self):
        for table in (
            self.state_block, self.fd_table, self.pipes, self.eventfds, self.ext4_files
        ):
            ctypes.memset(ctypes.addressof(table), 0, ctypes.sizeof(table))
        self.exit_status.value = 0
        self.exit_count.value = 0
        self.write_count.value = 0

    def test_reset_releases_descriptors_and_restores_fresh_process_defaults(self):
        ctypes.memset(ctypes.addressof(self.state_block), 0xA5, ctypes.sizeof(self.state_block))
        self.fd_store(40, 0x81)  # Non-resource descriptor state.
        ext4_fd = 41
        ext4_state = 0x08 | 2
        ext4_offset = 2 * 32
        ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 12).value = 1
        self.fd_store(ext4_fd, ext4_state)
        self.fd_acquire(ext4_fd, ext4_state)
        refs = ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 8)
        in_use = ctypes.c_uint32.from_buffer(self.ext4_files, ext4_offset + 12)
        self.assertEqual((refs.value, in_use.value), (1, 1))

        self.exit_status.value = 42
        self.exit_count.value = 1
        self.write_count.value = 2
        self.reset()

        self.assertEqual([self.fd_state(fd) for fd in range(4)], [1, 1, 1, 0])
        self.assertEqual(self.fd_state(40), 0)
        self.assertEqual(self.fd_state(ext4_fd), 0)
        self.assertEqual((refs.value, in_use.value), (0, 0))
        self.assertFalse(any(self.state_block))
        self.assertEqual(
            (self.exit_status.value, self.exit_count.value, self.write_count.value),
            (0, 0, 0),
        )

class RustExt4PinnedDirectoryValidatorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.validate = cls.library.ext4_validate_fd_directory
        cls.validate.argtypes = [ctypes.c_uint64, ctypes.c_void_p]
        cls.validate.restype = ctypes.c_uint32
        cls.block_size = ctypes.c_uint32.in_dll(cls.library, "ext4_block_size")
        cls.inode_count = ctypes.c_uint32.in_dll(cls.library, "ext4_inode_count")
        cls.has_filetype = ctypes.c_uint32.in_dll(
            cls.library, "ext4_dirent_has_filetype"
        )

    @staticmethod
    def _record(inode: int, rec_len: int, name: bytes, file_type: int) -> bytes:
        return struct.pack("<IHBB", inode, rec_len, len(name), file_type) + name + bytes(
            rec_len - 8 - len(name)
        )

    def setUp(self):
        self.block_size.value = 1024
        self.inode_count.value = 42
        self.has_filetype.value = 1

    def _validate_block(self, block: bytes, cookie: int) -> int:
        storage = ctypes.create_string_buffer(block, len(block))
        row = ctypes.create_string_buffer(40)
        ctypes.c_uint32.from_buffer(row, 20).value = len(block)
        ctypes.c_uint64.from_buffer(row, 32).value = ctypes.addressof(storage)
        return self.validate(cookie, ctypes.addressof(row))

    def test_uses_the_pinned_row_and_current_ext4_geometry(self):
        block = b"".join((
            self._record(42, 1012, b"x", 0),
            self._record(0, 12, b"", 0xDE),
        ))
        for cookie in (0, 1012, 1024):
            with self.subTest(cookie=cookie):
                self.assertEqual(self._validate_block(block, cookie), 0)
        self.assertEqual(self._validate_block(block, 1), 2)

    def test_bad_geometry_and_bad_directory_data_are_rejected(self):
        block = b"".join((
            self._record(42, 1012, b"x", 0),
            self._record(0, 12, b"", 0xDE),
        ))
        self.inode_count.value = 41
        self.assertEqual(self._validate_block(block, 0), 1)
        self.inode_count.value = 42
        self.block_size.value = 512
        self.assertEqual(self._validate_block(block, 0), 1)
        self.block_size.value = 1024
        malformed = struct.pack("<IHBB", 4, 0, 1, 1) + b"x" + bytes(1013)
        self.assertEqual(self._validate_block(malformed, 0), 1)

class RustExt4AutomaticTimestampTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.namespace_size = 56 + 128 * (64 + 48)
        cls.namespace = (ctypes.c_uint8 * cls.namespace_size).in_dll(
            cls.library, "ext4_namespace"
        )
        cls.dirty_rows = (ctypes.c_uint8 * 128).in_dll(
            cls.library, "ext4_snapshot_dirty_rows"
        )
        cls.snapshot_dirty = ctypes.c_uint8.in_dll(
            cls.library, "kernel_user_snapshot_dirty"
        )
        cls.tsc_hz = ctypes.c_uint64.in_dll(cls.library, "kernel_tsc_hz")
        cls.tsc_base = ctypes.c_uint64.in_dll(cls.library, "kernel_tsc_base")
        cls.boot_epoch = ctypes.c_uint64.in_dll(
            cls.library, "kernel_boot_epoch_seconds"
        )
        for name in (
            "ext4_snapshot_touch_ctime",
            "ext4_snapshot_touch_data_times",
            "ext4_snapshot_touch_new_times",
            "ext4_snapshot_touch_atime",
        ):
            function = getattr(cls.library, name)
            function.argtypes = [ctypes.c_void_p]
            function.restype = None
            setattr(cls, name, function)

    def setUp(self):
        ctypes.memset(ctypes.addressof(self.namespace), 0, self.namespace_size)
        ctypes.memset(ctypes.addressof(self.dirty_rows), 0, 128)
        self.snapshot_dirty.value = 2
        self.boot_epoch.value = 1_700_000_000
        self.tsc_base.value = 0
        self.tsc_hz.value = 1_000_000_000
        self.row = ctypes.addressof(self.namespace) + 56
        self.times = self.row + 128 * 64
        self.original = (11, 12, 21, 22, 31, 32)
        ctypes.memmove(self.times, struct.pack("<QQQQQQ", *self.original), 48)

    def read_times(self):
        return struct.unpack("<QQQQQQ", ctypes.string_at(self.times, 48))

    def assert_sample(self, seconds, nanoseconds):
        self.assertGreaterEqual(seconds, self.boot_epoch.value)
        self.assertLess(nanoseconds, 1_000_000_000)

    def test_ctime_only_updates_change_time_and_marks_only_ctime(self):
        self.ext4_snapshot_touch_ctime(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assertEqual((atime_s, atime_ns, mtime_s, mtime_ns), self.original[:4])
        self.assert_sample(ctime_s, ctime_ns)
        self.assertEqual(self.dirty_rows[0], 0x10)

    def test_data_changes_update_mtime_and_ctime_with_both_dirty_bits(self):
        self.ext4_snapshot_touch_data_times(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assertEqual((atime_s, atime_ns), self.original[:2])
        self.assert_sample(mtime_s, mtime_ns)
        self.assert_sample(ctime_s, ctime_ns)
        self.assertEqual(self.dirty_rows[0], 0x30)

    def test_new_rows_receive_all_three_times(self):
        self.ext4_snapshot_touch_new_times(self.row)
        values = self.read_times()
        for index in (0, 2, 4):
            self.assert_sample(values[index], values[index + 1])
        self.assertEqual(self.dirty_rows[0], 0x30)

    def test_access_only_updates_atime_without_dirtying_snapshot(self):
        self.ext4_snapshot_touch_atime(self.row)
        atime_s, atime_ns, mtime_s, mtime_ns, ctime_s, ctime_ns = self.read_times()
        self.assert_sample(atime_s, atime_ns)
        self.assertEqual((mtime_s, mtime_ns, ctime_s, ctime_ns), self.original[2:])
        self.assertEqual(self.dirty_rows[0], 0)

    def test_unavailable_clock_and_invalid_row_leave_state_unchanged(self):
        self.tsc_hz.value = 0
        before = self.read_times()
        self.ext4_snapshot_touch_new_times(self.row)
        self.assertEqual(self.read_times(), before)
        self.assertEqual(self.dirty_rows[0], 0)
        self.tsc_hz.value = 1_000_000_000
        self.ext4_snapshot_touch_ctime(self.row + 1)
        self.assertEqual(self.read_times(), before)
        self.assertEqual(self.dirty_rows[0], 0)



class Ext4NodePermissionRustTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("x86-64 Linux Rust host harness is unavailable")
        cls.native = cls.library.ext4_node_permission
        cls.native.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
        cls.native.restype = ctypes.c_int64
        cls.mutation = cls.library.ext4_mutation_permission
        cls.mutation.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        cls.mutation.restype = ctypes.c_int64
        cls.user_ids = (ctypes.c_uint32 * 6).in_dll(cls.library, "kernel_user_ids")
        cls.group_count = ctypes.c_uint32.in_dll(cls.library, "kernel_user_group_count")
        cls.groups = (ctypes.c_uint32 * 32).in_dll(cls.library, "kernel_user_groups")
        cls.fsids = (ctypes.c_uint32 * 2).in_dll(cls.library, "kernel_user_fsids")
        cls.effective_caps = ctypes.c_uint64.in_dll(
            cls.library, "kernel_user_test_effective_caps"
        )
        cls.permitted_caps = ctypes.c_uint64.in_dll(
            cls.library, "kernel_user_test_permitted_caps"
        )

    def setUp(self):
        for index in range(6):
            self.user_ids[index] = 0
        for index in range(32):
            self.groups[index] = 0
        self.group_count.value = 0
        self.fsids[0] = 0
        self.fsids[1] = 0
        self.effective_caps.value = 0
        self.permitted_caps.value = 0

    @staticmethod
    def node(mode, uid=0, gid=0, kind=1):
        record = ctypes.create_string_buffer(64)
        struct.pack_into("<IIII", record, 0, 1, mode, uid, gid)
        struct.pack_into("<I", record, 56, kind)
        return record

    def check(self, record, requested, *, real_ids=False):
        return self.native(ctypes.byref(record), requested, int(real_ids))

    def test_null_pointer_and_empty_mask_keep_legacy_results(self):
        self.assertEqual(self.native(None, 1, 0), -5)
        self.assertEqual(self.native(None, 0, 0), -5)
        record = self.node(0)
        self.assertEqual(self.check(record, 0), 0)

    def test_owner_primary_and_supplementary_group_selection(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        owner = self.node(0o100700, uid=1000, gid=3000)
        self.assertEqual(self.check(owner, 7), 0)

        primary = self.node(0o100040, uid=3000, gid=2000)
        self.assertEqual(self.check(primary, 4), 0)
        self.assertEqual(self.check(primary, 2), -13)

        self.fsids[1] = 2001
        self.groups[0] = 4000
        self.group_count.value = 1
        supplementary = self.node(0o100040, uid=3000, gid=4000)
        self.assertEqual(self.check(supplementary, 4), 0)
        self.assertEqual(self.check(supplementary, 2), -13)

    def test_last_group_requires_a_full_membership_list(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        row = self.node(0o100040, uid=3000, gid=4000)
        self.groups[31] = 4000
        self.group_count.value = 31
        self.assertEqual(self.check(row, 4), -13)
        self.group_count.value = 32
        self.assertEqual(self.check(row, 4), 0)
        self.fsids[0] = 3000
        self.assertEqual(self.check(row, 4), -13)

    def test_corrupt_supplementary_group_count_is_fail_closed(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.group_count.value = 33
        unrelated = self.node(0o100040, uid=3000, gid=4000)
        self.assertEqual(self.check(unrelated, 4), -5)

        primary = self.node(0o100040, uid=3000, gid=2000)
        self.assertEqual(self.check(primary, 4), 0)
        owner = self.node(0o100700, uid=1000, gid=4000)
        self.assertEqual(self.check(owner, 7), 0)

    def test_dac_override_directory_and_executable_file_rules(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.effective_caps.value = 1 << 1
        file_without_exec = self.node(0o100600, uid=3000, gid=4000)
        self.assertEqual(self.check(file_without_exec, 2), 0)
        self.assertEqual(self.check(file_without_exec, 1), -13)

        file_with_exec = self.node(0o100601, uid=3000, gid=4000)
        self.assertEqual(self.check(file_with_exec, 1), 0)
        directory = self.node(0o040000, uid=3000, gid=4000, kind=2)
        self.assertEqual(self.check(directory, 3), 0)

    def test_dac_read_search_only_bypasses_read_and_directory_search(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.effective_caps.value = 1 << 2
        file = self.node(0o100000, uid=3000, gid=4000)
        self.assertEqual(self.check(file, 4), 0)
        self.assertEqual(self.check(file, 5), -13)

        directory = self.node(0o040000, uid=3000, gid=4000, kind=2)
        self.assertEqual(self.check(directory, 5), 0)
        self.assertEqual(self.check(directory, 6), -13)

    def test_sticky_directory_mutation_authorization_and_parent_permissions(self):
        self.fsids[0], self.fsids[1] = 3000, 4000
        parent = self.node(0o041777, uid=1000, gid=2000, kind=2)
        victim = self.node(0o100600, uid=2000, gid=2000)
        call = lambda victim_node: self.mutation(
            ctypes.byref(parent),
            None if victim_node is None else ctypes.byref(victim_node),
        )
        self.assertEqual(call(victim), -1)
        self.assertEqual(call(None), 0)

        self.fsids[0] = 1000
        self.assertEqual(call(victim), 0)
        self.fsids[0] = 2000
        self.assertEqual(call(victim), 0)

        self.fsids[0] = 3000
        self.effective_caps.value = 1 << 3
        self.assertEqual(call(victim), 0)

        self.effective_caps.value = 1 << 3
        denied_parent = self.node(0o040555, uid=1000, gid=2000, kind=2)
        self.assertEqual(
            self.mutation(ctypes.byref(denied_parent), ctypes.byref(victim)),
            -13,
        )
        self.assertEqual(self.mutation(None, ctypes.byref(victim)), -5)

    def test_real_ids_and_permitted_capabilities_are_used_only_when_requested(self):
        self.fsids[0], self.fsids[1] = 1000, 2000
        self.user_ids[0], self.user_ids[3] = 2000, 3000
        owner = self.node(0o100400, uid=1000, gid=2000)
        self.assertEqual(self.check(owner, 4), 0)
        self.assertEqual(self.check(owner, 4, real_ids=True), -13)

        real_group = self.node(0o100040, uid=3000, gid=3000)
        self.assertEqual(self.check(real_group, 4, real_ids=True), 0)

        self.user_ids[0] = 0
        mismatch = self.node(0o100000, uid=3000, gid=4000)
        self.effective_caps.value = 1 << 1
        self.permitted_caps.value = 0
        self.assertEqual(self.check(mismatch, 2, real_ids=True), -13)
        self.permitted_caps.value = 1 << 1
        self.assertEqual(self.check(mismatch, 2, real_ids=True), 0)

class _RustDispatchCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.dispatch = cls.library.kernel_user_dispatch
        cls.dispatch.argtypes = [ctypes.POINTER(_SyscallFrame)]
        cls.dispatch.restype = ctypes.c_uint32

    def syscall(self, nr, a=0, b=0, c=0, d=0, e=0, f=0):
        frame = _SyscallFrame(rax=nr, rdi=a, rsi=b, rdx=c, r10=d, r8=e, r9=f,
                              rcx=0xAAAA, rip=0x123456, rsp=0xABCDEF, cs=0x23)
        before = bytes(frame)
        self.assertEqual(self.dispatch(frame), 1, nr)
        result = ctypes.c_int64(frame.rax).value
        frame.rax = nr
        self.assertEqual(bytes(frame), before)
        return result


class RustTaskDispatchTests(_RustDispatchCase):
    def test_unknown_number_preserves_entire_frame(self):
        for number in (0xFFFFFFFFFFFFFFFF, (1 << 32) | 39):
            frame = _SyscallFrame(*range(1, 23))
            frame.rax = number
            before = bytes(frame)
            self.assertEqual(self.dispatch(frame), 0)
            self.assertEqual(bytes(frame), before)

    def test_identity_and_leader_error_precedence(self):
        for nr, expected in ((39, 1), (186, 1), (110, 0), (111, 1), (112, -1)):
            self.assertEqual(self.syscall(nr, 27), expected)
        for nr in (121, 124):
            for pid in (0, 1, (1 << 32) | 1):
                self.assertEqual(self.syscall(nr, pid), 1)
            self.assertEqual(self.syscall(nr, -1), -3)
        self.assertEqual(self.syscall(109, 27, 0x80000000), -22)
        self.assertEqual(self.syscall(109, 27, 1), -3)
        self.assertEqual(self.syscall(109, 1 << 32, 1), -1)
        self.assertEqual(self.syscall(109, 1, 0), -1)

    def test_scheduler_outputs_and_argument_order(self):
        mask = ctypes.c_uint64(0)
        addr = ctypes.addressof(mask)
        _install_user_plan(self, (addr, 8, 6))
        self.assertEqual(self.syscall(24), 0)
        self.assertEqual(self.syscall(146, 1), 99)
        self.assertEqual(self.syscall(147, 1), 1)
        self.assertEqual(self.syscall(148, 0, addr), -14)
        self.assertEqual(self.syscall(204, 0, 8, addr), 8)
        self.assertEqual(mask.value, 1)
        self.assertEqual(self.syscall(203, 1, 8, addr), 0)
        self.assertEqual(self.syscall(202, addr, 0, 1), -110)
        self.assertEqual(self.syscall(202, addr, 0, 2), -11)
        self.assertEqual(self.syscall(309, addr, addr + 8), -14)
        self.assertEqual(mask.value, 0)
        self.assertEqual(self.syscall(98, 0, addr), -14)
        self.assertEqual(self.syscall(36, 0, addr), -14)

    def test_thread_state_and_fourth_argument(self):
        self.library.kernel_user_rseq_reset()
        self.addCleanup(self.library.kernel_user_rseq_reset)
        area = (ctypes.c_uint8 * 64)(*[0xA5] * 64)
        addr = (ctypes.addressof(area) + 31) & ~31
        _install_user_plan(self, (addr, 32, 6))
        self.library.kernel_user_personality_reset()
        self.addCleanup(self.library.kernel_user_personality_reset)
        self.assertEqual(self.syscall(135, 0x80000000), 0)
        self.assertEqual(self.syscall(135, -1), 0x80000000)
        self.assertEqual(self.syscall(218, 0), 1)
        self.assertEqual(self.syscall(273, addr, 16), -22)
        self.assertEqual(self.syscall(274, 2, addr, addr + 8), -3)
        self.assertEqual(self.syscall(334, addr, 32, 0, 0x1234), 0)
        self.assertEqual(ctypes.string_at(addr, 9), bytes(8) + b"\xa5")
        self.assertEqual(self.syscall(334, addr, 32, 1, 0x5678), -1)
        self.assertEqual(self.syscall(334, addr, 32, 1, 0x1234), 0)


class RustUnavailableFacilityTests(_RustDispatchCase):
    """Argument checks of calls whose facility does not exist yet."""
    CLOSED = 900

    def setUp(self):
        table = (ctypes.c_uint8 * 1024).in_dll(self.library, "kernel_user_fd_xor")
        self.caps = ctypes.c_uint64.in_dll(self.library, "kernel_user_test_effective_caps")
        saved, caps = bytes(table), self.caps.value
        self.addCleanup(ctypes.memmove, ctypes.addressof(table), saved, len(saved))
        self.addCleanup(setattr, self.caps, "value", caps)
        ctypes.memset(ctypes.addressof(table), 0, len(saved))  # 0-2 are the console
        self.caps.value = 0
        # The first page is writable, the second only readable.
        self.memory = (ctypes.c_uint8 * 8192)(*[0xA5] * 8192)
        self.rw = ctypes.addressof(self.memory)
        self.ro = self.rw + 4096
        self.bad = self.ro + 4096
        _install_user_plan(self, (self.rw, 4096, 6), (self.ro, 4096, 4))

    def put(self, offset, data):
        ctypes.memmove(self.rw + offset, data, len(data))
        return self.rw + offset

    def expect(self, *rows):
        for expected, nr, *args in rows:
            with self.subTest(nr=nr, args=args):
                self.assertEqual(self.syscall(nr, *args), expected)

    def test_calls_without_a_facility_report_it_after_no_checks(self):
        self.expect(*((-95, nr, self.bad) for nr in (444, 445, 446, 453)))
        self.expect(*((-22, nr, 1, 2, 3) for nr in
                      (30, 31, 65, 66, 67, 69, 70, 71, 136, 216, 220)))
        self.expect(*((-9, nr) for nr in (242, 243, 244, 245)))
        self.expect((-11, 57), (-11, 58), (-38, 253))

    def test_path_calls_scan_the_name_after_their_flags(self):
        name = self.put(0, b"missing\0")
        self.expect(
            (-2, 134, name), (-14, 134, self.bad), (-36, 134, self.rw + 8),
            (-36, 134, self.ro), (-14, 134, self.ro + 1),  # no NUL in PATH_MAX, or before the end
            (-2, 241, name), (-2, 240, name), (-28, 240, self.bad, 0x40),
            (-2, 303, 0, name, 0, 0, 0x1400), (-22, 303, 0, name, 0, 0, 1),
            (-22, 179, 3, name), (-2, 179, 0, name), (0, 179, 0x80000100, 0),
            (-14, 179, 0x80000200, self.bad),
            (0, 139, 3), (-22, 139, 2), (-22, 139, 1, name), (-14, 139, 1, self.bad),
            (-22, 442, 0, name, 1, self.rw, 32), (-22, 442, 0, name, 0, self.rw, 31),
            (-7, 442, 0, name, 0, self.bad, 4097), (-14, 442, 0, name, 0, self.bad, 32),
            (-2, 442, 0, name, 0x9900, self.rw, 32),
        )

    def test_mknod_checks_the_type_before_the_path(self):
        name = self.put(0, b"node\0")
        for kind in (0, 0o010000, 0o020000, 0o060000, 0o100000, 0o140000):
            self.expect((-2, 133, name, kind | 0o644), (-2, 259, -100, name, kind))
        self.expect((-1, 133, self.bad, 0o040000), (-22, 259, 0, self.bad, 0o030000),
                    (-14, 133, self.bad, 0o100000))

    def test_module_and_kexec_privilege_comes_first(self):
        self.expect(*((-1, nr, self.bad, 99, 99, 0, 99) for nr in (175, 176, 313, 246, 320)))
        self.caps.value = 1 << 16
        self.expect((-8, 175, self.bad, 63), (-14, 175, self.bad, 64), (-8, 175, self.rw, 64),
                    (-22, 313, self.CLOSED, 0, 8), (-9, 313, self.CLOSED), (-22, 313, 1, 0, 7),
                    (-14, 176, self.bad), (-2, 176, self.rw))
        self.caps.value = 1 << 22
        self.expect((-22, 246, 0, 17), (-95, 246, 0, 16), (-22, 320, 1, 0, 0, 0, 0x20),
                    (-9, 320, self.CLOSED), (-95, 320, 1, 0, 0, 0, 0x1F))

    def test_other_privileged_calls(self):
        self.expect((-22, 323, 2), (-1, 323, 0x80800), (-38, 323, 0x80801),
                    (-1, 321, 0, self.bad, 5000), (-1, 304, self.CLOSED), (-1, 300, -1))
        self.caps.value = 1 << 19
        self.expect((-38, 323, 0))
        for bit in (21, 39):
            self.caps.value = 1 << bit
            self.expect((-7, 321, 0, self.bad, 4097), (-14, 321, 0, self.bad, 8),
                        (-38, 321, 0, self.ro, 4096))
        self.caps.value = 1 << 21
        self.expect((-22, 300, 0x4000), (-38, 300, 0x3FFF))
        self.caps.value = 1 << 2
        self.expect((-9, 304, self.CLOSED, self.bad), (-14, 304, 1, self.bad),
                    (-116, 304, 1, self.ro))

    def test_kcmp_compares_only_descriptors(self):
        self.library.kernel_user_fd_store(ctypes.c_uint64(5), ctypes.c_uint32(0x40))
        self.library.kernel_user_fd_store(ctypes.c_uint64(6), ctypes.c_uint32(0xC0))
        self.expect((-3, 312, 2, 1, 9), (-3, 312, 0, 2), (-22, 312, 0, 1, 7),
                    *((0, 312, 1, 0, kind) for kind in range(1, 7)),
                    (-9, 312, 0, 0, 0, self.CLOSED, 1), (-9, 312, 0, 0, 0, 1, self.CLOSED),
                    (0, 312, 0, 0, 0, 0, 2), (0, 312, 0, 0, 0, 5, 6),
                    (1, 312, 0, 0, 0, 1, 5), (2, 312, 0, 0, 0, 5, 1))

    def test_mseal_rounds_and_requires_a_complete_mapping(self):
        page = 0x40000000
        _install_user_plan(self, (page, 0x2000, 4))
        self.expect((-22, 462, page, 1, 1), (-22, 462, page + 1, 1), (-22, 462, page, -1),
                    (-22, 462, -4096, 4096), (0, 462, 0, 0), (0, 462, page, 0x1001),
                    (-12, 462, page, 0x2001))

    def test_futex2_wake_and_requeue(self):
        self.expect((0, 454, self.bad & ~3, 1, 1, 0x82), (-22, 454, self.rw + 1, 1, 1, 2),
                    (-22, 454, self.rw, 1 << 32, 1, 2), (-22, 454, self.rw, 1, 1, 3),
                    (-22, 454, self.rw, 1, 1, (1 << 32) | 2))
        entry = lambda address=8, flags=2, zero=0: struct.pack("<QQII", 0, address, flags, zero)
        self.put(0, entry() + entry(flags=0x82))
        self.expect((0, 456, self.rw), (-22, 456, self.bad, 1), (-14, 456, self.bad - 47))
        for bad in (entry(address=6), entry(flags=1), entry(zero=1)):
            for pair in (bad + entry(), entry() + bad):
                self.put(0, pair)
                self.expect((-22, 456, self.rw))

    def test_mount_queries_validate_the_request_size(self):
        self.put(0, struct.pack("<I", 24))
        self.put(64, struct.pack("<I", 23))
        self.expect((-22, 457, self.bad, 0, 0, 1), (-22, 458, self.bad, 0, 0, 2))
        for nr in (457, 458):
            self.expect((-2, nr, self.rw), (-22, nr, self.rw + 64), (-14, nr, self.bad - 23))
        self.expect((-2, 458, self.rw, 0, 0, 1))

    def test_outputs_are_complete_or_untouched(self):
        self.expect((-14, 451, self.CLOSED, self.bad, self.rw, 1),
                    (-22, 451, self.CLOSED, self.ro, self.rw, 1),
                    (-9, 451, self.CLOSED, self.ro, self.rw), (-14, 451, 1, self.ro, self.ro - 39),
                    (-22, 459, 0, 0, self.rw, 2), (-14, 459, 0, 0, self.ro),
                    (-22, 461, 0, self.rw, 1), (-14, 461, 0, self.ro))
        self.assertEqual(bytes(self.memory), b"\xa5" * 8192)
        self.expect((0, 451, 1, self.ro, self.rw + 1), (0, 459, 0, 0, self.rw + 65, 1),
                    (0, 461, 0, self.rw + 81))
        zeros = {*range(1, 41), *range(65, 69), *range(81, 85)}
        self.assertEqual([i for i, byte in enumerate(self.memory) if byte == 0], sorted(zeros))

    def test_descriptor_calls_reject_closed_descriptors(self):
        sockets = (*range(42, 53), 54, 55, 288, 299, 307)
        for number, error in ((*((nr, -88) for nr in sockets),
                               (426, -95), (427, -95), (255, -22), (301, -22))):
            self.expect((-9, number, self.CLOSED), (error, number, 1))
        self.expect((-22, 326, self.CLOSED, 0, 1, 0, 0, 1), (-9, 326, self.CLOSED, 0, 1),
                    (-9, 326, 1, 0, self.CLOSED), (-18, 326, 1, 0, 2),
                    (-22, 254, self.CLOSED, 0, 0x1000), (-9, 254, self.CLOSED, 0, 1),
                    (-22, 254, 1, 0, 1), (-9, 72, self.CLOSED, 99), (-22, 72, 1, 99),
                    (-22, 440, 1, self.bad, 1, 0, 1), (-22, 440, 1, self.bad, 1025),
                    (-14, 440, 1, self.bad, 1), (-9, 440, 1, self.bad, 0),
                    (-9, 440, 1, self.rw, 256),
                    (-22, 298, self.bad, 0, 0, 0, 16), (-14, 298, self.bad), (-2, 298, self.ro))

    def test_epoll_and_inotify_arguments(self):
        self.expect((-22, 213, 0), (-22, 213, 0x80000000), (-38, 213, 1),
                    (-22, 291, 1), (-38, 291, 0x80000), (-22, 294, 1), (-38, 294, 0x80800),
                    (-9, 233, self.CLOSED, 0, 1), (-9, 233, 1, 0, self.CLOSED), (-22, 233, 1, 0, 2))
        for nr in (232, 281, 441):
            self.expect((-22, nr, self.CLOSED, 0, 0), (-22, nr, self.CLOSED, 0, -1),
                        (-22, nr, self.CLOSED, 0, 0x7FFFFFFF // 12 + 1),
                        (-9, nr, self.CLOSED, 0, 0x7FFFFFFF // 12), (-22, nr, 1, 0, 1))

    def test_socket_and_ipc_creation(self):
        for nr in (41, 53):
            self.expect(*((-97, nr, 2, kind | 0x80800) for kind in (1, 2, 3, 5, 6)),
                        *((-22, nr, 2, kind) for kind in (0, 4, 7, 15, 0x11)))
        self.expect((-28, 29, 0), (-28, 29, 5, 1, 0x200), (-2, 29, 5, 1),
                    (-22, 64, 0, 32001), (-28, 64, 0, 32000), (-2, 64, 5, 1),
                    (-28, 68, 5, 0x200), (-2, 68, 5, 0, 0x200))

    def test_keys_io_uring_and_clone(self):
        self.expect((-7, 248, self.bad, 0, 0, 0x100000), (-14, 248, self.rw, 0, self.bad, 1),
                    (-14, 248, self.bad), (-38, 248, self.rw, 0, self.ro, 8),
                    (-14, 249, self.bad), (-38, 249, self.rw), (-95, 250, 33), (-38, 250, 32))
        self.put(8, struct.pack("<I", 0))
        self.expect((-22, 425, 0, self.bad), (-14, 425, 1, self.ro), (-38, 425, 32768, self.rw),
                    (-14, 425, 32769, self.bad), (-22, 425, 32769, self.rw))
        self.put(8, struct.pack("<I", 0x10))
        self.expect((-38, 425, 32769, self.rw))
        self.expect((-22, 56, 0x10000), (-22, 56, 0x800), (-22, 56, 0x20200),
                    (-22, 56, 0x10000200), (-11, 56, 0x10900), (-11, 56, 0x200), (-11, 56, 17),
                    (-22, 435, self.bad, 63), (-7, 435, self.bad, 4097), (-14, 435, self.bad, 64),
                    (-38, 435, self.ro, 4096))

    def test_extended_attributes_by_path_and_descriptor(self):
        name, empty = self.put(0, b"file\0"), self.put(16, b"\0")
        for nr in range(188, 200):
            if nr % 3 == 1:
                self.expect((-9, nr, self.CLOSED), (0 if nr == 196 else -95, nr, 1))
            else:
                self.expect((-2, nr, name), (-14, nr, self.bad))
        for nr in range(463, 467):
            self.expect((-22, nr, 1, name, 1), (-2, nr, 1, name, 0x1100), (-2, nr, 1, empty),
                        (-14, nr, 1, self.bad, 0x1000), (-9, nr, self.CLOSED, empty, 0x1000),
                        (0 if nr == 465 else -95, nr, 1, empty, 0x1000))

    def test_adapters_receive_their_own_arguments(self):
        fds = ctypes.c_uint32 * 2
        self.expect((-22, 293, self.rw, 1), (-14, 22, self.bad, 1), (0, 22, self.rw, 1))
        self.assertEqual(list(fds.from_address(self.rw)), [3, 4])
        self.expect((-22, 290, 0, 2), (5, 284, 7, 2))
        self.put(0, struct.pack("<iHH", 5, 5, 0))
        self.expect((1, 7, self.rw, 1), (-22, 7, self.rw, 1025), (-14, 7, self.ro, 1))
        self.assertEqual(struct.unpack_from("<iHH", self.memory), (5, 5, 5))
        self.expect((-22, 436, 4, 3), (0, 436, 3, 5), (-9, 72, 5, 99))
        self.expect((-22, 172, 4), (-1, 172, 1), (-22, 173, 65536, 1, 1), (0, 173, 0, 1, 0))
        self.expect((-9, 277, self.CLOSED), (-9, 285, self.CLOSED))


class RustTaskIdentityTests(unittest.TestCase):
    class Identity(ctypes.Structure):
        _fields_ = [
            ("pid", ctypes.c_uint32),
            ("tid", ctypes.c_uint32),
            ("ppid", ctypes.c_uint32),
            ("pgid", ctypes.c_uint32),
            ("sid", ctypes.c_uint32),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.read_identity = cls.library.kernel_user_task_identity_read
        cls.read_identity.argtypes = [
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(cls.Identity),
        ]
        cls.read_identity.restype = ctypes.c_int64

    def setUp(self):
        self.identity = self.Identity(41, 42, 7, 41, 41)
        self.identity_ptr = ctypes.byref(self.identity)

    def test_reads_each_identity_field(self):
        expected = [(0, 41), (4, 42), (8, 7), (12, 41), (16, 41)]
        for offset, value in expected:
            with self.subTest(offset=offset):
                self.assertEqual(
                    self.read_identity(999, offset, 0, self.identity_ptr), value
                )

    def test_pid_validation_matches_linux_getpgid_and_getsid_rules(self):
        self.assertEqual(self.read_identity(0, 12, 1, self.identity_ptr), 41)
        self.assertEqual(self.read_identity(41, 16, 1, self.identity_ptr), 41)
        self.assertEqual(self.read_identity(99, 12, 1, self.identity_ptr), -3)

    def test_rejects_invalid_field_offsets_and_null_records(self):
        self.assertEqual(self.read_identity(0, 20, 0, self.identity_ptr), -22)
        self.assertEqual(self.read_identity(0, 0, 0, None), -3)


def _install_user_plan(test, *ranges):
    """Expose only the given (address, length, ELF flags) ranges to kernel checks."""
    plan = _UserBreakPlan.in_dll(test.library, "kernel_elf64_test_plan")
    saved = bytes(plan)
    test.addCleanup(ctypes.memmove, ctypes.addressof(plan), saved, len(saved))
    ctypes.memset(ctypes.addressof(plan), 0, len(saved))
    plan.flags = 1
    plan.segment_count = len(ranges)
    for index, (address, length, flags) in enumerate(ranges):
        plan.segments[index].virtual_address = address
        plan.segments[index].memory_size = length
        plan.segments[index].flags = flags
    return plan


class RustSchedRrIntervalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.validate_pid = cls.library.kernel_user_sched_rr_interval_validate
        cls.validate_pid.argtypes = [ctypes.c_int64]
        cls.validate_pid.restype = ctypes.c_int64
        cls.interval = cls.library.kernel_user_sched_rr_interval
        cls.interval.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        cls.interval.restype = ctypes.c_int64

    def test_current_and_only_existing_task_are_valid(self):
        self.assertEqual(self.validate_pid(0), 0)
        self.assertEqual(self.validate_pid(1), 0)

    def test_negative_pids_are_invalid(self):
        for pid in (-1, -2, -(1 << 63)):
            with self.subTest(pid=pid):
                self.assertEqual(self.validate_pid(pid), -22)

    def test_nonexistent_positive_pids_return_esrch(self):
        for pid in (2, 3, 1 << 31, (1 << 63) - 1):
            with self.subTest(pid=pid):
                self.assertEqual(self.validate_pid(pid), -3)

    def test_current_task_pids_write_the_complete_zero_timespec(self):
        for pid in (0, 1):
            with self.subTest(pid=pid):
                storage = (ctypes.c_ubyte * 18)(*([0xA5] * 18))
                pointer = ctypes.addressof(storage) + 1
                _install_user_plan(self, (pointer, 16, 2))
                self.assertEqual(self.interval(pid, pointer), 0)
                self.assertEqual(storage[0], 0xA5)
                self.assertEqual(bytes(storage)[1:17], bytes(16))
                self.assertEqual(storage[17], 0xA5)

    def test_invalid_pids_are_rejected_before_output_pointer_validation(self):
        self.assertEqual(self.interval(-1, 0), -22)
        self.assertEqual(self.interval(-(1 << 63), 0), -22)
        self.assertEqual(self.interval(2, 0), -3)

    def test_valid_pid_with_null_output_returns_efault(self):
        _install_user_plan(self)
        self.assertEqual(self.interval(0, 0), -14)

    def test_short_or_read_only_output_remains_intact(self):
        storage = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        pointer = ctypes.addressof(storage)
        for size, flags in ((15, 2), (16, 4)):
            with self.subTest(size=size, flags=flags):
                _install_user_plan(self, (pointer, size, flags))
                self.assertEqual(self.interval(1, pointer), -14)
                self.assertEqual(bytes(storage), bytes([0xA5]) * 16)


class RustIoprioTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.ioprio = cls.library.kernel_user_ioprio_syscall
        cls.ioprio.argtypes = [
            ctypes.c_uint64,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        cls.ioprio.restype = ctypes.c_int64

    def setUp(self):
        self.priority = ctypes.c_uint32(0)
        self.priority_ptr = ctypes.byref(self.priority)

    def call_ioprio(self, operation, which=1, who=0, value=0):
        return self.ioprio(
            operation, which, who, value, self.priority_ptr
        )

    def test_get_and_set_supported_priority_classes(self):
        self.assertEqual(self.call_ioprio(252), 0)
        for value in (0, 2 << 13, (2 << 13) | 7, 3 << 13):
            with self.subTest(value=value):
                self.assertEqual(self.call_ioprio(251, value=value), 0)
                self.assertEqual(self.call_ioprio(252), value)
                self.assertEqual(self.priority.value, value)

    def test_rejects_real_time_and_malformed_priority_values(self):
        for value, error in (
            (1 << 13, -1),
            (4 << 13, -22),
            ((2 << 13) | 8, -22),
            (1, -22),
            ((3 << 13) | 1, -22),
        ):
            with self.subTest(value=value):
                before = self.priority.value
                self.assertEqual(self.call_ioprio(251, value=value), error)
                self.assertEqual(self.priority.value, before)

    def test_validates_selector_and_operation(self):
        self.assertEqual(self.call_ioprio(252, which=0), -22)
        self.assertEqual(self.call_ioprio(252, which=4), -22)
        self.assertEqual(self.call_ioprio(252, which=1, who=2), -3)
        self.assertEqual(self.call_ioprio(252, which=3, who=1), -3)
        self.assertEqual(self.call_ioprio(999), -22)
        self.assertEqual(self.ioprio(252, 1, 0, 0, None), -22)


class RustUmaskTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.update_umask = cls.library.kernel_user_umask_update
        cls.update_umask.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
        cls.update_umask.restype = ctypes.c_uint64

    def test_zero_filled_storage_has_linux_default_umask(self):
        result = self.update_umask(0, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o022)

    def test_updates_return_previous_mask_and_store_masked_value(self):
        result = self.update_umask(0o077, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o077 ^ 0o022)

        next_result = self.update_umask(0o027, result & 0xffffffff)
        self.assertEqual(next_result >> 32, 0o077)
        self.assertEqual(next_result & 0xffffffff, 0o027 ^ 0o022)

    def test_discards_bits_outside_linux_permission_mask(self):
        result = self.update_umask(0xffffffff, 0)
        self.assertEqual(result >> 32, 0o022)
        self.assertEqual(result & 0xffffffff, 0o777 ^ 0o022)


class RustNumaPagesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.move = cls.library.kernel_user_move_pages
        cls.move.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_uint64]
        cls.move.restype = ctypes.c_int64
        cls.migrate = cls.library.kernel_user_migrate_pages
        cls.migrate.argtypes = [ctypes.POINTER(_SyscallFrame)]
        cls.migrate.restype = ctypes.c_int64

    def setUp(self):
        self.pages = ctypes.create_string_buffer(25)
        self.nodes = ctypes.create_string_buffer(13)
        self.status = ctypes.create_string_buffer(b"\xa5" * 14, 14)
        pages = ctypes.addressof(self.pages) + 1
        nodes = ctypes.addressof(self.nodes) + 1
        status = ctypes.addressof(self.status) + 1
        struct.pack_into("<QQQ", self.pages, 1, pages, 0, 1)
        struct.pack_into("<iii", self.nodes, 1, 0, 0, -1)
        self.plan = _install_user_plan(self, (pages, 24, 4), (nodes, 12, 4), (status, 12, 2))
        self.frame = _SyscallFrame(rax=LINUX_SYS_MOVE_PAGES, rdi=1, rsi=3, rdx=pages,
                                   r10=nodes, r8=status, r9=2)

    def test_per_page_results_and_target_node_precedence(self):
        self.assertEqual(self.move(self.frame, 0), 0)
        self.assertEqual(bytes(self.status), b"\xa5" + struct.pack("<iii", 0, -14, -19) + b"\xa5")
        self.frame.r10 = 0
        self.frame.r9 = 0
        self.assertEqual(self.move(self.frame, 0), 0)
        self.assertEqual(struct.unpack_from("<iii", self.status, 1), (0, -14, -14))

    def test_all_arrays_must_fit_before_the_first_store(self):
        for index in range(3):
            with self.subTest(index=index):
                segment = self.plan.segments[index]
                segment.memory_size -= 1
                self.assertEqual(self.move(self.frame, 0), -14)
                self.assertEqual(bytes(self.status), b"\xa5" * 14)
                segment.memory_size += 1
        self.frame.rsi = 1 << 28
        self.assertEqual(self.move(self.frame, 0), -14)

    def test_flags_capability_and_pid_precede_empty_array_success(self):
        frame = _SyscallFrame(rax=LINUX_SYS_MOVE_PAGES, rdi=2, r9=5)
        self.assertEqual(self.move(frame, 0), -22)
        frame.r9 = (1 << 32) | 4
        self.assertEqual(self.move(frame, 0), -1)
        self.assertEqual(self.move(frame, 1 << 23), -3)
        frame.rdi = (1 << 32) | 1
        self.assertEqual(self.move(frame, 1 << 23), 0)

    def test_migrate_validates_only_present_masks_with_active_bits(self):
        frame = _SyscallFrame(rax=LINUX_SYS_MIGRATE_PAGES, rdi=2, rsi=2, rdx=1, r10=1)
        self.assertEqual(self.migrate(frame), -3)
        frame.rdi = 0
        self.assertEqual(self.migrate(frame), -14)
        frame.rdx = self.frame.rdx
        self.assertEqual(self.migrate(frame), -14)
        frame.r10 = self.frame.r10
        self.assertEqual(self.migrate(frame), 0)
        frame.rdx = frame.r10 = 1
        frame.rsi = 1
        self.assertEqual(self.migrate(frame), 0)


class RustMemoryPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.policy = cls.library.kernel_user_memory_policy
        cls.policy.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.POINTER(ctypes.c_uint8)]
        cls.policy.restype = ctypes.c_int64

    def setUp(self):
        self.current = ctypes.c_uint8(3)
        self.storage = ctypes.create_string_buffer(0x2000)
        self.page = (ctypes.addressof(self.storage) + 0xFFF) & ~0xFFF
        self.mask = self.page + 1
        self.output = self.page + 33
        self.plan = _install_user_plan(self, (self.page, 4096, 6))

    def call(self, number, a=0, b=0, c=0, d=0, e=0):
        frame = _SyscallFrame(rax=number, rdi=a, rsi=b, rdx=c, r10=d, r8=e)
        return self.policy(frame, self.current)

    def test_task_modes_flags_and_nodemask_bit_count(self):
        set_policy = LINUX_SYS_SET_MEMPOLICY
        ctypes.c_uint64.from_address(self.mask).value = 1 << 63
        self.assertEqual(self.call(set_policy, 0, self.mask, 64), 0)
        self.assertEqual(self.call(set_policy, 0, self.mask, 65), -22)
        self.assertEqual(self.current.value, 0)
        for mode in (2, 3, 5, 6):
            with self.subTest(mode=mode):
                self.assertEqual(self.call(set_policy, mode, self.mask, 65), -22)
                ctypes.c_uint64.from_address(self.mask).value = 1
                self.assertEqual(self.call(set_policy, mode, self.mask, 1), -22)
                self.assertEqual(self.call(set_policy, mode | 0xA000, self.mask, 2), 0)
                self.assertEqual(self.current.value, mode)
                ctypes.c_uint64.from_address(self.mask).value = 1 << 63
        self.assertEqual(self.call(set_policy, (1 << 32) | 1, 1, 1), 0)
        for mode, error in ((7, -22), (0xC001, -22), (2, -14)):
            self.assertEqual(self.call(set_policy, mode, 1, 64), error)
            self.assertEqual(self.current.value, 1)

    def test_query_writes_rounded_words_and_normalizes_local_mode(self):
        for mode, flags, address, expected, nodes in (
            (2, 0, 0, 2, 1), (4, 0, 0, 0, 0), (0, 4, 0, 0, 1),
            (3, 2, self.page, 0, 0), (3, 3, self.page, 0, 0),
            (5, 1 << 32, 0, 5, 1),
        ):
            with self.subTest(mode=mode, flags=flags):
                self.current.value = mode
                ctypes.memset(self.page, 0xA5, 64)
                self.assertEqual(self.call(LINUX_SYS_GET_MEMPOLICY, self.output, self.mask,
                                           65, address, flags), 0)
                self.assertEqual(ctypes.string_at(self.page, 18),
                                 b"\xa5" + nodes.to_bytes(16, "little") + b"\xa5")
                self.assertEqual(ctypes.string_at(self.output - 1, 6),
                                 b"\xa5" + expected.to_bytes(4, "little") + b"\xa5")

    def test_query_rejects_invalid_flags_before_copy_and_writes_mode_before_mask(self):
        get_policy = LINUX_SYS_GET_MEMPOLICY
        ctypes.memset(self.page, 0xA5, 4096)
        for bits, address, flags, error in (
            (0, 0, 0, -22), (32769, 0, 0, -22), (64, 0, 1, -22),
            (64, 0, 6, -22), (64, 0, 8, -22), (64, 1, 0, -22),
            (64, 1, 2, -14),
        ):
            self.assertEqual(self.call(get_policy, self.output, self.mask, bits, address, flags), error)
        self.assertEqual(ctypes.string_at(self.output, 4), b"\xa5" * 4)
        self.assertEqual(self.call(get_policy, self.output, self.mask, 32768), -14)
        self.assertEqual(ctypes.c_uint32.from_address(self.output).value, 3)
        self.assertEqual(ctypes.string_at(self.mask, 8), b"\xa5" * 8)
        self.assertEqual(self.call(get_policy, 0, self.page, 32768), 0)
        self.assertEqual(ctypes.string_at(self.page, 4096), b"\x01" + bytes(4095))

    def test_mbind_and_home_node_leave_task_policy_alone(self):
        ctypes.c_uint64.from_address(self.mask).value = 1
        bind = LINUX_SYS_MBIND
        self.assertEqual(self.call(bind, self.page, 4096, 2, self.mask, 64), 0)
        self.assertEqual(self.call(bind, self.page + 1, 0), -22)
        self.assertEqual(self.call(bind, self.page, 4097, 7), -22)
        self.assertEqual(self.call(bind, self.page, 4097, 0), -14)
        self.assertEqual(self.call(bind, self.page, 0, 2, 1, 64), -14)
        self.assertEqual(self.call(bind, self.page, 0, 4, self.mask, 64), -22)
        self.assertEqual(self.call(bind, 0, 0, 1), 0)
        home = LINUX_SYS_SET_MEMPOLICY_HOME_NODE
        self.assertEqual(self.call(home, self.page, 4096), 0)
        for args in ((1, 0), (0, 0, 1), (0, 0, 0, 1), (2**64 - 4096, 4096)):
            self.assertEqual(self.call(home, *args), -22)
        self.assertEqual(self.current.value, 3)


class RustMemoryControlTests(_RustDispatchCase):
    def test_rounds_both_ends_and_shares_mincore_coverage(self):
        base = 0x400000
        vector = (ctypes.c_uint8 * 3)(9, 9, 9)
        dst = ctypes.addressof(vector)
        _install_user_plan(self, (base, 8192, 4), (dst, 3, 2))
        for nr in (149, 150, 325):
            self.assertEqual(self.syscall(nr, base + 4095, 2, 1), 0)
            self.assertEqual(self.syscall(nr, base + 4095, 4097), 0)
            self.assertEqual(self.syscall(nr, base + 4095, 4098), -12)
            self.assertEqual(self.syscall(nr, base - 1, 2), -12)
            self.assertEqual(self.syscall(nr, -1, 0), 0)
            self.assertEqual(self.syscall(nr, -1, 1), -22)
            self.assertEqual(self.syscall(nr, -4096, 1), -22)
        self.assertEqual(self.syscall(26, base, 4097, 4), 0)
        self.assertEqual(self.syscall(27, base, 4097, dst), 0)
        self.assertEqual(list(vector), [1, 1, 9])
        for nr in (26, 27):
            third = dst if nr == 27 else 0
            self.assertEqual(self.syscall(nr, base, 8193, third), -12)
            self.assertEqual(self.syscall(nr, -4096, 4096, third), -12)
            self.assertEqual(self.syscall(nr, -4096, 1, third), -12)
        self.assertEqual(list(vector), [1, 1, 9])

    def test_flags_checked_before_empty_range(self):
        for flags in (0, 1, 2, 3, 4, 6, 1 << 32):
            self.assertEqual(self.syscall(26, 0, 0, flags), 0)
        for flags in (5, 7, 8, -1):
            self.assertEqual(self.syscall(26, 0, 0, flags), -22)
        self.assertEqual(self.syscall(26, 1, 0, 0), -22)
        self.assertEqual(self.syscall(325, 0, 0, 2), -22)
        self.assertEqual(self.syscall(325, 0, 0, (1 << 32) | 1), 0)
        for flags in (1, 2, 3, 5, 6, 7):
            self.assertEqual(self.syscall(151, flags), 0)
        for flags in (0, 4, 8, -1):
            self.assertEqual(self.syscall(151, flags), -22)
        self.assertEqual(self.syscall(152, -1), 0)

    def test_alignment_and_unavailable_protection_keys(self):
        for nr in (10, 28, 329):
            self.assertEqual(self.syscall(nr, 4096, 123, 1, -1), 0)
            self.assertEqual(self.syscall(nr, 4095, 123, 1, -1), -22)
        self.assertEqual(self.syscall(329, 4096, 0, 0, 0xFFFFFFFF), -22)
        self.assertEqual(self.syscall(330, 0, 3), -28)
        self.assertEqual(self.syscall(330, 0, 4), -22)
        self.assertEqual(self.syscall(330, 1, 0), -22)
        self.assertEqual(self.syscall(331, 0), -22)

    def test_private_barrier_registration_resets(self):
        reset = self.library.kernel_user_process_reset
        reset.argtypes = []
        reset.restype = None
        reset()
        self.addCleanup(reset)
        self.assertEqual(self.syscall(324, 0), 25)
        self.assertEqual(self.syscall(324, 8), -1)
        self.assertEqual(self.syscall(324, 16), 0)
        self.assertEqual(self.syscall(324, 8, 1), -22)
        self.assertEqual(self.syscall(324, 8), 0)
        reset()
        self.assertEqual(self.syscall(324, 8), -1)


class RustMembarrierTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.membarrier = cls.library.kernel_user_membarrier_syscall
        cls.membarrier.argtypes = [
            ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32
        ]
        cls.membarrier.restype = ctypes.c_uint64

    def call_membarrier(self, command, flags=0, registered=0):
        return self.membarrier(command, flags, registered)

    def test_query_lists_supported_commands(self):
        result = self.call_membarrier(0)
        self.assertEqual(result & 0xffffffff, 25)
        self.assertEqual(result >> 32, 0)

    def test_global_barrier_needs_no_registration(self):
        result = self.call_membarrier(1)
        self.assertEqual(result & 0xffffffff, 0)
        self.assertEqual(result >> 32, 0)

    def test_private_expedited_requires_registration(self):
        before = self.call_membarrier(8)
        self.assertEqual(before & 0xffffffff, 0xffffffff)
        self.assertEqual(before >> 32, 0)

        registered = self.call_membarrier(16)
        self.assertEqual(registered & 0xffffffff, 0)
        self.assertEqual(registered >> 32, 1)

        after = self.call_membarrier(8, registered=registered >> 32)
        self.assertEqual(after & 0xffffffff, 0)
        self.assertEqual(after >> 32, 1)

    def test_rejects_unknown_commands_and_nonzero_flags(self):
        self.assertEqual(self.call_membarrier(0, flags=1) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.call_membarrier(2) & 0xffffffff, 0xffff_ffea)


class RustPrioritySyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.priority = cls.library.kernel_user_priority_syscall
        cls.priority.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint32, ctypes.c_int32,
        ]
        cls.priority.restype = ctypes.c_uint64

    def test_getpriority_translates_nice_to_linux_positive_result(self):
        for nice, expected in ((-20, 40), (0, 20), (19, 1)):
            with self.subTest(nice=nice):
                result = self.priority(140, 0, 0, 0, nice)
                self.assertEqual(result & 0xffffffff, expected)

    def test_setpriority_clamps_to_linux_nice_range(self):
        for requested, expected in ((-100, -20), (-20, -20), (0, 0), (19, 19), (100, 19)):
            with self.subTest(requested=requested):
                result = self.priority(141, 0, 0, requested & 0xffffffff, 0)
                self.assertEqual(result & 0xffffffff, 0)
                self.assertEqual(result >> 32, expected & 0xffffffff)

    def test_rejects_invalid_selector_and_nonexistent_targets(self):
        self.assertEqual(self.priority(140, 3, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.priority(140, 0, 2, 0, 0) & 0xffffffff, 0xffff_fffd)
        self.assertEqual(self.priority(140, 2, 1, 0, 0) & 0xffffffff, 0xffff_fffd)
        self.assertEqual(self.priority(140, 0x1_0000_0000, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.priority(140, 0, 0x1_0000_0001, 0, 0) & 0xffffffff, 0xffff_fffd)


class RustSchedPolicyUpdateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.update = cls.library.kernel_user_sched_policy_update
        cls.update.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint32,
        ]
        cls.update.restype = ctypes.c_uint64

    def test_invalid_pid_and_null_parameter_return_linux_errors(self):
        self.assertEqual(self.update(144, (1 << 64) - 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        self.assertEqual(self.update(144, 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)
        param = ctypes.c_uint32(0)
        self.assertEqual(
            self.update(144, 2, 0, ctypes.addressof(param), 0) & 0xffffffff,
            0xffff_fffd,
        )

    def test_unknown_operation_is_rejected(self):
        self.assertEqual(self.update(999, 1, 0, 0, 0) & 0xffffffff, 0xffff_ffea)


class RustSchedGetaffinityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getaffinity = cls.library.kernel_user_sched_getaffinity
        cls.getaffinity.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.getaffinity.restype = ctypes.c_int64

    def test_rejects_noncurrent_pid_before_mask_validation(self):
        self.assertEqual(self.getaffinity(2, 8, 0), -3)
        self.assertEqual(self.getaffinity((1 << 64) - 1, 8, 0), -3)

    def test_rejects_short_or_non_word_sized_mask(self):
        self.assertEqual(self.getaffinity(0, 7, 0), -22)
        self.assertEqual(self.getaffinity(1, 9, 0), -22)


class RustUserIdReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.read_ids = cls.library.kernel_user_ids_read
        cls.read_ids.argtypes = [
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.POINTER(ctypes.c_uint32),
        ]
        cls.read_ids.restype = ctypes.c_int64

    def setUp(self):
        self.ids = (ctypes.c_uint32 * 6)(1000, 1001, 1002, 2000, 2001, 2002)
        self.ids_ptr = ctypes.cast(self.ids, ctypes.POINTER(ctypes.c_uint32))

    def test_getuid_euid_gid_and_egid_read_the_expected_table_word(self):
        expected = [(102, 1000), (107, 1001), (104, 2000), (108, 2001)]
        for operation, value in expected:
            with self.subTest(operation=operation):
                self.assertEqual(
                    self.read_ids(operation, 0, 0, 0, self.ids_ptr), value
                )


class RustTimeSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.time_read = cls.library.kernel_user_time_read
        cls.time_read.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.time_read.restype = ctypes.c_int64
        cls.times_read = cls.library.kernel_user_times_read
        cls.times_read.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64]
        cls.times_read.restype = ctypes.c_int64

    def test_time_returns_epoch_when_tsc_is_uncalibrated(self):
        self.assertEqual(self.time_read(None, 123, 0, 1_700_000_000), 1_700_000_000)

    def test_time_stores_calibrated_value_to_unaligned_output(self):
        storage = (ctypes.c_ubyte * 9)(*([0xA5] * 9))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        epoch = 42
        result = self.time_read(output, 0, (1 << 64) - 1, epoch)
        self.assertIn(result, (epoch, epoch + 1))
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), result)

    def test_times_zeroes_all_32_bytes_of_an_unaligned_tms_record(self):
        storage = (ctypes.c_ubyte * 33)(*([0xA5] * 33))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.times_read(output, 0, 0), 0)
        self.assertEqual(bytes(storage)[1:33], b"\x00" * 32)

    def test_times_returns_zero_when_tsc_rate_is_below_user_hz(self):
        storage = (ctypes.c_ubyte * 32)(*([0xA5] * 32))
        self.assertEqual(self.times_read(ctypes.cast(storage, ctypes.c_void_p), 0, 99), 0)
        self.assertEqual(bytes(storage), b"\x00" * 32)
        self.assertEqual(self.times_read(None, 0, 0), 0)

    def test_times_returns_bounded_ticks_with_a_calibrated_tsc(self):
        result = self.times_read(None, 0, (1 << 64) - 1)
        self.assertGreaterEqual(result, 0)
        self.assertLessEqual(result, 100)


class RustSysinfoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.write_sysinfo = cls.library.kernel_user_sysinfo_write
        cls.write_sysinfo.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint64,
        ]
        cls.write_sysinfo.restype = ctypes.c_int64

    def test_writes_sysinfo_fields_and_zeroes_the_rest_of_an_unaligned_buffer(self):
        storage = (ctypes.c_ubyte * 113)(*([0xA5] * 113))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.write_sysinfo(output, 123, 0, 4096, 2048), 0)

        expected = bytearray(112)
        expected[32:40] = (4096).to_bytes(8, "little")
        expected[40:48] = (2048).to_bytes(8, "little")
        expected[80:82] = (1).to_bytes(2, "little")
        expected[104:108] = (4096).to_bytes(4, "little")
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:113], bytes(expected))

    def test_returns_efault_for_null_output(self):
        self.assertEqual(self.write_sysinfo(None, 0, 0, 1, 1), -14)


class RustClockEntryTests(unittest.TestCase):
    SET_TIME = 1 << 25
    # Keep the elapsed whole seconds deterministic for live RDTSC calls.
    HZ = (1 << 64) - 1

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.dispatch = cls.library.kernel_user_clock_syscall
        cls.dispatch.argtypes = [
            ctypes.POINTER(_SyscallFrame), ctypes.c_uint64, ctypes.c_uint64,
            ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint64),
            ctypes.c_uint64,
        ]
        cls.dispatch.restype = ctypes.c_int64

    def setUp(self):
        self.epoch = ctypes.c_uint64(123)
        self.zone = ctypes.c_uint64(77)
        self.storage = ctypes.create_string_buffer(210)
        self.ptr = ctypes.addressof(self.storage) + 1
        self.plan = _install_user_plan(self, (self.ptr, 208, 6))

    def call(self, number, first=0, second=0, caps=0, hz=HZ):
        frame = _SyscallFrame(rax=number, rdi=first, rsi=second)
        return self.dispatch(frame, 0, hz, self.epoch, self.zone, caps)

    def test_resolution_and_clock_selection_before_buffer_validation(self):
        for clock in (0, 1, 4, 7):
            with self.subTest(clock=clock):
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, 0, hz=0), 0)
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, self.ptr), 0)
                self.assertEqual(struct.unpack_from("<QQ", self.storage, 1), (0, 1))
                self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, clock, self.ptr), 0)
                self.assertEqual(struct.unpack_from("<Q", self.storage, 1)[0],
                                 self.epoch.value if clock == 0 else 0)
        for clock in (2, 3, 5, 6, 8, 1 << 32):
            self.assertEqual(self.call(LINUX_SYS_CLOCK_GETRES, clock, 1), -22)
            self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, clock, 1), -22)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 0, 1, hz=0), -22)
        self.epoch.value = 0
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 0, 1), -22)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_GETTIME, 1, 1), -14)

    def test_optional_outputs_and_short_buffer_failures(self):
        ctypes.memset(self.ptr, 0xA5, 208)
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr, self.ptr + 201), -14)
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr + 193, self.ptr), -14)
        self.assertEqual(self.call(LINUX_SYS_TIME, self.ptr + 201), -14)
        self.assertEqual(self.call(LINUX_SYS_TIMES, self.ptr + 177), -14)
        self.assertEqual(bytes(self.storage)[1:209], b"\xa5" * 208)
        self.assertEqual(self.call(LINUX_SYS_TIME, 0, hz=0), 123)
        self.assertEqual(self.call(LINUX_SYS_TIME, self.ptr, hz=0), 123)
        self.assertEqual(struct.unpack_from("<Q", self.storage, 1), (123,))
        self.assertEqual(self.call(LINUX_SYS_TIMES, self.ptr, hz=0), 0)
        self.assertEqual(bytes(self.storage)[1:34], bytes(32) + b"\xa5")
        self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, 0, 0), 0)

    def test_clock_settime_range_fraction_and_privilege_order(self):
        settime = LINUX_SYS_CLOCK_SETTIME
        self.assertEqual(self.call(settime, 1, 1), -22)
        self.assertEqual(self.call(settime, 0, 1), -14)
        for seconds, nanos in ((-1, 0), (1, -1), (1, 1_000_000_000)):
            struct.pack_into("<qq", self.storage, 1, seconds, nanos)
            self.assertEqual(self.call(settime, 0, self.ptr), -22)
        struct.pack_into("<qq", self.storage, 1, 77, 999_999_999)
        self.assertEqual(self.call(settime, 0, self.ptr), -1)
        self.assertEqual(self.call(settime, 0, self.ptr, self.SET_TIME, hz=0), -22)
        self.assertEqual(self.epoch.value, 123)
        self.assertEqual(self.call(settime, 0, self.ptr, self.SET_TIME), 0)
        self.assertEqual(self.epoch.value, 77)

    def test_settimeofday_validation_and_timezone_round_trip(self):
        setday = LINUX_SYS_SETTIMEOFDAY
        zone = self.ptr + 16
        self.assertEqual(self.call(setday), -1)
        struct.pack_into("<qq", self.storage, 1, -1, 1_000_000)
        self.assertEqual(self.call(setday, self.ptr, 1), -22)
        struct.pack_into("<qq", self.storage, 1, -1, 0)
        self.assertEqual(self.call(setday, self.ptr, 1), -14)
        self.assertEqual(self.call(setday, self.ptr, zone), -22)
        struct.pack_into("<qq", self.storage, 1, 456, 999_999)
        for minutes in (-901, 901):
            struct.pack_into("<ii", self.storage, 17, minutes, 3)
            self.assertEqual(self.call(setday, self.ptr, zone), -1)
            self.assertEqual(self.call(setday, self.ptr, zone, self.SET_TIME), -22)
            self.assertEqual((self.epoch.value, self.zone.value), (123, 77))
        for minutes in (-900, 900):
            struct.pack_into("<ii", self.storage, 17, minutes, 3)
            self.assertEqual(self.call(setday, self.ptr, zone, self.SET_TIME), 0)
            ctypes.memset(self.ptr, 0, 24)
            self.assertEqual(self.call(LINUX_SYS_GETTIMEOFDAY, self.ptr, zone, hz=0), 0)
            self.assertEqual(struct.unpack_from("<qqii", self.storage, 1), (456, 0, minutes, 3))

    def test_timex_clock_id_mode_and_full_record_checks(self):
        for clock, error in ((1, -95), (9, -95), (10, -22), (11, -95), (12, -22)):
            self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, clock, 0), error)
        self.assertEqual(self.call(LINUX_SYS_ADJTIMEX, self.ptr + 1), -14)
        struct.pack_into("<I", self.storage, 1, 1)
        self.assertEqual(self.call(LINUX_SYS_ADJTIMEX, self.ptr), -1)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, 0, self.ptr, self.SET_TIME), -22)
        struct.pack_into("<I", self.storage, 1, 0)
        self.assertEqual(self.call(LINUX_SYS_CLOCK_ADJTIME, 0, self.ptr, hz=0), 5)
        self.assertEqual(struct.unpack_from("<I", self.storage, 41), (0x40,))
        self.assertEqual(struct.unpack_from("<Q", self.storage, 73), (123,))


class RustClockSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.clock_gettime = cls.library.kernel_user_clock_gettime
        cls.clock_gettime.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.clock_gettime.restype = ctypes.c_int64
        cls.clock_getres = cls.library.kernel_user_clock_getres
        cls.clock_getres.argtypes = [ctypes.c_void_p]
        cls.clock_getres.restype = ctypes.c_int64
        cls.gettimeofday = cls.library.kernel_user_gettimeofday
        cls.gettimeofday.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64,
            ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.gettimeofday.restype = ctypes.c_int64

    def test_clock_gettime_writes_an_unaligned_timespec(self):
        storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.clock_gettime(output, 0, (1 << 64) - 1, 7), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), 7)
        self.assertLess(int.from_bytes(bytes(storage)[9:17], "little"), 1_000_000_000)

    def test_clock_getres_accepts_null_and_writes_one_nanosecond(self):
        self.assertEqual(self.clock_getres(None), 0)
        storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.clock_getres(output), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[1:9], "little"), 0)
        self.assertEqual(int.from_bytes(bytes(storage)[9:17], "little"), 1)

    def test_gettimeofday_writes_unaligned_timeval_and_timezone(self):
        tv_storage = (ctypes.c_ubyte * 17)(*([0xA5] * 17))
        tz_storage = (ctypes.c_ubyte * 9)(*([0xA5] * 9))
        tv = ctypes.c_void_p(ctypes.addressof(tv_storage) + 1)
        tz = ctypes.c_void_p(ctypes.addressof(tz_storage) + 1)
        timezone = 0xFFFFFFFFFFFFFFC4
        self.assertEqual(self.gettimeofday(tv, tz, 0, 0, 1_700_000_000, timezone), 0)
        self.assertEqual(int.from_bytes(bytes(tv_storage)[1:9], "little"), 1_700_000_000)
        self.assertEqual(int.from_bytes(bytes(tv_storage)[9:17], "little"), 0)
        self.assertEqual(int.from_bytes(bytes(tz_storage)[1:9], "little"), timezone)

    def test_gettimeofday_allows_a_null_timeval_when_timezone_is_requested(self):
        tz_storage = (ctypes.c_ubyte * 8)()
        self.assertEqual(
            self.gettimeofday(None, ctypes.cast(tz_storage, ctypes.c_void_p), 0, 0, 1, 42), 0
        )
        self.assertEqual(int.from_bytes(bytes(tz_storage), "little"), 42)


class RustConsoleIoctlQueryTests(_RustDispatchCase):
    IOCTL = 16
    TIOCGPGRP = 0x540F
    TIOCGWINSZ = 0x5413
    TIOCSWINSZ = 0x5414
    FIONREAD = 0x541B
    TIOCGSID = 0x5429

    def setUp(self):
        stdin = ctypes.c_ubyte.in_dll(self.library, "kernel_user_fd_xor")
        self.addCleanup(setattr, stdin, "value", stdin.value)
        stdin.value = 0
        self.plan = _UserBreakPlan.in_dll(self.library, "kernel_elf64_test_plan")
        original = bytes(self.plan)
        self.addCleanup(ctypes.memmove, ctypes.addressof(self.plan), original, len(original))
        ctypes.memset(ctypes.addressof(self.plan), 0, len(original))
        self.plan.flags = 1
        self.plan.segment_count = 1

    def map_output(self, address, size):
        self.plan.segments[0].virtual_address = address
        self.plan.segments[0].memory_size = size
        self.plan.segments[0].flags = 2

    def test_pgrp_sid_and_fionread_write_expected_unaligned_words(self):
        for request, expected in (
            (self.TIOCGPGRP, 1),
            ((1 << 32) | self.TIOCGPGRP, 1),
            (self.TIOCGSID, 1),
            (self.FIONREAD, 0),
        ):
            with self.subTest(request=request):
                storage = (ctypes.c_ubyte * 6)(*([0xA5] * 6))
                pointer = ctypes.addressof(storage) + 1
                self.map_output(pointer, 4)
                self.assertEqual(self.syscall(self.IOCTL, 0, request, pointer), 0)
                self.assertEqual(bytes(storage)[1:5], expected.to_bytes(4, "little"))
                self.assertEqual(storage[0], 0xA5)
                self.assertEqual(storage[5], 0xA5)

    def test_winsize_reports_default_dimensions_and_saved_record(self):
        storage = (ctypes.c_ubyte * 10)(*([0xA5] * 10))
        pointer = ctypes.addressof(storage) + 1
        self.map_output(pointer, 8)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), 0)
        default = struct.pack("<HHHH", 24, 80, 0, 0)
        self.assertEqual(bytes(storage)[1:9], default)
        saved = 0x123456789ABCDEF0
        self.plan.segments[0].flags = 6
        ctypes.memmove(pointer, saved.to_bytes(8, "little"), 8)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCSWINSZ, pointer), 0)
        try:
            ctypes.memset(pointer, 0, 8)
            self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), 0)
            self.assertEqual(bytes(storage)[1:9], saved.to_bytes(8, "little"))
            self.assertEqual((storage[0], storage[9]), (0xA5, 0xA5))
        finally:
            ctypes.memmove(pointer, default, 8)
            self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCSWINSZ, pointer), 0)

    def test_bad_output_range_and_unknown_request_preserve_errors(self):
        storage = (ctypes.c_ubyte * 8)(*([0xA5] * 8))
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, 0), -14)
        pointer = ctypes.addressof(storage)
        self.map_output(pointer, 7)
        self.assertEqual(self.syscall(self.IOCTL, 0, self.TIOCGWINSZ, pointer), -14)
        self.assertEqual(bytes(storage), bytes([0xA5] * 8))
        self.assertEqual(self.syscall(self.IOCTL, 0, 0xDEAD, 0), -25)


class RustUtsnameSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.uname = cls.library.kernel_user_uname
        cls.uname.argtypes = [ctypes.c_uint64]
        cls.uname.restype = ctypes.c_int64
        cls.set_name = cls.library.kernel_user_set_utsname
        cls.set_name.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_uint64]
        cls.set_name.restype = ctypes.c_int64
        cls.write_utsname = cls.library.kernel_user_utsname_write
        cls.write_utsname.argtypes = [ctypes.c_void_p]
        cls.write_utsname.restype = ctypes.c_int64
        cls.set_utsname = cls.library.kernel_user_utsname_set
        cls.set_utsname.argtypes = [ctypes.c_uint64, ctypes.c_void_p, ctypes.c_uint64]
        cls.set_utsname.restype = ctypes.c_int64

    def setUp(self):
        for field, value in ((1, b"project-assembly"), (5, b"(none)")):
            source = ctypes.create_string_buffer(value)
            self.assertEqual(
                self.set_utsname(field, ctypes.cast(source, ctypes.c_void_p), len(value)),
                0,
            )

    def test_syscall_permissions_size_and_range_failures_leave_record_unchanged(self):
        storage = ctypes.create_string_buffer(b"\xa5" * 392, 392)
        address = ctypes.addressof(storage) + 1
        plan = _install_user_plan(self, (address, 389, 2))
        frame = _SyscallFrame(rax=LINUX_SYS_SETHOSTNAME, rdi=address, rsi=65)
        self.assertEqual(self.set_name(frame, 0), -1)
        self.assertEqual(self.set_name(frame, 1 << 21), -22)
        frame.rsi = 2
        self.assertEqual(self.set_name(frame, 1 << 21), -14)
        self.assertEqual(self.uname(address), -14)
        self.assertEqual(bytes(storage), b"\xa5" * 392)
        plan.segments[0].memory_size = 390
        self.assertEqual(self.uname(address), 0)
        self.assertEqual(bytes(storage)[66:131], b"project-assembly" + bytes(49))
        self.assertEqual((storage[0], storage[391]), (b"\xa5", b"\xa5"))

    def test_syscalls_copy_exactly_64_bytes_and_clear_empty_domain(self):
        name = ctypes.create_string_buffer(b"n" * 64, 64)
        record = ctypes.create_string_buffer(390)
        source, output = ctypes.addressof(name), ctypes.addressof(record)
        _install_user_plan(self, (source, 64, 4), (output, 390, 2))
        frame = _SyscallFrame(rax=LINUX_SYS_SETHOSTNAME, rdi=source, rsi=64)
        self.assertEqual(self.set_name(frame, 1 << 21), 0)
        frame.rax, frame.rsi, frame.rdi = LINUX_SYS_SETDOMAINNAME, 0, 0
        self.assertEqual(self.set_name(frame, 1 << 21), -14)
        frame.rdi = source
        self.assertEqual(self.set_name(frame, 1 << 21), 0)
        self.assertEqual(self.uname(output), 0)
        self.assertEqual(bytes(record)[65:130], b"n" * 64 + b"\0")
        self.assertEqual(bytes(record)[325:], bytes(65))

    def test_uname_returns_all_six_padded_default_fields(self):
        storage = (ctypes.c_ubyte * 391)(*([0xA5] * 391))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(self.write_utsname(output), 0)
        fields = [
            b"Linux",
            b"project-assembly",
            b"6.1.0-project-assembly",
            b"#1 Project Assembly",
            b"x86_64",
            b"(none)",
        ]
        expected = b"".join(value + bytes(65 - len(value)) for value in fields)
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:391], expected)

    def test_sethostname_and_setdomainname_update_their_fields_with_zero_padding(self):
        hostname = ctypes.create_string_buffer(b"node")
        self.assertEqual(
            self.set_utsname(1, ctypes.cast(hostname, ctypes.c_void_p), 4), 0
        )
        self.assertEqual(self.set_utsname(5, None, 0), 0)

        storage = (ctypes.c_ubyte * 390)()
        self.assertEqual(
            self.write_utsname(ctypes.cast(storage, ctypes.c_void_p)), 0
        )
        record = bytes(storage)
        self.assertEqual(record[65:130], b"node" + bytes(61))
        self.assertEqual(record[325:390], bytes(65))
        self.assertEqual(record[:65], b"Linux" + bytes(60))
        version = b"6.1.0-project-assembly"
        self.assertEqual(record[130:195], version + bytes(65 - len(version)))

    def test_rejects_unknown_fields_oversized_names_and_bad_pointers(self):
        self.assertEqual(self.set_utsname(0, None, 0), -22)
        self.assertEqual(self.set_utsname(6, None, 0), -22)
        self.assertEqual(self.set_utsname(1, None, 65), -22)
        self.assertEqual(self.set_utsname(1, None, 1), -14)
        self.assertEqual(self.write_utsname(None), -14)


class RustGroupsSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getgroups = cls.library.kernel_user_getgroups
        cls.getgroups.argtypes = [ctypes.POINTER(_SyscallFrame), ctypes.c_void_p, ctypes.c_uint32]
        cls.getgroups.restype = ctypes.c_int64
        cls.setgroups = cls.library.kernel_user_setgroups
        cls.setgroups.argtypes = [
            ctypes.POINTER(_SyscallFrame), ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32),
            ctypes.c_uint64,
        ]
        cls.setgroups.restype = ctypes.c_int64
        cls.copy_groups = cls.library.kernel_user_groups_copy
        cls.copy_groups.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32]
        cls.copy_groups.restype = ctypes.c_int64
        cls.replace_groups = cls.library.kernel_user_groups_replace
        cls.replace_groups.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint32
        ]
        cls.replace_groups.restype = ctypes.c_int64

    def setUp(self):
        self.groups = (ctypes.c_uint32 * 32)(*([99] * 32))
        self.count = ctypes.c_uint32(2)

    def test_count_queries_and_size_errors_precede_output_validation(self):
        _install_user_plan(self)
        for size, result in ((0, 2), (1 << 32, 2), (1, -22), (0xFFFFFFFF, -22), (2, -14)):
            with self.subTest(size=size):
                frame = _SyscallFrame(rdi=size)
                self.assertEqual(self.getgroups(frame, self.groups, self.count), result)
        self.assertEqual(self.getgroups(_SyscallFrame(rdi=10), self.groups, 0), 0)

    def test_setgroups_error_order_uses_the_32_bit_count(self):
        _install_user_plan(self)
        for size, caps, error in (
            (65537, 0, -22), (65536, 0, -1), (0, 0, -1),
            (65536, 64, -12), (33, 64, -12), (32, 64, -14),
        ):
            with self.subTest(size=size, caps=caps):
                frame = _SyscallFrame(rdi=size)
                self.assertEqual(self.setgroups(frame, self.groups, self.count, caps), error)
                self.assertEqual(self.count.value, 2)
                self.assertEqual(list(self.groups), [99] * 32)
        self.assertEqual(self.setgroups(_SyscallFrame(rdi=1 << 32), self.groups, self.count, 64), 0)
        self.assertEqual(self.count.value, 0)

    def test_full_group_list_round_trip_checks_all_input_before_commit(self):
        data = ctypes.create_string_buffer(130)
        output = ctypes.create_string_buffer(b"\xa5" * 130, 130)
        src = ctypes.addressof(data) + 1
        dest = ctypes.addressof(output) + 1
        plan = _install_user_plan(self, (src, 128, 4), (dest, 127, 2))
        frame = _SyscallFrame(rdi=(1 << 32) | 32, rsi=src)
        struct.pack_into("<32I", data, 1, *range(31), 0xFFFFFFFF)
        self.assertEqual(self.setgroups(frame, self.groups, self.count, 64), -22)
        self.assertEqual(list(self.groups), [99] * 32)
        self.assertEqual(self.count.value, 2)
        struct.pack_into("<I", data, 125, 31)
        self.assertEqual(self.setgroups(frame, self.groups, self.count, 64), 0)
        self.assertEqual(self.count.value, 32)
        frame.rdi, frame.rsi = 100, dest
        self.assertEqual(self.getgroups(frame, self.groups, self.count), -14)
        self.assertEqual(bytes(output), b"\xa5" * 130)
        plan.segments[1].memory_size = 128
        self.assertEqual(self.getgroups(frame, self.groups, self.count), 32)
        self.assertEqual(bytes(output), b"\xa5" + bytes(data)[1:129] + b"\xa5")

    def test_getgroups_copies_unaligned_group_ids(self):
        self.groups[0], self.groups[1], self.groups[2] = 10, 20, 30
        storage = (ctypes.c_ubyte * 13)(*([0xA5] * 13))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        self.assertEqual(
            self.copy_groups(output, ctypes.cast(self.groups, ctypes.c_void_p), 3),
            0,
        )
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(
            bytes(storage)[1:13],
            b"".join(x.to_bytes(4, "little") for x in (10, 20, 30)),
        )

    def test_setgroups_replaces_values_and_publishes_count(self):
        values = (ctypes.c_uint32 * 3)(10, 20, 30)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                3,
            ),
            0,
        )
        self.assertEqual(self.count.value, 3)
        self.assertEqual(list(self.groups[:3]), [10, 20, 30])
        self.assertEqual(self.groups[3], 99)

    def test_invalid_gid_leaves_old_group_state_unchanged(self):
        values = (ctypes.c_uint32 * 2)(10, 0xFFFFFFFF)
        before = list(self.groups)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                2,
            ),
            -22,
        )
        self.assertEqual(self.count.value, 2)
        self.assertEqual(list(self.groups), before)

    def test_zero_count_capacity_and_pointer_errors(self):
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p), ctypes.byref(self.count), None, 0
            ),
            0,
        )
        self.assertEqual(self.count.value, 0)
        values = (ctypes.c_uint32 * 1)(1)
        self.assertEqual(
            self.replace_groups(
                ctypes.cast(self.groups, ctypes.c_void_p),
                ctypes.byref(self.count),
                ctypes.cast(values, ctypes.c_void_p),
                33,
            ),
            -12,
        )
        self.assertEqual(
            self.copy_groups(None, ctypes.cast(self.groups, ctypes.c_void_p), 1), -14
        )
        self.assertEqual(self.copy_groups(None, None, 0), 0)


class RustArchPrctlTests(unittest.TestCase):
    ARCH_SET_FS = 0x1002
    ARCH_GET_FS = 0x1003
    USER_LIMIT = 0x0000800000000000

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.arch_prctl = cls.library.kernel_user_arch_prctl_host
        cls.arch_prctl.argtypes = [ctypes.c_uint64] * 6
        cls.arch_prctl.restype = ctypes.c_int64

    def setUp(self):
        self.saved_flag = ctypes.c_uint8(0)
        self.saved_base = ctypes.c_uint64(0xDEADBEEF)
        self.current_base = ctypes.c_uint64(0x123456789ABCDEF0)

    def call_arch_prctl(self, operation, argument, writable=1):
        return self.arch_prctl(
            operation,
            argument,
            ctypes.addressof(self.saved_flag),
            ctypes.addressof(self.saved_base),
            ctypes.addressof(self.current_base),
            writable,
        )

    def test_set_fs_saves_original_base_only_once(self):
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, 0x0000222233334444), 0)
        self.assertEqual(self.saved_flag.value, 1)
        self.assertEqual(self.saved_base.value, 0x123456789ABCDEF0)
        self.assertEqual(self.current_base.value, 0x0000222233334444)
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, 0x0000555566667777), 0)
        self.assertEqual(self.saved_flag.value, 1)
        self.assertEqual(self.saved_base.value, 0x123456789ABCDEF0)
        self.assertEqual(self.current_base.value, 0x0000555566667777)

    def test_get_fs_writes_the_full_unaligned_value(self):
        output = ctypes.create_string_buffer(16)
        pointer = ctypes.addressof(output) + 1
        self.assertEqual(self.call_arch_prctl(self.ARCH_GET_FS, pointer), 0)
        self.assertEqual(ctypes.c_uint64.from_buffer(output, 1).value, 0x123456789ABCDEF0)

    def test_invalid_get_pointer_and_invalid_set_address_return_linux_errors(self):
        self.assertEqual(self.call_arch_prctl(self.ARCH_GET_FS, 0, writable=0), -14)
        self.assertEqual(self.call_arch_prctl(self.ARCH_SET_FS, self.USER_LIMIT), -1)
        self.assertEqual(self.saved_flag.value, 0)
        self.assertEqual(self.saved_base.value, 0xDEADBEEF)
        self.assertEqual(self.current_base.value, 0x123456789ABCDEF0)

    def test_unknown_operation_returns_einval_before_pointer_validation(self):
        self.assertEqual(self.call_arch_prctl(0x9999, 0, writable=0), -22)


class RustPrctlDispatchTests(_RustDispatchCase):
    def setUp(self):
        self.reset = self.library.kernel_user_process_reset
        self.reset.argtypes = []
        self.reset.restype = None
        self.reset()
        self.addCleanup(self.reset)

    def test_names_require_full_records_and_reset(self):
        source = ctypes.create_string_buffer(b"abcdefghijklmnop", 16)
        target = ctypes.create_string_buffer(16)
        src, dst = ctypes.addressof(source), ctypes.addressof(target)
        _install_user_plan(self, (src, 16, 4), (dst, 16, 2))
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"init" + bytes(12))
        self.assertEqual(self.syscall(157, 15, src), 0)
        self.assertEqual(self.syscall(157, 15, src + 1), -14)
        self.assertEqual(self.syscall(157, 15, dst), -14)
        self.assertEqual(self.syscall(157, 16, src), -14)
        self.assertEqual(self.syscall(157, 16, dst + 1), -14)
        self.assertEqual(target.raw, b"init" + bytes(12))
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"abcdefghijklmno\0")
        self.reset()
        self.assertEqual(self.syscall(157, 16, dst), 0)
        self.assertEqual(target.raw, b"init" + bytes(12))

    def test_unaligned_integer_outputs_are_checked_before_storing(self):
        word = ctypes.create_string_buffer(b"abcdef", 6)
        addr = ctypes.addressof(word) + 1
        _install_user_plan(self, (addr, 4, 2))
        self.assertEqual(self.syscall(157, 1, 64), 0)
        self.assertEqual(self.syscall(157, 1, 65), -22)
        self.assertEqual(self.syscall(157, 2, addr + 1), -14)
        self.assertEqual(word.raw, b"abcdef")
        self.assertEqual(self.syscall(157, 2, addr), 0)
        self.assertEqual(word.raw, b"a@" + bytes(3) + b"f")
        self.assertEqual(self.syscall(157, 36, 1 << 40), 0)
        self.assertEqual(self.syscall(157, 37, 0), -14)
        self.assertEqual(self.syscall(157, 37, addr), 0)
        self.assertEqual(word.raw, b"a\x01" + bytes(3) + b"f")

    def test_option_bounds_defaults_and_shared_keepcaps(self):
        keep = ctypes.c_uint8.in_dll(self.library, "kernel_user_keepcaps")
        self.assertEqual(self.syscall(157, 3), 1)
        self.assertEqual(self.syscall(157, 4, 0), 0)
        self.assertEqual(self.syscall(157, 4, 2), -22)
        self.assertEqual(self.syscall(157, 3), 0)
        self.assertEqual(self.syscall(157, 8, 1), 0)
        self.assertEqual(self.syscall(157, 8, 1 << 32), -22)
        self.assertEqual(self.syscall(157, 7), 1)
        self.assertEqual(keep.value, 1)
        self.assertEqual(self.syscall(157, 21), 0)
        self.assertEqual(self.syscall(157, 23, 40), 1)
        self.assertEqual(self.syscall(157, 23, 41), -22)
        self.assertEqual(self.syscall(157, (1 << 32) | 3), -22)
        self.assertEqual(self.syscall(157, 30), 50000)
        self.assertEqual(self.syscall(157, 29, 1 << 40), 0)
        self.assertEqual(self.syscall(157, 30), 1 << 40)
        self.assertEqual(self.syscall(157, 29, 0), 0)
        self.assertEqual(self.syscall(157, 30), 50000)
        self.reset()
        self.assertEqual(keep.value, 0)
        self.assertEqual(self.syscall(157, 3), 1)

    def test_required_zero_arguments_and_sticky_no_new_privileges(self):
        for setter, getter in ((38, 39), (41, 42)):
            for rest in ((1, 0, 0), (0, 1, 0), (0, 0, 1)):
                self.assertEqual(self.syscall(157, setter, 1, *rest), -22)
                self.assertEqual(self.syscall(157, getter, 0, *rest), -22)
            self.assertEqual(self.syscall(157, getter, 1), -22)
            self.assertEqual(self.syscall(157, getter), 0)
            self.assertEqual(self.syscall(157, setter, 1, 0, 0, 0, 42), 0)
            self.assertEqual(self.syscall(157, getter), 1)
        self.assertEqual(self.syscall(157, 38, 0), -22)
        self.assertEqual(self.syscall(157, 39), 1)
        self.assertEqual(self.syscall(157, 41, 0), 0)
        self.assertEqual(self.syscall(157, 42), 0)
        self.reset()
        self.assertEqual(self.syscall(157, 39), 0)


class RustPrctlNameTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.get_name = cls.library.kernel_user_prctl_name_get
        cls.get_name.argtypes = [
            ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p
        ]
        cls.get_name.restype = ctypes.c_int64
        cls.set_name = cls.library.kernel_user_prctl_name_set
        cls.set_name.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        cls.set_name.restype = ctypes.c_int64

    def test_get_name_uses_the_initial_default_record(self):
        output = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        current = (ctypes.c_ubyte * 16)(*([0xCC] * 16))
        flag = ctypes.c_ubyte(0)
        default = (ctypes.c_ubyte * 16).from_buffer_copy(b"init" + bytes(12))
        self.assertEqual(
            self.get_name(
                ctypes.cast(output, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
                ctypes.cast(default, ctypes.c_void_p),
            ),
            0,
        )
        self.assertEqual(bytes(output), b"init" + bytes(12))

    def test_set_name_stops_at_nul_and_get_name_returns_padded_record(self):
        source = (ctypes.c_ubyte * 16).from_buffer_copy(b"ab" + bytes([0]) + b"c" + bytes(12))
        current = (ctypes.c_ubyte * 16)(*([0xA5] * 16))
        flag = ctypes.c_ubyte(0)
        self.assertEqual(
            self.set_name(
                ctypes.cast(source, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
            ),
            0,
        )
        self.assertEqual(flag.value, 1)
        self.assertEqual(bytes(current), b"ab" + bytes(14))
        output = (ctypes.c_ubyte * 16)()
        default = (ctypes.c_ubyte * 16).from_buffer_copy(b"init" + bytes(12))
        self.assertEqual(
            self.get_name(
                ctypes.cast(output, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
                ctypes.cast(default, ctypes.c_void_p),
            ),
            0,
        )
        self.assertEqual(bytes(output), bytes(current))

    def test_set_name_truncates_to_fifteen_bytes(self):
        source = (ctypes.c_ubyte * 16).from_buffer_copy(b"abcdefghijklmnop")
        current = (ctypes.c_ubyte * 16)()
        flag = ctypes.c_ubyte(0)
        self.assertEqual(
            self.set_name(
                ctypes.cast(source, ctypes.c_void_p),
                ctypes.cast(current, ctypes.c_void_p),
                ctypes.byref(flag),
            ),
            0,
        )
        self.assertEqual(bytes(current), b"abcdefghijklmno" + bytes([0]))

    def test_name_helpers_reject_null_pointers(self):
        self.assertEqual(self.get_name(None, None, None, None), -14)
        self.assertEqual(self.set_name(None, None, None), -14)


class RustAdjtimexSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.read_timex = cls.library.kernel_user_adjtimex_read
        cls.read_timex.argtypes = [
            ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.read_timex.restype = ctypes.c_int64

    def test_returns_time_error_and_populates_the_read_only_timex_record(self):
        storage = (ctypes.c_ubyte * 209)(*([0xA5] * 209))
        output = ctypes.c_void_p(ctypes.addressof(storage) + 1)
        epoch = 1_700_000_000
        self.assertEqual(self.read_timex(output, 123, 0, epoch), 5)

        expected = bytearray(208)
        expected[24:32] = (16_000_000).to_bytes(8, "little")
        expected[32:40] = (16_000_000).to_bytes(8, "little")
        expected[40:44] = (0x40).to_bytes(4, "little")
        expected[48:56] = (2).to_bytes(8, "little", signed=True)
        expected[56:64] = (1).to_bytes(8, "little", signed=True)
        expected[64:72] = (500 << 16).to_bytes(8, "little", signed=True)
        expected[72:80] = epoch.to_bytes(8, "little", signed=True)
        expected[80:88] = (0).to_bytes(8, "little", signed=True)
        expected[88:96] = (10_000).to_bytes(8, "little", signed=True)
        self.assertEqual(bytes(storage)[0], 0xA5)
        self.assertEqual(bytes(storage)[1:209], bytes(expected))

    def test_returns_efault_for_null_buffer(self):
        self.assertEqual(self.read_timex(None, 0, 0, 1_700_000_000), -14)


class RustGetcpuTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getcpu = cls.library.kernel_user_getcpu
        cls.getcpu.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.getcpu.restype = ctypes.c_int64

    def test_null_output_pointers_are_accepted(self):
        self.assertEqual(self.getcpu(0, 0), 0)


class RustGetrandomSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.fill = cls.library.kernel_user_getrandom_fill
        cls.fill.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cls.fill.restype = ctypes.c_int64
        cls.rdrand_supported = cls.library.kernel_user_getrandom_rdrand_supported
        cls.rdrand_supported.argtypes = []
        cls.rdrand_supported.restype = ctypes.c_uint32
        cls.has_rdrand = bool(cls.rdrand_supported())

    def test_zero_count_accepts_a_null_buffer(self):
        self.assertEqual(self.fill(None, 0), 0)

    def test_nonzero_count_rejects_a_null_buffer(self):
        self.assertEqual(self.fill(None, 1), -14)

    def test_generates_random_bytes_and_caps_the_short_read_at_4096(self):
        if not self.has_rdrand:
            self.skipTest("host CPU does not advertise RDRAND")
        storage = (ctypes.c_ubyte * 4097)(*([0xA5] * 4097))
        output = ctypes.cast(storage, ctypes.c_void_p)
        self.assertEqual(self.fill(output, 4097), 4096)
        self.assertEqual(bytes(storage)[4096], 0xA5)
        self.assertNotEqual(bytes(storage)[:4096], bytes([0xA5]) * 4096)


class RustSchedPriorityRangeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.priority_range = cls.library.kernel_user_sched_priority_range
        cls.priority_range.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.priority_range.restype = ctypes.c_int64

    def test_non_realtime_policies_have_zero_priority_bounds(self):
        for operation in (146, 147):
            for policy in (0, 3, 5):
                with self.subTest(operation=operation, policy=policy):
                    self.assertEqual(self.priority_range(operation, policy), 0)

    def test_fifo_and_round_robin_priority_bounds(self):
        for policy in (1, 2):
            with self.subTest(policy=policy):
                self.assertEqual(self.priority_range(147, policy), 1)
                self.assertEqual(self.priority_range(146, policy), 99)

    def test_rejects_unsupported_policies_without_truncating(self):
        for policy in (4, 6, 7, 1 << 32, (1 << 64) - 1):
            with self.subTest(policy=policy):
                self.assertEqual(self.priority_range(146, policy), -22)

    def test_rejects_unknown_operation(self):
        self.assertEqual(self.priority_range(999, 0), -22)


class RustSignalDispatchTests(_RustDispatchCase):
    def setUp(self):
        self.reset = self.library.kernel_user_process_reset
        self.reset.argtypes = []
        self.reset.restype = None
        self.reset()
        self.addCleanup(self.reset)

    def check_exit(self, nr, a, b, c, status):
        frame = _SyscallFrame(rax=nr, rdi=a, rsi=b, rdx=c, rip=0x401000, cs=0x23)
        expected = _SyscallFrame.from_buffer_copy(frame)
        expected.rdi = status
        self.assertEqual(self.dispatch(frame), 2)
        self.assertEqual(bytes(frame), bytes(expected))

    def test_probes_errors_and_termination_use_distinct_returns(self):
        for nr in (60, 231):
            self.check_exit(nr, 0x1234, 0, 0, 0x1234)
        self.assertEqual(self.syscall(62, 0, 0), 0)
        self.assertEqual(self.syscall(62, -1, 0), -3)
        self.assertEqual(self.syscall(200, 0, 0), -3)
        self.assertEqual(self.syscall(200, 1, 0), 0)
        self.assertEqual(self.syscall(234, 1, 1, 0), 0)
        self.assertEqual(self.syscall(234, 1, 2, 0), -3)
        self.assertEqual(self.syscall(234, 2, 1, 0), -3)
        self.assertEqual(self.syscall(234, 2, 2, 65), -22)
        self.assertEqual(self.syscall(62, 2, -1), -22)
        for sig in (17, 18, 19, 20, 21, 22, 23, 28):
            self.assertEqual(self.syscall(62, 1, sig), 0)
        self.check_exit(62, 0, 15, 0, 143)
        self.check_exit(200, 1, 9, 0, 137)
        self.check_exit(234, 1, 1, 64, 192)

    def test_installed_actions_and_failed_replacement(self):
        action = (ctypes.c_uint64 * 4)(1, 0, 0, 0)
        addr = ctypes.addressof(action)
        _install_user_plan(self, (addr, 32, 6))
        self.assertEqual(self.syscall(13, 10, addr, 0, 8), 0)
        self.assertEqual(self.syscall(234, 1, 1, 10), 0)
        action[0] = 0x401000
        self.assertEqual(self.syscall(13, 10, addr, addr + 1, 8), -14)
        self.assertEqual(self.syscall(62, 1, 10), 0)
        self.assertEqual(self.syscall(13, 10, addr, 0, 8), 0)
        self.assertEqual(self.syscall(62, 1, 10), -38)
        self.reset()
        self.check_exit(62, 1, 10, 0, 138)

    def test_pending_set_size_and_guard_bytes(self):
        out = (ctypes.c_uint8 * 10)(*[0xA5] * 10)
        addr = ctypes.addressof(out) + 1
        _install_user_plan(self, (addr, 8, 2))
        self.assertEqual(self.syscall(127, 0, 0), 0)
        self.assertEqual(self.syscall(127, 0, 9), -22)
        self.assertEqual(self.syscall(127, addr + 1, 8), -14)
        self.assertEqual(list(out), [0xA5] * 10)
        self.assertEqual(self.syscall(127, addr, 7), 0)
        self.assertEqual(list(out), [0xA5] + [0] * 7 + [0xA5] * 2)

    def test_mask_and_altstack_reset_between_processes(self):
        words = (ctypes.c_uint64 * 4)(0x500000, 0, 8192, 0x40)
        addr = ctypes.addressof(words)
        _install_user_plan(self, (addr, 32, 6))
        self.assertEqual(self.syscall(131, addr, 0), 0)
        self.assertEqual(self.syscall(14, 2, addr + 24, 0, 8), 0)
        words[3] = 0
        self.assertEqual(self.syscall(14, 0, 0, addr + 24, 8), 0)
        self.assertEqual(words[3], 0x40)
        self.reset()
        self.assertEqual(self.syscall(131, 0, addr), 0)
        self.assertEqual(self.syscall(14, 0, 0, addr + 24, 8), 0)
        self.assertEqual(list(words), [0, 2, 0, 0])


class RustRtSigpendingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.clear_pending = cls.library.kernel_user_rt_sigpending_zero
        cls.clear_pending.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
        cls.clear_pending.restype = ctypes.c_int64

    def test_clears_only_the_requested_unaligned_signal_set(self):
        storage = (ctypes.c_ubyte * 10)(*([0xA5] * 10))
        output = ctypes.cast(ctypes.byref(storage, 1), ctypes.c_void_p)
        self.assertEqual(self.clear_pending(output, 8), 0)
        self.assertEqual(bytes(storage), bytes([0xA5] + [0] * 8 + [0xA5]))

    def test_zero_length_accepts_a_null_pointer(self):
        self.assertEqual(self.clear_pending(None, 0), 0)

    def test_rejects_oversized_set_before_pointer_validation(self):
        self.assertEqual(self.clear_pending(None, 9), -22)

    def test_rejects_null_nonempty_signal_set(self):
        self.assertEqual(self.clear_pending(None, 1), -14)


class RustGetitimerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getitimer = cls.library.kernel_user_getitimer
        cls.getitimer.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.getitimer.restype = ctypes.c_int64

    def test_rejects_invalid_selectors_before_output_validation(self):
        for which in (3, 1 << 32, (1 << 64) - 1):
            with self.subTest(which=which):
                self.assertEqual(self.getitimer(which, 0), -22)


class RustSigaltstackTests(unittest.TestCase):
    class StackT(ctypes.Structure):
        _fields_ = [
            ("sp", ctypes.c_uint64),
            ("flags", ctypes.c_uint32),
            ("reserved", ctypes.c_uint32),
            ("size", ctypes.c_uint64),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.sigaltstack = cls.library.kernel_user_sigaltstack_host
        cls.sigaltstack.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.sigaltstack.restype = ctypes.c_int64

    def setUp(self):
        disabled = self.StackT(0, 2, 0, 0)
        self.assertEqual(self.sigaltstack(ctypes.addressof(disabled), 0), 0)

    def test_enable_readback_and_disable(self):
        requested = self.StackT(0x123456789ABCDEF0, 0, 0, 2048)
        previous = self.StackT()
        self.assertEqual(self.sigaltstack(ctypes.addressof(requested), ctypes.addressof(previous)), 0)
        self.assertEqual((previous.sp, previous.flags, previous.reserved, previous.size), (0, 2, 0, 0))
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (requested.sp, 0, 0, requested.size))
        disabled = self.StackT(0, 2, 0, 0)
        self.assertEqual(self.sigaltstack(ctypes.addressof(disabled), 0), 0)
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size), (0, 2, 0, 0))

    def test_input_and_output_may_alias(self):
        same = self.StackT(0xFEDCBA9876543210, 0, 0, 4096)
        self.assertEqual(self.sigaltstack(ctypes.addressof(same), ctypes.addressof(same)), 0)
        self.assertEqual((same.sp, same.flags, same.reserved, same.size), (0, 2, 0, 0))
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (0xFEDCBA9876543210, 0, 0, 4096))

    def test_rejects_invalid_flags_and_small_stack_without_changing_state(self):
        requested = self.StackT(0x1111222233334444, 0, 0, 2048)
        self.assertEqual(self.sigaltstack(ctypes.addressof(requested), 0), 0)
        invalid_flags = self.StackT(0x5555, 1, 0, 4096)
        self.assertEqual(self.sigaltstack(ctypes.addressof(invalid_flags), 0), -22)
        too_small = self.StackT(0x6666, 0, 0, 2047)
        self.assertEqual(self.sigaltstack(ctypes.addressof(too_small), 0), -12)
        current = self.StackT()
        self.assertEqual(self.sigaltstack(0, ctypes.addressof(current)), 0)
        self.assertEqual((current.sp, current.flags, current.reserved, current.size),
                         (requested.sp, 0, 0, requested.size))


class RustSetTidAddressTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.set_tid_address = cls.library.kernel_user_set_tid_address
        cls.set_tid_address.argtypes = [ctypes.c_uint64]
        cls.set_tid_address.restype = ctypes.c_uint64
        cls.clear_child_tid = cls.library.kernel_user_clear_child_tid_value
        cls.clear_child_tid.argtypes = []
        cls.clear_child_tid.restype = ctypes.c_uint64

    def test_stores_full_width_clear_child_tid_pointer_and_returns_tid(self):
        for address in (0, 0x123456789ABCDEF0, (1 << 64) - 1):
            with self.subTest(address=address):
                self.assertEqual(self.set_tid_address(address), 1)
                self.assertEqual(self.clear_child_tid(), address)


class RustRobustListTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.set_robust_list = cls.library.kernel_user_set_robust_list
        cls.set_robust_list.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.set_robust_list.restype = ctypes.c_int64
        cls.head = cls.library.kernel_user_robust_list_head_value
        cls.head.argtypes = []
        cls.head.restype = ctypes.c_uint64
        cls.get_robust_list = cls.library.kernel_user_get_robust_list
        cls.get_robust_list.argtypes = [
            ctypes.c_uint32, ctypes.c_uint64, ctypes.c_uint64
        ]
        cls.get_robust_list.restype = ctypes.c_int64

    def test_set_robust_list_requires_exact_abi_size_and_stores_full_pointer(self):
        for address in (0, 0x123456789ABCDEF0, (1 << 64) - 1):
            self.assertEqual(self.set_robust_list(address, 24), 0)
            self.assertEqual(self.head(), address)
        previous = self.head()
        for size in (0, 23, 25, 1 << 32, (1 << 64) - 1):
            with self.subTest(size=size):
                self.assertEqual(self.set_robust_list(0xAABBCCDDEEFF0011, size), -22)
                self.assertEqual(self.head(), previous)

    def test_get_robust_list_rejects_other_pids_before_output_checks(self):
        for pid in (2, 0xFFFFFFFF):
            with self.subTest(pid=pid):
                self.assertEqual(self.get_robust_list(pid, 0, 0), -3)


class RustSleepSyscallTests(unittest.TestCase):
    class Timespec(ctypes.Structure):
        _fields_ = [("seconds", ctypes.c_uint64), ("nanoseconds", ctypes.c_uint64)]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.nanosleep = cls.library.kernel_user_nanosleep_host
        cls.nanosleep.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.nanosleep.restype = ctypes.c_int64
        cls.clock_nanosleep = cls.library.kernel_user_clock_nanosleep_host
        cls.clock_nanosleep.argtypes = [ctypes.c_uint64] * 6
        cls.clock_nanosleep.restype = ctypes.c_int64

    def test_relative_nanosleep_accepts_zero_duration(self):
        request = self.Timespec(0, 0)
        self.assertEqual(self.nanosleep(ctypes.addressof(request), 1_000_000_000), 0)

    def test_clock_nanosleep_accepts_relative_and_past_absolute_deadlines(self):
        relative = self.Timespec(0, 0)
        self.assertEqual(
            self.clock_nanosleep(1, 0, ctypes.addressof(relative), 0,
                                 1_000_000_000, 1_700_000_000),
            0,
        )
        past_realtime = self.Timespec(1_699_999_999, 999_999_999)
        self.assertEqual(
            self.clock_nanosleep(0, 1, ctypes.addressof(past_realtime), 0,
                                 1_000_000_000, 1_700_000_000),
            0,
        )

    def test_rejects_invalid_clock_flags_timespec_and_rate(self):
        request = self.Timespec(0, 0)
        pointer = ctypes.addressof(request)
        self.assertEqual(self.clock_nanosleep(2, 0, 0, 0, 1_000_000_000, 0), -22)
        self.assertEqual(self.clock_nanosleep(1, 2, 0, 0, 1_000_000_000, 0), -22)
        self.assertEqual(self.nanosleep(0, 1_000_000_000), -14)
        invalid_nsec = self.Timespec(0, 1_000_000_000)
        self.assertEqual(self.nanosleep(ctypes.addressof(invalid_nsec), 1_000_000_000), -22)
        self.assertEqual(self.nanosleep(pointer, 0), -22)


class RustSignalActionMaskTests(unittest.TestCase):
    class SigAction(ctypes.Structure):
        _fields_ = [
            ("handler", ctypes.c_uint64),
            ("flags", ctypes.c_uint64),
            ("restorer", ctypes.c_uint64),
            ("mask", ctypes.c_uint64),
        ]

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.reset = cls.library.kernel_user_signal_state_reset
        cls.reset.argtypes = []
        cls.reset.restype = None
        cls.rt_sigaction = cls.library.kernel_user_rt_sigaction_host
        cls.rt_sigaction.argtypes = [ctypes.c_uint64] * 4
        cls.rt_sigaction.restype = ctypes.c_int64
        cls.rt_sigprocmask = cls.library.kernel_user_rt_sigprocmask_host
        cls.rt_sigprocmask.argtypes = [ctypes.c_uint64] * 4
        cls.rt_sigprocmask.restype = ctypes.c_int64
        cls.signal_handler = cls.library.kernel_user_signal_handler
        cls.signal_handler.argtypes = [ctypes.c_uint64]
        cls.signal_handler.restype = ctypes.c_uint64

    def setUp(self):
        self.reset()

    def test_sigaction_installs_and_reads_back_the_complete_record(self):
        requested = self.SigAction(0x401000, 0x04000000, 0x402000, 0x12345678)
        previous = self.SigAction(1, 1, 1, 1)
        self.assertEqual(
            self.rt_sigaction(2, ctypes.addressof(requested),
                              ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(
            (previous.handler, previous.flags, previous.restorer, previous.mask),
            (0, 0, 0, 0),
        )
        self.assertEqual(self.signal_handler(2), requested.handler)

        observed = self.SigAction()
        self.assertEqual(self.rt_sigaction(2, 0, ctypes.addressof(observed), 8), 0)
        self.assertEqual(
            (observed.handler, observed.flags, observed.restorer, observed.mask),
            (requested.handler, requested.flags, requested.restorer, requested.mask),
        )

    def test_sigaction_snapshots_input_when_input_and_output_alias(self):
        shared = self.SigAction(0x123456789ABCDEF0, 0x55, 0xFEDCBA9876543210, 0xAA)
        pointer = ctypes.addressof(shared)
        self.assertEqual(self.rt_sigaction(13, pointer, pointer, 8), 0)
        self.assertEqual(
            (shared.handler, shared.flags, shared.restorer, shared.mask), (0, 0, 0, 0)
        )
        self.assertEqual(self.signal_handler(13), 0x123456789ABCDEF0)

    def test_sigaction_rejects_invalid_signals_sizes_and_unmodifiable_actions(self):
        requested = self.SigAction(0x401000, 0, 0, 0)
        pointer = ctypes.addressof(requested)
        for signum in (0, 65, 1 << 32, (1 << 64) - 1):
            with self.subTest(signum=signum):
                self.assertEqual(self.rt_sigaction(signum, 0, 0, 8), -22)
        self.assertEqual(self.rt_sigaction(2, 0, 0, 4), -22)
        self.assertEqual(self.rt_sigaction(9, pointer, 0, 8), -22)
        self.assertEqual(self.rt_sigaction(19, pointer, 0, 8), -22)
        old = self.SigAction()
        self.assertEqual(self.rt_sigaction(9, 0, ctypes.addressof(old), 8), 0)

    def test_sigprocmask_blocks_unblocks_and_filters_sigkill_and_sigstop(self):
        requested = ctypes.c_uint64((1 << 1) | (1 << 8) | (1 << 18))
        previous = ctypes.c_uint64(0xFFFFFFFFFFFFFFFF)
        self.assertEqual(
            self.rt_sigprocmask(2, ctypes.addressof(requested),
                                ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(previous.value, 0)

        current = ctypes.c_uint64()
        # A NULL set queries the old mask; the how argument is then ignored.
        self.assertEqual(self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0)
        self.assertEqual(current.value, 1 << 1)

        block = ctypes.c_uint64(1 << 3)
        previous = ctypes.c_uint64()
        self.assertEqual(
            self.rt_sigprocmask(0, ctypes.addressof(block),
                                ctypes.addressof(previous), 8), 0
        )
        self.assertEqual(previous.value, 1 << 1)

        unblock = ctypes.c_uint64(1 << 1)
        self.assertEqual(self.rt_sigprocmask(1, ctypes.addressof(unblock), 0, 8), 0)
        self.assertEqual(
            self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0
        )
        self.assertEqual(current.value, 1 << 3)

    def test_sigprocmask_snapshots_aliased_set_before_old_mask_copyout(self):
        initial = ctypes.c_uint64(1 << 2)
        self.assertEqual(self.rt_sigprocmask(2, ctypes.addressof(initial), 0, 8), 0)
        shared = ctypes.c_uint64(1 << 7)
        pointer = ctypes.addressof(shared)
        self.assertEqual(self.rt_sigprocmask(2, pointer, pointer, 8), 0)
        self.assertEqual(shared.value, 1 << 2)
        current = ctypes.c_uint64()
        self.assertEqual(self.rt_sigprocmask(99, 0, ctypes.addressof(current), 8), 0)
        self.assertEqual(current.value, 1 << 7)

    def test_sigprocmask_rejects_bad_size_and_how_only_when_set_is_present(self):
        requested = ctypes.c_uint64(1)
        self.assertEqual(self.rt_sigprocmask(0, ctypes.addressof(requested), 0, 4), -22)
        self.assertEqual(self.rt_sigprocmask(3, ctypes.addressof(requested), 0, 8), -22)
        self.assertEqual(self.rt_sigprocmask(99, 0, 0, 8), 0)


class RustCredentialUpdateTests(unittest.TestCase):
    ALL_CAPABILITIES = 0x1FFFFFFFFF
    CAP_SETGID = 1 << 6
    CAP_SETUID = 1 << 7

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.setfsid = cls.library.kernel_user_setfsid
        cls.setfsid.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setfsid.restype = ctypes.c_int64
        cls.setreid = cls.library.kernel_user_setreid
        cls.setreid.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.setreid.restype = ctypes.c_int64
        cls.setresid = cls.library.kernel_user_setresid
        cls.setresid.argtypes = [ctypes.c_uint64] * 4
        cls.setresid.restype = ctypes.c_int64
        cls.setid = cls.library.kernel_user_setid
        cls.setid.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setid.restype = ctypes.c_int64
        cls.ids = (ctypes.c_uint32 * 6).in_dll(cls.library, "kernel_user_ids")
        cls.fsids = (ctypes.c_uint32 * 2).in_dll(cls.library, "kernel_user_fsids")
        cls.effective = ctypes.c_uint64.in_dll(cls.library, "kernel_user_test_effective_caps")
        cls.permitted = ctypes.c_uint64.in_dll(cls.library, "kernel_user_test_permitted_caps")
        cls.keepcaps = ctypes.c_uint8.in_dll(cls.library, "kernel_user_keepcaps")

    def setUp(self):
        self.ids[:] = (0, 0, 0, 0, 0, 0)
        self.fsids[:] = (0, 0)
        self.effective.value = self.ALL_CAPABILITIES
        self.permitted.value = self.ALL_CAPABILITIES
        self.keepcaps.value = 0

    def test_setuid_and_setgid_privileged_and_unprivileged_rules(self):
        self.assertEqual(self.setid(105, 1000), 0)
        self.assertEqual(tuple(self.ids[:3]), (1000, 1000, 1000))
        self.assertEqual(self.fsids[0], 1000)
        self.assertEqual((self.effective.value, self.permitted.value), (0, 0))
        before = tuple(self.ids[:])
        self.assertEqual(self.setid(105, 0), -1)
        self.assertEqual(tuple(self.ids[:]), before)

        self.effective.value = self.CAP_SETGID
        self.permitted.value = self.ALL_CAPABILITIES
        self.assertEqual(self.setid(106, 2000), 0)
        self.assertEqual(tuple(self.ids[3:]), (2000, 2000, 2000))
        self.assertEqual(self.fsids[1], 2000)
        self.assertEqual(self.permitted.value, self.ALL_CAPABILITIES)

    def test_setuid_keepcaps_preserves_permitted_but_drops_effective(self):
        self.keepcaps.value = 1
        self.assertEqual(self.setid(105, 1000), 0)
        self.assertEqual(tuple(self.ids[:3]), (1000, 1000, 1000))
        self.assertEqual(self.effective.value, 0)
        self.assertEqual(self.permitted.value, self.ALL_CAPABILITIES)
        self.assertEqual(self.keepcaps.value, 1)

    def test_setreuid_saved_id_rules_and_unprivileged_validation(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (11, 21)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setreid(113, 11, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[:3]), (11, 11, 11))
        self.assertEqual(self.fsids[0], 11)
        before = tuple(self.ids[:])
        self.assertEqual(self.setreid(113, 13, 0xFFFFFFFF), -1)
        self.assertEqual(tuple(self.ids[:]), before)
        self.assertEqual(self.setreid(114, 0xFFFFFFFF, 22), 0)
        self.assertEqual(tuple(self.ids[3:]), (20, 22, 22))
        self.assertEqual(self.fsids[1], 22)

    def test_setresuid_and_setresgid_validate_before_mutation(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (11, 21)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setresid(117, 12, 10, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[:3]), (12, 10, 12))
        self.assertEqual(self.fsids[0], 10)
        old_ids = tuple(self.ids[:])
        old_fsids = tuple(self.fsids[:])
        self.assertEqual(self.setresid(117, 12, 99, 0xFFFFFFFF), -1)
        self.assertEqual(tuple(self.ids[:]), old_ids)
        self.assertEqual(tuple(self.fsids[:]), old_fsids)
        self.assertEqual(self.setresid(119, 22, 20, 0xFFFFFFFF), 0)
        self.assertEqual(tuple(self.ids[3:]), (22, 20, 22))
        self.assertEqual(self.fsids[1], 20)

    def test_setfsuid_and_setfsgid_return_old_value_and_validate_candidates(self):
        self.ids[:] = (1000, 1001, 1002, 2000, 2001, 2002)
        self.fsids[:] = (3000, 4000)
        self.effective.value = 0
        self.permitted.value = 0
        self.assertEqual(self.setfsid(122, 1002), 3000)
        self.assertEqual(self.fsids[0], 1002)
        self.assertEqual(self.setfsid(122, 5000), 1002)
        self.assertEqual(self.fsids[0], 1002)
        self.assertEqual(self.setfsid(123, 2002), 4000)
        self.assertEqual(self.fsids[1], 2002)
        self.assertEqual(self.setfsid(123, 6000), 2002)
        self.assertEqual(self.fsids[1], 2002)

    def test_setfsid_capabilities_sentinel_and_argument_truncation(self):
        self.ids[:] = (1, 2, 3, 4, 5, 6)
        self.fsids[:] = (7, 8)
        self.effective.value = self.CAP_SETUID
        self.permitted.value = self.ALL_CAPABILITIES
        self.assertEqual(self.setfsid(122, (1 << 32) | 9000), 7)
        self.assertEqual(self.fsids[0], 9000)
        self.assertEqual(self.setfsid(122, 0xFFFFFFFF), 9000)
        self.effective.value = self.CAP_SETGID
        self.assertEqual(self.setfsid(123, 9001), 8)
        self.assertEqual(self.fsids[1], 9001)

    def test_all_minus_one_forms_are_no_ops_and_setuid_minus_one_is_einval(self):
        self.ids[:] = (10, 11, 12, 20, 21, 22)
        self.fsids[:] = (13, 23)
        self.effective.value = 0
        self.permitted.value = 0
        before = (tuple(self.ids[:]), tuple(self.fsids[:]))
        self.assertEqual(self.setreid(113, 0xFFFFFFFF, 0xFFFFFFFF), 0)
        self.assertEqual(self.setresid(119, 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF), 0)
        self.assertEqual(self.setid(105, 0xFFFFFFFF), -22)
        self.assertEqual((tuple(self.ids[:]), tuple(self.fsids[:])), before)


class RustRseqSyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.rseq = cls.library.kernel_user_rseq_host
        cls.rseq.argtypes = [ctypes.c_uint64] * 5
        cls.rseq.restype = ctypes.c_int64
        cls.reset = cls.library.kernel_user_rseq_reset
        cls.reset.argtypes = []
        cls.reset.restype = None

    def setUp(self):
        self.reset()
        self.storage = ctypes.create_string_buffer(128)
        self.pointer = (ctypes.addressof(self.storage) + 31) & ~31
        ctypes.memset(self.pointer, 0xA5, 64)

    def test_register_duplicate_mismatch_and_unregister(self):
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), 0)
        self.assertEqual(ctypes.string_at(self.pointer, 8), bytes(8))
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), -16)
        self.assertEqual(self.rseq(self.pointer + 32, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 6, 1), -1)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 6, 1), -1)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 5, 1), 0)
        self.assertEqual(self.rseq(self.pointer, 32, 1, 5, 1), -22)

    def test_registration_validates_flags_length_pointer_alignment_and_range(self):
        self.assertEqual(self.rseq(0, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer + 1, 32, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 31, 0, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 2, 5, 1), -22)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 0), -14)
        self.assertEqual(self.rseq(self.pointer, 32, 0, 5, 1), 0)

    def test_syscall_arguments_retain_the_original_32_bit_truncation(self):
        self.assertEqual(
            self.rseq(self.pointer, (1 << 32) | 32, 1 << 32, (1 << 32) | 5, 1),
            0,
        )
        self.assertEqual(
            self.rseq(self.pointer, 32, (1 << 32) | 1, (1 << 32) | 5, 1),
            0,
        )


class RustFutexTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.futex = cls.library.kernel_user_futex_host
        cls.futex.argtypes = [ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64]
        cls.futex.restype = ctypes.c_int64

    def test_wake_returns_zero_and_enforces_alignment(self):
        word = ctypes.c_uint32(7)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address, 1 | 128, 0), 0)
        self.assertEqual(self.futex(address, 1, 0), 0)
        self.assertEqual(self.futex(address + 1, 1 | 128, 0), -22)

    def test_wait_returns_eagain_for_mismatch_and_etimedout_for_match(self):
        word = ctypes.c_uint32(0x12345678)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address, 0 | 128, 0x87654321), -11)
        self.assertEqual(self.futex(address, 0 | 128, 0x12345678), -110)

    def test_rejects_unaligned_wait_and_unknown_commands(self):
        word = ctypes.c_uint32(0)
        address = ctypes.addressof(word)
        self.assertEqual(self.futex(address + 1, 0, 0), -22)
        self.assertEqual(self.futex(address, 2, 0), -38)


class RustPersonalitySyscallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.personality = cls.library.kernel_user_personality
        cls.personality.argtypes = [ctypes.c_uint64]
        cls.personality.restype = ctypes.c_uint64
        cls.reset = cls.library.kernel_user_personality_reset
        cls.reset.argtypes = []
        cls.reset.restype = None

    def setUp(self):
        self.reset()

    def test_default_query_set_and_previous_value_return(self):
        self.assertEqual(self.personality(0xFFFFFFFF), 0)
        self.assertEqual(self.personality(0x0040000), 0)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x0040000)
        self.assertEqual(self.personality(0), 0x0040000)
        self.assertEqual(self.personality(0xFFFFFFFF), 0)

    def test_all_ones_and_full_width_arguments_use_the_32_bit_persona(self):
        self.assertEqual(self.personality((1 << 32) | 0x1234), 0)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x1234)
        self.assertEqual(self.personality((1 << 64) - 1), 0x1234)
        self.assertEqual(self.personality((1 << 32) | 0xFFFFFFFF), 0x1234)
        self.assertEqual(self.personality(0xFFFFFFFF), 0x1234)


class RustRlimitTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getrlimit = cls.library.kernel_user_getrlimit_host
        cls.getrlimit.argtypes = [ctypes.c_uint64] * 4
        cls.getrlimit.restype = ctypes.c_int64
        cls.prlimit64 = cls.library.kernel_user_prlimit64_host
        cls.prlimit64.argtypes = [ctypes.c_uint64] * 5
        cls.prlimit64.restype = ctypes.c_int64

    def test_getrlimit_returns_fixed_stack_nofile_and_infinite_limits(self):
        stack = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 3, ctypes.addressof(stack), 0x8000), 0)
        self.assertEqual(tuple(stack), (0x8000, 0x8000))

        nofile = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 7, ctypes.addressof(nofile), 0x8000), 0)
        self.assertEqual(tuple(nofile), (1024, 1024))

        unlimited = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.getrlimit(97, 0, ctypes.addressof(unlimited), 0x8000), 0)
        self.assertEqual(tuple(unlimited), ((1 << 64) - 1, (1 << 64) - 1))

    def test_getrlimit_checks_resource_before_setrlimit_permission(self):
        self.assertEqual(self.getrlimit(160, 16, 0, 0x8000), -22)
        self.assertEqual(self.getrlimit(160, 3, 0, 0x8000), -1)
        self.assertEqual(self.getrlimit(97, 16, 0, 0x8000), -22)
        self.assertEqual(self.getrlimit(97, 3, 0, 0x8000), -14)

    def test_prlimit64_validates_pid_resource_and_rejects_updates(self):
        output = (ctypes.c_uint64 * 2)()
        self.assertEqual(self.prlimit64(2, 3, 0, ctypes.addressof(output), 0x9000), -3)
        self.assertEqual(self.prlimit64(1, 16, 0, ctypes.addressof(output), 0x9000), -22)
        self.assertEqual(self.prlimit64(1, 3, 0x1000, 0, 0x9000), -1)
        self.assertEqual(self.prlimit64(0, 3, 0, 0, 0x9000), 0)
        self.assertEqual(self.prlimit64(0, 3, 0, ctypes.addressof(output), 0x9000), 0)
        self.assertEqual(tuple(output), (0x9000, 0x9000))
        self.assertEqual(self.prlimit64(0, 3, 0, 0, 0x9000), 0)



class RustFilesystemSyncTests(unittest.TestCase):
    FD_EXT4_DIR = 0x04
    FD_EXT4_READ = 0x08
    FD_PIPE_READ = 0x10
    FD_PIPE_WRITE = 0x20
    FD_EVENTFD = 0x40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fsync = cls.library.kernel_user_fsync_validate
        cls.fsync.argtypes = [ctypes.c_uint64]
        cls.fsync.restype = ctypes.c_int64
        cls.syncfs = cls.library.kernel_user_syncfs_validate
        cls.syncfs.argtypes = [ctypes.c_uint64]
        cls.syncfs.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def set_state(self, state):
        self.fd_store(self.fd, state)

    def test_fsync_and_fdatasync_accept_only_ext4_files_and_directories(self):
        for state in (self.FD_EXT4_READ, self.FD_EXT4_DIR, 0x88, 0x84, 0x8F, 0x87):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.fsync(self.fd), 0)
                self.assertEqual(self.fsync((1 << 32) | self.fd), 0)
        for state in (1, self.FD_EVENTFD, self.FD_PIPE_READ, self.FD_PIPE_WRITE, 2):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.fsync(self.fd), -22)
        self.set_state(0)
        self.assertEqual(self.fsync(self.fd), -9)

    def test_non_file_slot_indices_do_not_turn_into_directory_fds(self):
        for kind in (self.FD_PIPE_READ, self.FD_PIPE_WRITE, self.FD_EVENTFD):
            for index in range(8):
                with self.subTest(kind=kind, index=index):
                    self.set_state(kind | index | 0x80)
                    self.assertEqual(self.fsync(self.fd), -22)
                    self.assertEqual(self.syncfs(self.fd), 0)

    def test_syncfs_accepts_any_open_descriptor_but_rejects_closed_fds(self):
        for state in (1, self.FD_EXT4_READ, self.FD_EXT4_DIR,
                      self.FD_EVENTFD, self.FD_PIPE_READ, self.FD_PIPE_WRITE):
            with self.subTest(state=state):
                self.set_state(state)
                self.assertEqual(self.syncfs(self.fd), 0)
                self.assertEqual(self.syncfs((1 << 32) | self.fd), 0)
        self.set_state(0)
        self.assertEqual(self.syncfs(self.fd), -9)


class RustFcntlDescriptorFlagTests(unittest.TestCase):
    FD_EXT4_READ = 0x08
    FD_EXT4_DIR = 0x04
    FD_CLOEXEC_STATE = 0x80

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.getfd = cls.library.kernel_user_fcntl_getfd
        cls.getfd.argtypes = [ctypes.c_uint64]
        cls.getfd.restype = ctypes.c_int64
        cls.setfd = cls.library.kernel_user_fcntl_setfd
        cls.setfd.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.setfd.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)
        self.fd_store(self.fd, self.FD_EXT4_READ)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def test_getfd_and_setfd_toggle_close_on_exec(self):
        self.assertEqual(self.getfd(self.fd), 0)
        self.assertEqual(self.setfd(self.fd, 1), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_READ | self.FD_CLOEXEC_STATE)
        self.assertEqual(self.getfd(self.fd), 1)
        self.assertEqual(self.setfd(self.fd, 0x100), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_READ)
        self.assertEqual(self.getfd(self.fd), 0)
        self.assertEqual(self.setfd(self.fd, 0x101), 0)
        self.assertEqual(self.getfd(self.fd), 1)

    def test_descriptor_type_is_preserved_and_unsigned_int_fd_is_truncated(self):
        self.fd_store(self.fd, self.FD_EXT4_DIR)
        self.assertEqual(self.setfd((1 << 32) | self.fd, 1), 0)
        self.assertEqual(self.fd_state(self.fd), self.FD_EXT4_DIR | self.FD_CLOEXEC_STATE)
        self.assertEqual(self.getfd((1 << 32) | self.fd), 1)

    def test_closed_and_out_of_range_descriptors_return_ebadf(self):
        self.fd_store(self.fd, 0)
        self.assertEqual(self.getfd(self.fd), -9)
        self.assertEqual(self.setfd(self.fd, 1), -9)
        self.assertEqual(self.getfd(1024), -9)
        self.assertEqual(self.setfd(1024, 1), -9)


class RustGetrusageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.getrusage = cls.library.kernel_user_getrusage
        cls.getrusage.argtypes = [ctypes.c_int64, ctypes.c_uint64]
        cls.getrusage.restype = ctypes.c_int64

    def test_rejects_invalid_who_before_touching_usage_pointer(self):
        for who in (-2, 2, -(1 << 63), (1 << 63) - 1):
            with self.subTest(who=who):
                self.assertEqual(self.getrusage(who, 0), -22)


class RustRebootSyscallTests(unittest.TestCase):
    BOOT = 1 << 22
    MAGIC = 0xFEE1DEAD
    CAD_ON = 0x89ABCDEF

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.reboot = cls.library.kernel_user_reboot
        cls.reboot.argtypes = [ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
                               ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint8)]
        cls.reboot.restype = ctypes.c_int64

    def test_all_magic_variants_toggle_policy(self):
        cad = ctypes.c_uint8(0)
        for magic2 in (672274793, 85072278, 369367448, 537993216):
            for command, expected in ((self.CAD_ON, 1), (0, 0)):
                with self.subTest(magic2=magic2, command=command):
                    self.assertEqual(self.reboot(self.BOOT, self.MAGIC, magic2, command, cad), 0)
                    self.assertEqual(cad.value, expected)

    def test_capability_precedes_magic_and_errors_preserve_policy(self):
        cad = ctypes.c_uint8(1)
        for caps, first, second, error in (
            (1 << 21, 0, 0, -1),
            (0, self.MAGIC, 672274793, -1),
            (self.BOOT, 0, 672274793, -22),
            (self.BOOT, self.MAGIC, 0, -22),
        ):
            self.assertEqual(self.reboot(caps, first, second, 0, cad), error)
            self.assertEqual(cad.value, 1)

    def test_unsupported_commands_preserve_policy(self):
        cad = ctypes.c_uint8(1)
        for command in (0x01234567, 0xCDEF0123, 0x4321FEDC, 0xA1B2C3D4, 0xD000FCE2,
                        0x45584543, 0xFFFFFFFF):
            with self.subTest(command=command):
                expected = -22 if command in (0x45584543, 0xFFFFFFFF) else -38
                self.assertEqual(self.reboot(self.BOOT, self.MAGIC, 672274793, command, cad), expected)
                self.assertEqual(cad.value, 1)


class RustFlockSyscallTests(unittest.TestCase):
    FD = 40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.flock = cls.library.kernel_user_flock
        cls.flock.argtypes = [ctypes.c_uint64, ctypes.c_uint64]
        cls.flock.restype = ctypes.c_int64
        cls.store = cls.library.kernel_user_fd_store
        cls.store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.store.restype = None

    def setUp(self):
        self.store(self.FD, 0)

    def test_open_descriptor_accepts_supported_operations_and_nonblocking(self):
        self.store(self.FD, 1)
        for operation in (1, 2, 8, 1 | 4, 2 | 4, 8 | 4):
            with self.subTest(operation=operation):
                self.assertEqual(self.flock(self.FD, operation), 0)

    def test_closed_descriptor_returns_ebadf_before_operation_validation(self):
        self.assertEqual(self.flock(self.FD, 0), -9)
        self.assertEqual(self.flock(self.FD, 1), -9)

    def test_unknown_or_combined_operations_return_einval(self):
        self.store(self.FD, 1)
        for operation in (0, 4, 3, 9, 16, 0xFFFFFFFF):
            with self.subTest(operation=operation):
                self.assertEqual(self.flock(self.FD, operation), -22)

    def test_fd_and_operation_keep_32_bit_syscall_truncation(self):
        self.store(self.FD, 1)
        self.assertEqual(self.flock((1 << 32) | self.FD, (1 << 32) | 2), 0)
        self.assertEqual(self.flock((1 << 32) | self.FD, (1 << 32) | 4), -22)

class RustFadviseReadaheadTests(unittest.TestCase):
    FD_EXT4_READ = 0x08
    FD_EXT4_DIR = 0x04
    FD_PIPE_READ = 0x10
    FD_PIPE_WRITE = 0x20
    FD_EVENTFD = 0x40

    @classmethod
    def setUpClass(cls):
        cls.library = rust_harness.load()
        if cls.library is None:
            raise unittest.SkipTest("requires the x86-64 Linux Rust host harness")
        cls.fd_state = cls.library.kernel_user_fd_state_impl
        cls.fd_state.argtypes = [ctypes.c_uint64]
        cls.fd_state.restype = ctypes.c_uint32
        cls.fd_store = cls.library.kernel_user_fd_store_impl
        cls.fd_store.argtypes = [ctypes.c_uint64, ctypes.c_uint32]
        cls.fd_store.restype = None
        cls.fadvise = cls.library.kernel_user_fadvise64
        cls.fadvise.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64, ctypes.c_uint64]
        cls.fadvise.restype = ctypes.c_int64
        cls.readahead = cls.library.kernel_user_readahead
        cls.readahead.argtypes = [ctypes.c_uint64, ctypes.c_int64, ctypes.c_int64]
        cls.readahead.restype = ctypes.c_int64

    def setUp(self):
        self.fd = 1000
        self.original_state = self.fd_state(self.fd)

    def tearDown(self):
        self.fd_store(self.fd, self.original_state)

    def test_fadvise_accepts_ext4_files_and_directories_and_truncates_advice(self):
        for state in (self.FD_EXT4_READ, self.FD_EXT4_DIR):
            self.fd_store(self.fd, state)
            for advice in range(6):
                self.assertEqual(self.fadvise(self.fd, 0, 4096, advice), 0)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.fadvise(self.fd, 0, 0, (1 << 32) | 5), 0)

    def test_fadvise_errors_match_descriptor_range_and_advice_rules(self):
        self.fd_store(self.fd, 0)
        self.assertEqual(self.fadvise(self.fd, 0, 0, 0), -9)
        for state, expected in (
            (self.FD_EVENTFD, -22),
            (self.FD_PIPE_READ, -29),
            (self.FD_PIPE_WRITE, -29),
            (1, -22),
        ):
            self.fd_store(self.fd, state)
            self.assertEqual(self.fadvise(self.fd, 0, 0, 0), expected)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.fadvise(self.fd, -1, 0, 0), -22)
        self.assertEqual(self.fadvise(self.fd, 0, -1, 0), -22)
        self.assertEqual(self.fadvise(self.fd, 0, 0, 6), -22)

    def test_readahead_accepts_only_ext4_regular_files(self):
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.readahead(self.fd, 0, 4096), 0)
        self.assertEqual(self.readahead((1 << 32) | self.fd, 0, 4096), 0)
        for state, expected in (
            (0, -9),
            (self.FD_PIPE_WRITE, -9),
            (self.FD_PIPE_READ, -22),
            (self.FD_EXT4_DIR, -22),
            (self.FD_EVENTFD, -22),
            (1, -22),
        ):
            self.fd_store(self.fd, state)
            self.assertEqual(self.readahead(self.fd, 0, 1), expected)
        self.fd_store(self.fd, self.FD_EXT4_READ)
        self.assertEqual(self.readahead(self.fd, -1, 0), -22)
        self.assertEqual(self.readahead(self.fd, 0, -1), -22)

if __name__ == "__main__":
    unittest.main(verbosity=2)
