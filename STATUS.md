# Project Assembly status

Rust performs pipe and pipe2 creation plus reads and writes against the fixed
ring buffers. Creation preserves lowest-free descriptor selection, resource
slot allocation, close-on-exec and nonblocking flags. I/O includes EOF/EAGAIN,
wrapped copies, PIPE_BUF atomicity, large-write short results, SIGPIPE process
exit, and EPIPE when the signal is handled or ignored; a handler runs.

This file is the single list of what exists in Project Assembly, what is
being built now, and what still has to be made. Work items have names, not
numbers. When something is added, finished or found missing, update this file
in the same pull request. Git history and pull requests record when and how
each change happened.

An item counts as **done** only when its test passes in GitHub Actions (or on
the target PC, where the item says so). An open pull request or a stub does
not count.

## The 1.0 goal

Install Project Assembly on the HP Pavilion Gaming Desktop TG01-2260xt and use
it as a normal desktop. Firefox, Discord, Steam and Aim Lab must work. The
kernel implements the Linux system-call ABI, so stock Linux programs run
unmodified. Hardware scope, exclusions and priorities are in
[docs/VISION.md](docs/VISION.md).

## What exists

Each area lists what works today and the test that shows it.

| Area | What works | Proven by |
|---|---|---|
| Boot | UEFI loader reads the kernel, exits boot services and hands over a validated boot information block; the kernel builds its own page tables | `make boot-test` (QEMU + OVMF) |
| Firmware discovery | ACPI (RSDP/XSDT), MADT, FADT, MCFG and a bounded AML inventory; UEFI memory map inventory and usable-memory plan | Rust `cargo test`, boot test |
| CPU and interrupts | GDT, IDT, TSS with IST stacks, exception handling, CPUID discovery, local APIC and timer | boot test counts timer ticks; fault-delivery QEMU tests |
| Memory management | Physical page allocator, cache/PAT policy, direct map, page-table commit and unmap, MMIO registry, address-space build and teardown | Rust `cargo test` and native harness tests, boot test |
| Scheduler | Kernel threads that take turns on each CPU | boot test (two threads alternate output) |
| Multicore | AP startup through the real-mode trampoline, per-CPU state, TLB shootdown | boot test (all QEMU vCPUs come online) |
| User mode | Ring 3 entry, `syscall`/`sysret`, static ELF loading | `make qemu-user-write-return-test`, `make qemu-user-exit-status-test` |
| Storage | NVMe and PCI discovery; ext4 reading and in-place overwrite with on-demand inode, directory, extent and symlink reads | `make qemu-ext4-test` |
| Linux syscalls | Files, directories, paths, symlinks, `stat` family, memory mapping with `mremap` and `MADV_DONTNEED`, process identity, enough to run a BusyBox shell script | `make busybox-test` |
| Terminal | Serial input and output with line editing, echo, termios settings, a controlled session, and waiting `read`, `poll` and `select` | Rust `cargo test`, boot test (`/init` probe) |
| Signals | Sending, handlers, masks, interrupted waits, `SIGCHLD` and terminal signals; page faults and other processor exceptions of a program run its handler or end it, not the kernel | Rust `cargo test`, `make busybox-test` (`trap`, `kill`, `wait` and a program that faults) |
| Debian | An unmodified Debian starts its own `init`, asks for name and password on the serial console and runs commands in the login shell | `make debian-test` |
| Starting programs | `execve` and `execveat` replace the running program: static and PIE ELF files, `PT_INTERP`, nested `#!` scripts, arguments and environment | boot test (`/init` probe), `make busybox-test` |
| Dynamic executables (partial) | Loads a PIE main program and its `PT_INTERP` interpreter, builds the initial stack with `AT_BASE`/`AT_ENTRY` and enters the interpreter, which applies the relocations | boot test (synthetic interpreter fixture) |
| Rust | Kernel crate `kernel/rust` is the whole kernel, and the UEFI loader is a second Rust program (see the Rust port below) | `cargo test` in `make check-boot`, boot test |
| CI | Path-selected host checks, native build and QEMU boot tests on every PR; the repository owner reviews and merges validated PRs | GitHub Actions |

## The Rust port

Finished. The kernel and the UEFI loader are Rust; no NASM remains in them and
the build does not need it. The next work is the first item under
"Still to build".

**What finished means:** no `.asm` file remains (the user-space test programs under
`tools/fixtures/` may stay), NASM is not needed to build the kernel, every
existing test passes and `make busybox-test` passes. Instructions Rust cannot
express (port I/O, control registers, interrupt and syscall entry, context
switch, the real-mode AP trampoline) live in Rust files as `asm!`,
`global_asm!` or naked functions.

**Already Rust:** physical page allocator initialization, transactional claims,
aligned first-fit allocation, release, owner validation, table allocation
and rollback, process-root release, writable identity and direct-map alias
verification, access-registry refresh, and the allocator, inactive-root and
four-page inactive-mapping startup checks. Also ported are page-access ledger checks, verified mappings and owned-page zeroing,
ACPI, MCFG, FADT and MADT parsers; AML inventory; the start-up report of
the MCFG, FADT and AML tables; UEFI memory
inventory and usable-memory planner; COM1 serial output and the terminal kernel-halt diagnostic; CPUID discovery and current-CPU APIC ID selection; APIC
startup command planning; owner-aware SMP global page-table mutation lock;
write-once BSP installation of the TLB IPI sender; page-table alias guard and firmware manifest;
PCI enumeration and NVMe PCI helpers; every PCIe
ECAM helper (address, width, UC aperture, ownership, authorization, checked
reads and probes); LAPIC ownership; mapping publication policy; page-table
commits (4-KiB, missing-path and 2-MiB, guarded); single-page unmap; local TLB invalidation for page, root and global shootdowns;
shootdown initiation, bounded polling, late acknowledgement collection and the TLB IPI handler; address-space teardown; ext4 directory validation and streaming lookup,
inode-reference scanning, snapshot-row metadata decoding and detached-row
selection for reuse, protected metadata-
row reclamation and syscall-boundary pin-map construction, demand row discovery, directory validation and child-row
queueing, sparse-row reconciliation, row-data materialization, transactional
mutation fills, byte-range reads, namespace mount builders, namespace path
lookup and aligned shared original-data scratch storage, pinned directory
validation, automatic snapshot timestamps and dirty-row tracking, inode
access and sticky-directory mutation checks with real and filesystem IDs,
supplementary groups and DAC capabilities; ext4 extent lookup, inode reader, block cache, namespace inode and block-copy callbacks, directory-stream callback, inode logical-block adapter
and first-block helper; the ELF64 image parser and load-plan builder,
interpreter-path copy, interpreter-line script parsing, interpreter-plan
acceptance and placement, kernel-root restoration after CPL3 exit, fresh-
process descriptor and syscall-state reset, process
stack and heap reserves, page-plan building and combination, the
bootstrap and Linux process-entry stacks,
image backing materialization, private process-root mapping and
verification, retention and teardown, the Rust adapter that adds verified
supervisor direct-map and boot-continuity mappings to the retained process root,
the embedded CPL3 test program, the
boot-time dynamic-loading self-test, `AT_PHDR` lookup, user-range read/write
validation and page-rounded initial-user-image break calculation; CPL3
syscall-frame and active-root preflight, Rust syscall dispatch handoff, BSP
transition-state capture, the pre-user-mode descriptor check, timer-callback
registration and dispatch, the start-up check of breakpoint return,
vector-32 dispatch and the boot processor's timer, mapping the other
processors' memory, launching them and bringing them online, SYSCALL MSR
setup, IDT gate encoding, BSP and AP
descriptor installation, resident tables and stacks, interrupt and SYSCALL
entry, timer frame restoration, exception and TLB interrupt dispatch, and
fatal fault diagnostics; exclusive MMIO claim registry and mapping authorization;
listing the memory and devices at start-up and planning the page tables;
starting the page allocator and reserving the other processors' memory;
creating the kernel's new page tables, checking the code that edits them, and
filling, sealing and checking the tables;
the whole path from the kernel entry point to the idle loop, with the checks of
the loader's block and of the firmware's page tables; the kernel's fixed
storage and first stack, the image header and the first instructions;
the UEFI loader and the page on which the other processors start;
recording the inherited page tables and the processors, then claiming the
interrupt-controller and NVMe registers at start-up;
PAT and MTRR capture, live snapshot validation and WB and UC range checks;
the UEFI identity-map page-table resolver; paging-mode capture, the
page-table walker and the 4-KiB/2-MiB mapping planner; the guarded mapping
of the interrupt-controller and NVMe registers at start-up; the direct-map
layout planner, page-table resolver, plan address translation, write-back
cache validation, and the direct-map installer (preflight, budget estimate,
leaf target validator and verified leaf commits into an inactive root); the
whole page-table root inventory (firmware owner check, initialization,
locked validation, inactive-root registration, retirement, removal and
finalization, the BSP CR3 handoffs to and between kernel roots, and the
start-up switch with its check of the live tables); the
paging-space pair, live-snapshot, owned-table resolver and disjointness checks,
and the paging-space lifecycle (initialization, ledger validation, verified
registration, absent-page removal and sealing). The NASM paging-space source is retired. The AP stack guard registry storage, integrity validator and public entry point, canonical-range
validator, lifecycle-ledger overlap validator, range-conflict reader, root-retirement pruning operation, and AP guard reserve/release transactions, plus the sparse firmware page-table aperture registry validator, storage, range-conflict reader, root query, reserve/release transactions, and manifest-leaf plan/commit authorization, full-aperture verifier, and verified table resolver are also Rust.

SMP paging coordination is Rust, including initialization from the MADT,
CPU inventory lookup, AP admission and removal, BSP root handoff,
online CPU root changes, root quiescence check and shootdown address
canonicality checks.

Rust also resolves the active SMP paging record under the mutation lock and
validates idle CPU membership before mapping changes or physical reuse.

The BSP two-thread demonstration scheduler and its readiness/idle diagnostics, and the per-AP scheduler (frame
setup, idle-thread admission, vector-33 worker dispatch) are Rust.

The CPL3 entry adapter is Rust: it saves the exact return frame, switches to
the retained process root, verifies CR3 against the published root, and builds
the validated IRETQ privilege frame from the process state and user selectors.

The AP trampoline mailbox preparer (request, image, APIC, SIPI sequence,
MADT revalidation, provenance callbacks and READY publication) is Rust. The
AP trampoline page and target-root validators (SIPI page proof, stack,
CPU-local and entry-code mapping, ownership and WB checks) and the AP-local
PAT/MTRR cache gate are Rust. The AP stack and CPU-local physical reservation
transaction (first-fit claims, rollback and recovery) and the bind step that
installs a READY allocation are Rust. The BSP's one-page mapping callbacks
bind each AP stack or CPU-local page to its exact physical offset and owner
in Rust. They reject pre-existing mappings and independently verify each
4 KiB translation, supervisor write and NX permissions and write-back caching.

The AP resource initializer captures and validates the control-record/context pointer bundle, full initializer-frame containment and canonical caller-stack bounds in Rust, validates caller-stack extent, full-frame containment and canonical address bounds in Rust, validates the READY resource, LEDGERED map transaction, allocator generation/disjointness and target paging-space mapping ledger, rechecks the BSP interrupt/lock/reclamation gate in Rust and captures and validates the active-root/CR3 snapshot against its original identity and target space, and checks resource geometry and map-journal progress. It validates allocator flags/generation, free/owner ledger-array descriptors, and exact stack/CPU-local owner-ledger extents. It validates cache/access backing-array counts, capacities, pointers and extents, metadata/control/stack disjointness, pairwise metadata separation and free/owner/space-mapping array separation before Rust admits the caller alias pair, and scans the access registry
and checks its capacity, and walks every page of both caller-supplied aliases
through the active root. Exact physical translation, supervisor writable
permissions, supported leaf size, PAT index zero and effective-WB cache
policy are checked before Rust publishes both registry rows and zeroes the
stack and CPU-local extents.

AP resource lifecycle state advancement, reverse unmap cursors, completion
bits, step/dispatcher entry extent validation, context/resource/journal validation and control-range disjointness, callback-result policy, coordinator
journal snapshots, post-callback identity and success postconditions, concrete
dispatcher adapter entry-extent, APIC and teardown-child preflight, Rust page-space pair/ledger revalidation and map completion, per-page
unmap target derivation and PTE/ledger checks, root retirement/finalization, complete AP release operations, checked extent and owner/free reconciliation are Rust. Assembly retains callback invocation and operation
routing into the existing low-level resource APIs; the dispatcher IF preflight
and lock-acquisition policy are Rust.

BSP APIC discovery (`apic_probe_bsp`) and local
APIC enable, BSP and AP timer programming, PIT measurement, TSC calibration,
CMOS RTC timekeeping and vector 32/33 callbacks are Rust, as is the APIC transport (TLB
shootdown IPI and its EOI, INIT and SIPI sequences); `kernel/cpu/apic.asm`
is retired. Raw ext4 CRC32C, inode and group-zero descriptor checksum
calculation are Rust. The ext4 snapshot's row queries (inode find, canonical entry
resolution, disk-read policies, symlink target check) and its on-disk directory block,
canonical-entry, full-directory validation, name lookup and symlink-target
reads are Rust.

The address-space ledger owner callback is Rust. It checks allocator and
user-image claims, LAPIC and NVMe pages, and boot-continuity ranges. The boot-continuity ledger chunker is Rust, including bounded page-count splitting, persistent owner-validator/cookie checks and per-request diagnostics. Iteration over the planned boot ranges and construction of each ledger request are Rust as well. The builder's pre-ledger first/last boot-range owner probes and persistent callback binding are Rust. The boot-map table-capacity preflight is Rust, including paging-depth matching, allocator-journal headroom and access-registry bounds. Activation-report reset and exact-READY detection are also Rust. Exact-READY generation and inactive-root revalidation are Rust as well. Fresh-root, PCID-0 and explicit-flush candidate eligibility is now Rust. Allocator consistency and direct/boot installer accounting checks immediately before rewalk are Rust. Post-seal paging-space/allocator generation revalidation and READY-report publication are Rust. Final direct/boot rewalks, BSP-state capture, transition preconditions and paging-space sealing orchestration are Rust. The public activation entry, idempotent READY dispatch, error publication and fail-closed return policy are Rust. The complete inactive-root build transaction is Rust, including the exported entry, preflight, direct/boot installation, capacity checks, owner probes and ledger registration. The initial inactive-build cross-context, root and ledger preflight is Rust.
The transition-critical range verifier, live CPU paging-mode and segment-base
verifier, GDT/TSS/IST/IDT continuity verifier, fatal exception dependency audit,
boot-continuity mapping rewalk verifier, final direct-map rewalk verifier,
generation-sealed transition-precondition transaction, and inactive-root seal
are Rust. They check identity mappings, W^X permissions, page-leaf cache
selectors, live WB coverage, CR0/CR3/CR4/EFER compatibility, PCID-0 policy,
segment-base mappings, exact descriptor contents, stack separation, all 256
interrupt gates, exception handler code and diagnostic storage, every
installed boot-continuity page, every installed direct-map leaf,
allocator/root-set/paging/cache snapshots before activation, and verified
root registration with a final allocator-generation seal.

The ext4 snapshot free map, first-fit growth allocator, directory reservation
planner, file and directory resize operations, lazy backing allocation,
failed-fill reclamation and syscall materialization with kernel-root
switching are Rust. The regular-file syscall range reader and its supervisor
bounce page are Rust as well. Rust handles directory validation and record
streaming for syscalls, canonical-name lookup, symlink target access,
private mutation lookups, sparse row discovery and inode reference checks.
The start-up check of the program loader (planning, loading, mapping, sealing
and running the built-in program) is Rust, as are the records it shares with
`/init`. The Rust `/init` loader orchestrates path lookup and script handling,
ELF/interpreter planning, page backing, Linux stack setup,
inactive-root installation, sealing and initial user entry.

The snapshot basename buffer, validated rename record search, file unlink
and empty-directory removal are Rust. The user pathname adapter handles
segment-checked copies, cwd and dirfd selection, basename splitting, search
permissions and disk or mixed-view lookup in Rust. The getcwd parent walk,
canonical component copy and NUL-inclusive user-buffer validation are Rust.

Rust handles utime, utimes, futimesat and utimensat. It validates both
timestamps before updating a snapshot row, samples the clock once for
current times and ctime, and tracks changes for writeback when supported.

The Rust syscall dispatcher validates capability-gated chroot, pivot_root, umount2, swapon, swapoff and acct requests, plus syslog action/buffer arguments. The capability-gated vhangup syscall revokes the caller's controlling terminal and signals its foreground group. There is no mount backend or kernel log content yet.

The user capability snapshot loader (effective, permitted and inheritable sets) and `capget(2)`/`capset(2)` dispatch are Rust. The v3 header and PID error ordering, version-only `capget` probe, capability 0–40 mask, and root capability drop-only rules are preserved.

Rust handles open(2), openat(2) and creat(2), including ext4 path and symlink resolution, file and directory permission checks, creation/truncation order, separate directory/file descriptions, and close-on-exec descriptors.
Rust implements fallocate(2) mode-zero allocation for writable regular files, materializing original rows and extending the bounded volatile snapshot without shrinking existing files.

The Rust syscall dispatcher reads the validated interrupt frame and routes
task identity, CPU affinity, priority bounds, round-robin interval, yield,
resource usage, interval timer queries, personality and thread registration
and futex calls. The process table answers and enforces the PID and session
leader rules for getpgid, getsid, setpgid and setsid.
`pidfd_open` works for every process: the descriptor becomes readable when the
process ends, `waitid` and `pidfd_send_signal` take it, and it never stands for
a later process with the same number. Missing: `pidfd_getfd` from another
process, custom siginfo payloads, and handles for single threads. The CPL3 `/init` probe checks pidfd creation,
close-on-exec, self-signal zero, self-`getfd`, live-target `process_mrelease`
and invalid pidfd arguments.

Rust implements `process_vm_readv` and `process_vm_writev` within the
calling process. It imports both iovec arrays before copying, checks the
correct read/write permissions for every nonempty range, supports overlapping
self-copies and returns the shorter stream length. Flags, oversized iovec
counts and aggregate lengths return `EINVAL`; non-current PIDs return
`ESRCH`; transfers between processes are not supported yet.

The rseq registration/unregistration state, 32-byte alignment and length checks,
and initial cpu_id_start/cpu_id clearing are Rust. The unshare no-op flag mask and setns descriptor validation are also handled
by the Rust syscall dispatcher, preserving EINVAL for unsupported namespace
operations and EBADF for a closed descriptor.

The robust-futex list head registration, current-task PID validation and
24-byte get_robust_list output are Rust.

The set_tid_address clear-child-TID pointer storage and current-TID return are
Rust.

Rust handles `prctl` name and integer buffers, parent-death signal, dumpability,
keep-caps, bounding set and seccomp queries, timer slack, subreaper,
no-new-privileges and transparent huge page flags. Process reset restores the
initial controls and credential changes read the same keep-caps flag.

Rust dispatches getuid/geteuid/getgid/getegid and getresuid/getresgid through
the shared six-word process identity table; getres* validates all output
ranges before copying the three-word ID triplet.

Rust dispatches setuid/setgid, setreuid/setregid, setresuid/setresgid and
setfsuid/setfsgid through the existing credential transactions, which keep
real/effective/saved/filesystem IDs synchronized and enforce UID capabilities.

Rust dispatches `reboot`, reading the effective capability snapshot and
updating the shared Ctrl-Alt-Del policy byte; hardware restart and shutdown
remain unsupported.

Programs can lock files against each other (`kernel/rust/src/syscall/locks.rs`):
whole files with `flock`, and ranges of bytes with `fcntl`, for a process or for
an open file. 512 locks can exist at once. A wait in a circle is not found: the
programs then wait until one of them is ended.

`mmap`, `munmap`, `mprotect`, `mremap` and `MADV_DONTNEED` change the
running process's mappings. Mappings can be anonymous or hold a regular file,
at a chosen, hinted or free address, with enforced read, write and execute
rights. Private file mappings keep their inode and offset across descriptor
closure and fork; they can grow or move with `mremap`, and `MADV_DONTNEED`
reloads the original file bytes. A page gets its memory when it is first used, and private file pages are
read then. `MAP_SHARED` mappings alias ext4 snapshot frames for coherent I/O and
writeback. Resizing a file that a process has shared-mapped returns `EBUSY`.

Rust dispatches `brk(2)`, derives the initial break from the validated ELF plan, grows the heap past its pre-mapped reserve page by page, zeroes newly exposed bytes, preserves the break on invalid requests, and resets per-process break state.

Rust handles `arch_prctl` FS-base validation, MSR access and unaligned
`ARCH_GET_FS` output. NASM restores the original FS base at exit.

Rust dispatches both `getgroups` and `setgroups`; it validates the count,
CAP_SETGID, input range and all IDs before replacing the supplementary list.

Rust dispatches `time`, `times`, `clock_gettime`, `clock_getres`,
`gettimeofday`, `clock_settime`, `settimeofday`, `adjtimex` and
`clock_adjtime`. The shared TSC calibration, boot epoch and timezone state
are Rust-owned; clock selection, TSC conversions, user ranges and capability
checks remain in the Rust clock module.

Rust dispatches nanosleep and clock_nanosleep to the Rust timespec validation,
TSC deadline routines. Other processes run during a sleep. A signal handler ends
it with EINTR and the time that was left.

The read-only `adjtimex` and `clock_adjtime` paths validate clock IDs,
capabilities and modes and fill the unsynchronized timex record in Rust.

The terminal on the serial port (`syscall/terminal.rs`) reads what is typed,
edits lines, echoes, converts output as the termios settings say, and controls
one session with its foreground group. The capability-gated `vhangup` syscall
sends SIGHUP and SIGCONT to that group's processes, flushes queued input and
releases the terminal so its session leader can reopen it. A read waits for
input unless the descriptor is non-blocking. `poll`, `ppoll`, `select` and `pselect6` wait for
descriptors with a time limit. The built-in device files can change their owner
and mode, which last until the next start.
Pipe `FIONREAD` reports the buffered-byte count; all user buffers are validated
before copy-in or copy-out.

Rust dispatches sysinfo(2), validates the complete 112-byte user output
before reading kernel state, and supplies TSC uptime plus page-allocator RAM
totals to the existing Rust record writer.

Rust dispatches `uname`, `sethostname` and `setdomainname`, including capability
checks, user-range validation and zero-padding of updated fields.

The RDRAND-gated kernel_random_qword helper and its bounded TSC-mix fallback are Rust.


NVMe command submission, bounded completion polling, queue-1 reads and
writes including Force Unit Access, ext4 block-to-LBA conversion and cache
invalidation are Rust. So is the whole disk start-up: controller reset, admin
and I/O queue creation, Identify checks, the transfer self-test, superblock
validation, the `/hello.txt` read and in-place overwrite, and the namespace mount.

The ext4 allocation metadata write verifier performs FUA writes and checks the
complete 4-KiB readback before callers publish the new metadata block.

The zero-default Linux descriptor table, including state decoding, stores,
lowest-free descriptor selection, the close syscall and reference-counted
pipe, eventfd and ext4 resource acquisition and release are Rust. Eventfd
creation and counter reads/writes, including semaphore reads, user-range
validation and counter overflow handling, are Rust as well.

Rust implements Linux dup, dup2 and dup3 and the fcntl F_DUPFD, F_DUPFD_CLOEXEC, F_GETFD, F_SETFD, F_GETFL and F_SETFL commands. Descriptor type bits, close-on-exec state, shared-resource reference counts and per-description status flags are preserved.

The fsync/fdatasync ext4-file and directory eligibility checks, syncfs open-descriptor validation, and sync_file_range range/access validation are Rust; clean snapshot ranges succeed and dirty ranges report EOPNOTSUPP until writeback is available.

The umask syscall and shared zero-default mask state are Rust; NASM file
creation reads the shared Rust symbol and applies the Linux 9-bit permission mask.

Rust dispatches ioprio_get/ioprio_set to the existing validator using the
current task's kernel-owned priority word.

The fadvise64 and readahead syscall dispatch, descriptor/type, advice,
signed-offset and length validation are Rust; supported ext4 hints remain
no-ops because the data is resident.

The `read(2)` and `write(2)` dispatch is Rust. Read preserves console EOF and first-byte writable-range validation, and routes eventfd, pipe and regular-file reads to their Rust handlers. Pipe reads retain zero-count, EOF/EAGAIN, wrapped-copy and head/count behavior; eventfd reads retain eight-byte counter and semaphore semantics. Regular-file reads validate the pinned open description and access mode, clip the writable user range at EOF and read through the shared ext4 snapshot/disk view. `read` advances the shared file offset; Rust dispatches `pread64` through the same validated ext4 read path using its explicit offset without changing the shared open-description position. Both stamp atime after positive reads. Write routes console, eventfd, pipe and regular-file descriptors to Rust. Console writes retain the 4-KiB short-write limit and full-source validation; eventfd and pipe writes retain their counter, PIPE_BUF and SIGPIPE behavior. Regular-file writes validate the writable open description and complete source span, materialize the pinned row, grow within the bounded snapshot, mark the shared inode row dirty and update data times. `write` advances the shared open-description offset; `pwrite64` validates its signed offset and leaves the shared offset unchanged.

The `lseek(2)` file offsets and validated directory cookies are Rust. File offsets remain shared by duplicated open descriptions, and directory seeks must land on validated record boundaries.

Rust owns the system-call entry handler, the process-exit path and every
system call. An unknown number returns ENOSYS.
Rust creates files, directories and symlinks and handles link, rename, unlink,
rmdir and their *at forms. Space for the parent and the new inode is reserved
before a name is published. The sync family checks its descriptor in Rust and
enters the kernel root only for data that can be written; the ext4 writeback
code is Rust too. Its host tests write the snapshot into real filesystem images,
including growing and shrinking extent trees, and check them with e2fsck.
Calls whose facility does not exist yet, such as
System V IPC, extended attributes, kernel modules and new tasks, check
privileges, flags, user memory and descriptors before returning their errno.

Programs can watch files and directories of the disk with `inotify`. Without a
watch, file operations only look at one counter. Missing: news about files that
appear in `/dev` or change in `/sys`, about programs that start, and
`IN_DELETE_SELF` for a deleted file that is still mapped, which comes only when
its inode is used again. A file with several names is reported under one of them.

Rust handles chmod, fchmod, fchmodat, fchmodat2, chown, lchown, fchown
and fchownat. The shared inode is updated after ownership, capability and
group checks. Actual changes update ctime and record which fields can be
written back to the original ext4 inode.

Rust handles stat, lstat, fstat, newfstatat and statx. Path queries and
pinned descriptors share the ext4 inode and timestamp snapshot. Console,
pipe and eventfd metadata use their Linux layouts. The output record is
checked in full before copy-out.

Rust dispatches `chdir(2)` and `fchdir(2)`. Both require search permission
on the destination before changing cwd. The selected directory stays pinned
after the last descriptor closes. Path lookup, fchdir and getdents64 share
the directory descriptor checks.

Rust dispatches `getdents64(2)` over validated ext4 disk and RAM directories.
It skips deleted records, shares the next visible cookie across duplicates,
and writes whole Linux dirent64 records with zero padding. Positive reads
update atime. Short reads leave the first unreported entry pending.

The readlink(2) and readlinkat(2) handlers are Rust. They resolve the final component without following it, reject non-symlinks, validate the output span, return an unterminated target prefix, and update atime after a positive copy.

The iopl and ioperm syscall handlers are Rust. They preserve argument and port-range validation, the no-op disable paths, and the CAP_SYS_RAWIO check; user port I/O remains unavailable.

The getpriority selector checks, Linux nice-value translation and setpriority
clamping are Rust.

Rust dispatches access, faccessat and faccessat2 to ext4 inode permission
checks, including real-ID versus filesystem-ID selection, final-symlink policy
and AT_EMPTY_PATH descriptor/current-directory handling.

The mincore address alignment, overflow-safe page rounding, range validation
and resident-vector copy-out are Rust; it reports which pages have a frame.

The close_range descriptor bounds and flag validation, range clamping,
close-on-exec marking and resource-aware descriptor release are Rust.

Rust validates and rounds ranges for msync, mlock, munlock, mlock2 and
mincore. Pages never lose their frames, so `mlock` only loads the range, and
munlock has no effect. mlockall only checks its flags and loads nothing. Rust
also handles madvise alignment checks and protection-key validation. Other
`madvise` hints than `MADV_DONTNEED` have no effect, and no protection keys are available.

Rust owns membarrier validation, supported-command queries and reset of the
private-expedited registration flag for each process.

The sched_rr_get_interval PID validation and zeroed 16-byte timespec copy-out
are Rust; the scheduler quantum remains zero in the current task model.

`fork`, `vfork` and the process forms of `clone` create processes
(`kernel/rust/src/process.rs`, [docs/ELF_LOADER.md](docs/ELF_LOADER.md)). A
child gets its parent's memory, of which a page is copied when one of them writes to it, or borrows it until it ends
after `vfork`, and shares the open files. Up to 1024 threads take turns on the
boot processor whenever a system call waits or yields, or a turn of about ten
milliseconds is over; the local APIC timer interrupts programs that make no
system calls. `wait4` and `waitid`
collect ended children, children of an ended process go to the first one, and
blocking reads and writes of pipes and eventfds wait for the other side. Up to
256 pipes and 256 eventfds can exist at once in the whole system. `epoll`
(`kernel/rust/src/syscall/epoll.rs`) watches them, the terminal and other
`epoll` instances, with level, edge and one-shot reports, and also `timerfd`
and `signalfd` (`kernel/rust/src/syscall/event_files.rs`, 32 in all). Unix
sockets (`kernel/rust/src/syscall/sockets.rs`, 64 in all) work as pairs and
with names, which are abstract or files that last until a restart. They pass open files and tell who sent something. Netlink sockets exist for news
about devices only. The
CPL3 `/init` probe checks separate and shared memory, a pipe wait and exit
status collection. Resource usage is reported as zero.

`rt_sigpending` reports the blocked signals that wait for the caller.

`clone` also creates threads, with the flags that `pthread_create` uses. They
share the memory, open files, working directory, ids and signal handlers of
their process, and each has its own number, registers, thread pointer, signal
mask, alternate stack and name. `exit` ends one thread, clears the word that
`set_tid_address` or `clone` named, wakes a waiter and marks the robust futexes
it holds; `exit_group`, a fatal signal and `execve` end all others
(`process/threads.rs`).

Futexes wait, wake, requeue and wake with an operation, with time limits and
bit sets, also across processes that share the memory. `futex_wait` and
`futex_wake` work alike. `futex_waitv` and `futex_requeue` only check their
arguments: nobody waits, so matching values time out. The thread probe on the
BusyBox disk checks all of this from user mode.

Rust routes signal calls and exit requests. It validates kill, tkill and
tgkill targets and permissions and sends signals to processes and groups. A
signal is acted on when its receiver leaves a system call or waits in one: it
is ignored, ends the process or runs a handler on the normal or alternate stack
(`process/signal_frame.rs`), which `rt_sigreturn` leaves with all registers
restored. Waiting calls end with EINTR or start again (`SA_RESTART`).
`rt_sigsuspend`, `ppoll` and `pselect6` use their own mask, and
`rt_sigtimedwait` takes a signal without a handler. An ended child sends
`SIGCHLD`; Ctrl-C, Ctrl-\ and window changes signal the foreground group and
the end of a session leader sends `SIGHUP`. A process that makes no system
calls is not interrupted, real-time signals do not queue, and nothing stops. Process reset clears the action table, mask
and alternate stack. The exit adapter restores a saved FS base, truncates the
exit status to eight bits, and prepares the CPL0 IRET frame in Rust; the
kernel-root exit trampoline performs the retained-root switch.

The sched_getaffinity PID/length validation, writable mask check and CPU-0
mask output are Rust.

The poll descriptor-array validation and readiness reporting for console,
ext4, eventfd and pipe descriptors are Rust. poll does not wait for its
timeout yet.

Rust dispatches the single-node `mbind`, `set_mempolicy`,
`get_mempolicy`, `set_mempolicy_home_node`, `migrate_pages` and
`move_pages` syscalls. It validates ranges, node masks, capabilities and
page-location arrays; task policy state is Rust-owned. Each readable page
reports node zero, each unreadable page reports `-EFAULT`, and a nonzero
target node reports `-ENODEV`.

The personality syscall's current-task 32-bit value, query sentinel and
previous-value return are Rust.

The sched_setaffinity PID/length validation, readable mask check and
CPU-0 membership test are Rust.

The sched_getscheduler and sched_getparam dispatch, PID validation,
current-policy read and zero static-priority copy-out are Rust.

The sched_setscheduler/sched_setparam dispatch, policy and priority validation,
parameter read, and current-policy update are Rust. getpriority/setpriority
dispatch and the per-process nice state are Rust.

The getitimer selector validation and zero-initialized 32-byte itimerval output
are Rust; no interval timer is armed in the current task model.

The sigaltstack stack_t validation, alias-safe old-stack snapshot and
alternate-stack state transitions are Rust.

The sched_get_priority_min/max policy validation and static Linux priority
bounds are Rust.

GOP framebuffer validation, the boot screen clear and the fixed startup
banner rasterizer are Rust.

The complete boot-continuity planner and inactive-root installer are Rust. Descriptor lookup, BootInfo/memory-map validation, linker-bound verification, kernel/AP/ACPI/framebuffer emission, target paging/cache policy, normalization, table estimation, per-page ownership validation, page commits, independent rewalk verification and partial-failure diagnostics are implemented in kernel/rust/src/boot_map.rs. The former NASM boot-map translation unit is removed from the build.

The AP long-mode landing sequence is Rust: CPU-local identity publication, descriptor installation, AP-local PAT/MTRR qualification, scheduler-frame initialization, ARRIVED publication and initial IRETQ restore. NASM retains only the entry jump shim.

The complete AP resource initializer and BSP runtime smoke are Rust. The
initializer owns the SysV64 control/state/stack/allocator preflight sequence,
active-root alias proofs, registry-capacity admission, and publication/zeroing
gate. The runtime smoke preserves allocator ownership, lock, zero-denial,
release and registry-rebase checks.

The `getcpu` CPU/node output handling, including per-pointer writable-range checks and zero-valued current CPU/node results, is Rust.

Rust dispatches getrlimit, setrlimit and prlimit64 to the existing resource
limit validators, using the current process stack size and fixed no-file limit.

The getrusage selector validation, complete writable-range check and zeroed 144-byte usage record are Rust.

The readv syscall dispatch, iovec validation, console EOF behavior, pipe scatter reads and regular-file ext4 reads are Rust. Regular-file vector reads preserve the shared open-description offset, per-vector range checks, partial-read results and atime updates; eventfd readv remains unsupported.

Files can be opened for appending (`O_APPEND`): each write goes to the end.

The `writev(2)` dispatch is Rust for console, pipe and regular-file descriptors. It validates
the complete iovec array and every non-empty source span before any output,
writes console vectors in order, and gathers pipe vectors while preserving
PIPE_BUF atomicity, short writes and SIGPIPE behavior. Eventfd
writev remains unsupported. Rust also dispatches preadv, pwritev, preadv2 and pwritev2. The v2 position=-1 forms reuse the Rust readv/writev implementations; other positional-vector requests preserve signed-offset and descriptor error ordering, returning EOPNOTSUPP for regular-file descriptors and ESPIPE for other open descriptor kinds.

The Linux `getrandom` flags, zero-count handling, RDRAND feature gate, capped user-range validation, bounded retries, partial-read behavior and little-endian buffer filling are Rust.

The UEFI loader is a Rust program (`boot/uefi/`). Unit tests run it against a
pretend firmware: loading, refusing bad files, and stopping the firmware.

The truncate and ftruncate syscall dispatch, signed-size checks, path
resolution, write-permission checks, descriptor validation and snapshot resize
calls are Rust. Size changes remain volatile; durable resize writeback is deferred.

## Still to build, in order

Each item starts when the one before it is done. Where an item needs
something from a later item, build that piece as part of the current item.

### 1. Debian userland boots to a login shell

The login works. **Test:** `make debian-test` boots a pinned, unmodified Debian
root filesystem under QEMU, logs in on the serial console and checks a shell
command's output ([docs/DEBIAN_TEST.md](docs/DEBIAN_TEST.md)). GitHub Actions
requires it for every change to the kernel.

These parts of a Linux userland are still missing. Later items need most of
them, so each is built with the first item that does:

- **Memory:** All programs together get up to 1 GiB. `MAP_SHARED` aliases 4 KiB-block ext4 snapshot frames for
  coherent shared I/O and writeback; resizing a
  file that a process has shared-mapped returns `EBUSY`. File contents
  share up to 256 MiB of memory; a changed file over 4 MiB cannot be written
  back. Still missing:
  growing a shared mapping with `mremap`; processes that use the same program or
  library each have their own copy of the pages they use; a program's file can be
  overwritten while it runs, and pages not read yet then have the new contents. A process that has more than 288 private file mappings cannot grow
  the others, and `MADV_DONTNEED` keeps their contents.
- **Processes:** `execve` of non-PIE dynamic programs and of set-user-ID
  files with their owner's rights;
  user processes on the other processors. The whole system can
  have 252 regular files and 64 directories open at once, but no more than
  about 500 different ones, because it keeps 512 files' metadata in memory.
- **Signals and terminals:** stopping and continuing processes (job control),
  the timers of `setitimer` that count processor time, `int3` as `SIGTRAP`.
- **`/dev`, `/proc`, `/sys`:** `ptmx`, changing the working directory to
  `/dev/input` or `/dev/dri`; in `/proc` ([docs/SYS.md](docs/SYS.md)) used processor
  time, `oom_score_adj`, `cgroup`, `ns` and `sys`; `/sys` beyond the screen and input
  devices; changing the working directory to `/proc` or `/sys`, and paths that go on
  behind links such as `/proc/self/cwd`; `mount` for all three; opening files with `O_PATH`
  that are not directories, except in `/sys` and `/proc`.
- **Files:** extended attributes (no file has any).
- **Threads and futex:** `clone3`, futexes with priority inheritance, wake-ups
  for `futex_waitv` and `futex_requeue`, `sched_getattr`,
  user and group ids and the priority of a single thread.
- **ext4 writes that change size:** create, extend and truncate files on disk
  (only in-place overwrite exists).

### 2. Input and display

The USB controller starts, and programs can read keyboards and mice from
`/dev/input/event0` to `event7`. They can be plugged in and pulled out at any
time. Only the first controller is started. A device whose endpoint reports an
error stays unused until it is plugged in again. Missing: hubs, the keyboard lights, more than the simple reports (extra keys of the SK-8165 keyboard and
buttons of the AW720M mouse).

Programs can draw through `/dev/dri/card0`: dumb buffers, also shared through
descriptors, the one mode that the firmware set, one plane, page flips and
partial updates (`make busybox-test` looks at the picture). The kernel copies
each picture to the firmware's frame buffer at once. Missing: atomic mode
setting, and a way to tell when the screen is refreshed, so flips can tear and
are not paced. How long a copy takes on the target PC has not been measured
([docs/SCREEN.md](docs/SCREEN.md)).

Programs look up the screen, keyboards and mice in `/sys`
([docs/SYS.md](docs/SYS.md)), and a netlink socket carries news about them, with
filters. Debian's udev service runs and marks input devices as keyboards and mice
for compositors (`make debian-test`). A device file can be opened with `O_PATH`,
and `/proc/self/fd/N` leads to an open file; `O_PATH` for ordinary files is missing.

The Wayland compositor weston runs with software drawing, as root, and shows the
window of a program that keeps drawing (`make debian-test` looks at the screen).
A keyboard or mouse can be taken away from a program (`EVIOCREVOKE`). Missing:
virtual terminals.

**Test:** a Wayland compositor (cage or weston) shows a window. This passes in
QEMU; on the target PC it has not been tried.

### 3. Networking

virtio-net, then the target PC's Realtek RTL8111/8168 (`10ec:8168`); TCP/IP,
sockets, DNS, TLS-capable. No Wi-Fi or Bluetooth.

The network cards of QEMU work, the kernel gets an address with DHCP, and programs
can use UDP and TCP, which is enough for `curl` to download with HTTPS
([docs/NETWORK.md](docs/NETWORK.md), `make debian-test`). The driver for the
target PC's card exists, but only the part that it shares with an older card in
QEMU was tested; it has never run on the target PC. Missing: IPv6, and telling
programs about the network card.

**Test:** `curl https://example.com` succeeds. This passes in QEMU; on the target PC
it has not been tried.

### 4. Firefox

Firefox shows a page from the network in a weston window and runs its script. It
runs as root and without its sandbox, because the kernel has no `seccomp` and no user
namespaces: it is not safe for browsing yet. Its settings and history last only until
the computer is turned off, and `fsync` fails for them, because new files are not
written to the disk. Without hardware virtualization it takes more than a minute to start.

**Test:** Firefox loads a page in QEMU (virtio-gpu, software rendering).
`make debian-test` does this.

### 5. Audio

USB Audio Class for the ROG Pelta dongle, PipeWire-compatible. **Test:** a
test tone plays through virtio-sound, then on the Pelta.

### 6. Discord

**Test:** Discord (Electron) reaches its login screen.

### 7. GPU acceleration

virtio-gpu Venus in QEMU, then NVIDIA's open kernel modules ported for the GTX
1660 SUPER. **Test:** `vkcube` renders and Mesa reports a hardware device.

### 8. Steam and Proton

**Test:** Steam starts and a Proton test game reaches its menu.

### 9. Target PC and installer

**Test:** Project Assembly installs from USB and boots to the desktop on the
HP Pavilion TG01-2260xt.

### 10. 1.0

**Test:** Aim Lab runs on the target PC.

## Known problems

- A file that grows cannot get longer than the largest free range of the 256 MiB
  that all files share, and new files are only in memory. Larger downloads fail.
- Pipes are slow: in QEMU 8 MB/s, because they hold only 4 KiB and the kernel
  changes between the programs each time.
- ext4 metadata reservation does not account for path depth. Syscall-entry
  reclamation keeps only a small fixed reserve, so a deep path or a
  multi-path operation can fill the 128-row table before the next clean
  boundary.
