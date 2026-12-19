# Project Assembly roadmap

## 1.0 goal

Install Project Assembly on a real x86-64 PC and use it as a normal desktop:
browse with Firefox, chat in Discord, and play Steam games such as Aim Lab.

## Strategy: run unmodified Linux applications

Firefox, Discord, Steam, and Proton are built for Linux. Project Assembly will
not port them. Instead its kernel implements the **Linux system-call ABI**, so
the stock Linux user space (C library, Mesa, a Wayland compositor, Firefox,
Discord, Steam, Proton) runs on it unmodified. FreeBSD runs Steam the same way
with its Linux compatibility layer. Hardware GPU support reuses Linux DRM
drivers through a compatibility shim, as FreeBSD's LinuxKPI does.

## Rust port (current priority, M635)

The owner moved Project Assembly to Rust in December 2026 (see the Languages
section of [docs/VISION.md](docs/VISION.md)). Every NASM kernel module is
rewritten in Rust before Stage 7 work continues. The kernel must keep booting
and every existing behavior, reference-model and QEMU test must keep passing
after each step. Lean proofs are no longer required and were removed in M635.

**Done when:** no `.asm` file remains in the repository (kernel, UEFI loader
and AP trampoline included; the test fixtures under `tools/fixtures/` are
user-space test programs and may stay), NASM is no longer needed to build the
kernel, every existing test passes, and `make busybox-test` passes on the
Rust kernel. Hardware-only instructions (port I/O, control registers,
interrupt/syscall entry, context switch, the real-mode AP trampoline) live in
Rust files as `asm!`, `global_asm!` or naked functions.

Port order (leaf modules first, so every step links against callers that are
still NASM):

1. M636: Rust toolchain in CI, the `kernel/rust` crate linked into the flat
   kernel image, and the first port (`kernel/bus/pcie_ecam_width.asm`).
2. PCIe ECAM helpers: `pcie_ecam_address`, `pcie_ecam_uc`,
   `pcie_ecam_ownership`, `lapic_ownership`, `pcie_ecam_auth`,
   `pcie_ecam_read`, `pci`. M648 ports the header and device probes of
   `pcie_ecam_read`. M655 moves the dword read transaction to Rust, leaving
   stack exclusions and register adaptation in the entry shim.
   M651 shares the selected MCFG aperture calculation across ECAM checks.
3. Firmware parsers: `acpi`, `mcfg`, `fadt`, `madt`, `memory_map`, `aml`.
   M654 ports UEFI ACPI range validation from `memory_map` to Rust.
4. Serial and CPU discovery: `serial`, `cpuid`, `apic`. M661 moves bounded COM1
   diagnostics and hexadecimal formatting to Rust.
5. Memory management: `page_allocator`, `page_access`, `cache_policy`,
   `direct_map`, `direct_map_install`, the `paging*` modules, `mmio_registry`,
   `boot_map`, `address_space_build`.
6. AP startup: `ap_trampoline_prepare`, `ap_trampoline_validate`,
   `ap_trampoline_resources` (the 16-bit trampoline moves in step 9).
7. Storage and executables: `ext4_extents`, `ext4_directory`,
   `ext4_namespace`, `elf64`.
8. Scheduler, descriptors and `entry.asm` (syscall layer, processes, startup),
   with the hardware entry stubs as naked functions or `global_asm!` in Rust.
9. Boot: the UEFI loader as a Rust `x86_64-unknown-uefi` program and the
   16-bit AP trampoline as `global_asm!` in a Rust file; NASM leaves the
   kernel build.

M653 ports the ECAM reader's fixed-record and ledger overlap checks.

M657 ports the usable physical-memory planner to Rust. M659 completes the
UEFI inventory entry and reservations, retiring `memory_map.asm`.

Record each step's status here and in its progress note.

M649 moves ECAM page-walk result and PAT selector checks to Rust.
M652 ports complete-leaf authorization, live UC validation and the volatile read.

Status: M636 adds the crate, toolchain and link step and ports
`pcie_ecam_width`. M637 ports `pcie_ecam_address`; M638 ports `pcie_ecam_uc`; M639 ports
`pcie_ecam_ownership`; M640 ports `lapic_ownership`; M641 ports the MCFG parser; M642 ports the
FADT parser; M643 ports ACPI discovery; M644 ports the MADT parser; M645 ports CPU discovery; M646 ports PCI
enumeration and the NVMe PCI helpers. M647 ports ECAM resource authorization.
M650 checks the live ECAM claim against the exact requested aperture in Rust.
M656 moves UEFI descriptor classification, range storage and byte totals to Rust.
M658 ports AML package lengths and NameStrings, keeping the carry-flag adapters.
M660 ports both walkers and the DSDT/SSDT inventory, retiring `aml.asm`.

M662 ports the read-only APIC INIT/SIPI command planner.

M664 ports the mapping publication policy gate (`paging_map_policy`).
M665 ports `ext4_directory` and adds the host Rust harness used by native
Python tests (`kernel/rust/host-harness`, `tools/rust_harness.py`).
M666 ports `ext4_extents` (extent lookup, inode record reader, block read
cache); naked entry shims pass the caller's RBX through to read callbacks.
M667 ports `paging_teardown` (the bounded retired-address-space teardown
controller) to `kernel/rust/src/mm/teardown.rs`.
M668 ports the `pcie_ecam_read` entry shims to `kernel/rust/src/bus/pcie_ecam_read.rs`.

## Stage 3 implementation sequence

M188 establishes bounded BSP TLB-IPI delivery and verifies real self-delivery.
M189 establishes bounded INIT assert/deassert delivery to an enabled AP while
leaving that AP waiting for SIPI. M190 adds bounded xAPIC/x2APIC SIPI delivery
for a READY mailbox published by the existing trampoline preparation helper.
M191 connects the allocator's AP resource reservation to startup and retains a
four-page stack plus the page-rounded CPU-local extent for the first enabled
non-BSP processor. The QEMU gate verifies both dedicated owner-ledger rows and
the matching APIC target. M192 maps the stack and CPU-local extent into the
private inactive kernel root, reserves the unmapped stack guard, verifies each
RW/NX/effective-WB translation, publishes per-page lifecycle rows, and
zero-initializes both extents through independently verified active-root
aliases. The QEMU gate ties the mapped APIC ID to the reservation and later
INIT target. M193 binds those resources to a kernel-owned AP entry, validates
the complete code/stack/CPU-local/image mapping contract, and publishes a
READY trampoline mailbox for the same APIC ID without sending SIPI. M194
sends the bounded SIPI pair through the validated xAPIC/x2APIC transport, then
requires the AP to reach long mode and publish a CPU-local ARRIVED tuple whose
APIC ID and launch/root generations match the READY mailbox. M195 installs a
private per-CPU GDT/TSS with three stack-backed ISTs and loads the shared
immutable IDT locally, verifying GDTR, TR, the TSS busy bit, and IDTR before
descriptor-ready publication. M196 installs the BSP's validated PAT and fixed/variable MTRR state on the AP
while caching is disabled, then enables normal caching and flushes local
translations. The AP-local qualification gate captures CPU features, active
paging, PAT, and MTRRs on the AP itself, compares them to the BSP snapshot, and
revalidates the complete code/stack/CPU-local mapping and ownership proof. BSP retains
the mutation lock through this proof and releases it only after matching
cache-qualified arrival. M197 initializes an AP-local scheduler context after
cache and descriptor qualification, records its idle entry and retained stack,
and leaves it explicitly OFFLINE with no current thread or timer ticks. M198 builds a real normalized IRET frame for the AP's initial idle thread
on its private RSP0 stack slice, enters it with IRETQ and IF clear, and waits
for the AP to publish RUNNING before BSP accepts startup. M199 installs the write-once TLB-IPI transport before requesting admission;
the AP calls the guarded paging_smp_cpu_online path with IF clear, publishes
its active root, then enables interrupts. BSP verifies the AP's interrupt-ready
state and the online count of two. M200 performs a bounded GLOBAL TLB
invalidation through the real TLB-IPI vector, verifies the AP's matching
request/acknowledgement generation and empty pending barrier, and only then
starts the BSP scheduler. The AP remains in its idle thread; M201 starts a dedicated periodic local-APIC
timer on vector 33 and requires a real nonzero AP tick before BSP scheduler
startup. The AP timer ISR is isolated from the BSP scheduler switch-frame
state. Per-CPU preemptive dispatch and admission of every QEMU vCPU remain.
M202 gives the first admitted AP two private worker stacks and CPU-local
thread-frame slots. Its vector-33 callback saves the interrupted AP frame and
publishes the other AP thread's frame; the AP ISR restores only through the
per-CPU pending-frame field. BSP waits for both AP worker counters and multiple
switches, and QEMU checks that the scheduler marker's APIC ID matches online
admission. M203 reserves separate six-page stacks and CPU-local extents for
every enabled non-BSP MADT processor, retaining one owner-ledger pair per AP
before page-access initialization seals the allocator generation. QEMU uses
four vCPUs and requires three distinct AP reservations. M204 maps, launches,
admits, and enables preemptive dispatch on every AP; the Stage 3 done-when
test requires every QEMU vCPU online and running threads.

## Stage 4 implementation sequence

M205 validates bounded static x86-64 ELF64 ET_EXEC images and builds a
kernel-owned PT_LOAD load plan. It rejects malformed or out-of-image headers,
unsupported interpreter/dynamic/TLS segments, non-user virtual ranges,
writable-executable segments, overlapping PT_LOAD ranges, and entry points
outside executable segments. The QEMU smoke accepts a valid static fixture and
rejects a truncated image.

M206 converts the validated byte plan into bounded, disjoint 4-KiB user-page
extents. It retains each segment's file and memory byte ranges, first-page
offset, and page count, derives user/write/NX policy, and rejects segments
whose rounded page ranges overlap (even when the byte ranges do not). The
plan is limited to 65,536 pages. QEMU verifies an RX file-backed segment, an
RW BSS-only segment, and fail-closed rejection of byte-disjoint segments that
share one page. M206 does not allocate or map the ELF page plan; it performs
no file copying, BSS zeroing, process creation, user-stack setup, or CPL3
transition.

M207 exercises actual user-accessible page-table leaves in the private
inactive root. Two pages form an RX user range (U/S=1, R/W=0, NX=0), and two
pages form a disjoint RW+NX user range (U/S=1, R/W=1, NX=1). The kernel
verifies each physical translation, leaf bit, and effective permission after
the walk through all ancestors. Both exact policy ranges are registered in
the address-space ledger, then fully unmapped; the shared child tables are
reclaimed while the data pages and inactive root remain owned. The QEMU READY
gate requires the explicit permission-verification marker. This is a mapping
backend qualification step: it still does not map the M206 ELF descriptors,
copy ELF bytes, zero BSS, create a process, or enter CPL3.

M208 consumes the validated M206 page plan and materializes its file-backed
and zero-fill memory extents in allocator-owned physical pages. For each
segment, the kernel allocates a distinct contiguous extent with owner
PAGE_OWNER_USER_IMAGE, resolves the full range through the installed kernel
direct map, and verifies the live supervisor RW+NX translation and WB cache
policy. It registers generation-bound writable aliases, zeroes all allocated
pages, copies exactly p_filesz bytes at the first-page offset, and checks the
copied bytes plus the BSS suffix and page padding remain correct. QEMU startup
executes this real assembly path against a two-segment static ELF fixture and
requires its success marker. The backing remains supervisor-only: M208 does
not publish user PTEs, create a process, or enter CPL3.

M209 maps each materialized physical extent at its ELF virtual-page base
in a separate, registered but inactive process root using the exact RX or
RW+NX user policy from the page plan. Startup verifies every physical
translation, leaf bit, effective permission through all ancestors, and exact
address-space ledger row. It then retires the process root, unmaps all image
pages, reclaims every child table and the empty root page, verifies the ELF
virtual pages are absent from the active kernel root, and rebuilds
PAGE_ACCESS_INFO for the retained image frames at the current allocator
generation. QEMU requires the full mapping/teardown success marker. The kernel
CR3 is never changed and M209 does not enter CPL3.

M210 prepares the guarded user stack, System V AMD64 initial process stack,
DPL3 descriptors and TSS RSP0 state, then retains a process root containing
the user image/stack and verified supervisor direct-map and boot-continuity
mappings.

M211 adds a one-shot CPL3 entry/exit smoke against that retained root. The
fixed ET_EXEC fixture invokes only vector `0x80` with exit value 42. Its
interrupt handler validates the saved privilege frame and redirects IRETQ to a
CPL0 continuation; after interrupt context has ended, that continuation
switches back to the kernel root through the root inventory, performs the
required PCID-0 CR3/PGE flush, and rebases the BSP's CPU-root record. This
transition is restricted to a sole online BSP with no TLB-IPI sender. The
process state remains not activation-ready for general scheduling, and no
general syscall ABI is exposed.

M212 changes the fixed static fixture to issue a bounded write request for
the exact `hello\r\n` buffer embedded in its user RX segment, then an exit
request with status 42. The vector-0x80 handler rejects all other pointers,
lengths, return sites, duplicate writes, and out-of-order exit calls. QEMU
READY now requires the literal output before the CPL3 round-trip and hello/exit
proof markers. This remains a fixture-only ABI; it is not the Linux syscall
ABI, a general user-buffer writer, or a process scheduler.

M213 makes the CPL3 fixture check the return value from its write
operation before it can request exit: EAX must equal seven, otherwise the
user code executes `UD2`. The exit interrupt's expected return RIP is moved
to the exact post-check address and is asserted by the ELF reference tests.
This exercises the real user-visible syscall return path, rather than only
checking the returned count in a host model.

M214 adds a separate QEMU negative boot for that check. It copies the
built ESP into a temporary tree and changes only the fixture's comparison
immediate from seven to six. The normal kernel still returns seven, so CPL3
must execute UD2. The harness requires the earlier stack proof and hello
output, then exception vector 6 at user RIP 0x400016, and rejects any successful
exit marker. The original build ESP remains untouched. This test is run only
after the normal successful QEMU boot.

M215 proves that this #UD was delivered from user mode: the fatal
exception path prints the saved CS selector and the negative boot requires
selector 0x23 (RPL 3), as well as vector 6 and user RIP 0x400016. A ring-0
selector, missing CS diagnostic, or wrong selector fails the test. The new
message is covered by the candidate-process-root supervisor RO/NX fault-path
audit; the normal syscall/exit fixture is unchanged.

M216 adds a second negative QEMU boot that changes only the embedded
exit argument in a private ESP copy from 42 to 43. The kernel must reject the
invalid status and return to the fixture's trailing UD2 at user RIP 0x400024.
The validator requires the user stack proof, literal hello output, vector 6,
saved RIP 0x400024, and saved CS selector 0x23 (RPL 3). It rejects the normal
CPL3/exit success markers and requires QEMU to remain in the fatal halt loop.
The normal build image is not patched. This runtime check covers the fixed
status-42 exit guard independently from the M214 bad-write-count check.

Stage 4 remains incomplete until the automated QEMU boot test confirms that a
static ELF prints "hello" and exits.

## Stage 7 status and next steps (M610)

Stage 7 is the current stage after the Rust port. Its done-when test is **an unmodified Debian
userland boots to a login shell** under QEMU. Stage 6 ended with one static
process: the kernel starts `/init` (an ELF or a `#!` script) from a bounded
ext4 snapshot, and BusyBox `sh` runs a script made of shell builtins. A
Debian userland needs much more, in roughly this order:

1. **Add the Stage 7 test first.** Build a pinned, reproducible minimal
   Debian root filesystem image and a QEMU test that boots it, waits for a
   `login:` prompt on the serial console, logs in and checks a shell command's
   output. Record its baseline; like `make busybox-test`, it passes only when
   the whole sequence works. M473 adds `make debian-fixture` and
   `make debian-test` (see [Stage 7 fixture](docs/DEBIAN_TEST.md)).
   M474 keeps the image outside transactional native builds and adds
   an optional CI step for a prebuilt image. The first measured baseline
   is `KERNEL_FATAL`: the CPL3 probe assumed root link counts of 3 or 5,
   while the Debian root reports 18. M590 makes the fixture builder count
   immediate root child directories, adds mkfs-created lost+found and the
   two dot entries, and compares that value with debugfs' on-disk root
   inode link count. The CPL3 probe accepts 3 through 18 so both the Debian
   and small QEMU fixtures remain supported. M595 builds the pinned
   fixture on hosted CI using the Debian archive keyring. The first corrected
   run reaches `/init` but the static-only ELF loader returns
   `ELF64_STATUS_UNSUPPORTED` (serial status `0x403`) before login.
   M596 inspects the actual `/sbin/init` and `PT_INTERP` dynamic-linker
   images, including whether init is a PIE `ET_DYN` image. Pull the
   dynamic-linking prerequisite forward from item 4: support an `ET_EXEC`
   or PIE `ET_DYN` main image, load the declared `ET_DYN` interpreter,
   preserve the main executable's entry and program-header metadata, and
   pass a nonzero `AT_BASE` before continuing with dynamic-linker syscalls
   and shared-library mapping. M597 adds a bounded ET_DYN load bias and
   rebased PT_LOAD plan, records PT_INTERP/PT_DYNAMIC extents, and exercises
   the linked byte/page planner with a synthetic PIE fixture during Stage 7
   boot. The main ET_DYN image is still deliberately not entered: the
   interpreter must first be loaded into a separate range and AT_BASE
   published. M598 certifies the existing linked instruction that writes the
   zero AT_BASE value as a prerequisite for changing the stack ABI. M599 adds
   the interpreter-base field to the exec-argument ABI and proves the linked
   load/store path that publishes it as AT_BASE; the current static caller
   still supplies zero. M600 copies the parser-validated PT_INTERP path into a
   bounded kernel-owned buffer and tests that path on the linked QEMU init
   path. M601 resolves it through ext4, checks executable regular-file
   permissions, materializes and parses a separate ET_DYN/PT_DYNAMIC plan,
   rejects nested interpreters, and verifies the combined segment capacity.
   M602 places the validated interpreter at a fixed, max-alignment-compatible
   arena above the main PIE and its 256-page brk heap, below the mmap arena.
   M603 appends the main process heap/stack/mmap reserves, builds its page
   plan, and combines it with the separately rebased interpreter page plan.
   The linked synthetic QEMU case rejects cross-image page overlap and the
   real dynamic-init path reaches combined-plan status `0x483`. M604 adds a
   source-image index to each page descriptor and materializes both images'
   backing in one allocator-generation/page-access registry operation. It
   validates each source's independent file bounds, exact copied bytes, BSS,
   prefix and page padding; the real dynamic-init path reaches status
   `0x484` after successful population. M605 builds the main executable's
   Linux initial stack over the combined backing and maps the main image,
   interpreter, heap, stack and mmap reserve into one verified inactive
   process root, then seals its mapping ledger. M605 certifies the linked
   instruction that keeps AT_BASE zero. M606 parses bounded DT_RELA tables
   for both images, preflights every symbol-free R_X86_64_RELATIVE entry,
   rejects duplicate targets and unsupported REL/RELR/PLT formats, and
   applies the rebased values only through the exact owner-verified writable
   page-access alias while allocator mutations are locked. The synthetic
   dynamic-init path reaches `0x48E`. M607 publishes the interpreter load
   bias as nonzero `AT_BASE`, retains the main executable's entry as
   `AT_ENTRY`, selects the validated interpreter entry for CPL3 and runs a
   synthetic interpreter that checks both auxv values before exiting.
   M608 extends the pinned Debian ELF inspector to inventory DT_NEEDED,
   DT_RELA and DT_JMPREL relocation types, dynamic symbol-table/hash metadata,
   REL/RELR/TEXTREL use and PT_TLS for both /sbin/init and ld-linux. It adds
   bounded malformed-table regressions and prints the measured contract when
   the pinned fixture is built. This is inspection only: no new relocation or
   shared-library execution is claimed. Symbol resolution, GLOB_DAT/JUMP_SLOT,
   PLT binding and shared-library mapping remain unsupported. The optional
   Debian login-shell acceptance test has not been rerun. M609 runs the
   bounded inspector against the pinned Debian fixture: /sbin/init is PIE
   ET_DYN with libselinux.so.1/libc.so.6 dependencies, 27 RELATIVE, 5 GLOB_DAT
   and 104 JUMP_SLOT relocations; ld-linux has one IRELATIVE, four JUMP_SLOT
   and RELR metadata. The opt-in QEMU login-shell diagnostic still stops at
   init startup with status 0x58F; this is not a passing Stage 7 test.
2. **Storage at Debian scale.** The ext4 snapshot is a 4 MiB arena with at
   most 128 nodes; a minimal Debian root has thousands of files. Replace it
   with on-demand inode, directory and block reads behind a page cache.
   M475 demand-reads the primary group-descriptor block needed for an inode,
   retaining one cached descriptor page. M476 streams the bootstrap root
   lookup one block at a time without the 16-block directory cache limit.
   M477 adds a four-page demand-read cache shared by inode, extent and
   directory/data reads, invalidated before all NVMe writes. Verification
   reads bypass it. M478 implements inode-backed byte-range reads, with
   sparse holes, EOF clipping and 64-bit offsets, used by the existing
   regular-file snapshot fill. M479 routes clean regular-file read/pread64
   through the inode-backed reader using tracked kernel-root switches and
   a bounded bounce page. M480 mounts regular-file metadata without data
   reservations and reads unmaterialized files directly even after other
   RAM mutations. Writes, resize and executable loading materialize only
   their selected file. M481 removes the separate 16-block directory ceiling from mount,
   record validation and mutation; the shared arena is still bounded.
   M482 resolves clean path components directly through streamed directory
   blocks, switching to the kernel root for the walk. Dirty namespace
   lookup retains the RAM view. M483 shares the inode metadata decoder
   with a clean-walk missing regular-row discovery path, including
   canonical dirent and alias accounting. M484 retries capacity-limited
   mounts with typed regular-file rows deferred, discovers them for
   clean and dirty walks, and checks pinned dirents before volatile inode
   allocation. M485 reclaims clean unbacked regular rows at syscall
   boundaries while retaining open-file rows and reusing stable holes.
   Dirty/materialized rows remain pinned. M486 streams clean getdents64
   and directory seek validation with one bounded bounce block and
   tracked root switches. M487 separates validated original-directory materialization from pointer publication and tests streamed reads with no RAM backing. Directory and symlink mounting is still eager;
   M488 replaces canonical dirent pointers with parent-relative cookies, resolved
   against current backing. M489 resolves clean canonical names from the
   original directory block for getcwd, with no parent RAM dependency.
   M490 scans RAM or original directory records for regular-row discovery
   and volatile inode-number exclusion. M491 streams mount queueing and
   sparse-row validation and provides an explicit metadata-only directory
   builder. M492 integrates on-demand directory materialization into create,
   unlink, link, rename and rmdir. M493 supports mixed backed/unbacked path
   lookup, directory enumeration/seek and canonical names after unrelated RAM
   edits. M494 enables deferred directory backing in the kernel's complete-row
   and sparse-row mount modes, retaining metadata-only writeback. M495 adds
   transactional demand discovery for directory rows and a gated path mode.
   M496 streams original symlink targets for path expansion and readlink.
   M497 exhaustively checks the bounded parent-first directory-discovery
   domain (16 rooted trees, 108 traces, 324 transitions across block sizes).
   M498 adds metadata-only symlink mount variants and gated discovery of
   absent symlink rows. M499 expands bounded directory verification to
   five inodes (1,728 traces, 6,912 transitions across block sizes).
   M500 enables metadata-only kernel mounts and unbacked symlink metadata
   writeback. M501 mounts only the root metadata row, discovers regular,
   directory and symlink rows on demand, and treats inode i_links_count as
   the global reference count for non-directory aliases even when their
   parent rows are not cached. Discovery rejects observed aliases exceeding
   that count; directory rows retain one canonical parent and validate dot
   and dot-dot. At clean syscall boundaries the kernel reclaims unbacked
   regular/symlink rows, then leaf directories, while pinning cwd, both
   descriptor classes, materialized/dirty rows and every live parent chain.
   Row addresses remain stable and the 128-entry table becomes a bounded
   working set rather than a mount-time filesystem-size limit. Materialized
   data and the 4 MiB arena remain bounded. The Debian mount reached
   the CPL3 probe with two inodes loaded. Stage 7 is not complete.
   M502 established the abstract reference/reclamation model and mandatory
   proof checks. M503 specifies directory validation. M504–M508 prove the
   component checks and compose them for one record. M509 connects those
   components to the entry guards and whole scan. The loop checks every
   record after a cursor match and rejects malformed tails.
   M510 ties the linked bytes of `ext4_validate_directory` to a typed listing
   and checks jumps and stack layout. M511 proves value-level execution of
   the linked TEST/JZ null-pointer guard and MOV/ADD/JC exclusive-end overflow
   guard, tied to M509's `addCarry64` predicate. M512 extends the interpreter
   through the EDX block-size range and power-of-two checks and proves that
   the actual listing reaches scan setup exactly when M509's
   `ext4BlockGuard` accepts. M513 adds value-level execution of the linked RSI 4 MiB cache-size compare/JA
   guard, connecting its fallthrough to the overflow-check entry exactly when
   `size ≤ 4194304`. M514 proves the linked R8D FILETYPE CMP/JA guard reaches
   the prologue exactly for flag values 0 and 1. M515 models the three linked
   callee-saved pushes, their abstract saved-value stack and RSP adjustment,
   then proves EBP/R10 initialization and the resulting SysV stack alignment.
   M516 proves that the linked success epilogue restores R12/RBP/RBX
   and RSP, returns status 2 in RAX, and that the pre-prologue invalid path
   returns status 1. M517 executes the linked first record-loop prelude:
   cursor comparison, conditional EBP status reset, and the empty-directory
   branch. M518 executes the linked eight-instruction remaining-in-block
   macro and proves its RBX result equals the bounded directory/block span.
   M519 proves the linked eight-byte header guard and record address,
   with header address bounds conditional on the exact remaining span.
   M520 generalizes the linked macro to every in-range offset and composes
   it with the header guard, deriving the exact-span premise. M521 models checked snapshot byte reads and the two linked MOVZX header loads,
   deriving their pointer and bounds from accepted header execution. M522
   executes the linked legacy/FILETYPE name-length decoder and record-length
   geometry, including the exact legacy checksum-tail exception. M523 proves
   the linked deleted-entry branch, unsigned metadata checks, reverse name
   loop, and bounds for each name byte. M524 proves one linked record
   from span calculation to rejection or aligned advancement through the
   loop back edge. M525 proves the linked scan through .done, including
   the first malformed record after a cursor match and the EOF test.
   M526 composes the prologue, scan and epilogue up to RET. M527 connects
   the linked entry guard sequence to the ABI predicate. M528 composes
   the complete entry-to-RET paths and ABI result, with an abstract stack
   and conditional buffer correspondence. M529 links the original-directory
   caller's frame, stream-context construction, BSS scratch-page LEA and
   validator argument/CALL windows to the kernel image. It derives the
   one-block validator input contract and composes it with M528. The runtime
   BSS mapping, kernel-stack mapping, successful block-copy callback and
   callback-written bytes remain assumptions; the alternate materialized
   directory caller is not covered. M530 proves the linked kernel-data call and
   rounded section bounds cover the scratch page at the planning boundary.
   M531 proves the linked final range call and modeled publication tail,
   conditional on the earlier descriptor/cache/address guards and abstract
   nonaliasing record memory. M532 models the linked range entry guards,
   including width and permission checks, and composes with publication.
   M533 certifies the frame and return and proves address-indexed QWORD
   save/restore and return-word preservation under nonwrapping/alignment
   and frame-preservation premises. M534 refines the linked publication
   stores to byte encodings and derives frame preservation from disjoint
   count, record and stack intervals. M535 proves little-endian value
   reconstruction, byte-level PUSH/POP/RET correspondence and the count
   load, composing with publication under full array/frame separation.
   M536 checks the linked startup BSS allocation bounds and derives the
   publication count/array/frame separation from actual allocation geometry
   given the runtime context pointers and stack-position premises. M537
   certifies the startup output-pointer/capacity/flags initialization and
   planner CALL setup, proving the initialized byte-level context fields.
   M538 derives preservation of all context bytes across the certified
   emitter save/publication/return slices from linked allocation geometry.
   M539 certifies the complete planner range-overlap helper and proves its
   clear/overlap/overflow returns, including the three checks among the
   startup context, plan and output array. M540 certifies those three CALL
   sites and their modeled argument setup and success/rejection branches.
   M541 certifies the first 120 linked bytes of boot_map_plan_build: entry
   guards, the six-register frame, initial context loads, plan-pointer checks
   and the saved plan local. The model proves the accepted path and frame
   alignment under explicit stack and mapped-context premises. M542 certifies
   the next 204 linked bytes: four source-record pointer guards and extent
   checks, range-array pointer validation, the minimum-capacity check,
   capacity-times-24 multiplication and checked exclusive-end calculation.
   It connects the resulting array bounds to M540's static call inputs under
   explicit allocation-layout premises.
   M543 certifies the remaining eight overlap CALL sites: the saved plan
   against four source records, then the output range array against those
   same four records. All eight helper calls and their context-rejection
   branches are bound to the linked kernel.
   M544 certifies the next 196 linked bytes from planner PC 0x2b0 through
   PC 0x374. It validates the BootInfo magic, version, size and reserved
   fields; UEFI descriptor version and size bounds; nonzero map pointer,
   nonzero map size and the 1 MiB limit; checked exclusive-end arithmetic;
   raw-map start/end stack locals; exact descriptor-size divisibility; and
   agreement with the memory-map descriptor count. All 13 conditional
   branches are bound to their linked input, descriptor, overflow or
   memory-map rejection labels.
   M545 adds the 244-byte raw-map overlap call group, binding seven CALLs
   and seven rejection branches and proving ordered helper outcomes and
   the saved raw-map extent from M544. M546 adds the 136-byte descriptor-array
   validation and checked bounds stores, with ten rejection targets. M547
   binds the two descriptor-array overlap CALLs and both TEST/JNZ rejection
   branches to the linked helper and saved locals. M548 certifies the paging
   metadata block: supported flags, four/five-level mode, VA width, LA57,
   physical width, ten rejection details, 22 control-flow edges and 15
   diagnostic stores. M549 certifies cache/PAT and CR0 policy, the checked
   kernel-image extent and saved endpoint, including eight rejection
   branches and two linker-relative LEAs. M550 certifies plan/output range
   initialization, including both REP STOSQ spans and three field stores.
   M551 certifies four kernel-section emission call setups, 20 relative
   targets and ordered short-circuit outcomes. M552 certifies the BootInfo
   page descriptor/cache/range emission sequence and its four rejection
   branches. M553 certifies the raw memory-map rounded extent, two carry
   guards and emission sequence. M554 certifies optional SIPI/AP trampoline
   page validation and emission. M555 certifies the ACPI descriptor loop,
   including bounds, selection, extent guards and callback sequencing.
   M556 certifies the framebuffer mapping sequence, including the no-overlap
   fallback, UC validation and publication. M557 certifies normalization and
   table-estimation call sequencing, diagnostic publication and planner sealing.
   M558 certifies the common rejection dispatcher and epilogue, completing
   contiguous planner byte certificates under stated refinement premises.
   M559 certifies descriptor lookup preflight and diagnostic initialization.
   M560 certifies the descriptor scan, overlap diagnostics and helper return.
   M561 certifies the WB cache wrapper's guards, rejection and tail transfer.
   M562 certifies the WB range entry frame and initial input/metadata guards.
   M563 certifies the CR0/width guards, physical-limit local and PAT setup.
   M564 certifies the PAT validation loop, WC trampoline and live PAT read.
   M565 certifies MTRR default-type/capability guards and the WC branch.
   M566 certifies variable-array storage/disjointness guards and local stores.
   M567 certifies the optional fixed MTRR type scan and WC guard.
   M568 certifies normalized variable MTRR record guards and the scan.
   M569 certifies requested-range guards and conditional segment-loop progression.
   M570 certifies WB error dispatch and saved-frame return.
   M571 certifies the UC entry and input/metadata guards.
   M572 certifies UC CR0, width and endpoint checks.
   M573 certifies UC live PAT validation and return.
   M574 certifies segment helper entry and initial routing.
   M575 corrects fixed low-slot selection and certifies the fixed branches and extraction.
   M576 certifies variable scan entry and half-open row membership.
   M577 certifies the matching-range overlap decisions and match count.
   M578 certifies boundary updates, loop backedge and variable exits.
   M579 certifies the five-register helper return and saved-span restoration.
   M580 composes the variable traversal and conditional per-tick saved-span integrity.
   M581 derives stable frame geometry, saved-span induction and a bounded backedge trace.
   M582 proves matching-width totality and count+1 fuel sufficiency under explicit byte, width and separation premises.
   M583 composes the linked variable route, count-bounded traversal and
   certified epilogue, proving saved-register and return-word restoration
   under explicit byte-validity, stack, width and output-separation premises.
   Fixed-MTRR paths and caller-derived memory/provenance premises remain open.
   M584 certifies the linked 32-byte cache-policy capture prologue, six
   callee-saved pushes, 144-byte local reservation and argument-register
   binding. M585 certifies the four pointer null/alignment guards, capacity
   bounds and initial local zero store. Normalization remains open.
   M586 certifies capture pointer extents and all six pairwise disjointness
   checks. M587 certifies the linked MSR/MTRR/PAT feature checks, paging-valid
   flag and CPU/paging physical-address-width agreement. M588 certifies the
   live CR0 PG/CD/NW checks and initial cache-info/range-array writes.
   M590 validates the pinned Debian root i_links_count against the actual
   immediate child-directory set at fixture construction, and broadens the
   CPL3 probe to accept that verified count alongside smaller QEMU fixtures.
   M591 certifies the linked variable-MTRR slot index, both RDMSR reads,
   raw base/mask reconstruction and valid-bit skip/normalize branch.
   M592 covers mask legality, direct memory-type dispatch, canonical
   mask and size checks, base alignment and the exclusive physical limit.
   M594 composes the fixed-MTRR selection path through its linked epilogue,
   preserving the saved span and publishing the next boundary under explicit
   stack, memory-separation and mask-rounding premises. Caller-derived
   provenance, WC capability handling, range publication, loop progression,
   live re-walk, block-copy semantics, alternate caller/direct-map arena
   provenance, reference updates, pinning and reclamation remain open.
3. **Processes.** `fork`/`vfork`/`clone` with copied or copy-on-write address
   spaces and descriptor tables; `execve` from a running process, reusing
   `kernel_run_init`'s pipeline and `#!` handling; `wait4`/`waitid`,
   `exit_group` reaping, real PIDs and `getppid`; user processes on the
   scheduler.

M610 begins the process work by introducing an explicit init-task identity
record and routing getpid/gettid/getppid/getpgrp/getpgid/getsid through it.
The record is still single-task and immutable; fork/clone, mutable PID
allocation, wait/reap and scheduling remain future work.
4. **Dynamic linking.** `PT_INTERP`: map `ld-linux-x86-64.so.2` and pass
   `AT_BASE`; file-backed `mmap` (`MAP_PRIVATE` and `MAP_SHARED`,
   `PROT_EXEC`), `mprotect`, and `munmap` that frees pages.
5. **Signals and terminals.** Delivery with a signal frame and
   `rt_sigreturn`, `SIGCHLD`, `SIGINT`/`SIGTSTP` from the console, process
   groups, sessions and a controlling terminal for the login shell.
6. **`/dev`, `/proc` and `/sys`.** Console, tty, `null`, `zero`, `urandom`
   and `ptmx` devices; `/proc/self`, per-PID directories, `mounts`, `cpuinfo`,
   `meminfo` and `stat`; a minimal `/sys`; and `mount` for them.
7. **Threads and futex.** `clone` with `CLONE_VM`/`CLONE_THREAD`/`CLONE_SETTLS`,
   real futex wait and wake, and `set_tid_address` clearing on exit.

## Stage 6 record (done in M472)

Stage 6 is done: M472 passed its done-when test, **a static BusyBox shell
runs scripted commands** under QEMU. This section records how it got there;
current work is in "Stage 7 status and next steps" above. M384 adds the pinned BusyBox source/build and ext4 NVMe image. M385 adds read-only
`open`/`openat(AT_FDCWD)` and a byte-for-byte CPL3 read of ext4 `/hello.txt`.
M386 adds `lseek` for that regular-file descriptor and verifies a seek-to-start
reread from CPL3. M387 adds `fstat` using the cached ext4 inode metadata. M388
validates inode 2 as a directory and parses every dirent in the first root
block, rejecting malformed record chains. M389 maps logical blocks through
multiple initialized extents in an inline depth-zero extent leaf, including
sparse holes. M390 adds path-based `stat`, `lstat`, and nonempty-path
`newfstatat` for `/hello.txt` (or root-relative `hello.txt`); `AT_EMPTY_PATH`
works for open descriptors and accepts a NULL pathname. M391 opens the root
directory as a reference-counted fd, resolves `openat` relative to it,
generalizes path `stat`/`newfstatat`/`statx` over the cached root block, and
adds `getdents64` and directory `lseek` for that single block. It also resolves
`AT_EMPTY_PATH` on `AT_FDCWD` to the root cwd. M392 restores the QEMU 10
NVMe boot path and the static BusyBox fixture build with current Linux headers.
M393 walks inline and indexed ext4 extent trees with a five-level depth
limit. M394 validates and enumerates up to 16 mapped blocks of the root
directory and shares byte cookies between duplicated descriptors. M395 snapshots
nested directories, files and symlinks in verified driver-owned memory.
The CPL3 read uses the snapshot, while path syscalls still expose only
the root and one file. M396 adds `ext4_namespace_lookup`, a Linux-style path
walk over the snapshot with dot components, parents and symlinks. M397
routes the stat-family path syscalls through it.
The BusyBox test reports `BUSYBOX_NOT_RUN` pending path traversal and
ext4-backed execution.

What exists: the SYSCALL entry (M227) and a dispatcher in
`kernel/entry.asm` (`.sys_*` handlers) mirrored by
`tools/elf64_model.py` (`BootstrapSyscallState.dispatch`) with tests in
`tools/test_elf64.py`. M228-M383 cover a few hundred Linux syscall numbers, but
most of them only validate arguments and return the Linux error for a feature
that does not exist (no sockets, no IPC, no xattrs, no epoll, no inotify).
There is one static process, fds 0-2 are the console, and pipes exist.

**Do not add more error-only syscall stubs.** They do not move the
done-when test. Work on the real gaps, in this order:

1. **Advance the BusyBox boot test.** Run `make busybox-fixture` to build the
   pinned static x86-64 BusyBox 1.37.0 and create a separate ext4 NVMe image
   containing `/bin/busybox` and `/tests/busybox.sh`. Run
   `make busybox-test` to boot that image and require the script's ordered
   serial markers. Its known baseline is `BUSYBOX_NOT_RUN`; each following
   slice should make the shell run further, and the test must not be treated
   as passing until all script markers appear. The script uses only the ash
   builtins `echo` and `test`, so the shell itself needs no `fork` or
   `execve`. M470 starts `/init` from the snapshot, M471 accepts BusyBox's
   GNU OS/ABI byte, and M472 adds `#!` scripts and gives the image an `/init`
   that runs the test script; the test passes.
2. **Files from ext4.** M385 opens and reads only `/hello.txt` through a cached
   one-file path, with shared open-file offsets and descriptor lifetime. M386
   adds `SEEK_SET`/`SEEK_CUR`/`SEEK_END` and M387 adds `fstat` metadata for that
   file. M388 validates the root inode and first-block dirent chain. M389
   generalizes logical block lookup across initialized extents in an inline
   depth-zero extent leaf. M390
   resolves `stat`/`lstat` and nonempty-path `newfstatat` for cached
   `/hello.txt`, preserving `AT_EMPTY_PATH` for open descriptors. M391 adds root directory
   descriptors, `openat` relative to them, root-path stat and single-block
   `getdents64`. M393 adds indexed extent lookup. M394 implements multi-block
   directory iteration. M395 builds the bounded ext4 namespace. M396 resolves paths against it
   and M397 uses it for stat-family syscalls. M398 opens regular files at any
   snapshot path with per-description row pointers, including positional reads.
   The native build and boot workflow passed for M398. M399 opens
   nested directories with independent open descriptions, shared dup cookies,
   relative lookup, enumeration and stat. M400 tracks the current directory
   of the bootstrap process and implements chdir/fchdir/getcwd. M401 implements
   write/pwrite64 within existing logical file lengths in RAM. M402 adds
   bounded growth and truncation, including O_TRUNC. M403 creates regular
   files in existing directory slack, with O_CREAT/O_EXCL and creat. M404
   expands full directories within the bounded arena. M405 unlinks regular
   files and symlinks without invalidating open descriptions. M406 creates
   directories with mkdir/mkdirat, dot entries, and parent link counts.
   M407 removes empty directories with rmdir and unlinkat(AT_REMOVEDIR).
   M408 reuses detached inode rows after all descriptor, cwd and directory
   ancestry pins are gone. M409 retains and reuses detached backing reservations
   with zero-filled new file contents and initialized directory blocks. M410
   reuses contiguous superseded relocation ranges for later growth. M411
   integrates reclaimed ranges with directory creation and transactionally
   preflights parent relocation and child backing. M412 renames regular-file
   and symlink names, including replacement and RENAME_NOREPLACE. M413 moves
   directories with cycle prevention, empty-directory replacement, dotdot and
   parent link-count updates. M414 creates hard links to existing regular files
   and symlinks without allocating inode rows or file backing. M415 creates
   symbolic links and reads their opaque targets using readlink/readlinkat.
   M416 implements final-inode access/faccessat/faccessat2 queries using
   credentials, mode bits and DAC capabilities. M417 changes inode permission
   and special mode bits via chmod/fchmod/fchmodat/fchmodat2, with owner and
   capability checks. M418 implements chown/fchown/lchown/fchownat with
   ownership authorization and shared uid/gid metadata. M419 shares the DAC
   check with open/creat, truncate and chdir/fchdir, including the creation
   parent's write/search permissions. M420 enforces directory search during
   path walking, including symlink expansion and real-ID access queries.
   M421 enforces parent write/search and sticky directory checks for namespace
   mutations, including both rename parents and moved-directory write access.
   M422 synchronizes in-place writes to the boot-validated single-block file
   with NVMe FUA and readback; unsupported dirty mutations remain volatile.
   M423 preflights mapped blocks across dirty original regular files and
   synchronizes their in-place writes. Sparse and metadata updates remain
   unsupported. M424 persists nonzero regular-file size changes within the
   existing final mapped block, updating verified CRC32C inode metadata.
   M425 allows persistent zero-filled growth across block boundaries without
   allocating disk blocks. Nonzero holes are rejected before writeback.
   M426 allocates one appended initialized block per sync on a supported
   single-group image, checksums the bitmap and counters, and publishes the
   extent and inode after data readback. M427 stages multiple appended blocks
   of one growing inode per sync and merges adjacent logical/physical runs
   within the inline extent leaf. M428 releases one mapped final block on a
   nonzero shrink, updating the extent, inode sector count and checksummed
   allocation metadata in reference-before-free order. M429 extends that
   transaction to multiple mapped tail blocks of one inode. M430 skips sparse
   holes during release, persists truncation to zero, and permits growth from
   an empty inline extent root. M431 appends initialized blocks to a checked
   existing single-child depth-one tree, publishing its external leaf before
   the inode. M432 releases mapped indexed tail blocks across holes, retaining
   the nonempty external leaf and publishing the shortened inode and leaf
   before freeing blocks. M433 collapses the last external leaf into an empty
   inline root when all data mappings are removed, releasing the leaf block
   only after the checksummed inode is durable. M434 appends to the rightmost
   existing leaf of a depth-one root with up to four children, validating
   every child and preserving earlier leaves. M435 releases mapped tail blocks
   across holes within the rightmost leaf, retaining its first mapping and
   every root entry. M436 removes an emptied rightmost indexed child and
   frees its metadata block after the shortened root is durable, preserving
   earlier children. M437 releases mapped tail blocks across multiple indexed
   leaves in one synchronization, retaining or removing the final leaf.
   M438 promotes a full inline root to a single external leaf when a new
   initialized run needs another slot. M439 adds a rightmost indexed child
   when an existing external leaf fills, preserving the prior leaf. M440
   promotes a full depth-one root to depth two with a new parent and fifth
   leaf. M441 appends to a nonfull rightmost leaf under one existing
   external index. M442 adds a rightmost leaf to that existing index,
   supporting up to 340 children. M443 releases mapped tails across that
   single parent, retaining surviving children or collapsing the empty tree.
   M444 appends within the rightmost leaf of up to four external parents,
   validating all parent and leaf reservations. M445 adds one new rightmost
   leaf to the last existing parent when it has room. M446 releases
   mapped tails within the last parent while retaining all parents.
   M447 removes emptied external parents, reloading the preceding parent
   as necessary and collapsing the tree when empty. M448 adds a new rightmost
   parent when the previous parent is full and the root has room. M449 persists
   ordinary regular-file permissions, including permission-only inode sync.
   M450 persists ordinary regular-file ownership with full 32-bit UID/GID,
   rejecting xattrs and special modes. M451 persists ordinary directory modes
   without rewriting directory entries, rejecting xattrs for all mode changes.
   M452 persists ordinary directory ownership with unchanged directory data,
   including combined mode and owner changes. M453 persists ownership of
   original inline symlinks without changing their target bytes. M454 extends
   ownership writeback to ordinary single-block extent-backed symlinks,
   verifying target bytes before publication. M455 permits durable sticky-bit
   directory mode and owner changes while excluding set-ID modes. M456
   durably removes existing set-ID bits on regular files through metadata-only
   chmod or chown, without supporting new set-ID permissions. M457 implements
   setgid parent group inheritance for new files, directories and symlinks,
   including setgid inheritance by new subdirectories. M458 durably sets
   and clears directory setgid and updates ownership, preserving directory
   data and the existing permission checks. M459 retains original inode
   atime, mtime and ctime in the snapshot and exports them via stat-family
   calls. M460 implements volatile utimensat for explicit times, NOW/OMIT,
   path and descriptor resolution and ownership authorization. Next advance
   timestamp writeback and crash consistency. M461 adds legacy utime, utimes
   and futimesat through the same volatile timestamp update path. M462
   persists atime, mtime and ctime for ordinary original regular files
   through checked metadata-only publication. M463 extends this to original
   directories with unchanged directory data, including sticky/setgid modes
   and compatible ownership changes. M464 extends timestamp writeback
   to original inline and single-block symlinks with verified unchanged
   target bytes. M465 automatically updates ctime on changed mode or
   ownership, with independent ctime writeback. M466 automatically stamps
   mtime and ctime on successful regular-file writes and size changes,
   including durable data transactions. M467 automatically stamps newly created
   inodes, modified parent directories and affected inode change times on
   successful namespace operations. M468 stamps volatile atime on positive-length
   read/pread, getdents64 and readlink. Next extend checked writeback to
   independent automatic atime without disrupting data transactions.
3. **Processes.** `fork`/`vfork`/`clone` (copy or COW address space, fd table),
   `execve` of a static ELF from ext4 (reuse the Stage 4 loader), `wait4`/
   `waitid`, `exit_group` reaping, real pids, `getppid`. M469 accepts
   `PT_TLS` static executables, the layout of the pinned static glibc
   BusyBox. M470 starts `/init` from the snapshot as a fresh process after
   the CPL3 smoke exits, with its own stack, heap and mmap reserves and a
   Linux entry stack (argv, envp, auxv including `AT_PHDR`, `AT_RANDOM` and
   `AT_EXECFN`); a probe executable checks them under QEMU. M471 accepts
   the GNU `EI_OSABI` byte of the pinned BusyBox, which the loader had
   refused. Started directly with argv `{"/bin/sh", "/tests/busybox.sh"}` in
   a local experiment, BusyBox then ran the whole test script. M472 lets
   `/init` be a `#!` script and gives the BusyBox image an `/init` that runs
   the test script, so `make busybox-test` passes.
4. **Signals.** `rt_sigaction`/`rt_sigprocmask`/`kill` delivery with a signal
   frame and `rt_sigreturn`; SIGCHLD; SIGINT from the console.
5. **Threads and futex** as BusyBox or the test needs them (`clone` with
   CLONE_VM/CLONE_THREAD, `set_tid_address`, real futex wait/wake).

Mark Stage 6 done only in the PR where the automated QEMU `make busybox-test`
passes under QEMU on the self-hosted runner or in a local run. The required PR
check is Native build and UEFI boot validation; a passing baseline boot is
not a passing BusyBox shell test.

## Rules for every stage

- Work on the **earliest unfinished stage** only.
- A stage is done only when its stated **automated test** passes in the required
  environment (QEMU unless the stage says real hardware). Record the actual
  test result from the self-hosted runner or local run; do not infer success
  from an open PR, a merge, or an unrelated passing check.
- Mark a stage done here in the same PR that adds its passing test.

## Stages

| # | Stage | Done when (automated test) | Status |
|---|---|---|---|
| 0 | Boot, memory management, own page tables | QEMU boot test passes on kernel root | done (M181) |
| 1 | Interrupts: APIC, timer, exceptions | Timer ticks counted on serial for 1 s | done (M184) |
| 2 | Scheduler and kernel threads | Two threads alternate output on serial | done (M187) |
| 3 | Multicore (AP startup, per-CPU state, TLB shootdown) | All QEMU vCPUs report online and run threads | done (M204) |
| 4 | User mode, processes, ELF loader | A static ELF prints "hello" and exits | done (M217) |
| 5 | Storage: virtio-blk/NVMe, ext4 read/write | Reads and writes a file on an ext4 image | done (M226; in-place overwrite, size-changing writes deferred) |
| 6 | Linux syscall ABI, core (files, memory, signals, `fork`/`execve`, futex, threads) | Static BusyBox shell runs scripted commands | done (M472; the script uses only shell builtins, so `fork`, `execve`, signals and threads move to Stage 7) |
| 7 | Dynamic linking: glibc/musl, `/proc`, `/sys`, `/dev` | Unmodified Debian userland boots to a login shell | |
| 8 | Input and framebuffer: xHCI + USB HID (SK-8165 keyboard, AW720M mouse), `/dev/input`, DRM dumb buffers | Wayland compositor (cage/weston) shows a window | |
| 9 | Networking: virtio-net, then the target PC's Realtek RTL8168 (`10ec:8168`); TCP/IP, sockets, DNS, TLS-capable | `curl https://example.com` succeeds | |
| 10 | Firefox | Firefox loads a page in QEMU (virtio-gpu, software rendering) | |
| 11 | Audio: USB Audio Class for the ROG Pelta dongle, PipeWire-compatible | A test tone plays through virtio-sound, then on the Pelta | |
| 12 | Discord | Discord (Electron) logs in to its login screen | |
| 13 | GPU acceleration: virtio-gpu Venus in QEMU, then NVIDIA open kernel modules ported for the GTX 1660 SUPER | `vkcube` renders; Mesa reports a hardware device | |
| 14 | Steam and Proton | Steam starts; a Proton test game reaches its menu | |
| 15 | Target PC: HP Pavilion TG01-2260xt (see docs/VISION.md), installer | Installs from USB and boots to the desktop on that PC | |
| 16 | **1.0** | Aim Lab runs on the target PC | |

## Stage 7 open issues

Address path-depth-aware metadata reservation before discovery.
Syscall-entry reclamation provides only a small fixed reserve, so a deep path
or multi-path operation can exhaust the 128-row table before the next clean
boundary.
