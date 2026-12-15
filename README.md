# Project Assembly

Project Assembly is a custom x86-64 desktop operating-system project. Its current source contains an early UEFI bootloader, a minimal kernel, and progressively developed firmware, memory-management, and hardware-inventory foundations.

## Current status — Stage 6 (Linux syscall ABI core), latest milestone M387

Stages 0-5 are done: boot and memory, interrupts, scheduler, multicore, user
mode with a static ELF, and ext4 read/write. Stage 6 is in progress: the
Linux SYSCALL entry and a large syscall dispatcher exist (M227-M387). M384
adds a pinned static BusyBox build, an ext4 NVMe image containing a shell script,
and an opt-in QEMU test that requires the script's output. The current baseline
reaches kernel READY but does not run the script: M385 adds CPL3 open/read of
ext4 `/hello.txt`, M386 verifies seek-and-reread, and M387 verifies fstat inode
metadata. General path traversal, `execve`, process creation/reaping and signal
delivery are still missing. The plan and order of work are in
[ROADMAP.md](ROADMAP.md) under "Stage 6 status and next steps". The full
milestone list is in [docs/MILESTONES.md](docs/MILESTONES.md).

## M387 — fstat the first ext4 file

M387 caches the `/hello.txt` inode number, mode, owner, link count, size, block
size and allocated 512-byte sectors when Stage 5 reads the file. `fstat` on its
CPL3 descriptor now reports those cached inode values rather than FIFO metadata.
The CPL3 regression checks inode presence, regular-file mode, root ownership,
link count, size, block size and allocated sectors.

## M386 — seek the first ext4 file

M386 implements regular-file `lseek` for the cached ext4 `/hello.txt` descriptor:
`SEEK_SET`, `SEEK_CUR`, and `SEEK_END`, with negative-position and signed-overflow
checks. Positional I/O remains explicitly unsupported for the regular-file fd so
its arguments cannot be mistaken for `lseek` arguments. The CPL3 regression resets
the shared offset after reading the file, rereads the first five bytes, and checks
them before exiting.

## M385 — first CPL3 ext4 file read

M385 exposes a read-only file descriptor for the Stage 5 ext4 `/hello.txt` path
through `open` and `openat(AT_FDCWD, ...)`. `read` copies from the verified ext4
data block using a shared open-file offset, and `close` releases the descriptor.
The embedded CPL3 regression opens the file, reads all 49 bytes, compares them
byte-for-byte with the known post-write contents, emits a serial success marker,
and closes the fd. This is a first fixed-path slice, not general ext4 directory
traversal; BusyBox still cannot execute `/bin/busybox`.

## M384 — pinned BusyBox fixture and QEMU baseline

M384 pins BusyBox 1.37.0 by the upstream source-tarball SHA-256, builds it as a
static x86-64 binary, and creates a separate deterministic ext4 NVMe image
containing `/bin/busybox` and `/tests/busybox.sh`. Run
`make busybox-fixture` to build the binary and image. Run
`make busybox-test` to boot the kernel with that image and require the ordered
script markers. Until the kernel can resolve ext4 paths and execute a program
from the filesystem, this test deliberately reports `BUSYBOX_NOT_RUN` after
the normal kernel READY marker rather than treating the boot as a BusyBox pass.
The checked-in Stage 5 fixture remains unchanged.

## Earlier milestone — M216: verify the CPL3 exit-status guard (in progress, Stage 4)

M216 adds a second negative QEMU boot for the static CPL3 ELF fixture. The
harness copies the built ESP into a private temporary tree and changes only
the embedded exit syscall argument from status 42 to 43. The kernel must reject
that status; IRETQ returns to the fixture's trailing UD2 at user RIP
`0x400024`.

The validator requires the user stack proof, literal `hello\r\n` output,
exception vector 6, saved RIP `0x400024`, and saved CS selector `0x23`
(RPL 3). It rejects either successful CPL3/exit marker and requires QEMU to
remain in the fatal halt loop. The normal build ESP is never modified.
The native-validation workflow requires this boot after the normal successful
boot and records its serial/stderr logs and report result.

This tests the kernel's existing status-42 exit guard without changing the
normal syscall ABI or user fixture. Stage 4 remains open until the normal
hello/exit boot and both negative CPL3 boots pass on QEMU/OVMF.

## M212 base: static ELF hello and exit

M212 extends the M211 BSP-only CPL3 round trip into a real user-output smoke.
The static ET_EXEC fixture now invokes vector `0x80` twice: first to write the
fixed `hello\r\n` buffer from its user RX segment, then to exit with status
42. The kernel validates the user CS/SS, exact syscall return RIPs, initial
RSP, syscall numbers and arguments, live process-root CR3, and every byte of
the fixed NUL-terminated output buffer. The write is limited to one call and
returns the exact byte count in RAX. Exit is rejected until that write
succeeds.

The vector handler remains outside the shared root-set mutation lock. The
write emits the verified user buffer through the bounded COM1 writer; the exit
rewrites IRETQ to the CPL0 continuation, which switches back to the kernel
root and only then publishes success. The QEMU READY contract requires the
literal `hello\r\n` output before the CPL3/exit proof markers. Missing output
or either success marker keeps boot incomplete.

This is still a fixed bootstrap ABI, not Linux `write(1,...)`, a general
syscall interface, or an arbitrary-user-buffer implementation. The process
state is not scheduler-ready and the root switch remains restricted to one
online BSP before AP admission. Stage 4 is not marked complete until the
automated QEMU boot test has demonstrated the user output and exit.

## Latest completed milestone — M210: prepare retained bootstrap process root (Stage 4)

M210 completes the guarded stack reservation, initial SysV process frame,
BSP/AP DPL3 GDT descriptors and BSP TSS RSP0 validation, and retained process
root with verified supervisor direct-map and boot-continuity mappings. It
deliberately did not enter CPL3; M211 provides the first bounded entry/exit
smoke described above.

## Latest completed milestone — M209: map populated ELF64 backing in a private inactive process root (Stage 4)

M209 consumes the M208 backing plan and maps every populated load segment at
its ELF virtual-page base in a separate registered but inactive root. It
commits exact user RX or user RW+NX permissions, verifies translations and
effective permissions through the complete walk, validates the mapping ledger,
then retires and reclaims the process root and all child tables without changing
CR3. The page-access registry is rebuilt for retained image frames at the
allocator's current generation.

## Latest completed milestone — M208: allocate and populate ELF64 physical backing (Stage 4)

M208 consumes the validated M206 page plan and allocates one contiguous,
allocator-owned physical extent for each disjoint load segment. A checked
active-root direct-map resolver proves complete range coverage, live
supervisor RW+NX translation, and effective write-back cache policy. The
kernel registers generation-bound access records, zeroes every page, copies
exactly the file-backed bytes at the segment's first-page offset, and verifies
the copied bytes, BSS suffix, prefix, and trailing page padding. M208 leaves
the image physical frames supervisor-only and does not install user PTEs.

## Latest completed milestone — M207: verify user RX and RW+NX mappings in a private inactive root (Stage 4)

M207 exercises actual user-accessible 4-KiB page-table leaves in a private
inactive root. Two pages form an RX user range (U/S=1, R/W=0, NX=0), and two
pages form a disjoint RW+NX user range (U/S=1, R/W=1, NX=1). Startup verifies
each physical translation, leaf bit, and effective permission through all
ancestors, records both exact policies in the mapping ledger, then unmaps all
four leaves and reclaims the shared child tables while retaining the data
pages and inactive root. The QEMU READY gate requires the user-permission marker.
## Latest completed milestone — M206: prepare page-granular ELF64 mappings (Stage 4)

M206 converts each M205-validated PT_LOAD byte range into a bounded 4-KiB
user-page extent. It preserves the original file and memory byte ranges,
computes the first-page offset and page count, and derives user/write/NX
mapping flags. Segments that share a page are rejected even when their byte
ranges do not overlap, so the initial loader never has to merge conflicting
page permissions. The plan is capped at 65,536 user pages. Startup validates
both an RX file-backed segment and an RW BSS-only segment, then verifies that
a byte-disjoint shared-page case is rejected. Native validation run #2992
passed all 17 required gates on four-vCPU QEMU/OVMF, including native
assembly/linking, the page-plan boot smoke, all three AP scheduler workers,
and NMI, machine-check, and double-fault/IST1 delivery. The ELF plan remains
unmapped; M207 separately verifies user permission handling in an inactive
root, but does not yet bind ELF page descriptors to allocated pages.

## Latest completed milestone — M205: validate static ELF64 load plans (Stage 4)

M205 adds a bounded x86-64 ELF64 ET_EXEC parser and produces a kernel-owned
PT_LOAD load plan. It validates program-header and file extents, lower-half
user virtual ranges, permissions, alignment, non-overlapping segments, and
an executable entry point. Dynamic linking, interpreters, TLS, and
writable-executable segments are rejected. A real QEMU boot fixture rejects a
truncated image and accepts a valid two-segment static image. Native
validation run #2988 passed all 17 required gates on four-vCPU QEMU/OVMF,
including native linking and NMI, machine-check, and double-fault/IST1
delivery. M205 does not allocate user pages or enter CPL3.

Stage 3 all-AP mapping, launch, and admission (M204) is recorded in
[docs/MILESTONE_HISTORY.md](docs/MILESTONE_HISTORY.md).

## Previous completed milestone — Stage 3 per-AP startup resource reservation (Milestone 203)

M203 reserves a distinct six-page stack and CPU-local extent for every enabled
non-BSP MADT processor before page-access initialization seals the allocator
generation. Each AP retains its MADT-indexed resource record and launch
request, with independent allocator-generation and owner-ledger validation.
The four-vCPU QEMU gate requires three distinct AP reservations. Native
validation run #2975 passed all 17 required validation steps.

## Previous completed milestone — Stage 3 AP-local periodic timer delivery (Milestone 201)

M201 programs a periodic local-APIC timer on the admitted AP using dedicated
vector 33. Its interrupt path validates the current APIC ID, increments the
AP's CPU-local tick counter, and sends a local EOI without touching the BSP
scheduler switch-frame state. Native validation run #2943 passed all 17
required validation steps, including native linking, QEMU UEFI boot, NMI,
machine-check, double-fault/IST1, and final enforcement.

## Previous completed milestone — Stage 3 remote TLB invalidation (Milestone 200)

M200 executes the bounded SMP GLOBAL TLB invalidation protocol with the BSP
and first AP online. The AP receives vector 0xF1, invalidates its local TLB,
publishes the matching acknowledgement, and BSP verifies the pending barrier
is clear before scheduler startup. Native validation run #2926 passed all 17
native-validation steps, including native linking, QEMU UEFI boot, NMI,
machine-check, double-fault/IST1, and final enforcement.

## Previous completed milestone — Stage 3 AP online admission (Milestone 199)

M199 connects the AP idle-thread admission handshake to paging_smp_cpu_online.
The AP validates/enables its local APIC, publishes its active root under the
SMP mutation lock, and enables interrupts only after ONLINE publication.
Native validation run #2925 passed every required gate.

## Previous completed milestone — Stage 3 AP-local initial idle thread (Milestone 198)

M198 builds a normalized 176-byte IRET frame for the AP's first idle thread
inside its private RSP0 stack slice. The AP enters it with IRETQ and IF clear,
publishes scheduler state RUNNING, and waits for an explicit admission request.
Native validation run #2913 passed all required gates.

## Previous completed milestone — Stage 3 AP-local scheduler context preparation (Milestone 197)

M197 initializes the AP-local scheduler metadata after descriptor and cache
qualification, recording the idle entry and retained stack with READY/OFFLINE
state, no current thread, and zero ticks.

## Roadmap

The 1.0 goal and the ordered stages to reach it are in [ROADMAP.md](ROADMAP.md).

## Earlier milestones

Full list of every milestone (M0 onward): [`docs/MILESTONES.md`](docs/MILESTONES.md).

See [docs/MILESTONE_HISTORY.md](docs/MILESTONE_HISTORY.md) for milestones 63–193, and
[docs/progress/](docs/progress/) for per-milestone progress notes.

## Kernel and platform foundation

- Added eight host-side source regression tests that lock down early kernel-entry invariants: interrupt/direction state, private stack alignment, BSS clearing, boot-info validation ordering, framebuffer validation, no paging-control or TLB-changing instructions, safe halt loops, and the kernel-ready marker location. See `docs/KERNEL_STARTUP_CONTRACT.md`.

- UEFI x64 application entry point (`boot/uefi/bootloader.asm`).
- Loads `EFI/PROJECT/KERNEL.BIN` from the same FAT filesystem as the bootloader.
- Captures the UEFI memory map, validates a usable GOP framebuffer, and discovers the ACPI 2.0 RSDP when present.
- Validates the kernel image header, entry offset, and complete runtime footprint (including BSS).
- Closes filesystem handles, captures the final memory map, exits UEFI boot services, and transfers control to the kernel.
- Kernel validates the versioned boot information block, records basic CPUID information, clears BSS including its private stack, and draws a basic status screen using the correct RGB/BGR palette.
- Kernel replaces firmware descriptor state with a private GDT, loads a 64-bit TSS, and installs a 256-entry IDT with distinct stubs for all 32 architectural exception vectors. Double fault, NMI, and machine-check exceptions use dedicated IST stacks. Fatal exceptions record vector, error code, RIP, CS, RFLAGS, and CR2, emit a bounded diagnostic message to COM1 when available, then halt. The kernel also emits startup diagnostics through the same optional polling UART.
- Kernel parses the ACPI MCFG table into a bounded PCIe ECAM allocation inventory, validating base alignment, segment/bus windows, reserved fields, range overflow, and overlap. The windows remain unmapped and inaccessible until a verified UC MMIO mapping backend exists.
- Kernel parses MADT topology after validating the ACPI root tables. It records xAPIC/x2APIC processor entries, I/O APIC addresses and GSI bases, interrupt-source overrides, NMI source and processor-local NMI records, and an optional 64-bit Local APIC address override. The parser is bounded and does not initialize or program interrupt controllers.
- Kernel parses selected FADT power metadata read-only, including SCI interrupt, legacy PM block addresses and lengths, HW-reduced ACPI flag, extended PM-timer GAS, and DSDT/FACS pointers. It validates the FADT checksum and referenced DSDT SDT envelope and exposes the bounded AML byte range without interpreting it.
- ACPI root discovery checks RSDP, root-table, and child-table ranges against the preserved UEFI memory map before dereferencing them, including the DSDT referenced by the FADT. ACPI
  tables must fit inside one `EfiACPIReclaimMemory` or `EfiACPIMemoryNVS`
  descriptor. It inventories up to 32 distinct, checksum-valid SSDTs and reports truncation. At startup, a bounded, read-only inventory scans the validated DSDT and SSDTs (1 MiB per table, 4 MiB combined), using PkgLength and NameString parsing plus a recursive-but-limited namespace walker for selected Scope/Device/Processor/PowerResource/ThermalZone containers, Alias, External, and simple scalar Name objects. Per-table outcomes and namespace counts are aggregated. Method bodies remain opaque; unsupported terms stop only that table's scan. This is not a general AML interpreter.
- The kernel builds a bounded physical-memory inventory from every structurally valid UEFI descriptor. It retains up to 512 typed ranges, totals conventional and reserved regions, tracks MMIO/unusable memory and runtime attributes, and records explicit reservations for the kernel image, boot information, UEFI map buffer, and GOP framebuffer. A fail-closed planner subtracts all non-conventional descriptors and page-rounded boot reservations, then sorts and merges up to 1024 usable candidate ranges.
- A bounded physical page allocator initializes a kernel-BSS free-extent table (up to 1024 extents) and a range-granular ownership ledger (up to 256 extents). Claim and owner-checked release routines trim, remove, or split records and coalesce adjacent free extents. Every successful claim/release increments an allocator generation.
- A verified physical-access registry stores up to 256 linear physical-to-virtual windows for allocator-owned pages. M174/M175 startup refreshes it after inactive-root page-table allocations, registering the candidate root, retained smoke data pages, and every still-owned table page only after active-root writable identity aliases and effective-WB policy are re-proved. Each refresh is checked against the allocator generation and expected registry count; failed reconciliation invalidates the registry. The separate opt-in AP resource initializer remains unused by startup. A guarded zero routine revalidates ownership and mapping coverage before writing page contents.
- Startup now installs the boot-continuity identity ranges after the allocator-RAM direct map, registers each range in the inactive root's verified lifecycle ledger, refreshes the page-access registry, and build-seals the candidate root. The root remains inactive and is not activation-ready: the separate transition-readiness gate is not called and no CR3/TLB operation occurs. See `docs/BOOT_CONTINUITY_MAP.md`, `docs/PAGING_SPACE.md`, and `docs/ADDRESS_SPACE_ACTIVATION.md`.
- A read-only paging inspector captures active CR0/CR3/CR4/EFER state and provides a resolver-gated four-/five-level page-table walker for 4 KiB, 2 MiB, and supported 1 GiB pages. A UEFI x64 bootstrap resolver returns identity aliases only for complete table pages contained in eligible firmware descriptors. Startup uses it to verify one kernel-BSS translation. The opt-in AP initializer uses the walker with a caller-provided resolver to prove live writable aliases and effective WB before registration and zeroing. The descriptor WB bit is a capability filter, not proof of the active PTE/PAT/MTRR cache configuration.
- A prospective allocator-RAM direct-map plan now has a read-only PAT/MTRR cache-policy check. Startup snapshots PAT and fixed/variable MTRRs, requires CR0.PG=1 with CR0.CD/NW clear, validates MTRR encodings/overlaps, and marks the plan cache-WB-verified only when every planned range resolves to WB with PAT[0]=WB. The flag does not mean page tables are installed: the direct map remains `PLAN_ONLY`, cannot be dereferenced, and is not registered for physical access. See `docs/CACHE_POLICY.md` and `docs/DIRECT_MAP.md`.
- The direct-map installer now runs during startup after the M173 inactive-root mapping/unmapping smoke. It builds and independently verifies the allocator-RAM map in the exclusive inactive root, with 2-MiB aligned interiors and 4-KiB boundaries; preflight includes allocator owner slots, the bounded table journal, and page-access registry capacity. Startup then rebases and verifies the active-root page-access registry for the inactive root and all still-owned table pages. The direct-map planner remains `PLAN_ONLY`, the root is not activation-ready, and no CR3/TLB operation occurs. See `docs/DIRECT_MAP_INSTALL.md`.
- A read-only 4-KiB page-map preflight validates target ownership through a required policy callback, walks the current hierarchy, records all root-to-leaf indices, identifies missing intermediate levels, computes a proposed leaf PTE, and rejects conflicts, huge-page demotion, and ancestor permission widening. It is only a preflight: no page-table entries are written, no intermediate tables are allocated, and no TLB invalidation is performed. See `docs/PAGING_MAP_PREFLIGHT.md`.
- The address-space lifecycle ledger records independently verified 4-KiB translations in an inactive PCID-0 root. M173 exercises disjoint mapping/unmapping, and M175 registers every boot-continuity identity extent in sorted non-overlapping records after validating each page's owner, translation, supervisor permissions, W^X policy, and cache selector. The ledger verifies PTE absence before dropping a record after an external unmap. It does not itself clear PTEs, reclaim tables, release pages, flush the TLB, or activate CR3; the separate activation gate seals the ledger for its future PCID-0 flush policy. Allocator-RAM direct-map leaves remain outside this generic ledger. See `docs/PAGING_SPACE.md`.
- An opt-in one-page unmap backend clears a verified 4-KiB PTE in an exclusive, never-activated address space, reclaims only empty intermediate tables, and trims/removes/splits the mapping ledger. It retains ownership of the mapped data page, reports detached table-page release leaks, rejects global leaves, and performs no TLB operation because the root has never been loaded. Active or previously activated roots are rejected. See `docs/PAGING_UNMAP.md`.

**Validation status (December 11, 2026):** M175 head `ef8588c4b39fb5bf349741074125947d6edabec9` passed PR run [#48930577909](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930577909) and push run [#48930394877](https://github.com/Aurum15-gif/Project-Assembly/actions/runs/48930394877), all 17 native-validation steps, including source/ABI audits, host regression groups, NASM assembly/link, OVMF/QEMU boot with the full inactive address-space build/seal marker, NMI vector 2, machine-check vector 18, double-fault vector 8 via IST1, artifact validation, and final outcome enforcement. M175 was merged to `main` at `c53b4a5bf49bb0b4bef2d50f31b8769cd385866b`.

M161 adds `page_allocator_allocate`, a bounded first-fit allocator for contiguous physical page runs with power-of-two page alignment. It scans the canonical free-range table while the caller holds the global paging mutation lock with IF clear and the SMP reclamation barrier satisfied, then commits ownership through the existing transactional claim path. The caller's output slot is written only after claim succeeds and is checked not to overlap allocator metadata.

The AP resource initialization API remains a separate, metadata-checked operation; it does not activate CR3 or admit processors. M194 starts the first AP through the validated trampoline, M195 installs its private GDT/TSS/IST state and loads the shared IDT, and M196 requires AP-local CPU/paging/PAT/MTRR qualification before the AP publishes ARRIVED. The AP remains outside the online CPU inventory with interrupts disabled. The page-access registry is initialized and verified during boot. The separate QEMU fault tests validate emulated exception delivery, not physical hardware, machine-check recovery, nested NMI policy, or AP-local exception state. Do not deploy to target hardware on CI evidence alone.

This is an early kernel milestone, not a usable desktop operating system. It has a preemptive BSP scheduler, an APIC timer, exception handling, and a first-AP trampoline that currently parks the AP before per-CPU descriptor installation and online admission. External-device interrupt routing, device drivers, filesystem implementation, graphics driver, networking, audio, installer, and application support remain outstanding. Both legacy PICs remain masked. The permanent GDT/TSS/IST setup is still limited to the bootstrap processor; the AP has not enabled interrupts or joined the scheduler. Serial diagnostics use legacy COM1 I/O ports and are optional; a missing UART is not treated as a boot failure.

## Build

Build on a host with:

- NASM
- LLVM `lld-link` and `ld.lld`
- Python 3 and Bash

QEMU with x86-64 UEFI firmware is required for virtual boot testing. The original local development workspace lacked NASM, QEMU, and configured OVMF firmware; GitHub Actions now provides the validated native assembly/link and OVMF/QEMU path recorded above.

Run the environment report, full source/reference checks, then build:

```sh
make doctor
make check
make preflight
make build
```

The host-side validation suite is also divided into bounded groups:
`make check-audit` runs source/ABI/build-manifest and syntax audits,
`make check-boot` runs boot, artifact, environment, and harness regressions,
`make check-firmware` runs AML and UEFI inventory reference tests, and
`make check-memory` runs allocator, paging, and address-space reference tests.
`make check` remains the aggregate gate and runs all five bounded groups.

The hosted `.github/workflows/native-validation.yml` workflow records each gate
independently. Host-test and package-bootstrap failures do not suppress the
independent native-build attempt; QEMU runs only when that build succeeds. An
always-run final outcome check keeps the workflow failed if any required gate
failed, after reports and diagnostics have been uploaded. A workflow run is
required before native build or virtual boot can be claimed as verified.

`make doctor` reports native-build and QEMU/OVMF prerequisites without changing
the host. OVMF discovery uses matching CODE/VARS pairs from a single known
firmware variant and directory. Explicit `OVMF_CODE` and `OVMF_VARS` settings
must be supplied together and take precedence; an incomplete explicit pair is
reported as BLOCKED. The pair must also refer to distinct filesystem objects;
hard-link aliases and unverifiable file identity fail closed. `make preflight`
returns a failure status when native-build tools are missing. On Debian/Ubuntu,
use `make bootstrap-toolchain` to print the package-install command without
changing the host. To apply it as root, run
`sudo tools/bootstrap_toolchain.sh --apply`. The bootstrap bounds mirror
acquisition to 15 seconds per protocol by default (set `APT_ACQUIRE_TIMEOUT`
to another positive integer to change it), disables automatic retries, and
checks that every requested package has an install candidate before invoking
`apt-get install`. This catches the case where `apt-get update` exits
successfully despite failed mirror/DNS fetches and no usable package indexes.
A missing candidate stops the bootstrap without installing anything.

The build-manifest audit verifies that every NASM source exists, every
literal `%include` dependency resolves through the configured include paths,
and every produced object is linked exactly once. It does not substitute for a
native assembly/link or boot test.

The build script runs source checks, assembles and links both images, then validates the PE32+ EFI subsystem and kernel image header/footprint. Outputs are created in a private staging directory; the previous `build/` tree remains untouched until post-link verification succeeds. Concurrent native builds are serialized with `.build.lock`, and a failed staging build is discarded. A completed staging tree replaces `build/` only after verification. It creates a UEFI system-partition directory tree under `build/esp`. Copy its contents to the root of a FAT32-formatted UEFI boot device. The bootloader path is `EFI/BOOT/BOOTX64.EFI`; the kernel path is `EFI/PROJECT/KERNEL.BIN`.

The current build script does not format USB drives or write to physical storage.

To launch the build interactively in QEMU, set `OVMF_CODE` and `OVMF_VARS` to
your system's OVMF firmware files, then run `make test`. The interactive runner
uses the shared firmware-pair resolver from `make doctor` and the bounded boot
test, so it cannot mix firmware variants or accept two paths that alias the
same filesystem object. It copies the writable VARS template into a unique
private directory under `build/`, removes that overlay when QEMU exits, and
preserves any pre-existing `build/OVMF_VARS.fd` file. The generated ESP is
used as a virtual FAT drive; the runner does not access physical disks.

For a bounded automated boot check, run `make boot-test`. It captures COM1
output in `build/boot-test.serial.log` and QEMU diagnostics in
`build/boot-test.qemu.stderr.log`. Each run uses a private temporary copy of the
OVMF VARS template, removes the copy after QEMU stops, and leaves both the
original template and pre-existing files in the log directory unchanged. The
check stops after the kernel emits its idle-loop marker or reports a
fatal/startup halt. The default timeout is 60 seconds and can be changed with
`python3 tools/qemu_boot_test.py --timeout SECONDS`. This requires a successful
native build plus QEMU and OVMF. Host-side regression tests use a fake QEMU
process and are included in `make check`; they do not replace an actual virtual
boot.

## Firmware and PCI discovery

Physical-memory classification and explicit reservation overlays are documented in `docs/PHYSICAL_MEMORY_INVENTORY.md`; the fail-closed, page-aligned candidate plan is documented in `docs/USABLE_MEMORY_PLAN.md`; bounded allocator metadata, ownership claims, owner-checked release, free-range coalescing, and allocator generations are documented in `docs/PAGE_ALLOCATOR.md`; the verified physical-to-virtual access registry and guarded zeroing contract are documented in `docs/PAGE_ACCESS.md`. UEFI ACPI range validation is documented in `docs/UEFI_MEMORY_MAP_VALIDATION.md`.
The ACPI summary ABI is documented in `docs/ACPI_DISCOVERY.md`; FADT metadata extraction is documented in `docs/FADT_METADATA.md`; SSDT inventory and AML-range limitations are covered in `docs/ACPI_DISCOVERY.md`; the bounded AML package parser and namespace inventory are documented in `docs/AML_FOUNDATION.md`; MADT CPU and interrupt-controller topology is documented in `docs/MADT_TOPOLOGY.md`, with read-only BSP APIC validation and INIT/SIPI planning in `docs/APIC_DISCOVERY.md`; the PCI inventory ABI and its safety limits are documented in `docs/PCI_ENUMERATION.md`; mapping preflight and address-space lifecycle contracts are documented in `docs/PAGING_MAP_PREFLIGHT.md` and `docs/PAGING_SPACE.md`.
These facilities initially depend on the bootstrap firmware mapping, but startup now builds and seals a complete candidate kernel address space, including the allocator-RAM direct map and boot-continuity identity mappings for kernel sections, boot information, the UEFI memory map, ACPI Reclaim/NVS, and the framebuffer. Every direct-map and boot-map leaf is independently walked; boot-continuity ranges are registered in the verified per-root lifecycle ledger. The page-access registry is refreshed to the final allocator generation before handoff. M179 then switches the BSP to the sealed kernel root after firmware-backed discovery and framebuffer work complete; M180 self-walks the active root through its high-half direct map, and M181 verifies that the former firmware-root identity page and null page are absent. The firmware root remains registered as inactive. Allocator-RAM direct-map leaves are not represented in the generic lifecycle ledger, whose unmap backend remains 4-KiB-only. AP startup, SMP TLB shootdown, general device MMIO, and physical-hardware qualification remain disabled.
Neither firmware module is a replacement for complete ACPI or PCI subsystem
support.

## Boot protocol

The boot information block is defined in `boot/uefi/bootinfo.inc`. Its magic value, version, size, and field offsets are shared by the bootloader and kernel. The kernel obtains its conventional-memory capacity summary from the validated, typed UEFI physical-memory inventory, derives sorted, page-aligned candidate ranges after subtracting reserved/runtime firmware descriptors and boot-owned overlays, and initializes a bounded free-extent allocator and owner ledger. Page-claim and owner-checked page-release APIs update metadata and increment a generation counter. Startup captures active paging state and uses a read-only UEFI identity resolver to validate the translation of one kernel BSS record. The verified access registry initializes empty at boot. The opt-in AP resource initializer can register and zero AP-owned extents only after independently proving active-root writable-WB aliases; startup does not invoke it. The kernel entry convention is `RDI = boot information pointer`. The current exception-frame layout is documented in `docs/X86_64_EXCEPTION_HANDLING.md`. The CPU capability record and interpretation limits are documented in `docs/CPU_CAPABILITY_DISCOVERY.md`.

The `KERNEL.BIN` format is a temporary flat, position-independent bootstrap image. It begins with a 32-byte versioned header containing a magic value, entry offset, and complete in-memory size including BSS; the loader validates these fields before transferring control. Both the file and its runtime footprint must fit within the 4 MiB allocation. The boot information block records the complete in-memory footprint for the physical-memory reservation overlay. The current flat-image model is position-independent: allocated kernel sections permit only PC-relative relocations, with two explicit image-relative absolute fields in the transport header. The diagnostic ELF retains relocation records so the build can audit that contract; see `docs/ELF_RELOCATION_AUDIT.md`.

Native build and VM boot prerequisites and the required validation sequence are tracked in `docs/NATIVE_VALIDATION_STATUS.md`.
A hosted GitHub Actions workflow at `.github/workflows/native-validation.yml` uses the same guarded `tools/bootstrap_toolchain.sh` preflight as local setup, runs all five bounded host groups, builds the EFI/kernel images, and attempts a real QEMU/OVMF boot on push, pull request, or manual dispatch. Its install step includes `make` and `python3`, bounds package acquisition to 30 seconds per protocol, and cannot bypass the package-candidate check with direct `apt-get install` commands. The workflow has not been executed from this local checkout. Before publishing, run `make publish-preflight` for offline branch/worktree/workflow/remote-shape checks. After configuring the intended GitHub `origin`, run `make publish-preflight-remote` to explicitly test bounded, read-only ref access. Then run `make publish-plan` to inspect an exact branch/tag publication plan. The proposed command is atomic and uses empty expected-value leases so a ref created after the read probe cannot be fast-forwarded or replaced. The planner never executes the displayed push command. A successful read probe does not establish write permission.

## Safety

Do not use this build on a computer containing important data without first testing it in a virtual machine and using a separate, disposable USB device. The current code has not been validated on physical hardware. Secure Boot must be disabled for this unsigned custom EFI application.

Kernel entry invariants are documented in `docs/KERNEL_STARTUP_CONTRACT.md`. Boot-continuity mapping policy and activation limitations are documented in `docs/BOOT_CONTINUITY_MAP.md`. Startup installs and verifies the candidate kernel address space, then performs the BSP CR3 handoff at `kernel_idle`; the post-switch self-walk and firmware/null-page absence checks are part of the QEMU boot gate. This remains virtual-machine validation, not physical-hardware qualification.

### Kernel ELF relocation evidence

The native build also links a diagnostic ELF with `--emit-relocs` and audits
its retained x86-64 relocation records. Only PC-relative relocations are
accepted in allocated kernel sections, apart from the two defined image-offset
fields in the 32-byte transport header. This is a build-time safety check; it
does not perform runtime relocation or replace VM/hardware validation.

