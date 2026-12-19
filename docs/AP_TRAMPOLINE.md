# AP startup trampoline image, mailbox, resource allocation, mapping, and qualification (Milestones 75–85)

## Scope and activation boundary

Milestone 75 adds a standalone, position-independent 4 KiB SIPI image at
`boot/ap_trampoline.asm`, the fixed mailbox/request ABI in
`include/ap_trampoline.inc`, and `ap_trampoline_prepare` in
`kernel/rust/src/cpu/ap_trampoline_prepare.rs`.

The native build assembles the image as `$BUILD/obj/ap-trampoline.bin`, requires
exactly 4096 bytes, and packages it as `EFI/PROJECT/APTRAMP.BIN`. The image is
not part of the kernel link. Milestone 76 makes the UEFI loader open this file,
allocate one `EfiLoaderData` page with `AllocateMaxAddress`, and copy exactly
4096 bytes to a 4-KiB-aligned page in `0x1000..0xFF000`. It accumulates short
reads and probes one additional byte to reject oversized files. The loader
validates the immutable image header and canonical EMPTY mailbox, then publishes
the physical base/size in BootInfo v2 and records an explicit reservation in
the memory inventory. The page is loaded but is not executed. M189 adds bounded INIT assert/deassert
transport to the first enabled non-BSP processor; the AP is left waiting for
SIPI. M191 reserves that AP's physical stack and CPU-local extents. M192 maps
those extents into the private inactive kernel root, reserves the unmapped
stack guard, verifies each translation, and zero-initializes both resources
through active-root writable-WB aliases. M193 binds the resources to the real
`ap_entry` landing point, validates its complete executable extent alongside
the trampoline image, stack, CPU-local object, and target-root translations,
and calls `ap_trampoline_prepare` to publish a READY mailbox. M194 then
calls the bounded `apic_send_startup_sequence` transport under the BSP mutation
lock with IF clear. The trampoline validates its APIC identity, enters the
requested kernel root and long mode, and jumps to `ap_entry`. The AP entry
records the APIC ID and launch/root generations in the CPU-local record. M195
installs the private GDT/TSS and stack-backed ISTs, loads the shared immutable
IDT locally, and verifies GDTR, TR, and IDTR. The AP enters long mode with the INIT-default CR0.CD/CR0.NW bits set.
M196 copies the BSP's validated PAT, fixed MTRRs, variable MTRR base/mask
pairs, and MTRR default type to the AP with caching disabled, flushes caches,
then enables normal caching and flushes local translations. The AP captures
its own CPU, paging, PAT, and MTRR state, compares the captured policy to the
BSP snapshot, and revalidates the complete startup-resource root while BSP
retains the mutation lock. Only after cache qualification succeeds
does the AP publish CACHE_READY, descriptor-ready, and ARRIVED. BSP requires
the mailbox's `LONG_MODE` state, the complete matching CPU-local tuple, and
CACHE_READY before reporting arrival and releasing the lock. M197 initializes the AP-local scheduler context after cache qualification. M198 builds a normalized IRET frame at the bottom of the AP's ordinary RSP0 stack page, away from the active startup call stack, then AP entry restores it with IRETQ after publishing ARRIVED. The initial idle thread receives the CPU-local pointer in RDI, verifies READY, publishes RUNNING, and parks with IF clear. BSP waits for RUNNING and verifies the frame contents, stack, selectors, and APIC identity before accepting startup. M199 then installs the immutable TLB-IPI transport before requesting admission. The AP first calls apic_enable_local to verify its APIC_BASE mode/base and enable TPR/SVR. It then calls paging_smp_cpu_online with IF clear and its active root, publishes ONLINE, then enables interrupts and reports readiness. The AP remains in its idle thread without a local timer or preemptive dispatch.

## UEFI low-memory image handoff (Milestone 76)

BootInfo protocol v2 contains `BI_AP_TRAMPOLINE_BASE` and
`BI_AP_TRAMPOLINE_SIZE`. The loader requires a nonzero 4-KiB page base from
`0x1000` through `0xFF000`, reads a complete 4096-byte image, validates the v1
header offsets and empty mailbox fields, and stores the image interval in
BootInfo. The kernel validates the interval bounds before accepting the boot
block. Memory inventory reserves the interval as a fifth explicit boot-owned
overlay, in addition to the UEFI `EfiLoaderData` descriptor classification.

The handoff is storage preparation. M189 proves bounded INIT delivery to an
enabled AP and M191 reserves its physical stack and CPU-local extents. The
kernel has not yet proved the low page is identity-mapped in the AP transition
root, mapped or initialized those extents, prepared a launch mailbox, or sent
a SIPI.

## Image layout

The flat image is one SIPI page with `ORG 0`:

| Offset | Size | Contents |
|---:|---:|---|
| 0 | 16 | short bootstrap jump and padding |
| 16 | 32 | immutable `AP_TRAMPOLINE_IMAGE_HEADER` |
| 48 | 16 | reserved gap |
| 64 | 80 | single-flight `AP_TRAMPOLINE_MAILBOX` |
| 144 | remainder | real-mode entry, protected-mode bridge, long-mode handoff, temporary GDT and scratch far pointer |

The artifact verifier checks the image length, magic/version/header size,
mailbox offset and size, the fixed entry offset immediately after the mailbox
(144), reserved header bits, empty mailbox state, and canonical template mailbox
fields. It does not disassemble or execute the image. The flat source explicitly
selects the x86-64 instruction set while emitting 16-/32-/64-bit code sections.

The real-mode entry derives the physical page base from SIPI `CS`, validates
the immutable header and mailbox, identifies itself using CPUID, and atomically
claims `READY -> CLAIMED`. In xAPIC mode it uses the legacy 8-bit APIC ID from
CPUID leaf 1; in x2APIC mode it requires topology leaf `0x0B` and uses the full
32-bit ID. An AP whose ID does not match the one prepared in the mailbox halts
without claiming or modifying the mailbox.

The 32-bit bridge verifies that the AP's `IA32_APIC_BASE` is already enabled,
that the BSP bit is clear, that xAPIC/x2APIC mode agrees with the BSP-selected
mode, and that the physical APIC base matches the prepared mailbox. It requires
MSR, APIC, long-mode, NX, and (for five-level paging) LA57 support. It selects
PAE and the requested four-/five-level paging mode before loading CR3, enables
EFER.LME/NXE, then enables paging and transfers to the 64-bit bridge.

The first implementation intentionally limits the AP root to a nonzero,
page-aligned CR3 value below 4 GiB because the transition loads CR3 in 32-bit
protected mode. It supports only 48- or 57-bit canonical virtual addresses.
The APIC base is currently restricted below 2^36 because this bridge compares
the split IA32_APIC_BASE value using its 32-bit transition path.
The target root must identity-map the trampoline page and map the supplied
entry, stack, and CPU-local record. The builder requires a read-only
`validate_page` callback to prove exclusive below-1-MiB image reservation and
image provenance, and a read-only `validate_root` callback to prove these
translations and permissions.

The 64-bit bridge validates the stack, entry, and CPU-local pointers as
canonical addresses. It then jumps to the non-returning AP entry with the
System V x86-64 register convention:

- `RDI`: per-CPU local record;
- `RSI`: full APIC ID;
- `RDX`: launch generation;
- `RCX`: root inventory generation.

The AP entry must install its permanent GDT, IDT, TSS/IST state, normalize the
remaining CR0/CR4/EFER policy to the BSP's active kernel policy, validate the
root snapshot, and only then request admission to the online CPU inventory.
The temporary trampoline GDT is not a permanent descriptor-table setup.

## `ap_trampoline_prepare` transaction

`ap_trampoline_prepare(RDI=AP_TRAMPOLINE_REQUEST *)` publishes one launch
mailbox and adds the low SIPI vector to the already-validated
`APIC_IPI_SEQUENCE.startup_low_base`. The caller must hold the owner-verified
`paging_global_mutation_lock` with interrupts disabled. This serializes use of
the single mailbox and command template; contenders fail rather than racing.

The helper validates:

- canonical, non-wrapping, non-overlapping request, image, APIC, sequence, and
  MADT record ranges;
- the fixed image header and an EMPTY mailbox;
- APIC mode, APIC-info flags, APIC base, destination encoding, and INIT/SIPI
  command-template values;
- the complete bounded MADT processor snapshot, processor record types and
  flags, eligible-ID uniqueness, exactly one enabled BSP, and exactly one
  enabled target (online-capable-only records cannot be targeted);
- a nonzero, aligned CR3 page below 4 GiB that is not the trampoline image page;
- the 48-/57-bit canonicality of the image, stack, entry, CPU-local record, and
  trusted callback addresses;
- nonzero launch/root generations and successful read-only provenance callbacks.

All mailbox fields are populated before a memory fence and the final
`EMPTY -> READY` publication. Only after READY is published does the helper set
the SIPI vector bits in the command template. It never writes an APIC MSR or
MMIO register, never sends an IPI, never changes control registers, and never
admits a CPU online. The helper must be called again only after a separate
future launch/recovery protocol has safely reinitialized the single-flight
mailbox; this milestone does not implement mailbox reuse.

The callback pointers and their cookie are trusted kernel-owned inputs. The
callbacks must be bounded and read-only, must not acquire the global mutation
lock, and must not mutate page tables, APIC state, the mailbox, or the sequence
record. Their canonicality is checked, but function-code provenance and
executable mapping remain part of the caller's trusted-kernel contract.

## Concrete ownership, executable extent, and per-AP cache callbacks (Milestones 77–79)

`AP_TRAMPOLINE_VALIDATE_CONTEXT` is a fixed 128-byte context carried through
`AP_TRAMPOLINE_REQUEST.cookie`. It binds the callbacks to BootInfo v2, the
complete `MEMORY_MAP_INFO` inventory, the target `PAGING_INFO`, table resolver
and cookie, captured `CACHE_POLICY_INFO`, root-generation token, allocator
snapshot and generation, complete stack and CPU-local byte lengths, and the
complete executable-entry code base/length. The context flags must equal
`AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID`; reserved bits must be zero. The 128-byte
`AP_TRAMPOLINE_REQUEST` ABI is unchanged.

`ap_trampoline_validate_page` remains suitable for
`AP_TRAMPOLINE_REQUEST.validate_page`. It binds BootInfo's low-page reservation
to exactly one WB-capable `EfiLoaderData` descriptor, validates the five
explicit boot reservations, and checks that the target root has an exact
4-KiB identity mapping for the SIPI page with supervisor RW/X/WB policy.
Descriptor inventory, attributes, root mode, CR0/CR4/EFER, LA57, NXE, physical
width, and generation fields are checked before the private paging snapshot is
walked.

`ap_trampoline_validate_root` is suitable for
`AP_TRAMPOLINE_REQUEST.validate_root`. It validates the page proof and then
requires the request entry to lie inside the context's nonempty, non-wrapping,
canonical executable-code interval, bounded to 1 MiB. Every 4-KiB page
intersecting that full interval must map supervisor read-only, executable, and
effectively WB; each physical backing page must be fully contained in the
`MEMORY_RESERVATION_KERNEL` firmware reservation. Kernel image pages are
reserved loader-owned memory, not pages allocated by the runtime page
allocator, so they are not expected to appear in its owner ledger. The code
interval may not overlap the writable stack or CPU-local byte ranges. The stack remains
page-aligned and 4–64 KiB; every intersecting page must be supervisor RW/NX/WB
and owned under `PAGE_OWNER_AP_STACK`. The CPU-local object may be sub-page
aligned, is bounded to 16 KiB, and every intersecting page must be supervisor
RW/NX/WB and owned under `PAGE_OWNER_AP_CPU_LOCAL`. All page spans use
page-size-aware PAT-bit interpretation and the allocator generation is checked
before and after each complete extent walk.

`ap_trampoline_validate_local_cache` is a separate AP-side qualification gate.
Its 56-byte `AP_TRAMPOLINE_LOCAL_CACHE_CONTEXT` supplies the original request
and non-overlapping scratch storage for `CPU_INFO`, `PAGING_INFO`,
`CACHE_POLICY_INFO`, and up to 32 variable-MTRR records. When executed on the
target AP after its target root is active, it runs `cpu_detect`,
`paging_capture_context`, and `cache_policy_capture` on that AP itself. It
requires MSR/MTRR/PAT/PAE/long-mode/NX features, the exact requested active
CR3 root, and matching physical/virtual widths. It then copies the request and
128-byte validation context to private stack storage, replaces the paging and
cache-policy pointers with the AP-local snapshots, and reruns
`ap_trampoline_validate_root`. Thus all code, stack, CPU-local, and SIPI-page
WB checks are evaluated against the executing AP's actual PAT, MTRR, and CR0
state rather than treating the BSP's cache-policy result as evidence for
another CPU. Scratch regions are checked pairwise for wrap and overlap against
the request, source context, memory-map records/arrays, allocator records/arrays,
and BSP cache/paging snapshots. Each array pointer is eight-byte aligned and
its nonzero capacity is bounded before its interval is added to the disjointness
check.

M196 wires this AP-side gate into the real `ap_entry` path after private
GDT/TSS/IST installation and local IDT load, but before descriptor-ready and
ARRIVED publication. BSP initializes the disjoint AP scratch context before
SIPI and deliberately retains the shared page-table/allocator mutation lock
through the AP's complete local proof. Before and after the proof, the AP calls
the read-only `paging_global_lock_is_held_by` query with the BSP APIC ID from
the launch request; it requires IF=0 and confirms that the lock word and
APIC-ID+1 owner sidecar still identify the BSP. The AP gate does not acquire or
release the lock. The AP publishes cache-qualified state only after its own
CPU, paging, PAT, MTRR, and complete root/resource validation succeed; failure
publishes a distinct failed state and leaves the AP parked. BSP releases the
mutation lock only after observing the matching ARRIVED tuple and cache-ready
state. The AP remains offline and interrupts stay disabled. The callbacks do
not allocate resources, add mappings, activate CR3, change cache configuration,
write APIC registers, send INIT/SIPI, or admit a CPU online. Function-code and
resolver provenance remain trusted kernel inputs.


## Transactional AP stack and CPU-local resource allocation (Milestone 80)

`AP_TRAMPOLINE_RESOURCE_RECORD` is a fixed 96-byte, caller-owned record.
The exported interfaces are `ap_trampoline_resources_allocate(RDI=record, RSI=request)`
and `ap_trampoline_resources_bind(RDI=record, RSI=request, RDX=context)`.
Resource return values use `AP_TRAMPOLINE_RESOURCE_STATUS_*`, including a
distinct allocator-failure status so a rejected allocator API call is not
reported as genuine memory exhaustion. Its state progresses from `EMPTY` through `CLAIMING` to `READY`; a failed rollback
publishes `ROLLBACK_REQUIRED` and preserves the still-owned physical extent for
explicit recovery. The record binds the reservation to an APIC ID, nonzero
launch generation, allocator pointer, requested stack/CPU-local byte lengths,
returned physical bases, page counts, and allocator generation.

`ap_trampoline_resources_allocate(RDI=record, RSI=request)` requires the BSP to
have interrupts disabled, own the shared page-table mutation lock, and have no
pending SMP reclamation barrier. The request interval is validated and must be
pairwise disjoint from the record and allocator metadata; its nonzero CPU-local
virtual address supplies the first-page offset used when computing the exact
physical page count. The request launch generation must match the record,
reserved fields and flags must be zero, and both the first and final CPU-local
bytes must be canonical for the request's 48- or 57-bit virtual-address width
before any claim. It validates that the record, allocator
header, full free-range array, and full owner array are non-wrapping and
pairwise disjoint. It also validates allocator capacities and generation headroom
before mutation. It then scans the checked free list and claims one contiguous
4–64 KiB stack extent as `PAGE_OWNER_AP_STACK`, followed by one contiguous
1–16 KiB CPU-local extent as `PAGE_OWNER_AP_CPU_LOCAL`. Its exact claim size is
`(virtual_page_offset + cpu_local_bytes + 4095) / 4096` using integer
division, so an object crossing a page boundary cannot be under-reserved even
when its byte length is exactly page-sized. Each successful allocator claim
increments the allocator generation. `READY` is published only after both claims succeed and
the exact expected generation is observed.

The second claim is transactional with respect to the first: a genuine no-space
result or allocator API failure causes an immediate owner-checked release of
the stack extent. A successful rollback clears the output extent and leaves the
record `EMPTY`, preserving the original error status. If rollback fails, the
record becomes `ROLLBACK_REQUIRED`; its stack base/page count remain recorded,
and the allocator's release error is retained separately. A malformed
allocator snapshot or unexpected generation change after a claim also retains
the claimed extent in `ROLLBACK_REQUIRED`. Such a record must not be reused or
silently reset; recovery must reconcile the live owner ledger under the same
allocator serialization policy. Empty records that failed before any claim may
be retried only after the caller explicitly reinitializes their error fields.

Allocation reserves physical pages only. It does not map them, zero them, set up
guard pages, create CPU-local contents, or free a `READY` resource set. The caller
must first invoke `ap_trampoline_resources_map` with a valid transaction journal,
inactive target root, and controlled map/verify callbacks. That routine creates
one absent 4-KiB mapping at a time and publishes its lifecycle-ledger row before
advancing. It must return success before the caller invokes
`ap_trampoline_resources_bind`; bind then independently checks allocator-owner
coverage for the AP stack and CPU-local extents, plus the kernel-reservation
coverage and complete root/permission/cache-policy proof for the executable
entry. Only after binding may a separate active-root writable-WB alias proof
authorize initialization.
The active-root alias resolver, actual zero-initialization, and guard-page setup
are not implemented by this mapping adapter.

`ap_trampoline_resources_bind(RDI=record, RSI=request, RDX=context)` runs after
successful mapping publication, requires a `READY` record and the BSP mutation
lock with interrupts disabled, and checks
the APIC sequence target and launch generation against the record, validates
the complete allocator metadata intervals, and requires the record, request,
context, sequence, APIC inventory, allocator header, and both allocator arrays
to be pairwise disjoint. The whole stack and CPU-local physical extents must
still be covered by exactly one matching allocator owner record and overlap no
free range. The binder independently recomputes the CPU-local rounded page
count from the request virtual-address offset and byte size; it does not trust
the page count stored by the allocation step. It snapshots the current nonzero
allocator generation, then transactionally fills the context's allocator pointer, generation, requested
byte lengths, and returned physical bases. It invokes `ap_trampoline_validate_root`,
which checks every virtual page against the exact corresponding physical page
and the required permissions/cache/owner policies. On any failure, the prior
context values are restored. A successful bind leaves the supplied context
ready for the existing mailbox preparer's `validate_root` callback.

The allocator interface deliberately does not reclaim a successfully bound
resource set: no safe unmap/teardown transaction for these AP mappings exists
yet. Callers must retain the owner record and all associated metadata while any
root can reference those pages. The allocator, binder, and validator are not
called by startup; no AP is admitted and no INIT/SIPI or APIC ICR write occurs.


## AP resource mapping transaction contract (Milestone 81 work in progress)

The mapping transaction is specified independently of the v80 physical
allocator and binder. Its required order is: commit the complete stack
mapping, commit the complete CPU-local mapping, register the stack extent in
the inactive address-space ledger, then register the CPU-local extent. The
ledger must not be updated until both mappings have been proven complete.

A mapping adapter must distinguish three outcomes for each extent:

- `COMMITTED`: this transaction installed the exact mapping and owns its
  rollback responsibility until publication is complete;
- `EXACT_UNCHANGED`: the exact mapping already existed with the required
  physical pages, permissions, and cache policy; it is not transaction-owned;
- `COMMITTED_UNLEDGERED`: page-table publication occurred, but the address-space
  ledger update did not complete. The mapping must be retained and reconciled;
  it must not be treated as an ordinary failure or blindly unmapped.

A plain failure means no PTE or ledger state changed. If the second mapping
fails after the first was newly committed, only that newly committed first
mapping may be rolled back. A failed rollback must retain the mapping state and
an explicit rollback diagnostic. If either ledger registration fails after
both mappings exist, neither mapping may be rolled back. The existing `paging_space_register_verified` API can register a contiguous
range in one record, but `paging_space_unmap_page` requires a ledger record
before removing a PTE. The current APIs therefore cannot safely roll back a
partially mapped, unledgered extent. The adapter design must register each page
immediately after its successful commit, before advancing to the next page.
This permits rollback of earlier pages through their ledger entries. A ledger
failure stops with one committed-but-unledgered page for ledger-only recovery.

For AP-owned extents, every destination VA must be absent before mapping. The
generic `EXACT_UNCHANGED` case cannot be adopted: the current ledger/unmap ABI
has no borrowed-mapping ownership flag, so teardown could otherwise remove a
pre-existing mapping. This per-page ledger design consumes one slot per
resource page. The ledger has a hard maximum of 256 records
(`PAGING_SPACE_MAX_MAPPINGS`), while `paging_space_init` accepts a configured
capacity from 1 through 256. Admission must account for the initialized
capacity and current `mapping_count` before mapping. An atomic
range-map/range-rollback API is a future alternative.

Initialization is a later phase and is permitted only after both extents are
ledgered. It must resolve both complete physical extents through verified
active-root, supervisor-writable, effective-WB aliases before writing or
zeroing memory. A failed alias proof blocks initialization. This contract does
not create a stack guard page.

The host reference suite models these transitions, including committed-but-
unledgered outcomes, ledger-only recovery, and the writable-WB initialization
gate. It does not constitute an implementation of the NASM adapter. Milestones
81–87 add NASM resource allocation, mapping/recovery, binding, and zeroing
routines; those routines are still disconnected from the BSP startup path.

## Deliberate limits

- Startup currently launches only the first enabled non-BSP MADT processor.
  The low SIPI image, AP stack, CPU-local record, entry extent, and target-root
  mappings are independently validated before the mailbox can become READY.
- The SIPI sender revalidates the exact READY mailbox and command template,
  sends the bounded two-SIPI sequence, and returns only after bounded ICR
  delivery completion. BSP then waits for the AP's explicit ARRIVED record;
  timeout or a FAILED mailbox halts startup without releasing or reusing the
  launch resources.
- M195 installs the AP's private GDT/TSS/IST state and loads the shared IDT.
  M196 runs AP-local PAT/MTRR and complete root/resource qualification before
  ARRIVED. The AP still parks with IF clear and is not admitted to
  `PAGING_SMP_INFO.online_count`.
- Scheduler participation, online admission, and remote TLB shootdown remain
  outstanding.
- There is no SIPI retry, mailbox reuse, or recovery after an uncertain launch.
  A timeout is treated as a fatal, non-reusable state because the BSP cannot
  safely prove that the AP never consumed the target root.

## Validation boundary

`tools/test_ap_trampoline_validation.py` contains 61 reference-model and
source-contract tests for the concrete page/root, complete resource-extent, and
AP-local cache gates. The SMP suite additionally tests the cross-CPU lock-owner
query. `tools/test_ap_trampoline_resources.py` contains 20 resource-allocation,
rollback, owner-binding, and source-contract tests. `tools/test_ap_trampoline_resource_map.py`
contains 46 reference-model tests for the AP mapping transaction contract; it
does not execute a NASM mapping implementation, because that module is not yet present. `tools/test_ap_trampoline.py`
also covers preparation and mailbox behavior. These host tests do not execute the NASM implementation. The native QEMU/OVMF
workflow additionally executes the SIPI-launched AP and requires the cache-qualified
ARRIVED serial marker. `tools/test_artifact_verifier.py` validates synthetic
trampoline header/mailbox fixtures. `make check-audit` checks the build manifest, ABI, linker layout,
position-independence, and UEFI handoff; `make check-boot` exercises the host
boot suites. These checks do not execute the NASM implementation.

The required native validation workflow assembles and links the kernel,
validates the flat trampoline artifact, boots under OVMF/QEMU, and checks the
AP INIT, READY mailbox, SIPI launch, and AP-side ARRIVED markers. The M196
progress note records the exact workflow run and each gate result. This QEMU
evidence does not claim validation on the physical target PC. No USB device or
target SSD is accessed or modified.


### Milestone 81 pagewise adapter refinement

The concrete adapter must call `paging_plan_map_4k` and `paging_commit_map_full` for each 4-KiB page, in virtual-address order, because the commit backend consumes one immutable `PAGING_EDIT_PLAN` per leaf. It must persist which leaves were newly committed versus independently verified exact-existing mappings. Rollback may remove only leaves newly committed by the same transaction; exact-existing leaves are never transaction-owned. A commit whose post-store proof is uncertain stops the extent immediately and requires a fresh target-root walk before continuing. The current unmap API requires a ledger entry, so the adapter must register each newly committed page before advancing. AP-owned destination VAs must be empty; exact-existing mappings cannot be adopted because the ledger has no borrowed-mapping ownership bit. Per-page records consume the ledger capacity (hard maximum 256; configured capacity may be lower). This is a reference-contract refinement only; the NASM adapter is not yet implemented.


## Milestone 191 — retain the first AP's physical execution resources

BSP startup now selects the first enabled non-BSP processor from the validated
MADT and calls the ap_trampoline_resources_allocate routine under the
owner-verified paging mutation lock with IF clear. The persistent resource
record reserves a 16-KiB stack (four contiguous pages) and a 128-byte
CPU-local object. Its canonical placeholder VA has a 0x123 offset, so the
allocator's page-rounding logic is exercised while preserving the future
mapping offset. The allocator tags the extents PAGE_OWNER_AP_STACK and
PAGE_OWNER_AP_CPU_LOCAL and publishes READY only after both claims and the
allocator-generation checks succeed.

Startup independently checks the READY record, the expected four-/one-page
counts, the final allocator generation, and the two exact appended owner-ledger
rows before emitting the reservation marker. This happens before
page_access_init snapshots the allocator generation, so the registry is
not made stale by the new claims. If the MADT has no enabled AP candidate,
startup reports an explicit skip. A malformed candidate inventory, lock
failure, allocation error, or inconsistent owner ledger halts startup.

This milestone reserves physical ownership only. It does not map either extent
into the kernel root, register writable aliases, zero resource contents,
prepare the trampoline mailbox, send SIPI, or change PAGING_SMP_INFO.online_count.
The AP remains PRESENT/OFFLINE. The QEMU gate requires the resource reservation
APIC ID to match the subsequent INIT target and checks the live serial marker;
it does not claim AP execution.


## Milestone 192 — startup mapping and initialization

The first enabled non-BSP processor's four-page stack and CPU-local page are
mapped into the inactive kernel root with supervisor RW/NX, PAT0/WB
translations. The mapping adapter commits and independently verifies each
4-KiB leaf before publishing its lifecycle row. A virtual guard page is
reserved immediately below the stack. The initializer then verifies writable
WB aliases in the still-active UEFI root and zeroes both physical extents.
Startup checks the mapped APIC ID against the reservation and later INIT
target. The AP remains offline; mailbox preparation, SIPI launch, and AP entry
execution remain future work.


## Milestone 193 — bind resources to a real AP entry

The BSP now supplies the kernel-owned `ap_entry` as the long-mode destination in the validated launch request. Its complete executable byte interval is included in the root-validation context and must be backed by supervisor read-only, executable, effectively-WB pages owned by the kernel. The existing resource binder independently rechecks the full AP stack and CPU-local translations and allocator owner extents before accepting the request.

After the bounded INIT assert/deassert delivery, startup fills the trampoline request with the reserved low image page, active kernel-root CR3, mapped stack top, mapped CPU-local address, APIC identity, launch generation, and root generation. Under the BSP mutation lock it binds the resource record and calls `ap_trampoline_prepare`. The preparation helper independently validates the boot-owned trampoline page and target root, then publishes `READY` last in the single-flight mailbox. Startup re-reads the mailbox state, APIC ID, and entry pointer before reporting success. The QEMU gate requires that marker to name the same APIC ID as the physical resource reservation and INIT target.

The `AP_TRAMPOLINE_CPU_LOCAL` record is now 336 bytes, including a seven-slot
private GDT with accessed DPL3 user-data and user-code descriptors. BSP startup stores the validated stack top there before SIPI. `ap_entry` constructs a private GDT and TSS in that CPU-local extent, assigns RSP0 and three distinct 4-KiB IST slices from the AP's 16-KiB stack, loads the shared immutable IDT on the AP, and verifies GDTR, TR (including the hardware-set busy bit), and IDTR. It publishes the descriptor-ready state before ARRIVED; BSP accepts arrival only when both states and the original launch tuple match. The IDT gate table is shared because its entries are immutable and handlers are common; each CPU executes LIDT locally, while its TSS supplies CPU-local IST targets. The AP remains offline with IF clear. AP-local cache revalidation, scheduler state, online admission, and remote TLB shootdown remain future work.


## Milestone 194 — SIPI launch and AP-side ARRIVED confirmation

After M193 publishes and rechecks the READY mailbox, BSP startup reacquires
`paging_global_mutation_lock` with IF clear and calls
`apic_send_startup_sequence` with the exact APIC record, command sequence, and
request used by the preparer. The sender independently verifies the READY
mailbox, APIC destination, low SIPI vector, stack, entry, CPU-local address,
root, and generations before sending its bounded SIPI pair. BSP releases the
lock only after the transport returns and verifies that the lock was released.

The BSP then polls the mapped CPU-local record with a finite budget. A successful
launch requires `AP_TRAMPOLINE_CPU_LOCAL_STATE_ARRIVED`, the expected APIC ID,
matching launch/root generations, mailbox state `LONG_MODE`, no trampoline
error, and an unchanged online count of one. A timeout or FAILED mailbox is
fatal; resources are retained and never reused because launch completion is
uncertain. The QEMU boot gate parses the ARRIVED APIC ID and requires it to
match the reservation, INIT target, and READY mailbox.

The AP entry installs its private GDT/TSS/IST state and loads the shared IDT
before publishing ARRIVED. It still does not enable interrupts, qualify
AP-local cache policy, join the online CPU inventory, or run scheduler
threads. It parks with IF clear; those remain Stage 3 work.


## Milestone 195 — install permanent AP-local descriptors

The first SIPI-launched AP now installs a private seven-slot GDT and 104-byte TSS in its 336-byte CPU-local allocation. The GDT includes accessed DPL3 user-data and user-code entries before the two-slot TSS descriptor. RSP0 uses the top of its retained 16-KiB stack; IST1, IST2, and IST3 use three separate 4-KiB slices below it. The AP reloads its code/data selectors, loads TR, and locally loads the shared immutable 256-entry IDT. It then reads back GDTR, TR, the TSS busy bit, and IDTR before publishing descriptor-ready and ARRIVED. BSP requires descriptor-ready as well as the matching APIC/launch/root tuple. IF remains clear and the AP remains offline; cache qualification, scheduler initialization, admission, and remote TLB shootdown are not implemented by this milestone.


## Milestone 196 — AP-local cache qualification before ARRIVED

The AP enters long mode with the INIT-default CR0.CD/CR0.NW bits set. BSP
snapshots the exact variable-MTRR base/mask MSRs before SIPI. After M195
descriptor installation, the AP synchronizes the BSP's validated PAT, fixed
MTRRs, variable MTRRs, and MTRR default type while caching is disabled; it
flushes caches, enables normal caching, and flushes local translations. The AP
then captures its own CPU features, paging, PAT, and MTRR state, compares the
captured policy against the BSP snapshot, and revalidates the complete
code/trampoline/stack/CPU-local mapping and ownership proof. BSP retains the
owner-verified mutation lock throughout. CACHE_READY and ARRIVED are published
only after the complete local proof succeeds. The AP remains offline with IF
clear.


## Milestone 199 — AP online admission

After the BSP has installed the write-once TLB-IPI sender and passed its real self-delivery smoke, it publishes an admission request in the AP's CPU-local scheduler record. The AP idle thread is still running with IF clear. It calls `paging_smp_cpu_online` locally, passing its own APIC ID, live CR3 physical root, and startup root-set generation. The SMP layer requires the installed IPI callback, a registered ACTIVE and firmware-covered/kernel-covered root, a valid PRESENT/OFFLINE CPU record, no pending shootdown, and the owner-aware mutation lock. It initializes the AP's active-root metadata, publishes the CPU ONLINE flag, increments `PAGING_SMP_INFO.online_count`, and releases the lock. The AP then publishes its local ONLINE state, executes STI, records interrupt readiness, and waits in HLT. BSP accepts admission only after the AP's ONLINE and INTERRUPTS_ENABLED flags are visible and online_count is exactly two. The AP remains an idle CPU: no local timer, preemptive scheduler dispatch, or remote shootdown exercise is added by M199.


## Milestone 200 — service a remote TLB IPI on the admitted AP

After the AP is ONLINE with IF enabled, BSP invokes the existing bounded GLOBAL TLB invalidation API while holding the mutation lock. The request is published to every online CPU; BSP services its own mailbox synchronously and sends vector 0xF1 to the AP. The AP-local IDT dispatches the handler, which verifies APIC identity, root-set epoch, request generation, root metadata, scope, and target bit, performs the global local-TLB invalidation, and publishes acknowledge_generation. BSP waits for the target mask, then verifies the AP's request_generation equals acknowledge_generation and last_error is zero before clearing the pending barrier and starting the scheduler. No PTE is changed by this startup barrier; future mapping mutations will call the same shootdown protocol after changing PTEs and before reclamation.

## Milestone 202 — AP-local preemptive thread dispatch

The first admitted AP now uses two pages below its existing RSP0/IST stack
pages for private worker stacks. The complete AP stack extent is six pages:
the top page remains RSP0 and the next three pages remain IST1/IST2/IST3;
the two lower pages hold thread A and thread B. The 320-byte CPU-local record
stores the two normalized thread-frame pointers, current-thread index,
pending switch frame, and run counters. The CPU-local extent still occupies
one mapped page.

The AP constructs both worker IRET frames before ARRIVED. After online
admission and local timer programming, the idle context clears its consumed
initial-frame pointer and enables interrupts. Timer interrupts may count while
BSP completes the remote GLOBAL TLB barrier, but the CPU-local dispatch gate
remains clear until BSP verifies the acknowledgement and empty pending barrier.
The first vector-33 interrupt
dispatches thread A; subsequent vector-33 interrupts save the interrupted
frame in the current thread's CPU-local slot and select the other frame. The
AP ISR consumes the pending frame from the saved CPU-local pointer in R12 and
does not touch the BSP scheduler's global switch-frame slot. BSP requires both
AP thread run counters and multiple AP-local switches before startup proceeds.
