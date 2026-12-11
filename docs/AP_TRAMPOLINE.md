# AP startup trampoline image and mailbox (Milestones 75–76)

## Scope and activation boundary

Milestone 75 adds a standalone, position-independent 4 KiB SIPI image at
`boot/ap_trampoline.asm`, the fixed mailbox/request ABI in
`include/ap_trampoline.inc`, and `ap_trampoline_prepare` in
`kernel/cpu/ap_trampoline_prepare.asm`.

The native build assembles the image as `$BUILD/obj/ap-trampoline.bin`, requires
exactly 4096 bytes, and packages it as `EFI/PROJECT/APTRAMP.BIN`. The image is
not part of the kernel link. Milestone 76 makes the UEFI loader open this file,
allocate one `EfiLoaderData` page with `AllocateMaxAddress`, and copy exactly
4096 bytes to a 4-KiB-aligned page in `0x1000..0xFF000`. It accumulates short
reads and probes one additional byte to reject oversized files. The loader
validates the immutable image header and canonical EMPTY mailbox, then publishes
the physical base/size in BootInfo v2 and records an explicit reservation in
the memory inventory. The page is loaded but is not executed. Kernel startup
does not call `ap_trampoline_prepare`; no INIT or SIPI is sent and no AP is
started. Host source-contract tests do not establish UEFI firmware behavior or
actual assembly correctness.

## UEFI low-memory image handoff (Milestone 76)

BootInfo protocol v2 contains `BI_AP_TRAMPOLINE_BASE` and
`BI_AP_TRAMPOLINE_SIZE`. The loader requires a nonzero 4-KiB page base from
`0x1000` through `0xFF000`, reads a complete 4096-byte image, validates the v1
header offsets and empty mailbox fields, and stores the image interval in
BootInfo. The kernel validates the interval bounds before accepting the boot
block. Memory inventory reserves the interval as a fifth explicit boot-owned
overlay, in addition to the UEFI `EfiLoaderData` descriptor classification.

The handoff is only storage preparation. The kernel has not yet proved the
low page is identity-mapped in the AP transition root, prepared a launch
mailbox, created per-AP stacks, or invoked any APIC ICR transport.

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

## Concrete ownership and root-map callbacks (Milestones 77–78)

`AP_TRAMPOLINE_VALIDATE_CONTEXT` is a fixed 96-byte context carried through
`AP_TRAMPOLINE_REQUEST.cookie`. It binds the callbacks to BootInfo v2, the
complete `MEMORY_MAP_INFO` inventory, the caller-captured target `PAGING_INFO`,
the table-page resolver/cookie, a captured `CACHE_POLICY_INFO`, and the
expected root-generation token. Milestone 78 adds `PAGE_ALLOCATOR_INFO`, its
expected generation, and complete byte lengths for the AP stack and CPU-local
object. The context flags must equal `AP_TRAMPOLINE_VALIDATE_CONTEXT_VALID`;
reserved bits must be zero.

`ap_trampoline_validate_page` is suitable for
`AP_TRAMPOLINE_REQUEST.validate_page`. It requires BootInfo's AP-trampoline flag,
base, and 4096-byte size to match the request. It rejects partial/truncated
inventories, requires every descriptor to be stored, and proves the physical
page is fully contained in exactly one WB-capable `EfiLoaderData` descriptor.
It validates all five explicit reservation kinds as a unique complete set,
requires the exact AP-trampoline reservation, and rejects overlap with the
other boot reservations. Descriptors must be page-aligned, fully stored, not
marked map-ineligible, and not carry UEFI execute-protect (`EFI_MEMORY_XP`). The target `PAGING_INFO` must name the exact request
root and virtual width, and its level count/LA57 flag/CR4.LA57 value must
agree on four- or five-level mode. Its CR0/CR4/EFER snapshot must describe the
long-mode, PAE, NXE state that the AP transition will establish. Unknown flag
bits and the reserved field are rejected. A private copy of that snapshot
is walked through the supplied table resolver; the low page must be an exact
4-KiB identity leaf, supervisor RW, executable, and PAT index zero/WB.

`ap_trampoline_validate_root` is suitable for
`AP_TRAMPOLINE_REQUEST.validate_root`. It first reruns the page-ownership and
identity-map proof, then validates the executable supervisor WB AP entry.
For the stack, the context supplies its complete byte size; the stack top must
be page-aligned, the size must be page-granular and between 4 KiB and 64 KiB,
and the resulting interval must not overlap the CPU-local object. For the
CPU-local object, the context supplies its complete byte size, bounded to
16 KiB; the pointer may be sub-page aligned. Every 4-KiB virtual page
intersecting either complete object extent must be present, supervisor,
writable, NX, and effectively WB. PAT bit 7 is interpreted for 4-KiB leaves
and bit 12 for large-page leaves. `cache_policy_range_is_wb` checks the
physical 4-KiB page containing each mapping against the captured MTRR snapshot
and the current CPU's live PAT/CR0 state.

The physical page backing every stack page must be owned under
`PAGE_OWNER_AP_STACK`; every CPU-local backing page must be owned under
`PAGE_OWNER_AP_CPU_LOCAL`. The exported read-only
`page_access_owner_contains` predicate validates that each full physical page
is contained in exactly one matching owner-ledger record and overlaps no free
page. The context's expected allocator generation must match before and after
the walk. The caller must hold the owner-verified global paging mutation lock
with interrupts disabled while the preparation callback runs. The owner
predicate validates allocator ledger counters and page sums, while the
generation check rejects a stale or raced snapshot.

The MTRR snapshot must remain unchanged since capture; the helper does not
reread MTRR MSRs. These checks establish full mapped/owned page coverage for
the stack and CPU-local object, but not allocator provenance of the entry code
extent. The walker writes `PAGING_INFO.last_error`, so each walk uses a private
copy and leaves the caller's captured snapshot unchanged.

These callbacks are bounded and read-only with respect to page tables and
hardware state. The entry check covers only the entry address; stack and
CPU-local checks cover every 4-KiB page intersecting their declared byte
extents. Their physical backing pages must carry the dedicated owner tags.
They do not prove the full code extent. They also do not establish that a future
AP has matching PAT/MTRR state: the cache-policy check reads the current BSP
PAT and relies on the captured MTRR snapshot remaining unchanged. A per-AP
cache-state check is required before AP admission. These callbacks do not
create mappings, activate the root, or perform APIC I/O. The context's
root-generation token must be supplied by the caller from its validated root
inventory/lifecycle state; this helper only binds the token to the request.
The callback code and resolver remain trusted kernel-owned inputs.

## Deliberate limits

- The bootloader loads the image into a reserved below-1-MiB page and publishes
  its physical range in BootInfo v2. Milestone 78 adds full stack/CPU-local
  extent and allocator-owner validation, but startup does not allocate those
  objects or invoke the callbacks yet.
- No Local APIC MMIO mapping or xAPIC ICR / x2APIC ICR writer exists.
- No INIT/SIPI transport, delays, startup timeout/retry sequence, or mailbox
  reuse/recovery policy exists.
- No APIC IPI vector handler, per-AP descriptor/TSS setup, or AP online
  admission is connected.
- The AP transition establishes the minimal mode needed to reach the kernel
  entry; that entry must reconcile CR0.WP, CR4.PGE/PCIDE and other optional
  feature bits with the BSP's active paging contract before joining SMP state.
- AP startup remains disconnected from the current startup path. The machine
  remains BSP-only.

## Validation boundary

`tools/test_ap_trampoline.py` contains reference-model and source-contract tests.
`tools/test_artifact_verifier.py` validates synthetic trampoline header/mailbox
fixtures. `make check-audit` checks the build manifest, ABI, linker layout,
position-independence, and UEFI handoff; `make check-boot` exercises the host
boot suites. These checks do not execute the NASM implementation.

NASM is unavailable in the current build environment, and QEMU plus
`OVMF_CODE`/`OVMF_VARS` are unavailable. Native assembly/link, emitted flat
image inspection, UEFI low-page allocation/read behavior, QEMU/OVMF boot, AP
startup, IPI delivery, and hardware validation are not claimed. No USB device or target SSD is accessed or
modified.
