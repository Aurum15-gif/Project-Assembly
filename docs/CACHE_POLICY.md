# Effective PAT/MTRR cache policy — Milestone 29

## Purpose and status

UEFI memory descriptors with `EFI_MEMORY_WB` advertise a write-back capability;
that attribute alone does not prove the effective CPU memory type of a future
mapping. This milestone adds a read-only snapshot of the current processor's
PAT/MTRR state and a bounded verifier that accepts an interval only when the
MTRR resolution is WB and the page-table PAT selection is entry zero (WB).

The verifier does not install mappings. Every direct-map plan remains
`DIRECT_MAP_FLAG_PLAN_ONLY`; `DIRECT_MAP_FLAG_CACHE_WB_VERIFIED` means only that
the interval passed the cache-policy snapshot check on the processor that ran
the verifier.

## Architectural rules enforced

The implementation reads `IA32_PAT` (`0x277`), `IA32_MTRRCAP` (`0xFE`),
`IA32_MTRR_DEF_TYPE` (`0x2FF`), and the fixed/variable MTRR MSRs advertised by
the capability register. It never writes these registers.

PAT entries accept the architectural PAT encodings UC (0), WC (1), WT (4), WP
(5), WB (6), and UC- (7). PAT entry zero must be WB. PAT WC is a PAT encoding
and is not gated by the separate MTRR WC-capability bit.

MTRR fields accept only UC (0), WC (1), WT (4), WP (5), and WB (6). Encodings
2, 3, and 7 through 255 are reserved for MTRRs and cause a fail-closed error.
MTRR variable masks must describe a contiguous power-of-two region aligned to
its size, fit within MAXPHYADDR, and contain no reserved bits. Invalid
variable-range slots are ignored only when their valid bit is clear.

When several variable MTRRs overlap, the verifier accepts identical types,
UC dominance, and the defined WB+WT to WT combination. All other overlap
combinations are rejected. Enabled fixed MTRRs take priority below 1 MiB and
are evaluated at their exact 64-KiB, 16-KiB, and 4-KiB boundaries. Otherwise,
the matching variable ranges or the default type are used.

The normal PAT/MTRR effective-type table applies only when CR0.CD and CR0.NW
are clear. The capture requires paging active (`CR0.PG=1`) and both cache-mode
bits clear. The range verifier rechecks those live CR0 bits against the
captured snapshot. The requested direct-map PTE policy is PAT index zero:
PWT=0, PCD=0, PAT=0. For that entry, MTRR WB plus PAT WB resolves to effective
WB.

## Interfaces

### `cache_policy_capture`

Inputs: `CPU_INFO *`, validated `PAGING_INFO *`, output `CACHE_POLICY_INFO *`,
variable-range storage, and capacity. The caller provides space for at most 32
normalized MTRR extents. The routine requires CPUID.MSR, CPUID.MTRR, and
CPUID.PAT; checks MAXPHYADDR agreement; then captures and validates the MSRs.

### `cache_policy_range_is_wb`

Inputs: a validated cache-policy record, page-aligned physical base, and
nonzero page-aligned byte length. The routine checks the whole interval and
returns success only when every sub-interval resolves to MTRR WB with PAT[0]
WB. Before accepting the cached policy snapshot, it re-reads `IA32_PAT`
and requires the complete live MSR value to match the captured value; a PAT
change therefore invalidates this proof. It rejects arithmetic overflow,
malformed metadata, invalid type encodings, unsupported/undefined overlaps,
and out-of-width addresses. The normalized fixed/variable MTRR records remain
a captured snapshot and are not reread by this helper; any MTRR change requires
a fresh `cache_policy_capture` before mapping publication.

M575 corrects the first fixed-MTRR register's 64-KiB byte selection: the
index is retained as 0..7, then scaled by eight only at byte extraction.
Previously the extra left shift caused the masked x86 shift count to be
zero for all eight intervals. The same-length correction preserves linked
addresses. Fixed range boundaries and the remaining fixed registers retain
their existing behavior.

### `cache_policy_verify_live_snapshot` — Milestone 151

Input: a validated `CACHE_POLICY_INFO *`. The verifier re-reads IA32_PAT,
IA32_MTRRCAP, IA32_MTRR_DEF_TYPE, all eleven fixed-MTRR MSRs when fixed ranges
are enabled, and each variable MTRR base/mask pair. It checks the live values
against the cached raw MSRs and requires the normalized variable ranges,
physical width, capability flags, and storage bounds to agree with the capture.
Invalid variable slots are accepted only while the hardware valid bit remains
clear. This routine performs no WRMSR, CR writes, TLB operations, or page-table
updates.

The M147/M148/M150 BSP continuity audit calls this freshness verifier before
walking transition-critical ranges. The shared range walker then calls
`cache_policy_range_is_wb` for every touched 4-KiB physical page, requiring
MTRR WB plus PAT[0]=WB in addition to identity and permission checks. This
proves cache type for those audited pages at audit time; it does not lock MTRRs
or establish system-wide cache-policy agreement across APs.

### `direct_map_validate_cache`

Revalidates the direct-map ledger and each extent, verifies metadata storage is
mutually disjoint, requires an identical physical-address width, and invokes
the WB verifier for every planned extent. Only then does it set
`DIRECT_MAP_FLAG_CACHE_WB_VERIFIED`. It never clears `DIRECT_MAP_FLAG_PLAN_ONLY`.

## SMP and cache-policy lifetime

PAT and MTRR state is processor-local. This milestone captures only the
processor executing the bootstrap path. Before any future direct-map
installation or AP startup, the kernel must capture the state on each
processor that may access the mapped RAM and establish that all CPUs use a
compatible PAT/MTRR policy. Any later change to PAT, MTRRs, CR0.CD, or CR0.NW
invalidates the proof. This milestone does not set up rendezvous, lock MTRRs,
configure PAT, or synchronize cache state across processors. The mapping publication policy rechecks live PAT before each WB or UC leaf
proof. M151's separate transition-continuity audit additionally re-reads all
relevant raw MTRR registers once at audit entry; it still relies on no MTRR
mutation during the audit and while later accesses use the same mapping proof.

The future direct-map installer must also ensure every direct-map leaf uses
PAT index zero and must not create aliases of the same physical RAM with
conflicting cache types. MMIO and non-WB RAM remain outside this normal-RAM map.

## Build and validation status

`tools/test_cache_policy.py` is a Python reference model covering PAT/MTRR
encodings, fixed/variable/default ranges, normalization, overlap behavior,
range-boundary segmentation, direct-map extent coverage, CR0 cache mode,
and overflow. `tools/check_source.py` checks the ABI, read-only MSR access,
startup order, and direct-map proof marker.

These tests do not execute the assembly or validate actual CPU MSR contents.
NASM is not installed in the current environment and package-repository DNS
resolution failed; assembly/link validation is outstanding. QEMU/OVMF boot
testing and physical-hardware validation are also outstanding.

## References

- Intel 64 and IA-32 Architectures Software Developer's Manual, Vol. 3A,
  Memory Cache Control: MTRR encodings, fixed/variable range resolution,
  overlap rules, and PAT/MTRR effective memory types.
- Intel's current SDM combined PDF: https://cdrdv2-public.intel.com/835781/325462-sdm-vol-1-2abcd-3abcd-4.pdf

## UC range proof for PCIe ECAM — Milestone 63

`cache_policy_range_is_uc(RDI=CACHE_POLICY_INFO *, RSI=physical base,
RDX=byte length)` returns zero only when the complete, nonempty, page-aligned
physical interval fits the captured physical-address width, the cache-policy
capture is valid, relevant live CR0.PG/CD/NW bits still match the snapshot,
normal paging/cache mode remains active, PAT[0] is still WB, and PAT[3] is UC.
It rechecks that the PAT0_WB flag agrees with the actual PAT MSR snapshot.

The existing map planner supports PWT=1 and PCD=1 with the PAT bit clear,
which selects PAT index 3 for 4-KiB PTEs and 2-MiB PDEs. A future ECAM mapper
must use exactly this selector after the range proof. This UC verifier does
not need to resolve the MTRR type for the interval because the selected PAT
memory type is UC; it does not modify PAT/MTRRs, create a mapping, or access
the physical interval. Resource ownership and completed PTE verification are
separate mandatory gates.

The UC proof still depends on the validated MTRR snapshot remaining unchanged
since `cache_policy_capture`; this helper re-reads IA32_PAT but does not reread
every fixed and variable MTRR. Any MTRR mutation requires a fresh capture and
proof. PAT-derived UC mappings also do not excuse conflicting aliases: Intel
notes that a UC type selected by a page-table entry may require cache checks
when the same physical data was cached through another alias. A future ECAM
resource registry must therefore prove the aperture is MMIO and is not exposed
through a conflicting normal-RAM/WB mapping.


## Live raw cache-state revalidation — Milestone 151

The continuity audit now uses `cache_policy_verify_live_snapshot` to compare
the retained cache-policy record with the current BSP's raw PAT and MTRR MSRs.
It checks PAT's eight encodings and PAT0=WB, MTRR capability/default-type
registers, fixed-MTRR contents when enabled, and every variable-MTRR base/mask
pair against its normalized range descriptor. It also checks the captured
CR0 paging/cache-mode bits and validates record/range storage bounds.

After the raw snapshot check, every M147/M148/M150 physical page probe runs
`cache_policy_range_is_wb` on the corresponding 4-KiB page. This requires the
effective MTRR type to be WB with PAT index 0; PTE/PDE selector checks remain
in the shared page-table walker. Large leaves are still walked at 4-KiB
increments, so each segment-base anchor receives the same effective-WB proof.

The raw MTRR revalidation is a point-in-time check. The kernel does not lock
MTRRs, conduct a cross-processor rendezvous, or prevent firmware/SMM or other
privileged software from changing them later. APs remain offline and this
audit does not execute a root switch. No cache, page-table, CR, TLB, PAT, or
MTRR state is written.
