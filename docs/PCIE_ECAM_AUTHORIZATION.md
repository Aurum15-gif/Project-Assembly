# PCIe ECAM Resource Authorization

## Milestone 66 — ordered preflight and exclusive claim transaction

`pcie_ecam_authorize_resource` composes the existing MCFG/CPU-width/UC and
UEFI-memory-map ownership checks with the MMIO registry. On success it returns
an `MMIO_REGISTRY_HANDLE` for the exact full MCFG allocation. It does not
install a page-table mapping, dereference the ECAM aperture, or access PCI
configuration space.

## Required inputs

The caller supplies an 80-byte `PCIE_ECAM_AUTH_CONTEXT` containing pointers to
the MCFG inventory, CPU capability snapshot, cache-policy snapshot, complete
UEFI memory-map inventory, initialized MMIO registry, alias-guard callback,
nonzero owner key, allocation index, and output handle. Fixed records must be
8-byte aligned, non-overlapping, and resident for the complete call. The output
handle must not overlap any fixed record or the MTRR/UEFI inventory arrays.
The registry verifies its own header/entry storage and output-token extents.
The physical-range array and reservation array must also occupy disjoint
half-open storage intervals. Both arrays must be disjoint from the MCFG and
memory-map control records, and those two fixed records must not overlap each
other. These storage-alias cases are rejected before either ledger is scanned.

The transaction validates the selected MCFG record's bounded extent, then
performs the existing full-aperture MAXPHYADDR/PAT[3]=UC preflight, followed by
the strict single-descriptor UEFI MMIO ownership preflight. The owning UEFI
descriptor must classify its cacheability attributes as UC alone: WC, WT, WB,
UCE, or WP may not be combined with UC or substitute for it. Unrelated
non-cacheability attributes do not alter that classification. No claim is made
if either validation fails.

## Alias-guard callback contract

A mandatory callback supplies the global serialization boundary. The
standalone implementation is `paging_alias_guard_callback`, documented in
`docs/PAGING_ALIAS_GUARD.md`. It is called twice with
`RDI=operation`, `RSI=physical base`, `RDX=byte length`,
`RCX=CACHE_POLICY_INFO *`, and `R8=cookie`:

- `PCIE_ECAM_ALIAS_GUARD_BEGIN`: must acquire the global page-table
  map/unmap mutation lock, enumerate all relevant active and inactive roots
  (including any inherited firmware aliases), and prove that no virtual
  translation aliases any byte of the requested physical interval. It returns
  `EAX=1` and leaves the lock held only when the full proof succeeds.
- `PCIE_ECAM_ALIAS_GUARD_END`: releases the same lock and returns `EAX=1`.

The authorization routine calls BEGIN only after the CPU/cache and firmware
ownership preflights. It calls END after both successful and failed registry
claims. The registry claim is installed while the guard remains held, avoiding
a scan-to-claim race for page-table mutations that obey the same lock.

The callback implementation is now present and is linked into both kernel
outputs, but no startup path constructs or seals the required root inventory
or invokes the callback. The root list is a trusted caller-supplied closed-world
assertion, not yet maintained by the address-space lifecycle manager. Callers
must not invoke the authorization transaction on live hardware until complete
root inventory and native/VM validation exist.

## Mapping boundary

Successful authorization establishes exclusive registry ownership only. It
is not permission to map or dereference ECAM. Before any future mapper may use
the claim, all page-table map/unmap commit paths must use the same global alias
lock and consult the MMIO registry so that no WB or other virtual alias can be
introduced for the claimed interval. That enforcement is not part of this
milestone. The new routine deliberately does not call paging commit, CR3, TLB,
PAT/MTRR write, or PCI configuration routines, and it is not called by startup.

The caller must retain the returned handle for the claim lifetime and release
it through `mmio_registry_release` only after every associated mapping has
been removed and verified absent. If the alias-guard END callback fails after
a successful claim, the routine returns `PCIE_ECAM_AUTH_STATUS_GUARD_END` and
leaves the claim active as a conservative recovery state.

## Validation

`tools/test_ecam_authorization.py` supplies a reference transaction model and
source-contract checks for validation ordering, begin/claim/end sequencing,
claim-conflict handling, callback failure, interval bounds, and startup/build
isolation. These tests do not execute NASM machine code. The alias-guard
callback is now implemented as a standalone module, but the address-space
lifecycle manager does not yet construct and seal the required complete root
inventory. Native assembly/link and QEMU/OVMF boot remain required validation
gates.

## Verified read-only ECAM access boundary

`pcie_ecam_read32` is an opt-in dword accessor after a caller has separately authorized and mapped the complete MCFG aperture. It is not a mapper, resource authorizer, enumerator, or device initializer. Startup remains on the legacy CF8/CFC scan.

The caller supplies an 80-byte `PCIE_ECAM_READ_CONTEXT` with the MCFG inventory, CPU capability and cache-policy snapshots, initialized MMIO registry, exact live handle returned by `pcie_ecam_authorize_resource`, trusted page-table resolver/cookie, and the virtual base corresponding to the selected MCFG base. Before calling it, the caller must keep the claim live, install a contiguous supervisor/RW/NX mapping with PAT index 3 (UC) through the normal page-table commit path, disable interrupts, and hold the global paging mutation lock.

For every request the accessor validates segment/bus/device/function/register bounds, captures a fresh live paging snapshot, revalidates the full aperture against MAXPHYADDR and PAT[3]=UC, calculates the exact physical address, and verifies that the handle names the exact active ECAM registry entry. It then walks the live translation and requires the requested VA to resolve to the exact physical dword with present, supervisor, writable, NX permissions. Only 4-KiB and 2-MiB leaves are accepted; PWT=1, PCD=1, PAT=0 is required, and the complete physical leaf must remain within the authorized claim and UC before the single aligned 32-bit load.

The ABI returns status in EAX and the configuration dword in EDX on success; failures return EDX=0. It does not write configuration space, BARs, command registers, or page tables, and it does not switch CR3 or invalidate TLBs. `tools/test_ecam_read.py` covers the reference model and source contract; it does not execute the NASM routine or create a real ECAM mapping. The registry entry array must also have a bounded, non-wrapping extent and remain disjoint from the read context, MCFG, CPU, cache-policy, registry-header, and handle records. All of those caller-owned records, the entry array, and the opaque resolver cookie must also remain outside the accessor's writable 216-byte stack frame; the context is checked before the routine writes any scratch values. A registry header/entry alias with any of those inputs is rejected before the live claim is consulted.

The accessor is linked but remains disconnected from startup. Native validation and target-hardware validation are required before enabling a runtime ECAM scan.
