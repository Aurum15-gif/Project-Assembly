# Verified read-only PCIe ECAM access — Milestone 70

## Scope

pcie_ecam_read32 is a low-level accessor for a PCIe configuration dword after a caller has separately authorized and mapped the complete MCFG aperture. It is not an ECAM mapper, resource authorizer, PCI enumerator, or device initializer. Startup remains on the existing read-only legacy Configuration Mechanism #1 scan through CF8/CFC.

## Required caller state

The caller provides an 80-byte PCIE_ECAM_READ_CONTEXT containing the validated MCFG inventory, CPU capability snapshot, cache-policy snapshot, initialized MMIO registry, exact handle returned by pcie_ecam_authorize_resource, trusted page-table resolver and cookie, and the virtual base corresponding to the selected MCFG physical base.

Before calling the accessor, the caller must:

1. Complete pcie_ecam_authorize_resource for the selected MCFG allocation. The handle must remain live for the full mapping lifetime.
2. Install a contiguous mapping for that aperture through the ordinary page-table commit path using the returned handle and the required supervisor, writable, NX, PAT-index-3 policy. The normal MMIO map policy must remain the only path that publishes the PTEs.
3. Hold paging_global_mutation_lock with interrupts disabled for the accessor call. This serializes resource claim/release and page-table changes against the validation and load.

## Per-read checks

For each segment/bus/device/function/register request, the accessor validates the BDF and dword offset, captures a fresh live paging snapshot, revalidates the full MCFG aperture against CPU MAXPHYADDR and the live PAT[3]=UC policy, and calculates the exact physical ECAM address.

It then validates the complete aperture against the exact live registry handle and checks that the token names an active MMIO_RESOURCE_KIND_ECAM entry whose base, length, owner, and generation match the MCFG allocation. The supplied virtual base is adjusted by the physical offset, and paging_walk_virtual must translate that VA to the exact requested physical dword.

The translation must be present, supervisor, writable, and NX. Only 4-KiB and 2-MiB leaves are accepted. The accessor requires PWT=1, PCD=1, and PAT=0 (PAT index 3), revalidates the complete physical leaf against the live handle, and checks that the full leaf remains UC before the single aligned 32-bit load. A large leaf that extends beyond the MCFG claim is rejected even when the requested dword itself lies within the aperture.

The return ABI is EAX=status and EDX=value on success. All failure statuses return a zero value in EDX. The routine does not write PCI configuration space, BARs, command registers, or page tables, and it does not switch CR3 or invalidate TLB entries.

## Validation boundary

tools/test_ecam_read.py contains reference-model tests for exact claims, stale tokens, BDF bounds, virtual-to-physical translation, leaf coverage, permissions, and PAT[3]=UC, plus source contracts for call ordering and the single read-only load. These host tests do not execute the NASM routine or create a real ECAM mapping.

The accessor is assembled and linked into both kernel outputs but is not invoked by startup. Legacy CF8/CFC enumeration remains the only active PCI configuration path. Native assembly/link, OVMF/QEMU boot, and target-hardware validation are still required before enabling a runtime ECAM scan.
