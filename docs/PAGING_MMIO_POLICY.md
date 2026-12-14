# MMIO-aware page-table publication policy — Milestone 68

## Scope

Milestone 68 closes the source-level gap between the exclusive MMIO resource
registry and the two page-table PTE publication backends. It prevents a new
mapping from silently introducing a memory-type alias over a registered
resource, and it requires a fresh cache-policy proof for every complete leaf.
Startup now uses this policy for the guarded xAPIC LAPIC mapping in the
inactive kernel root. ECAM mapping and generic device MMIO remain disabled.
The native assembly/link and OVMF/QEMU path have not yet been validated for
this integration.

## Publication order

`paging_commit_map_4k` calls `paging_mapping_policy_validate` immediately
before its final aligned PTE store. `paging_commit_map_full` calls it after
allocating/resolving/validating every required table page and confirming every
publication slot is empty, but before the first new parent link or leaf store.
Both execute with IF=0 and `paging_global_mutation_lock` held. The policy helper
performs no PTE write, CR/MSR write, TLB operation, or MMIO dereference.

The policy computes the full 4-KiB or 2-MiB physical half-open interval,
rejects wraparound, and checks its exclusive end against the active
`PAGING_INFO.physical_address_bits`. That width must match the supplied cache
policy record.

## Registry rules

`mmio_registry_authorize_mapping` validates the complete registry while its
inner spinlock is held. A no-handle mapping is rejected if it intersects any
active resource. A handle-bearing mapping must match the exact live slot,
generation, and owner; the complete mapping must be contained in the claim,
and it must not overlap another active claim. Claim, release, and map
authorization require IF=0 and the shared global outer lock before they acquire
the inner registry lock. This fixed lock order prevents registry mutation from
racing the mapping decision and PTE publication.

## Effective cache type

All map commits now require a `CACHE_POLICY_INFO` pointer in the 104-byte
`PAGING_COMMIT_CONTEXT`.

- Ordinary mappings select PAT index 0. The full leaf must pass
  `cache_policy_range_is_wb`, which checks the captured MTRR type across the
  complete interval and rereads `IA32_PAT` to prove that the PAT snapshot is
  still current and entry 0 remains WB. The MTRR hardware state is assumed not
  to be modified after the cache-policy capture; any future MTRR writer must
  coordinate with this policy or invalidate/rebuild its snapshot.
- Resource mappings select PAT index 3, are supervisor and NX, and must pass
  `cache_policy_range_is_uc` across the full leaf. This verifier rereads
  `IA32_PAT` and requires entry 3 to be UC. The exact live registry handle is
  mandatory.
- The only unclaimed UC exception is the inherited GOP framebuffer. It is
  tightly bound to `boot_map_target_validate`, the framebuffer owner ID, a
  nonzero target cookie, and exactly WRITE|NX|PWT|PCD. Its complete leaf also
  passes the UC verifier. Arbitrary no-handle UC mappings are rejected.

The MTRR snapshot remains a trusted immutable input captured during the
read-only cache-policy initialization. This milestone does not add MTRR writes
or an MTRR reconfiguration lock.

## Context and boot installers

`PAGING_COMMIT_CONTEXT` is 104 bytes. Its new fields are `mmio_registry`,
`mmio_handle`, `cache_policy`, and `reserved2`. The direct-map installer now
requires its commit context cache pointer to equal its separately validated
`CACHE_POLICY_INFO`; the boot-map installer applies the same pointer identity
rule. Direct-map leaves are WB-only. Boot-map leaves include normal WB ranges
and the narrow inherited framebuffer UC case.

## Validation and remaining limits

`tools/test_mmio_mapping_policy.py` is a Python reference model and source
contract suite. It checks exact handle matching, no-handle overlap rejection,
MAXPHYADDR, WB/UC proof requirements, the framebuffer exception, lock ordering,
publication ordering, build wiring, and ABI layout. The tests do not execute
the NASM routines.

The alias guard depends on the sealed root inventory built during startup.
The only startup MMIO mapping using this policy is the exact xAPIC LAPIC page;
ECAM authorization and generic device mappings remain disabled. The lock
scheme remains BSP-only; AP/SMP synchronization, interrupt reentrancy, root
lifecycle mutation, and recovery from a stuck/corrupt lock are future work.
The policy does not map ECAM, access PCI configuration space, enable devices,
or make the OS installable. NASM native assembly/link and QEMU/OVMF boot remain
mandatory before any physical-hardware test.
