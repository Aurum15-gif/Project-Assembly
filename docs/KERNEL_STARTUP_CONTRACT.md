# Kernel startup safety contract

Milestone 42 adds a source-level regression suite for the kernel entry path.
The suite makes the current bootstrap invariants executable as host-side tests
so later work cannot silently weaken them.

## Enforced invariants

1. `kernel_entry` begins with `CLI` and `CLD`.
2. The kernel switches to its private 16-byte-aligned stack before making an
   external call.
3. The complete BSS region is cleared before the first external routine; this
   includes the bootstrap stack and static records.
4. The boot-information magic, version, and size are validated before firmware
   pointers in the block are consumed.
5. The framebuffer base, dimensions, stride, size, and supported pixel format
   are validated before the first framebuffer clear write.
6. Startup contains no `STI`, CR0/CR3/CR4 write, `WRMSR`, `INVLPG`, or `INVPCID`
   instruction. Paging and cache-control state remain inherited from UEFI.
7. Both the idle path and fatal startup path remain bounded halt loops; the
   fatal path explicitly disables interrupts.
8. The kernel-ready serial marker is emitted only from the idle path.
10. The private BSP GDT pre-sets the code/data descriptor accessed bits so CPU
    selector loads do not mutate descriptor bytes during transition auditing.
9. After installing its private GDT, the kernel clears inherited FS/GS
   selectors so no hidden selector state continues to reference the firmware
   descriptor table. The kernel does not use FS/GS for bootstrap addressing;
   the later transition snapshot records their live bases independently.

## Validation boundary

`tools/test_kernel_startup.py` checks source structure and instruction ordering.
It does not assemble or execute the NASM source, prove the correctness of the
machine code, or validate UEFI firmware behavior. `make check` includes these
ten invariants. Native assembly/link, QEMU/OVMF boot, and target-hardware validation
remain separate required gates. No paging activation, CR3/TLB transition, or WRMSR is introduced by this
milestone. Descriptor-selector normalization and pre-accessed GDT entries are
explicitly covered above.
