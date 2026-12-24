# Memory

This is about the kernel's own page tables and the memory it hands out. What
programs map is described in [PROGRAMS.md](PROGRAMS.md#memory-of-a-program). Each file in
`kernel/rust/src/mm/` says at its top what its functions expect; this document has the
rules that go beyond one file.

## Physical memory

The UEFI memory map is checked and sorted into free and reserved ranges. The
kernel image, the boot information, the memory map, the screen and the processors'
start page are always taken out. A contradictory or overlong map is refused instead of
guessing.

The page allocator (`allocator_*.rs`) hands out ranges and records an owner for every
page. A page can only be released by its owner. Address 0 means "no
memory" and is never handed out. Each change raises a generation number. Whoever
checked something earlier compares the number and notices that the check is
out of date.

## Page tables

There are three kinds:

- The **firmware's**, in use until step 6 of the start. The kernel only reads them.
- The **kernel's**, with these parts:
  - the kernel image, stacks and start-up records at the same address as in
    physical memory; code is read-only, data is not executable,
  - all free memory in the upper half (the direct map), not executable, in
    2 MiB pages where possible,
  - the registers of devices, not cached.
- One for **each process**, with the program's pages, the kernel image and the direct map. The
  screen, the firmware's tables and the registers of devices are not in it, because their addresses
  belong to the program. Whoever needs them switches to the kernel's page tables.

Rules for changes:

- Interrupts are off and the changing processor holds
  `paging_global_mutation_lock`. The lock remembers which processor holds it and
  cannot be taken twice.
- A table that is in use is not rebuilt. New kernel tables are filled while
  unused, checked by walking them, sealed, and only then used.
- A change is planned first, planned again under the lock and carried out only if both
  agree. Everything that can fail comes before the first write.
- No physical page of a page table may be mapped a second time where something
  else could write to it (`alias_guard.rs`). For this the kernel knows all page-table
  roots (`root_set_*.rs`).
- No page of the kernel is both writable and executable.

## Caching

Normal memory is used with write-back caching, and only after the processor's PAT and MTRR
settings show that it really is. Device registers are uncached. Before a device is
mapped, `mmio_registry.rs` claims its range, so that no two drivers share one and it
is never mapped as normal memory. All processors must have the same settings.

## Several processors

Whoever removes or restricts a mapping has to make the other processors forget
it before the page is used for something else. `smp_shootdown.rs` sends them interrupt
`0xF1` and waits for an answer for a limited time. Without an answer the memory stays
reserved, and page tables can no longer be changed.

Disk access and other device access run on the kernel's page tables. A system call
that needs the disk switches to them and back, and touches the program's memory
only after switching back.

## Tests

`make check-boot` runs the real code on tables in normal memory.
During the start the kernel walks its new tables and compares every range with
the plan. `make boot-test` requires these messages.
