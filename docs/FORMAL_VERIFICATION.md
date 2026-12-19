# Formal verification contract

This document defines what Project Assembly may claim and what evidence is
required. It exists to prevent tests, bounded exploration, and model proofs
from being presented as proofs of the running kernel.

## Claim vocabulary

| Term | Required evidence | What it does not establish |
|---|---|---|
| Regression-tested | Executed test assertions and recorded result | Exhaustiveness or a mathematical proof |
| Bounded exhaustive testing | Every case in a stated finite domain was enumerated | Correctness outside that domain |
| Model checked | A transition system was exhaustively checked within stated bounds | Correctness of an implementation not linked to the model |
| Machine-checked model proof | A pinned proof assistant checks explicit theorem statements with an axiom audit | That NASM or machine code implements the model |
| Formally verified implementation | Machine-checked refinement/correctness argument connects the actual implementation to the specification, with assumptions and trusted base stated | Correctness beyond the proved assumptions and covered code |

M497 and M499 are bounded exhaustive model/native differential tests. They
are not machine-checked proofs and do not prove the kernel correct.

## Required proof process

1. State the mathematical objects, transition rules, preconditions, invariants,
   and theorem statements before describing a behavior as verified.
2. Keep proof-assistant source under formal/ and pin the Lean toolchain in
   lean-toolchain. Do not add project axioms, sorry, admit, native_decide,
   or other unchecked shortcuts.
3. Run make check; the standard target includes make formal-check. The required
   CI job runs lake build --wfail and an axiom audit.
4. The proof job is part of the same Native build and UEFI boot validation
   workflow. Auto-merge independently requires the named proof check to be
   completed successfully on the exact PR head SHA; a missing, stale, skipped,
   queued, or failed proof check blocks merging.
   Both named jobs run scope selection on the PR diff or the main push.
   A successful scope-only job provides no new proof evidence. When proof
   inputs change, Lake rebuilds changed modules and their dependents.
   Before that build, `tools/invalidate_certificate_modules.py` compares
   the restored manifest with the current embedded certificate bytes.
   Missing manifests cause a clean build. Only the explicit workflow
   cache is enabled, saved after the build, audit and rejection fixture.
5. Each proof record names the exact implementation fields/labels it models,
   all assumptions, and every missing refinement obligation.
6. Native tests and QEMU remain separate evidence. A passing proof does not
   replace implementation tests, and passing tests do not replace a proof.

## M502: proved model and assumptions

ProjectAssembly.Ext4Reclaim machine-checks the following abstract results:

- referenceCount_positive_iff_mem: the number of occurrences of an inode
  in a validated entry list is positive exactly when that inode is present.
  globalReferenceCount applies this count to the flattened entries of all
  directories.
- complete_scan_detects_reference and complete_scan_proves_absence: a complete
  scan agrees with the global reference-presence predicate.
  incomplete_scan_is_occupied and incomplete_global_scan_is_occupied prove
  fail-closed behavior.
- positive_reference_count_has_directory_entry: assuming the stored
  EXT4_NODE.references abstraction equals the count across all directory
  entries, a positive reference count implies that some directory entry names
  the inode. Zero-reference detached rows are not claimed to have a name.
- reclaimableB_eq_true_iff and reference_count_mismatch_not_reclaimable:
  the executable and propositional regular-row guards require inode >= 11,
  regular kind, nlink == references, no private data, and an unpinned row.
  Detached rows with both counts zero are permitted, matching the assembly
  equality check.
- detached_zero_count_row_reclaimable: the model explicitly proves that an
  otherwise eligible unlinked row with both counts zero may be reclaimed.
- reclaimUntil_refines: each input slot stays at the same position and is
  either retained unchanged or cleared only if all reclaimability guards hold.
- reclaimUntil_cleared_count_le_budget: newly cleared slots never exceed
  desired - free; when the budget is already met, the bound is zero.
- reclaimAtBoundary_refines, reclaimAtBoundary_disabled, and
  reclaimAtBoundary_preserves_slot_count: the boundary gate requires a
  sparse mount, clean namespace, successful writeback state, and near-capacity
  condition; outside that gate no slot changes. Slot count and indices remain
  stable.

The abstract row fields correspond to EXT4_NODE.inode, kind, nlink,
references, and data; the pin bit abstracts the syscall-boundary protection
map. The assembly equality guard permits detached rows with zero nlink and
zero references; such rows need not have a directory entry. The initial free-slot count is supplied to the model, matching the
assembly loop's input after it counts unused capacity and existing holes.

## M596: ELF64 loader proof boundary

The ELF64 loader is not currently covered by a linked machine-checked
implementation proof. In particular, `kernel_elf64_build_plan`,
`kernel_elf64_build_page_plan`, backing materialization, page mapping and
Linux initial-stack construction remain outside the Lean refinement coverage.
The Python `elf64_model.py` and its regression tests are reference-model and
runtime-test evidence only; they do not prove the NASM implementation.

The M595 Debian run reached `kernel_elf64_build_plan` and returned
`ELF64_STATUS_UNSUPPORTED` for the unmodified dynamic `/init` image.
M596 inspects the real `PT_INTERP`, `PT_DYNAMIC` and `ET_DYN` contract.
M597 changes `kernel_elf64_build_plan` and
`kernel_elf64_build_page_plan` to derive a bounded ET_DYN load bias, rebase
PT_LOAD ranges, and validate PT_INTERP/PT_DYNAMIC metadata. A synthetic
linked QEMU fixture exercises those NASM paths, while Python tests exercise
the reference model. Neither is a machine-checked implementation-refinement
proof. The ELF64 NASM changes therefore remain outside Lean coverage.
Interpreter mapping, dynamic relocations, `AT_BASE` publication, and
dynamic-linker syscalls remain unimplemented and unproved. No complete
formal-verification claim is made for the ELF64 loader or Stage 7 userland.

## Explicit proof boundary

M502 proves the Lean model only. It does not prove:

- that ext4_directory_reference_scan validates every ext4 record correctly;
- that ext4_namespace_inode_referenced implements the complete-scan result
  semantics for every malformed input and I/O failure;
- that every EXT4_NODE.references update equals the flattened global
  directory-entry multiplicity, including aliases and overflow handling;
- that ext4_reclaim_at_syscall_boundary constructs a complete pin map for
  dirty rows, capacity reservations, and open file descriptors;
- that the NASM loop, pointer arithmetic, timestamp clearing, and ABI behavior
  refine reclaimUntil;
- concurrent mutation, memory safety of all callers, the ext4 parser as a
  whole, or the rest of the kernel.

These remain open implementation-refinement obligations. M504 begins the
separate parser-refinement track with one bounded arithmetic fragment; it does
not discharge the reference/reclamation obligations above. Until the actual
implementation is connected to its specifications across all covered code,
Project Assembly must not be described as a formally verified kernel. The
accurate M502 claim is a machine-checked proof of the bounded abstract
reference/reclamation model.

## Negative axiom-audit fixture

`tools/formal_audit_fixture.py` compiles a temporary theorem containing
`sorry`, asks Lean to print its axioms, and verifies that the resulting
`sorryAx` dependency is rejected by the local policy. The fixture is executed
by both `make formal-check` and the required formal-verification workflow job.
It exercises the negative path; the pinned action's axiom audit remains the
full-library gate.


## M503: machine-checked directory-record parser model

`ProjectAssembly.Ext4Dirent` specifies the byte-level ext4 directory record
format used by `ext4_validate_directory`. It models little-endian inode and
record-length decoding, FILETYPE and legacy 16-bit name-length layouts, the
legacy checksum-tail exception, per-block record boundaries, four-byte
alignment, active-entry inode/type/name checks, and cursor result codes.

Machine-checked results establish that:
- A successfully decoded record satisfies the record-length, block-boundary,
  name-length, active-inode, file-type, and name-byte constraints.
- A successful whole-directory parse returns a contiguous partition from
  offset zero through the exact directory size; it cannot publish a valid
  prefix when a later record is malformed.
- Every record in a successful parse satisfies the validated-record predicate.
- Cursor validation accepts only record starts or end-of-directory; malformed
  or incomplete parses fail closed.
- Counting parsed records is equivalent to counting their inode sequence;
  incomplete and malformed parsed scans conservatively report occupied.

The model matches the contract exercised by the existing native differential
tests for `ext4_validate_directory`, including malformed later blocks and
legacy checksum tails. Those tests are implementation evidence, not a proof
that the NASM instructions refine this Lean function. M503's exact-head Lean
build with warnings as errors, axiom audit, negative unchecked-proof fixture,
and Native build/UEFI/QEMU workflow all passed; PR #429 was automatically
merged. Project Assembly is not yet a formally verified kernel.

## M504: 32-bit NASM directory block-bound arithmetic

`ProjectAssembly.Ext4Assembly` models the architectural effects used by the
block-remaining calculation: low-32-bit register writes, unsigned AND,
wrapping SUB, and unsigned CMP followed by CMOVA. Under the validator's
preconditions (block size exactly 1,024, 2,048, or 4,096 bytes; directory size
at most 4 MiB; and record offset no greater than directory size), the proof
establishes that the eight-instruction sequence computes
`min(directorySize - offset, blockSize - offset % blockSize)`. These bounds
show that the relevant subtractions do not borrow and the intermediate
values do not wrap, so the 32-bit instruction result equals the unbounded
specification result.

The production `ext4_validate_directory` now invokes the
`EXT4_REMAINING_IN_BLOCK` NASM macro. A test-only entry point expands the same
macro, and the native fixture executes it over every reachable offset in a
three-block domain for each supported block size plus boundary offsets at the
4 MiB maximum. This is executable evidence that the compiled macro behaves
as expected; it is not itself a mathematical proof.

The current refinement boundary is explicit: Lean proves the stated x86
arithmetic semantics, while the correspondence between the NASM macro
expansion and the Lean instruction model is manually reviewed. NASM's
assembler and the x86-64 ISA semantics are trusted components. This milestone
does not yet prove the machine-code encoding, record-header loads, validation
branches, cursor loop, pointer validity, caller memory preconditions, or the
complete parser. M504's exact-head Lean 4.37.0 build with warnings as errors, axiom audit,
negative unchecked-proof fixture, native audits, and UEFI/QEMU workflow all
passed; PR #430 was automatically merged. M505 extends this partial parser
refinement to name-length header decoding and the legacy checksum-tail
exception. Subsequent milestones must machine-check the remaining record
validation, cursor loop, machine-code/source correspondence and M502's
reference-update, complete-scan, pin-map and reclamation-loop obligations.
No claim of whole-kernel formal verification is permitted.


## M505: FILETYPE and legacy name-length decoding

ProjectAssembly.Ext4AssemblyHeader models the name-length decode fragment
shared by the production validator and its native fixture. It proves that
the macro accepts exactly the name lengths admitted by M503's
recordNameLength model when the parser's 255-byte bound is applied. In
FILETYPE mode the low byte is the name length. In legacy mode a nonzero high
byte is rejected unless the record is the exact deleted checksum-tail entry
(inode zero, rec_len 12, name_len zero, file_type 0xDE) and exactly 12 bytes
remain in the current block/directory span.

The proof separately establishes that the little-endian dword comparison
against 0xDE00000C is equivalent to rec_len=12, name_len=0 and file_type=0xDE.
The test-only NASM entry point expands the same macro used by
ext4_validate_directory; the native test enumerates FILETYPE/legacy modes,
inode values, record lengths, name bytes and remaining-span values, and
compares acceptance and decoded lengths with the model.

The proof boundary remains partial: the macro-to-Lean instruction
correspondence is manually reviewed; NASM and x86-64 ISA semantics remain
trusted. This does not prove machine-code encoding, header pointer validity,
rec_len/alignment checks, inode/type/name-byte validation, cursor and scan
control flow, reference accounting, reclamation, or the rest of the kernel.
No whole-kernel formal-verification claim is permitted.

M505's exact-head Lean 4.37.0 build with warnings as errors, name-length
refinement and checksum-word decomposition theorems, axiom audit, negative
unchecked-proof fixture, native macro tests, and UEFI/QEMU workflow all
passed; PR #431 was automatically merged. M506 extends the record parser
refinement to the four record-length geometry guards. Remaining obligations
include active inode/type/name-byte validation, parser cursor/scan control
flow, machine-code/source correspondence, and M502's reference-update,
complete-scan, pin-map and reclamation-loop obligations. Whole-kernel formal
verification remains unachieved.

## M506: record-length geometry guards

ProjectAssembly.Ext4AssemblyRecordLength models the unsigned 32-bit CMP
condition codes used by the production record-length macro: JB rejects
rec_len < 8, TEST checks four-byte alignment, and JA rejects rec_len greater
than the remaining span or name_len+8 greater than rec_len. The theorem
proves equivalence to M503's record-length geometry predicate under the
explicit preconditions rec_len < 65536 (the zero-extended word load),
name_len <= 255 (established by the M505 decoder and M503 validity bound),
and remaining < 2^32. The native fixture executes the same NASM macro over
boundary and bounded exhaustive combinations.

This proof is still a fragment-level refinement. The correspondence between
NASM macro expansion and the Lean instruction model is manually reviewed;
NASM and x86-64 ISA semantics remain trusted. Machine-code encoding,
active inode/type/name-byte checks, cursor/scan control flow, pointer/buffer
safety, reference accounting, reclamation and the rest of the kernel remain
unverified. Whole-kernel formal verification is not achieved.

M506's exact-head Lean 4.37.0 build with warnings as errors, record-length
geometry and unsigned comparison theorems, axiom audit, negative unchecked-
proof fixture, 46,774-case native macro fixture, and UEFI/QEMU workflow all
passed; PR #432 was automatically merged. M507 extends the parser refinement
to the name-byte scanning loop, including its nonempty-name precondition and
rejection of NUL and slash bytes. Remaining obligations include active
inode/type checks, parser cursor/scan control flow, machine-code/source
correspondence, pointer/buffer safety, and M502's reference-update, complete-
scan, pin-map and reclamation-loop obligations. Whole-kernel formal
verification remains unachieved.


M507's exact-head Lean 4.37.0 build with warnings as errors, reverse-scan
fuel theorem, equivalence to M503's list-based name-byte predicate, axiom
audit, negative unchecked-proof fixture, native macro fixture, and UEFI/QEMU
workflow all passed; PR #433 was automatically merged. M508 extends the
refinement to active inode-number and file-type bounds. Remaining obligations
include parser cursor/scan control flow, machine-code/source correspondence,
pointer/buffer safety, reference accounting, reclamation, and M502's
reference-update, complete-scan, pin-map and reclamation-loop obligations.
Whole-kernel formal verification remains unachieved.

## M508: active-entry inode and file-type guards

ProjectAssembly.Ext4AssemblyActiveMetadata models the unsigned 32-bit
inode-number CMP/JA guard and unsigned 8-bit file-type CMP/JA guard. Under
explicit inode < 2^32, inode_count < 2^32, and file_type < 256 assumptions,
the theorem proves the two production guards accept exactly
inode <= inode_count and file_type <= 7. The zero-inode deleted-entry skip
is a separate parser control-flow branch and is not covered by this theorem.
The native fixture executes the same NASM macro across every file-type byte
value and inode/count boundary combinations.

This is a fragment-level refinement. The macro-to-Lean condition-code
correspondence remains manually reviewed; NASM and x86-64 ISA semantics
remain trusted. For this macro alone, parser cursor/scan
control flow, machine-code/source correspondence, pointer/buffer safety,
reference accounting, reclamation and the rest of the kernel remain
unverified. Whole-kernel formal verification is not achieved.

## One record from header to advance

The M508 follow-up combines M504–M508 without changing the kernel.
`ext4ActiveInstructions_refines` in `Ext4AssemblyActive.lean` covers the zero-inode JE and composes the metadata
and reverse-name checks. The earlier decoder forces a zero high byte for
every active legacy entry. The checksum exception requires a deleted entry.
The load-width lemmas derive the 16- and 32-bit bounds from the bytes.

`Ext4AssemblyRecord.lean` proves three results for the production loop
between the block-remaining calculation and the advance at `.next`.

* `ext4DirentInstructions_refines` returns exactly the record length from
  `parseDirentAt`, or rejects exactly when it rejects. This includes the
  short-header branch and malformed input. The assumed offset is four-byte
  aligned and at most the directory size. The size is at most 4 MiB, the
  block is 1, 2 or 4 KiB and the inode count fits in ECX.
* `ext4RecordRead_bounds` bounds header reads after the eight-byte span
  guard. After the length guards it bounds every possible name index even
  if an active-entry check fails. It assumes a buffer of at least the
  declared size and a decoded length at most 255.
* `ext4DirentInstructions_progress` proves successful advancement by at
  least eight bytes, preserving alignment without 32-bit wrap, block
  crossing or directory overrun.

The proofs use only the allowed Lean axioms `propext`, `Classical.choice`
and `Quot.sound`. Both local and CI builds reject Lean warnings. The
assembly-to-model correspondence still relies on review and on the stated
x86 semantics. Arithmetic bounds alone do not establish readable physical
memory. Cursor and end-of-directory control flow, the binary connection,
caller obligations, reference accounting and reclamation remain open.

## Complete directory scan (M509)

`Ext4AssemblyScan.lean` models `.record`, `.check_end`, `.next`, `.bad`
and `.done` in `ext4_validate_directory_impl`. The state consists of R10's
offset and EBP's current result. It never constructs a list of records.
`ext4ScanInstructions_refines` relates an arbitrary reachable suffix to
M503's list parser, including a match in an earlier record. It uses M508's
length, alignment and no-wrap proofs. The comparison with R9 precedes the
end check. A later malformed record overrides a match. The outer `none`
means exhaustion of proof fuel and differs from returning 1.

`ext4ScanInstructions_complete` proves equality to `validateDirectory` with
`size / 8 + 1` visits, including the empty directory. The specification
uses its own `size + 1` fuel. Neither proof assumes a valid input layout.

`Ext4AssemblyValidator.lean` covers the entry checks. The range and
power-of-two test accepts exactly 1024, 2048 and 4096. The ADD carry guard
rejects a wrapping exclusive end. `ext4EntryGuard_address` proves that
every in-range byte address is representable. The ABI specification extends
M503 with null base, wrapping end and invalid raw FILETYPE flag rejection.
Theorem `ext4ValidatorInstructions_refines` gives the exact return code.
`ext4ValidatorInstructions_success_iff` requires a successful parse covering
the entire directory and a matching record start or EOF.

Inputs represent unsigned 64-bit RDI and RSI, 32-bit EDX, ECX and R8D,
and a natural-number cursor including all 64-bit R9 values. Only inputs
passing the entry guard require the declared buffer length. The proof
assumes stable readable bytes and uses the x86 effects modeled in Lean.
The axiom allowlist is unchanged. NASM-to-model correspondence still relies
on manual review. Code bytes, stack and register preservation, physical
mapping, callers, reference accounting and reclamation need separate proofs.

## Linked validator layout (M510)

`Ext4ValidatorCode.lean` defines the operand forms used by
`ext4_validate_directory_impl`, an encoder and an 83-instruction listing.
`image_size` and `certificate_matches` establish that the listing emits
278 bytes and its hexadecimal representation equals the checked-in
`Ext4Validator.hex`. Lake tracks the latter as a build input. Both results
depend only on `propext`.

`Ext4ValidatorLayout.lean` checks the signed displacement of every branch.
`every_byte_covered` gives a unique containing instruction for every offset.
For any kernel and base satisfying `Linked`, `linked_fetch` proves that
every fetched instruction has its exact encoding at that kernel offset.
`valid_edge` checks both arms, including untaken branches and back edges.
`reachable_safe` proves that every finite path from entry stays on listed
instructions, has at most three saved registers, restores them in reverse
order and has no saves outstanding at either return. These layout results
use only `propext`, `Classical.choice` and `Quot.sound`.

The trusted post-link check in `tools/verify_artifacts.py` establishes
the byte comparison for the image being promoted. It requires unique
linker-map symbols, matching public and implementation entry offsets and
the exact interval in .text up to `ext4_directory_stream_lookup`. The map,
Python file I/O and hex decoding, Lean's file inclusion, the x86 encoding
table and preservation of the image through loading are trusted. A build
alone does not check the proof. CI requires both checks on the same commit.

This proves structure. A value-level execution proof still has to connect
the listing to M509, show that loads stay in the buffer, establish termination
and prove the returned value and register restoration. Caller memory,
physical stack, reference accounting, reclamation and other code remain open.


## Linked validator guard execution (M511)

`Ext4ValidatorExec.lean` adds a deliberately partial operational semantics
for the value-level effects used by the validator's pointer guards. The
interpreter fetches instructions from the M510 typed listing rather than
executing a separately duplicated Boolean guard.

- `nullGuardExecution_exact` executes the listed `TEST RDI,RDI` and
  `JE .invalid`; the invalid edge is taken exactly when the base pointer is
  zero.
- `endAddressGuardExecution_exact` executes the listed `MOV RAX,RDI`,
  `ADD RAX,RSI` and `JC .invalid`; it returns the low 64-bit sum and takes
  the invalid edge exactly when the unsigned exclusive end wraps.
- `addCarry64_machine_flag` identifies the operational ADD carry bit with
  M509's `addCarry64` predicate for unsigned 64-bit input registers.
- The `linked_fetch_*` theorems instantiate M510's `linked_fetch` theorem
  for these instructions. Under the same `Linked kernel base` premise used
  by M510, their fetched encodings are the corresponding bytes in the linked
  kernel interval.

The execution state intentionally tracks only RDI, RSI, RAX, CF and ZF.
This is enough for TEST/JZ and ADD/JC, but is not a complete x86-64
semantics. `initialGuardState` reduces the mathematical base and size inputs
modulo 2^64 to represent architectural register contents. The null-guard
refinement to the M509 `base = 0` form assumes `base < 2^64`; the overflow
refinement agrees with M509's modulo-aware `addCarry64` for all inputs. The
external linker-map and post-link artifact comparison remain trusted as
documented under M510. The mapping from encoded `Op` constructors to the
architectural effects in `executeGuardScalar` is an explicit ISA model and
remains a trusted semantic interpretation; this proof does not mechanically
verify x86 hardware or the ISA specification.

M511 by itself did not prove the block-size/power-of-two checks; M512 adds
that linked execution refinement. The remaining RSI directory-size limit,
R8D FILETYPE check, prologue save/restore, scan-loop value-level execution,
validator return status, memory-read safety, stack/ABI preservation, caller
mapping guarantees, M502 reference/reclamation implementation refinement,
and most of the kernel and bootloader remain open. No whole-kernel formal
verification claim is permitted.


## Linked validator block-size guard execution (M512)

M512 extends `Ext4ValidatorExec.lean` with architectural effects for the
listed `CMP EDX,imm32`, `LEA EAX,[RDX-1]`, and `TEST EDX,EAX`
instructions, plus the existing Jcc interpreter. `blockGuardExecution`
fetches the seven actual instruction lines from the M510 listing, executes
the lower bound, upper bound and power-of-two checks, and stops at either
`.invalid` or the next scan phase. `blockGuardExecution_refines` proves
that the execution reaches scan setup exactly when M509's
`ext4BlockGuard` accepts, under the EDX unsigned-32-bit input bound.

The LEA model uses wrapping 32-bit subtraction. The proof uses the preceding
lower-bound branch to establish that the subtraction cannot underflow on any
path that reaches the TEST instruction; it then identifies the LEA result
with the specification's `truncate32 (block - 1)`. Each of the seven
instruction fetches is also instantiated through M510's `linked_fetch`
theorem, under the linked-kernel byte-equality premise.

The operational state still tracks only RDI, RSI, RDX, RAX, CF and ZF.
The interpreter is partial and fails closed for unsupported instructions.
M513 subsequently proves the RSI cache-size guard. The R8D FILETYPE guard,
prologue save/restore, scan-loop value semantics, memory-read bounds,
caller mapping guarantees, full validator return status, reference updates,
pinning, reclamation, or the rest of the kernel and bootloader. The ISA
semantic interpretation and M510's external linker/post-link trusted base
remain assumptions. No whole-kernel formal verification claim is permitted.


## Linked validator cache-size guard execution (M513)

M513 extends the partial instruction interpreter with 64-bit unsigned compare
semantics for `CMP RSI,4194304` and executes the linked `JA .invalid`
branch. `sizeGuardExecution_refines` proves that the two instructions reach
the overflow-check entry at offset 0x39 exactly when the architectural RSI
value is at most 4 MiB; larger values branch to the invalid return. The
theorem assumes the M509 unsigned-64-bit input precondition for RSI.
`linked_fetch_cmp_size_max` and `linked_fetch_ja_size_max` instantiate
M510's linked-fetch theorem for both instructions.

The new comparison semantics tracks only CF and ZF, the flags consumed by
JA. The ISA interpretation of the encoded instruction and M510's linker-map
and post-link byte checks remain trusted components. M513 by itself did not prove the R8D FILETYPE guard; M514 adds that linked
execution refinement. The prologue register saves, scan initialization,
scan loop, memory-read bounds, caller mapping guarantees, return-status
refinement, reference updates, pinning, reclamation, and the rest of the
kernel and bootloader remain open. No whole-kernel formal verification claim
is permitted.


## Linked validator FILETYPE guard execution (M514)

M514 extends the interpreter state with R8 and models the listed
`CMP R8D,1` instruction using unsigned 32-bit comparison flags. The
`fileTypeGuardExecution` slice executes the actual compare and `JA .invalid`
branch at offsets 0x45 and 0x49. `fileTypeGuardExecution_refines` proves
that control reaches the prologue at 0x4f exactly for flag values 0 and 1,
matching M509's `!x86Ja (x86Cmp32 flag 1)` entry predicate under the
unsigned-32-bit input bound. The two instruction fetches are connected to
the linked kernel interval by M510's `linked_fetch` theorem.

The interpreter now tracks RDI, RSI, RDX, R8, RAX, CF and ZF. It remains a
partial interpreter and fails closed on unsupported instructions. M515
subsequently proves the three prologue pushes, abstract saved-value order,
RSP adjustment, EBP/R10 initialization and entry-to-call stack alignment.
The epilogue pops, memory-backed stack stores, callee-saved restoration,
scan-loop semantics, caller memory bounds, physical mapping, and the rest of
the kernel and bootloader remain open. The ISA semantic interpretation and
M510's linker-map/post-link checks remain trusted components. No whole-kernel
formal verification claim is permitted.


## Linked validator prologue execution (M515)

M515 extends the partial architectural state with RSP, RBX, RBP, R12, R10
and an abstract saved-value stack. The interpreter models each linked PUSH as
an eight-byte wrapping RSP decrement plus a LIFO entry containing the
register identity and incoming value. It models `MOV EBP,2` as a zero-
extending RBP assignment and `XOR R10D,R10D` as a zero-extending R10 clear.

`prologueExecution_refines` executes the five instructions at offsets
0x4f–0x5a and proves that RBX, RBP and R12 are saved in the order
R12/RBP/RBX, RSP is reduced by 24 bytes, RBP becomes 2 and R10 becomes zero.
The theorem assumes a valid unsigned-64-bit entry RSP with at least 24 bytes
of headroom. `prologue_rsp_alignment` proves that an entry RSP congruent to
8 modulo 16 becomes 16-byte aligned after the three pushes. Each of the five
instruction fetches is connected to the linked kernel interval by M510's
`linked_fetch` theorem.

The saved-value list is an abstract stack, not a proof of the actual memory
stores performed by PUSH or of writable/mapped stack memory. The ISA
interpretation, M510 linker-map/post-link comparison, and caller stack mapping
remain trusted or open. This milestone does not prove the epilogue POPs,
restoration on every return path, stack fault behavior, scan-loop semantics,
memory-read bounds, reference accounting, pinning, reclamation, or the rest
of the kernel and bootloader. No whole-kernel formal verification claim is
permitted.


## Linked validator epilogue and return paths (M516)

M516 extends the partial instruction interpreter with abstract POP semantics,
RAX return-value moves, and a terminal RET model. POP consumes the top
register/value pair from the abstract saved-value stack, restores the named
callee-saved register, and increments RSP by eight bytes. The RET model
validates the listed RET instruction, increments RSP by eight, and transfers
to an explicitly supplied return address.

The success epilogue executes `MOV EAX,EBP`, `POP R12`, `POP RBP`,
`POP RBX`, and the RET at offsets 0x109–0x10f. Its refinement theorem
proves restoration of the incoming R12/RBP/RBX values, restoration of RSP to
the function-entry value, an empty abstract saved stack, and return status 2.
The pre-prologue invalid path executes `MOV EAX,1` and RET at 0x110–0x115,
proving status 1 with no saved-register frame. The return-address value is
an explicit assumption to the RET model, not a proof of the actual stack
memory read. Linked-fetch theorems connect all epilogue and return-path
instructions to M510's linked-byte premise.

The abstract saved-value stack does not prove the actual memory reads/writes
performed by PUSH/POP/RET, writable stack mapping, or stack-fault behavior.
The ISA semantic interpretation and M510 linker/post-link checks remain
trusted. The scan loop, caller memory bounds, physical mapping, reference
updates, pinning, reclamation, and most of the kernel and bootloader remain
open. No whole-kernel formal verification claim is permitted.


## Linked validator record-loop prelude (M517)

M517 extends the architectural state with R9 and adds unsigned 64-bit CMP
semantics for `CMP R10,R9` and `CMP R10,RSI`, plus the zero-extending
`XOR EBP,EBP` effect. It introduces a generic linked-prologue runner so the
scan slice starts from an explicit function-entry state and preserves the
actual RSI size and R9 cursor inputs through the callee-saved prologue.

`validatorScanPreludeExecution_refines` executes the linked prologue and
the first record-loop control slice at offsets 0x5b–0x6a:
`CMP R10,R9; JNE .check_end; XOR EBP,EBP; CMP R10,RSI; JE .done`.
It proves that the first iteration clears EBP exactly when the cursor is
zero (the initial R10 offset), branches to the success epilogue at 0x109
exactly when RSI is zero, and otherwise reaches the record parser at 0x6b.
The final CF/ZF values are those of the unsigned R10-versus-RSI comparison.
The theorem assumes unsigned-64-bit RSI/R9 and an entry RSP with 24 bytes of
headroom. Each instruction fetch is connected to M510's linked kernel
interval by `linked_fetch`.

This is only the loop prelude. It does not prove the record-body loads,
remaining-in-block calculation, name-length decoding, record-length
geometry, active-entry metadata, name-byte scan, R10D/R12D increment,
back-edge execution, or complete-scan rejection of malformed tails. It also
does not prove caller memory mapping/bounds, reference updates, pinning,
reclamation, physical stack memory, or the rest of the kernel and bootloader.
The saved-value stack remains abstract; M510's linker/post-link comparison
and the x86 ISA interpretation remain trusted. M509's algorithm-level scan
theorem is not, by itself, an implementation refinement proof. No
whole-validator or whole-kernel formal verification claim is permitted.


## Linked validator remaining-in-block macro execution (M518)

M518 extends the partial interpreter with the eight scalar instructions in
the production `EXT4_REMAINING_IN_BLOCK` expansion at offsets 0x6b–0x7d:
`LEA EAX,[EDX-1]`, `AND EAX,R10D`, `MOV EBX,EDX`,
`SUB EBX,EAX`, `MOV EAX,ESI`, `SUB EAX,R10D`,
`CMP EBX,EAX`, and `CMOVA EBX,EAX`. The semantics include 32-bit
truncation, wrapping subtraction, unsigned comparison flags and CMOVA's
CF=0/ZF=0 condition.

`remainingInBlockMacroExecution_refines` proves that, from the first
record-loop entry where M517 establishes R10=0, the linked instruction
sequence leaves RAX equal to the directory size and RBX equal to
`remainingInBlock size block 0` (the minimum of the directory and block
spans). CF/ZF are preserved from the final CMP EBX,EAX. Preconditions are
the 4 MiB directory-size bound, a supported 1024/2048/4096-byte block size,
and the zero initial record offset. Every instruction fetch is connected to
M510's linked kernel interval by `linked_fetch`.

This milestone stops before `CMP EBX,8; JB .bad` and `LEA R11,[RDI+R10]`.
It therefore does not yet prove that the eight-byte header is available or
that the resulting record pointer is within the caller's buffer, and it
does not execute any header/name/record-length loads. The record parser,
cursor increment/back-edge, complete-scan behavior, caller memory mapping,
reference updates, pinning, reclamation, physical stack memory and the rest
of the kernel and bootloader remain open. The x86 ISA interpretation and
M510 linker/post-link comparison remain trusted. No whole-validator or
whole-kernel formal verification claim is permitted.

## Linked validator header guard and record address (M519)

M519 extends the partial linked-instruction interpreter with R11,
CMP EBX,8, JB .bad, and LEA R11,[RDI+R10] at offsets 0x80–0x88.
The theorem headerGuardExecution_refines proves that a zero-extended
remaining span shorter than eight bytes reaches .bad before any header
load; otherwise it reaches the decoder with the computed record address.

The theorem headerGuardExecution_header_bounds proves that all eight
header byte addresses are inside the directory interval when the
incoming remaining span equals remainingInBlock, the offset is within
the directory, the directory size is at most 4 MiB, the exclusive end
address does not wrap, and the header guard accepts. The three actual
instruction fetches are connected to M510's linked-byte premise.

This theorem is conditional on the exact incoming span at arbitrary
record offsets. M518 establishes that span only at offset zero.
Generalizing M518 to all reachable record offsets, proving the remaining
record decoder and scan, establishing mapped memory and load semantics,
and proving reference accounting and reclamation remain open. The
x86 ISA interpretation, abstract stack, and linked-image checks remain
trusted or incomplete; this is not a whole-validator verification.

## General-offset linked remaining span and header bounds (M520)

M520 generalizes M518's linked remaining-in-block macro refinement from
offset zero to every offset at or below the bounded directory size.
The proof uses the supported power-of-two block mask identity and proves
that neither subtraction borrows. It establishes the final RAX directory
remainder, the RBX specification span, and the final CMP's CF/ZF.
The linked instruction and byte certificates from M518 are unchanged.

remainingInBlockMacroExecution_header_bounds composes the generalized
execution result with M519's header guard. The exact incoming span is
derived from the macro rather than assumed separately. With a nonwrapping
directory end and an accepted span, every one of the eight header byte
addresses is inside the directory interval.

The theorem covers in-range offsets, but the scan-loop invariant that all
successive offsets are in range remains to be established. Actual mapped
memory, header reads, record decoding, back-edge execution, full scan,
reference accounting, pinning, and reclamation remain open. The x86 ISA
interpretation and external linked-image comparison remain trusted.
No whole-validator or whole-kernel verification is claimed.

## Linked bounded header loads (M521)

M521 introduces HeaderMemory, an explicit contiguous directory byte-array
snapshot, and a checked readHeaderByte operation that returns none for
out-of-interval addresses. It interprets the linked MOVZX EAX, byte
[R11+6] and MOVZX R12D, word [R11+4] instructions. Their byte-address and
little-endian load refinement theorems connect the results to byteAt and
readLE16 under an in-range, nonwrapping header assumption. The word read
requires both bytes. The two instruction encodings are connected to the
linked image by M510's linked_fetch theorem.

headerLoads_after_span_guard composes M520's actual remaining-span
execution and M519's actual header-guard execution with the two load
theorems, deriving pointer and header bounds from the accepted span.
The snapshot base and length must equal the architectural buffer base and
size. This does not prove the intervening decoder branches reach the
record-length load or preserve R11; the two load results are separate
instruction slices from the accepted header state.

Physical mapping, fault behavior, memory stability, the remaining name
decoder, record geometry, active-entry metadata and name scan, the
back-edge and full scan, reference accounting and reclamation remain open.
The ISA interpretation and external linked-image comparison remain
trusted. No whole-validator or whole-kernel verification is claimed.

## Linked name-length decoder and record-length geometry (M522)

M522 adds a memory-aware interpreter for the linked instructions from 0x89
through 0xce. Checked dword reads use the same contiguous HeaderMemory
snapshot as M521 and fail closed if any accessed byte is outside the buffer.
The interpreter executes the linked MOVZX name-length load, FILETYPE TEST/JNZ,
legacy byte/inode/checksum-tail comparisons, record-length MOVZX, minimum
length and four-byte-alignment guards, remaining-span comparison, and
name-length-plus-header comparison.

nameLengthDecoderExecution_pc_refines proves the linked branch path reaches
the record-length load exactly for FILETYPE records or legacy records with a
zero high byte or the exact deleted checksum-tail form. The checksum-tail
machine checks (zero inode, dword 0xDE00000C, and twelve remaining bytes)
are connected to the byte-level legacyChecksumTail predicate.
nameLengthDecoderExecution_value_refines proves the accepted EAX value is
recordNameLength. recordLengthExecution_refines proves the linked geometry
sequence reaches the active-entry check exactly when rec_len is at least
eight, four-byte aligned, no greater than the remaining span, and large
enough for the decoded name plus the eight-byte header; R12D retains the
little-endian rec_len on both success and failure paths.

decodeGeometryExecution_refines connects the two runs, including the
register state on each path. The decoder preserves R11 and RBX. A bad
legacy length reaches .bad with R12 unchanged. Otherwise the word load
uses that same R11, and the geometry checks use that span and decoded
length. Both exits preserve the cursor, status and saved registers.
The checksum comparison uses M505's legacyChecksumTail_eq_iff.

linked_fetch_name_decoder_and_record_geometry and M521's MOVZX fetch
lemmas identify the instruction bytes in the certified kernel interval.
Three tests in tools/test_ext4_directory.py and their test-only wrappers
and bindings are retired with the following production proofs.

- test_assembly_block_remainder_instruction_sequence is covered by
  remainingInBlockMacroExecution_refines_at_offset for all supported block
  sizes and all offsets through EOF, including unaligned offsets.
- test_assembly_name_length_decoder_matches_specification is covered by
  nameLengthDecoderExecution_pc_refines, legacyNameLengthAccepted_iff and
  nameLengthDecoderExecution_value_refines for every eight-byte header,
  either validated flag and any unsigned 32-bit span.
- test_assembly_record_length_geometry_matches_specification is covered by
  recordLengthExecution_refines for all word lengths, decoded lengths
  through 255 and unsigned 32-bit spans, including spans below eight.

These claims concern the production branches and register values. The
removed harnesses converted the results to a test ABI. Native integration,
active-metadata, name-byte, artifact-integrity and QEMU checks remain.

The theorem assumes an explicit contiguous byte snapshot equal to the
directory buffer, an in-range record offset, a nonwrapping address interval,
the validated 0/1 FILETYPE flag, and the M520 remaining-span bound. This slice
stops at the active-entry check at 0xd0. Active inode/type bounds, name-byte
loads, record-body memory access, memory mapping/fault behavior, memory
stability, cursor increment/back-edge, complete scan, caller memory
guarantees, reference accounting and reclamation remain open. The x86 ISA
interpretation and external linked-image comparison remain trusted. No
whole-validator or whole-kernel verification is claimed.

Local validation used Lean 4.37.0 with warnings as errors. The pinned
axiom-audit v0.1.2 checked 1,934 declarations with only propext,
Classical.choice and Quot.sound allowed. The negative fixture rejected
sorryAx. Leanchecker replayed ProjectAssembly successfully. All 11 native
directory tests on the M521 source passed before retirement. NASM emitted
byte-identical production .text for ext4_directory.asm before and after
the wrapper removals. make check passed with five privilege-dependent
bootstrap tests skipped. make native-build and the QEMU readiness boot
passed. Both required jobs passed on
f7941b7bcb60e80959270e36c678923271ee4a84 in Actions run 49977791795.
PR #450 merged automatically as 093af04a9efdd1107b075f24d12d0da02accb9e1.

## Active record and reverse name scan (M523)

`Ext4ValidatorTrace.lean` defines a finite sequence of successful
instructions. Each step consumes the preceding step's PC and register
state. Given M510's `Linked` premise, `Trace.linked` transfers an execution
to `linkedStep`, which checks the bytes of the fetched instruction against
the kernel at every visit. A failed fetch or memory operand cannot produce
a step to either exit.

`Ext4ValidatorActive.lean` covers 0xd0 through 0xfb.
`linkedActiveEntry_refines` proves the zero-inode bypass and both outcomes
of the active-entry clause of `directoryRecordValid`, including legacy
headers. ECX holds the unsigned inode limit. The proof assumes a decoded
name length of at most 255, accepted geometry, the computed R11 pointer,
a stable snapshot of at most 4 MiB, and a nonwrapping exclusive end.
`acceptedBodyBounds` derives the block and directory bounds even for a
name that subsequently fails. `nameRead` proves the DEC-indexed SIB
address does not wrap and the checked read gives that exact byte.
Induction on the remaining length accounts for the backward JNZ and both
early exits. R10, R11, R12, EBP, the input registers and stack survive
every path to .next or .bad.

Two redundant native tests in `tools/test_ext4_directory.py` are retired
along with their test-only entries and bindings.

- `test_assembly_active_inode_and_filetype_guards_match_specification`
  is covered by `linkedMetadata_refines` at 0xd6 for every eight-byte
  header and 32-bit limit, including inode zero. The macro falls through
  exactly for inode ≤ limit and raw type ≤ 7.
- `test_assembly_name_byte_scan_matches_specification` is covered by
  `linkedNameBytes_refines` at 0xe2 for every bounded byte string with
  length below 2^32. The proof needs only the name bytes. It accounts for
  the production +8 displacement by placing the first byte at R11+8.
  Only a nonempty name without NUL or slash reaches .next.

The tested success/failure decisions correspond to those branch exits.
The discarded test adapters merely mapped the decisions to 0/1. The
six production integration tests remain. The ISA interpretation and
the linker's symbol map and post-link check remain trusted. This slice
does not establish caller mappings, physical memory, the outer back edge,
the complete validator, references, pinning, reclamation or the wider OS.

Lean 4.37.0 built with warnings as errors. The pinned audit checked
2,025 project declarations against propext, Classical.choice and Quot.sound.
The negative fixture and Leanchecker replay passed. Local make check
passed with five bootstrap tests skipped for lack of root. The native
build, linked certificate and QEMU readiness boot passed. Production
.text was byte-identical before and after wrapper retirement. All eight
directory tests passed before removal and all six remaining tests passed.
An additional 47,358 native and model checks covered lengths through 255,
both formats and every supported block size. These are regression evidence.

The separate full ext4 suite on M522 failed its wrong-parent case. It
expects a mount-time error but root-only mounting deferred discovery and
the user probe halted later. The required writeback cases and the four
following image cases passed separately. This issue remains open.

Both required checks passed on eb39863a27965ec5c595e0206619b851f17b41e5
in Actions run 49978960963. PR #451 merged automatically as
b3aa1e93419b4e5ee45635774d1cf42dd28bc14d. Separate QEMU boots also confirmed
rejection of type 8, an empty active name, a leading NUL and a trailing
slash at stage 0xE406. The wrong-parent diagnostic reached the CPL3
fixture's .bad_snapshot_write UD2 at 0x400B0E, CS 0x23, with RAX = -EIO.
The optional harness still expects a mount-time rejection.

## Verify one linked directory record and its back edge (M524)

`linkedRecordStep_refines` in `Ext4ValidatorRecord.lean` starts at
0x6b with an aligned offset at or below the declared size. Its
`RecordStep` postcondition distinguishes the two outcomes of M503's
`parseDirentAt`.

- A failed parse reaches .bad at 0x104 without advancing R10.
- A successful parse reaches .record at 0x5b via the actual ADD and JMP.
  R12 holds the parsed length. R10 advances by at least eight without
  wrapping or crossing either the directory or block boundary. It stays
  four-byte aligned. CF and ZF are clear after the addition.

Both paths preserve all argument registers, EBP status, RSP and saved
values. `Ext4ValidatorSlices.lean` proves that each successful earlier
runner is a sequence of actual interpreter steps. M520–M523 supply the
results for each fragment, including checked loads. There is no premise
for an intermediate span, pointer, name length or record length.

`ScanInput` requires a stable snapshot with base RDI, length RSI at most
4 MiB, a nonwrapping exclusive end, supported EDX, and R8D of 0 or 1.
RDX, RCX and R8 may have arbitrary high halves. The interpreter now masks
both operands of 32-bit subtraction and reports CF/ZF for AND and SUB,
including the intermediate flags overwritten before the final CMP.

The proof uses M510's linked-image premise, the modeled ISA and abstract
stack. It does not yet compose all iterations with entry and return, prove
memory mapping or stability, or verify callers, reference updates, pinning,
reclamation or the rest of the OS. It changes no executable kernel bytes
and adds no runtime latency.

Local Lean 4.37.0 build with warnings as errors and the pinned audit of
2,098 declarations passed. Only propext, Classical.choice and Quot.sound
were allowed. The negative axiom fixture, Leanchecker replay, make check,
make native-build, linked image audit and QEMU readiness boot passed
locally. Five privilege-dependent bootstrap tests skipped. Separate
kernel reductions checked a high-half pointer, nonzero upper argument
bits, a valid typed record, legacy rejection, an accepted checksum tail
at nonzero offset and a truncated header.

Both required checks passed on 36dbcee6173089c7efa14ed96377bfdfacab92bd
in Actions run 49979994077. PR #452 merged automatically as
c4004c5bc3573322ccc74bb5625a5253b07b500f. The pinned BusyBox 1.37.0
fixture booted in QEMU and completed the Stage 6 scripted shell test.
A separate differential run matched the model on 36,000 native calls
with nonzero upper argument bits, including all three return statuses.

## Verify the complete linked directory scan (M525)

In `Ext4ValidatorScan.lean`, `linkedScan_refines` executes .record
at 0x5b through .done at 0x109, starting with R10 = 0 and RBP = 2.
The final RBP equals M503's `validateDirectory`. This includes empty
directories, matching EOF, invalid cursors with nonzero high bits, and
a later parse failure after a matching record. Each iteration checks
its instructions against the linked bytes and takes the actual PC and
registers from the preceding step.

`linkedScanSuffix_refines` handles any aligned offset at or below RSI,
including an earlier cursor match. M509 supplies a sufficient iteration
bound of one per eight remaining bytes plus one. `ScanStop` witnesses a
contiguous sequence of successfully parsed records up to the final R10.
The scan reaches EOF with status 0 or 2, or stops before EOF at a record
that fails to parse, with status 1. `linkedScan_malformedTail` proves the
latter even with incoming status 0. The six input registers, RSP and saved
values survive every iteration.

Assumptions remain M510's linked-image premise, the modeled instruction
semantics, M524's `ScanInput` for a stable snapshot and an abstract stack.
Entry guards, prologue and return still need composition with this trace.
Physical memory mapping, snapshot stability, callers, reference updates,
pinning, reclamation and the rest of the system remain open. This proof
changes no kernel instructions or tests.

Local Lean 4.37.0 build with warnings as errors and the pinned audit of
2,117 declarations passed. Only propext, Classical.choice and Quot.sound
were allowed. The negative axiom fixture, Leanchecker replay, make check,
make native-build, linked image audit and QEMU readiness boot passed
locally. Five privilege-dependent bootstrap tests skipped. Ten independent
Lean kernel reductions checked empty, deleted and active records, high
cursors, partial tails, a slash and an invalid inode. The optional
wrong-parent test timing mismatch and unmeasured Debian baseline remain.

## Compose the linked prologue, scan and epilogue (M526)

`Ext4ValidatorComposition.lean` lifts the existing scalar boundary runner
into instruction traces and composes the actual prologue, complete scan,
and shared epilogue. `linkedPrologueScanEpilogue_refines` starts at 0x4f
and reaches 0x10f (immediately before RET). RAX equals validateDirectory,
including statuses 0, 1 and 2; RSP, RBX, RBP, R12 and the incoming abstract
saved-value list are restored. This requires the existing linked-image
certificate, ScanInput, and a nonwrapping entry stack pointer with space
for three saves. The actual caller mappings, memory stability, stack
reads/writes, RET, entry guards, reference accounting, pinning, reclamation
and remaining system are not established by this theorem. The executable
kernel and regression tests are unchanged. The pinned axiom allowlist is
unchanged. Exact-head CI must establish the proof before merge.

Both required jobs passed on bf5f4e854f918f72ba9ab4bf70f3a453d9965328
in Actions run 49983508296. Lean 4.37.0 built with warnings as errors;
the audit checked 2,126 declarations against the existing allowlist, and
the unchecked-proof rejection fixture passed. Native build and UEFI/QEMU
validation passed. PR #454 merged automatically as
09611ae6adabb5745464a30ad27673391fdaca47.

## Linked entry guard composition (M527)

`Ext4ValidatorEntry.lean` connects the complete entry guard trace to
M509's ext4EntryGuard for the full 64-bit base and size and low 32-bit
block and FILETYPE values. It preserves the argument registers, stack,
and callee-saved values, including high halves of EDX and R8D's containing
registers. Rejection reaches 0x110 before any stack or directory read;
acceptance reaches 0x4f. The linked certificate and modeled ISA remain
assumptions. Full function composition, physical memory mapping and stack
semantics, actual caller guarantees, reference accounting and reclamation
remain open. No kernel bytes or regression tests change. Exact-head CI
must establish the proof before merge.

Both mandatory jobs passed on 503bf5655a947d230c0807c8943f3a6535c9f895
in Actions run 49984672444. Lean 4.37.0 built with warnings as errors;
the axiom audit covered 2,147 declarations within the existing allowlist,
and the unchecked-proof fixture passed. Native build and UEFI/QEMU
validation passed. PR #455 automatically merged as
2fa8625c62e40686c3d0b20b8afc366f9cba01f7.

## Complete linked validator and modeled return (M528)

`Ext4ValidatorReturn.lean` composes the linked entry, prologue, scan and
epilogue traces, the invalid MOV, and both linked RET instructions.
`linkedValidatorReturn_refines` targets validateDirectoryABI for all
accepted and rejected entry cases, preserves the abstract save frame and
RBX/RBP/R12, and returns to the supplied caller address with RSP advanced
by eight. Only accepted inputs require buffer correspondence; numeric
scan premises follow from the entry guard. The theorem assumes a linked
image certificate, modeled ISA, stable snapshot, abstract saved values,
nonwrapping stack with room for saves and a supplied return address.
It does not establish actual stack loads/stores, address canonicality,
caller mappings, memory stability or the remaining kernel. No production
bytes or tests are changed.

Both mandatory jobs passed on exact PR head
cd312c2deaec4b4c845af22748fbea466620b972 in Actions run 49985856680.
Lean 4.37.0 built with --wfail; the axiom audit covered 2,156
declarations using only the existing allowlist (propext, Classical.choice,
Quot.sound), and the unchecked-proof rejection fixture passed. Native
build, artifact/source/ABI audits, UEFI/QEMU boot, CPL3 write-return and
exit-status rejection tests, NMI, machine-check and double-fault delivery
all passed. The optional Debian login-shell baseline was skipped because
PA_DEBIAN_IMAGE was not provisioned. PR #456 automatically merged as
f3e37ff6e8fcc81be32484b09f30dc385d052175.

## Original-directory caller buffer contract (M529)

`Ext4ValidatorCaller.lean` encodes four linked instruction windows (122
bytes): the original lookup's five-register frame, its stream-context
construction and RIP-relative scratch-page LEA/CALL, the stream lookup's
five-register frame, and the validator argument setup/CALL. The linked
artifact verifier checks each window against the Lean encoding, resolves
both CALL targets, checks the LEA against `ext4_range_scratch`, and checks
that the full aligned scratch page lies inside linked kernel BSS.

`originalLookupSetup_refines` proves the stack context fields, callback
pointer, scratch pointer, and SysV argument registers. The stream-call
model proves the validator receives the scratch pointer, one block as both
buffer length and block size, inode count, FILETYPE flag and zero cursor.
The certified prologues and call effects establish 16-byte stack alignment
at both call sites. `callerScanInput` derives the accepted entry guard and
`ScanInput` for supported ext4 block sizes and FILETYPE values, assuming
the successful read callback's stable block snapshot has the corresponding
base and length. `linkedCallerValidatorReturn` composes that caller state
with M528's linked validator-to-ABI theorem.

This closes the modeled caller-buffer correspondence for the original
directory-stream path only. The theorem names the mapping assumptions as
MappedRange predicates for the complete 4 KiB scratch page and the 192-byte
caller/callee stack window; it does not prove either mapping. Other explicit
assumptions are the SysV-aligned entry stack, a page-aligned runtime image base whose range does not wrap 64-bit
arithmetic (x86-64 canonical-address validation remains unproved), valid
namespace/context memory and the abstract stack-context field model, and a
nonzero read callback that successfully writes a stable complete block to the
scratch page. The boot-map
installation, callback implementation and bytes written by the callback
are not yet machine-checked. The alternate materialized-directory caller,
direct-map arena provenance, reference accounting, pin-map construction,
reclamation and the rest of the kernel remain open. No executable
instruction bytes are changed; the assembly additions are labels only.
Exact-head CI must build this proof with warnings as errors, audit its
axioms and validate the native/UEFI/QEMU path before merge.

M529 exact-head validation: PR #457, head
67a438b393def76a84243125cdc34b969346bba8, Actions run 49990670196.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 2,650-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
The opt-in Debian login-shell baseline was skipped. Auto-merge produced
97e697746b2eb389d1a211895c8c5a403a60589f.

## Kernel-data boot mapping request (M530)

`BootSection.lean` certifies two 33-byte linked instruction windows: the
kernel-data call setup in boot_map_plan_build and the unsigned section bounds
and page-rounding slice in boot_map_emit_kernel_section. The native artifact
verifier compares both windows against the Lean listing and resolves the two
RIP-relative LEAs and CALL against their linker symbols. The call requests
the data-to-memory-end interval with WRITE|NX flags (5), owner KDAT.

`linkedRound_invalid` and `linkedRound_overflow` establish the modeled
rejection outcomes. `linkedDataCall_refines` and
`linkedDataScratchCoverage` establish the call's bounds and that the
accepted rounded range is page-aligned and contains the whole M529 scratch
page. Assumptions: linked certificate and resolved symbols, modeled
unsigned comparisons/ADD carry/AND low-bit clearing, valid section-entry
registers, nonwrapping runtime image and end+4095, and data preceding BSS.
The theorem does not prove context validation, descriptor ownership,
cache policy, range emission, normalization, installation, rewalk,
activation, or actual mapped memory. No executable kernel bytes change;
no tests are retired. Exact-head CI is required.

M530 exact-head validation: PR #458, head
cb249281c6771c8ca52496cab857ed3b09d66805, Actions run 49992437010.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 2,771-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
The opt-in Debian login-shell baseline was skipped. Auto-merge produced
9cf30cf5dc082c147ba239f6b67a55174067d711.

## Boot-map range record publication (M531)

`BootRange.lean` certifies the 23-byte final section CALL setup and
109-byte emission tail from the cache-valid boundary to the shared
epilogue. The artifact verifier compares both exact windows and resolves
the CALL destination. The source bytes were extracted from the validated
M528 kernel artifact; exact-head native CI checks the current image.
The abstract record model executes owner/context/capacity checks, four
field stores and the count increment. It proves the selected record,
unchanged other records, nonwrapping slot bounds and error-state
preservation. `linkedDataPublication` composes the rounded M530 interval
with the final call and conditional publication of a KDAT WRITE|NX record
covering the scratch page.

This is not a complete emit-range proof: reaching the cache-valid boundary
with the modeled register values, the preceding descriptor/cache/address
guards, width-valid field inputs, stable nonaliasing context/plan/array
memory and its correspondence to abstract records are assumptions.
Physical byte loads/stores, normalization, installation, page-table rewalk,
activation, stack mapping and callback semantics remain open. The
epilogue and its stack effects are not executed by this model. No executable
kernel bytes or existing tests change; exact-head CI is required.

M531 exact-head validation: PR #459, head
444af5956e08995c87cba2436b66c75663c38f46, Actions run 49993629672.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 2,878-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
The opt-in Debian login-shell baseline was skipped. Auto-merge produced
228b03cf6160addcd4378b7d9b9d0d0a4a3a6869.

## Boot-map range entry guards (M532)

`BootRangeGuard.lean` certifies the 264-byte entry through cache-valid
boundary plus the six-byte pre-frame MOV/RET rejection. The verifier
compares both windows against the linked image. The ordered guard model
represents null/alignment, nonempty aligned length, unsigned end overflow,
paging-info null/width, physical SHR quotient, virtual-width SHL/SAR
sign-extension, and allowed flags/cache-index tests. The theorem
`linkedKdatGuard_ready` derives acceptance of an aligned nonempty KDAT
WRITE|NX interval given the explicit context and endpoint premises;
`linkedEmit_ready` composes this guard boundary with M531 publication.
Rejections preserve modeled records.

Assumptions: width-valid register inputs, stable mapped context and
paging-info DWORD loads, modeled shifts/flags and stack-frame behavior;
the exact bytes are certified, not a full instruction interpreter.
Physical context loads, stack and record store refinement, descriptor
ownership, cache-policy callback, normalization, installation, rewalk,
activation and ext4 callback semantics are still open. No executable
kernel bytes or existing tests change; exact-head CI is required.

M532 exact-head validation: PR #460, head
d1ebe473c9af60c8036fa2de33a45ffe7e709fa7, Actions run 49994510145.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 2,982-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
The opt-in Debian login-shell baseline was skipped. Auto-merge produced
feb7f6a75fa2fafdf231bd7b2606b46a94487e88.

## Range-emission stack frame (M533)

`BootRangeStack.lean` certifies the 14-byte save sequence (already within
M532's guard certificate) and the 15-byte shared return. The native artifact
verifier checks both windows. Its address-indexed QWORD memory model stores
the six saved registers at distinct descending addresses and reserves an
untouched local slot. `restore_savedWords` proves that the POP/RET model
restores every register and reads the original return word.
`linkedFrame_refines` composes the certified windows with a middle
execution preserving the saved words, proves final RSP = entry RSP + 8,
16-byte frame alignment, and untouched local and return words on entry.

Assumptions: width-valid QWORD values, mapped nonaliasing aligned stack
words, nonwrapping stack bounds, middle execution retaining frame RSP and
preserving the saved/return words, abstract QWORD ISA effects.
The actual byte representation, plan/context/range store disjointness,
physical mappings, descriptor/cache callbacks, normalization, installation,
rewalk and remaining kernel are not proved. No kernel instruction bytes
or existing tests change; exact-head CI is required.

M533 exact-head validation: PR #461, head
7311737b3cce8d482e83ebabffe71ae11f72f8ad, Actions run 49995767989.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,129-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced f0cfb14a54f7e3e8a8055b7c8920e951af9d6c8e.

## Range publication byte memory (M534)

`BootRangeBytes.lean` refines the four MOV field stores and count INC in
M531's certified tail to a byte-addressed little-endian snapshot.
`publishBytes_refines` proves the count and every allocated record's
byte encoding after publication, preserving all other records when the
count field is disjoint from the array. `publishBytes_preservesFrame`
derives M533's word-frame preservation from the exact store footprints
and disjoint saved/return-byte intervals. `linkedPublicationBytes_refines`
composes these results with the existing linked tail and return
certificates, including nonwrapping slot and count bounds.

This is a conditional snapshot refinement, not proof of physical
translations or actual disjoint caller allocations. The incoming
count/record byte correspondence, width-valid values, mapped stable
memory, and equality of the publication-boundary stack to the saved
register snapshot remain premises. Decoding the incoming DWORD count
and linking PUSH/POP/RET to byte stores/loads remain open, as do
descriptor/cache callbacks, normalization, installation, page-table
rewalk and remaining kernel code. No production bytes or tests change;
exact-head CI required.

M534 exact-head validation: PR #462, head
ce9b593fb18970d10d5ffe257908ed6c2cbb91f3, Actions run 49996782688.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,206-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced 78f3c0e111d7ac78787402e44c9e499a6a5ccb13.

## Range-emission byte stack round trip (M535)

`BootRangeByteStack.lean` proves width-bounded little-endian reconstruction
from encoded digits for arbitrary byte widths, including the four-byte
incoming count and eight-byte stack stores. It establishes the word view
of each aligned PUSH byte store, preserves the complete count/record
encoding across the six pushes under explicit interval separation, and
composes with M534's byte publication and M533's linked RET model.
`linkedBytePublicationFrame` targets the original six registers, the
return address read from the original byte snapshot, and RSP + 8.

The existing linked certificates are reused. Width-valid inputs,
nonwrapping stack/array/count, stable mapped memory and allocation
disjointness are explicit premises; the actual hardware translations,
context field loads, caller allocation provenance, descriptor/cache
callbacks, normalization, installation and rewalk are not established.
No executable instructions or existing tests change. Exact-head CI required.

M535 exact-head validation: PR #463, head
8631bc5d994909cdf18315b843a471f6efb709aa, Actions run 49997671566.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,247-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced 9c86e9ebe23710ad7b3f3228d6fa59a3fc8f807f.

## Startup boot-map allocation certificate (M536)

`BootAllocation.lean` defines the allocation facts checked by the native
artifact verifier: exact 88-byte plan, 120-byte context, 12,480-byte range
array and 16,384-byte kernel-stack allocations, 16-byte alignment, BSS
containment and ordered nonoverlap. The assembly changes export the
allocation bounds and add end labels only; no instruction or allocation
sizes change. The verifier also checks the linked BSS extent against the
runtime image size. Negative fixtures alter extents, ordering and BSS
containment.

`allocationPremises` derives M535's count/array/frame separation and
nonwrapping geometry from the linked-layout facts, a nonwrapping aligned
runtime image and a complete frame contained in the startup stack.
`linkedStaticPublicationFrame` instantiates M535's linked publication
and stack proof with the derived premises. The context is the intended
startup context with capacity 520 and plan/array pointers relocated by
the same image base. Actual context initialization/loads and RSP at the
call boundary, physical translation nonaliasing and mappedness remain
explicit obligations. The external artifact verifier is trusted; it is
not a machine-checked linker proof. Descriptor/cache callbacks,
normalization, installation and rewalk remain open. No existing tests
are removed; exact-head CI required.

M536 exact-head validation: PR #464, head
ef77ea2b0a0387abc74bb3c720c7d15782cdca59, Actions run 49998584742.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,295-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced 76a36cce0d39c74d38fe6ffd0b5b6d6f910b8b0a.

## Startup boot-map output context initialization (M537)

`BootContextInit.lean` certifies the 60-byte startup window containing
the plan and range-array pointer LEA/MOV pairs, capacity and flags DWORD
stores, context LEA and planner CALL. The artifact verifier checks the
bytes and all eight RIP-relative destinations against the actual linker
symbols and context field offsets. Per-byte mutation tests and a relocated
plan-symbol test exercise that certificate. The model executes the
four little-endian writes and resolves the call argument/target.
`linkedStartupContext` proves that the initialized QWORD plan pointer,
QWORD range pointer and DWORD capacity loads yield M536's bootContext,
that flags read as 1, and that existing plan/array byte encodings are
preserved. Capacity is not widened into the adjacent flags field.

The proof stops at the planner CALL setup, excluding its stack effect,
earlier startup instructions and subsequent planner/callback execution.
Preservation of initialized fields until emission, actual RSP bounds,
paging-info loads, other context fields and stable mapped nonaliasing
memory remain explicit obligations. The external linked-artifact checker
and modeled ISA effects are trusted. No production instructions or
existing regression tests are removed. Exact-head CI required.

M537 exact-head validation: PR #465, head
4be17dfe06242b368d26ee85e308fe16ff9d329f, Actions run 50000033332.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,346-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced a06310ac37e0ecac8356426132c1d6131d3a799d.

## Context preservation across range emission (M538)

`BootContextPreserve.lean` derives preservation of every byte of the
120-byte startup context across the certified six PUSH stores, four
range-record MOV stores and count INC from the linked M536 allocation
geometry. It proves that the byte-loaded plan pointer, array pointer,
capacity and flags after the saves and publication match the incoming
context. `linkedStaticContextPreserved` uses the loaded context in the
linked tail result, rather than passing only a separate abstract value.
`linkedInitializedContextPreserved` composes M537 initialization and
M536/M535 byte publication and stack return over the stated snapshots.

This closes the context write-footprint obligation of the emitter's
modeled successful save/publication path. It is not a continuous trace
from startup through the planner: the intervening instructions and
callbacks must establish the emitter's entry snapshot and guard boundary.
Actual stack position, mapped stable byte memory, physical translation
nonaliasing, remaining context loads, input register widths and
planner/callback effects remain obligations. Existing linked byte
certificates are reused; no production instructions or tests change.
Exact-head CI required.

M538 exact-head validation: PR #466, head
835650ffaea8de2b0bd93c443e5fbd653c24a3dc, Actions run 50000719148.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,365-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced c6465bd1873429595a1bfa6caa1cd864cd0987e2.

## Planner range-overlap helper (M539)

`BootOverlap.lean` certifies the complete 41-byte
boot_map_ranges_overlap helper, extracted from the previously validated
M536 ELF. The native verifier checks all bytes at the linked symbol;
mutation tests exercise each byte. The PC-indexed scalar interpreter
models the two ADD carry tests, unsigned CMP/branch tests and all three
EAX/RET outcomes. `run_refines` proves the exact endpoint status
specification for all modeled inputs within twelve instructions.
`linkedClear`, `linkedOverlap` and `linkedOverflow` connect each
outcome to the linked certificate; `nonempty_overlap_iff` relates the
endpoint test to intersection only for nonempty intervals.
`staticChecks_clear` derives the three startup output/context check
results from M536 allocation geometry.

The instruction-byte/semantics correspondence uses the trusted listing
and modeled arithmetic; RET is a boundary returning EAX, not a physical
stack read. Width-valid register values, actual CALL setup, other
flags, other source-record overlap checks, planner and callback
execution, physical page translations and remaining kernel code are
open. The zero-length endpoint behavior is preserved, not silently
replaced by mathematical empty-set semantics. No executable instructions
or existing tests change. Exact-head CI required.

M539 exact-head validation: PR #467, head
0007cd7f5458651d788b46190cd78a253aefb777, Actions run 50002141831.
Both mandatory jobs passed, including Lean 4.37.0 --wfail, the 3,517-declaration
axiom audit (only propext, Classical.choice, Quot.sound), negative proof
fixture, native build, artifact audits and all required QEMU tests.
Auto-merge produced a1af47de39027cbdb25b556b1bf471fd1ffa3ee5.

## First three planner overlap calls (M540)

`BootOverlapCalls.lean` certifies the 105-byte slice beginning with the
array-bound local stores and ending with the third overlap TEST/JNE.
The artifact checker compares the linked bytes, verifies all three
relative CALL destinations and the common rejection branch destination.
The model represents array/context, array/plan and plan/context arguments,
including the low-QWORD SUB and the 32-bit immediate lengths, then calls
M539's scalar helper. `linkedExecute_refines` gives the ordered
short-circuit outcome for all modeled inputs; `linkedStaticCalls_clear`
derives the continuation under M536's startup allocation geometry.

The model assumes the entry registers and saved plan-pointer slot,
stable locals across calls, modeled CALL/RET behavior, width-valid inputs
and actual nonaliasing mapped memory. It reports the helper status on
rejection, not the planner's later error code. The common rejection
handler, later input checks, earlier planner loads/frame stores, physical
stack effects, and remaining mapping/descriptor/cache paths are open.
No executable bytes or existing tests change. Exact-head CI required.


M540 exact-head validation: PR #468, head
f8ca2fe6d3f7787cd9b7cf8fef74e399703f88e9, Actions run 50009804225.
Lean 4.37.0 built all 76 targets with warnings treated as errors.
The axiom audit checked 3,600 declarations and found only the allowlisted
propext, Classical.choice and Quot.sound; the unchecked-proof fixture was
rejected as expected. The native build, artifact checks, QEMU/OVMF boot and
all required CPL3, NMI, machine-check and double-fault tests passed.
The optional Debian login-shell baseline was skipped. Auto-merge produced
4b9c7e0b1c7676ecfaf33c1aabbc7d53b94b9f57.

## Planner entry frame and context loads (M541)

BootPlannerEntry.lean certifies the first 120 linked bytes of
boot_map_plan_build, from the null/alignment entry guards through the
six callee-saved pushes, 56-byte local reservation, context flags and
reserved checks, four source-pointer loads, plan-pointer null/alignment/
overflow checks, and the saved plan-pointer local. The artifact verifier
compares the complete byte window and resolves both early-return branches
and all five context-rejection branches against their linked local labels.

The PC-indexed model proves the accepted path's register assignments,
saved-register order, stack adjustment, pointer validation and local
write. It separately checks the null and misaligned context branches.
The frame arithmetic proves that an ABI-entry RSP of 8 mod 16 becomes
16-byte aligned after the 104-byte frame, and that the saved local lies
inside the local area below the saved-register slots.

Assumptions: stable mapped context bytes with the modeled field values,
width-valid nonzero/aligned pointers, no wrapping plan end, a mapped stack
with at least 104 bytes below entry RSP, and the SysV entry alignment for
the frame-layout corollary. Pushes and the local store are represented as
abstract writes; their physical stack translations and byte-level effects
are not proved. The rejection handlers and all code after the local store
remain outside this slice. No production instruction bytes change and no
tests are retired. Exact-head CI required.


M541 exact-head validation: PR #469, head
cba8a1d5f2ed6202de92efc18547d8e2194166f7, Actions run 50014149136.
Lean 4.37.0 built all 79 targets with warnings treated as errors.
The axiom audit checked 3,846 declarations and found only the allowlisted
propext, Classical.choice and Quot.sound; the unchecked-proof fixture was
rejected as expected. Native build, artifact audits, QEMU/OVMF boot, CPL3
negative tests, NMI, machine-check and double-fault delivery all passed.
The optional Debian login-shell baseline was skipped. Auto-merge produced
558db1a48cf37a9b714e1f043cfed6dd1ae71caa.

## Planner source-pointer and range-array preflight (M542)

BootPlannerPreflight.lean certifies the 204-byte slice from planner PC
0x78 through the boundary at PC 0x144. It validates nonzero and aligned
boot-info, memory-map, cache-policy and paging-info pointers; checks each
fixed record extent for 64-bit carry; validates the ranges-array pointer;
checks the minimum 520-entry capacity; and computes the array byte extent
and exclusive end with signed-multiply and unsigned-add overflow guards.
The post-link verifier compares all bytes and binds all 17 conditional
branches to the linked context, capacity and overflow labels.

The PC-indexed model retains M541's machine state and proves the accepted
path to PC 0x144, a null boot-info rejection, a too-small-capacity rejection,
and an array-end overflow rejection. It proves that a 32-bit capacity
multiplied by the 24-byte range record size cannot overflow signed 64-bit
IMUL. The resulting RAX/RDX array bounds are connected to M540's static
call inputs when the context, plan pointer, array base and capacity match
the stated allocation-layout premises.

Assumptions: the M541 entry slice has accepted, context fields are stable
and mapped, the four source-record pointers are width-valid/nonzero/aligned,
their fixed extents do not wrap, the range-array pointer is stable/nonzero/
aligned, and capacity is the zero-extended 32-bit context field. The proof
does not establish physical mappings, nonaliasing of external records,
actual memory effects of later local stores, or the remaining helper calls.
No production instruction bytes change and no tests are retired.
Exact-head CI required.


## Remaining planner overlap calls (M543)

The linked slice begins at boot_map_plan_build PC 0x1ad and ends at
PC 0x2b0. It covers eight further calls to boot_map_ranges_overlap:
the saved 88-byte plan against the four source records, followed by the
range-array interval against those same four records. The model requires
all eight helper results to be clear before execution reaches the next
input-record load. The post-link verifier compares all 259 bytes, binds
all eight CALL rel32 targets to boot_map_ranges_overlap, and binds all
eight conditional rejection branches to plan_context.

The PC-independent call model composes with the M540 overlap helper
certificate and proves the exact short-circuit result for any helper
statuses. Under eight explicit no-overlap premises it proves that the
remaining calls continue. A static-argument theorem binds the saved-plan
and range-array arguments to the allocation layout; inputsFromPreflight
connects M542's accepted RAX/RDX array bounds and saved plan pointer to
these M543 arguments.

Assumptions: M541 entry and M542 preflight have accepted; array start/end,
saved plan and four source-record pointers remain stable; each of the
eight source-record pairs satisfies the helper's no-overlap specification.
This milestone does not prove those external records are physically mapped
or pairwise nonaliasing, nor the subsequent input-record descriptor/version
checks or later callbacks. No production instruction bytes change and no
tests are retired. Exact-head CI required.


M543 exact-head validation: PR #471, head
30279debdf1c52ef42b64df3c8be81094a5cb126, Actions run 50020840640.
Lean 4.37.0 built all 85 targets with warnings treated as errors. The
axiom audit checked 4,199 declarations and found only the allowlisted
propext, Classical.choice and Quot.sound; the unchecked-proof fixture
was rejected as expected. Native build, artifact audits, QEMU/OVMF boot,
CPL3 negative tests, NMI, machine-check and double-fault delivery all
passed. The optional Debian login-shell baseline was skipped. Auto-merge
produced 6e7f2f90ffd0016c465101cb4876dd8e29a245e2.

## BootInfo and raw UEFI map header validation (M544)

BootPlannerRawMap.lean certifies the 196-byte linked slice beginning at
boot_map_plan_build PC 0x2b0 and ending at PC 0x374, immediately before
the first raw-map overlap CALL. It checks the BootInfo magic, ABI version,
record size and reserved field; memory descriptor version and the 40..4096
descriptor-size range; nonzero raw-map pointer and size; the 1 MiB map-size
limit; checked pointer-plus-size carry; and exact divisibility of the map
byte length by descriptor size. It stores the raw-map start and exclusive
end in the planner frame and checks the quotient against the descriptor
count in MEMORY_MAP_INFO. The post-link verifier compares every byte and
binds all 13 conditional branches to the linked rejection symbols.

The PC-indexed model proves the accepted path, bad-magic and bad-descriptor-
version rejection, raw-map end-overflow rejection, partial-descriptor
rejection and descriptor-count mismatch rejection. It proves that the
bounded quotient is representable through EAX. The linked acceptance
theorem connects the slice to the exact bytes and rejection targets.

Assumptions: the M542 preflight and M543 overlap calls have returned;
r12/r13, RSP and the planner's saved plan/array locals retain their stated
values; the BootInfo and MEMORY_MAP_INFO contents at those pointers are
stable and mapped; the raw-map buffer is readable; and the previous helper
calls preserve the SysV callee-saved registers and stack frame. The model
treats the two raw-map stack stores as abstract local writes. It does not
prove physical mappings, actual stack translations or memory effects,
raw-map nonaliasing, the seven subsequent raw-map overlap calls, descriptor
array validation, or later callbacks. No production instruction bytes
change and no tests are retired. Exact-head CI required.

M544 exact-head validation: PR #473, head d0a12a2355c8c0c76185485ca1107b8ec1be4a45,
Actions run 50025890640. Lean 4.37.0 built 88 jobs with warnings treated
as errors; axiom audit checked 4,484 declarations, only allowlisted
propext, Classical.choice and Quot.sound; negative fixture rejected.
Native build and UEFI boot validation succeeded. Auto-merge commit
3ce57bc5a43bd8fc19949ea027e667d3f09503cf.

## Raw-map overlap call group (M545)

M545 — Raw UEFI map overlap calls

BootPlannerRawOverlap.lean models the seven calls in the linked 244-byte
window at planner PC 0x374 through 0x468 (exclusive). It connects the
plan, output array, context and four source-record extents to the
raw-map extent. The ordered helper composition returns the first
nonzero result or continues after seven clear results. It proves
the raw extent length from M544's accepted header bounds and the
presence of the two abstract local writes. The post-link verifier
checks each byte and all seven CALL and seven JNE targets; regression
fixtures cover byte mutations and shared-symbol target mismatches.

Remaining premises: saved stack locals are the actual current values,
callee-saved register context and frame survive each call, operands
represent machine-width values, and physical mappings/memory effects
are correct. This is a scoped linked certificate and model refinement,
not a complete CPU or planner proof. Descriptor-array validation and
calls, remaining callbacks and physical stack/mapping refinement remain
open. No production instructions change or tests retire. Exact-head
CI required; local toolchain unavailable.

M545 exact-head validation: PR #474, head 3ab38a446fe4ea9771fa58420c1d0fcc2b44d52b,
Actions run 50027519280. Lean 4.37.0 built 91 jobs with warnings treated
as errors; axiom audit checked 4,577 declarations, only allowlisted
propext, Classical.choice and Quot.sound; negative fixture rejected.
Native build and UEFI boot validation succeeded. Auto-merge commit
ce83dcf1e784e8dde6277fda3330b79c17b3e326.

## Descriptor-array validation and bounds (M546)

M546 — Descriptor-array preflight and checked bounds

BootPlannerDescriptorArray.lean models the linked 136-byte slice at
planner PC 0x468 through 0x4f0 (exclusive). It checks memory-map flags,
stored count against M544's descriptor count, capacity and the 512-entry
limit, nonnull/aligned input pointer, 32-byte descriptor-array sizing
and checked exclusive-end arithmetic. The model preserves the two
abstract local writes for the subsequent overlap calls and proves the
accepted path and selected rejection paths (zero flags, count mismatch,
overflow). The post-link verifier checks every byte and all ten branch
targets, with mutation and shared-symbol mismatch fixtures.

Premises remain: mapped, stable snapshot reads, machine-width pointers,
actual saved frame and physical stack accesses, and prior calls'
preservation. The flag and comparison branches are grouped in the
instruction-indexed model; complete hardware semantics and a general
all-input rejection refinement remain open. Two descriptor-array overlap
calls and later planner operations remain to be verified. No production
instructions change or tests retire. Exact-head CI required; local
toolchain unavailable.


M546 exact-head validation: PR #475, head 69401cfd8ee7ffd50212d963a5e87e33399a5373,
Actions run 50031046802. Native source/ABI/build-manifest audits, boot and
artifact regression tests, transactional build tests, firmware and memory
checks, native build, QEMU/OVMF boot, CPL3 write-return and exit-status tests,
NMI, machine-check and double-fault tests all passed. The optional Debian
login-shell baseline was skipped. Lean 4.37.0 built 94 jobs with warnings
as errors; axiom audit checked 4,732 declarations, only allowlisted
propext, Classical.choice and Quot.sound; the unchecked-proof fixture was
rejected. Auto-merge commit a286f5343bf24d1a9cec74a10e8664482cd504dd.

## Descriptor-array overlap calls (M547)

M547 — Descriptor-array overlap calls

BootPlannerDescriptorOverlap.lean certifies the 74-byte linked slice at
planner PC 0x4f0 through 0x53a (exclusive). It binds both CALL rel32
targets to boot_map_ranges_overlap and both TEST/JNZ rejection branches
to boot_map_plan_build.plan_context. The first call checks the plan
record against the UEFI descriptor array; the second checks the output
range array against that same descriptor array.

The Lean execution composes with the linked BootOverlap helper, models
short-circuit behavior, proves continuation when both half-open intervals
are disjoint, and proves rejection for overlap at either call. It composes
the prior M543 saved plan/output locals with M546's descriptor base/end
locals. It also carries forward the signed-64 capacity-product bound and
the nonwrapping endpoint premises from M541/M542/M546.

Assumptions remain: stable mapped snapshots, physical RSP translations
and stack read/write effects, SysV CALL/RET behavior and callee-saved
register preservation. This is a scoped linked instruction certificate
and helper composition, not a complete CPU or planner proof. Later
context loads, paging/cache validation and callbacks, block-copy
semantics, physical mapping refinement and alternate caller provenance
remain open. No production instructions change and no tests retire.

Local validation: GNU as reassembled the candidate 74-byte window and a
structural check confirmed both helper destinations and both shared
rejection targets. NASM, Lean and QEMU are unavailable locally; exact-head
CI is authoritative.



M547 exact-head validation: PR #477, head 49913cc394bf16396586149f540bf48b6ce574c7,
Actions run 50033839831. Lean 4.37.0 built 97 jobs with warnings as errors;
axiom audit checked 4,827 declarations, only allowlisted propext,
Classical.choice and Quot.sound; unchecked-proof fixture rejected. Native
validation report marked native build and virtual boot verified. Source/ABI/
build-manifest audits, boot/artifact tests, build-transaction tests, firmware
and memory suites, native assembly/link, QEMU/OVMF boot, CPL3 write-return and
exit-status tests, NMI, machine-check and double-fault tests all passed.
Optional Debian login-shell baseline was skipped. Auto-merge commit
774252e954421ab26052a5cd4f5087d9d277e933.

## Paging metadata validation (M548)

M548 — Paging metadata validation

BootPlannerPagingValidation.lean certifies the 316-byte linked slice at
planner PC 0x53a through 0x676 (exclusive). It covers the saved plan-pointer
load, scratch and diagnostic initialization, supported paging flags,
four/five-level mode selection, virtual-address width and LA57 consistency,
and physical-address width bounds (32 through 52 bits). The certificate
binds 22 relative control-flow edges and 15 RIP-relative global diagnostic
stores to their linker symbols.

The Lean model proves the valid path and ten distinct rejection details.
It composes M541's validated plan/PAGING_INFO pointer bounds and M543's
saved plan-pointer local; the mapped PAGING_INFO snapshot, field offsets,
DWORD load semantics, physical stack/global stores and their memory mapping
remain explicit assumptions. No production instructions change and no
tests retire. Next certify cache/PAT policy checks and the kernel-image
bounds before page mapping and callback paths.

Local validation used the M547 native artifact's linked KERNEL.BIN and
kernel.map, objdump disassembly, and Python structural checks of all 316
bytes, 22 branches and 15 data-store targets. NASM, Lean and QEMU are
unavailable locally; exact-head CI is authoritative.


M548 exact-head validation: PR #478, head 971e5de592732ca5acbfc309cfa7f304574fdf41,
Actions run 50038867650. Lean 4.37.0 built 100 jobs with warnings as
errors; axiom audit checked 5,028 declarations with only allowlisted
propext, Classical.choice and Quot.sound; unchecked-proof fixture
rejected. Both mandatory workflow jobs succeeded, including native
assembly/link, QEMU/OVMF boot and fault-path checks. Optional Debian
login-shell baseline remained unmeasured. Auto-merge commit
6c8ce97c021ec92b57248057dc898e7ad6e0f594.

## Cache/PAT policy and kernel-image preflight (M549)

M549 — Cache/PAT policy and kernel-image preflight

BootPlannerCacheImage.lean models the contiguous 130-byte linked slice
at planner PC 0x676 through 0x6f8 (exclusive). It binds five cache
rejection branches, three kernel-layout rejection branches and the two
RIP-relative image-start/end LEAs. The model covers nonzero cache flags,
required bits, PAT[3] UC, active CR0 matching its captured snapshot,
CR0.CD/NW clear, the BootInfo kernel base, checked exclusive-end ADD,
linked image-end equality and the saved end at RSP+8. It proves accepted
execution, all eight rejection cases and preservation of prior paging
state in the abstract frame.

The image certificate is tied to the loaded flat image under an explicit
runtime relocation-base premise; the cache/BootInfo fields and CR0 are
stable mapped snapshots or hardware inputs. Physical register/frame and
memory correspondence, callback paths, clearing plan/range storage and
page mapping remain open. No production instructions change and no tests
retire. The verifier rejects mutation of every byte and branch/LEA target
mismatches.

Local Python structural verification and objdump on the successful M547
artifact confirmed all 130 bytes, eight branches and two LEA destinations.
NASM, Lean and QEMU are unavailable locally; exact-head CI is authoritative.

M549 exact-head validation: PR #479, head 6fa16ea489f2217ef035b5215ff5f9880b8c7f2f,
Actions run 50040381950. Lean 4.37.0 built 103 jobs, axiom audit checked
5,206 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including assembly/link and QEMU/OVMF boot. Auto-merge commit
e1cbff29c81429ee975c4029a1afdc6003be85b9.

## Plan and output-range initialization (M550)

M550 — Plan and output-range initialization

BootPlannerOutputInit.lean certifies the 51-byte linked slice at planner
PC 0x6f8 through 0x72b (exclusive). It models all 17 instructions,
including the two forward zero REP STOSQ spans and the three little-endian
plan field stores. The first span clears all 88 plan bytes; the second
clears all 24*capacity range bytes. It proves a zero-span base and
single-QWORD extension, the accepted execution and final register state,
the complete plan-byte specification, zero range bytes, and preservation
outside both intervals. Prior plan/capacity/pointer bounds and paging-mode
selection are carried forward under explicit disjointness and stable
snapshot premises.

Physical translation, actual frame/RBX/RBP provenance, absence of faults,
hardware REP iteration and stable source bytes during the clears remain
refinement premises. No production instructions change and no tests retire.
The next slice is the four kernel-section emission calls.

Local objdump and Python extraction of the M547 successful native artifact
confirmed the contiguous 51 bytes and 17 instruction boundaries. NASM,
Lean and QEMU are unavailable locally; exact-head CI is authoritative.

M550 exact-head validation: PR #480, head 40640dc1e217fa20041304498c6faeb9a385a5e1,
Actions run 50042061435. Lean 4.37.0 built 106 jobs, axiom audit checked
5,409 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 727ef0cb128cc58ab7b6d295465c46f0be268a94.

## Four kernel-section emission calls (M551)

M551 — Four kernel-section emission calls

BootPlannerSectionCalls.lean binds the contiguous 201-byte window at
planner PC 0x72b through 0x7f4 (exclusive), covering all 36 instructions
of the four header, text, rodata and data+BSS emission setups and branches.
A little-endian signed-displacement decoder binds eight LEAs, four
diagnostic-stage writes, four CALLs and four TEST/JNZ exits to linker
symbols. The kernel checks concrete decoded destinations and arguments.
The linked execution transports the four decoded requests to their
relocated ABI operands and proves ordered callback state and first-error
short-circuit behavior for arbitrary DWORD callback results, including
success at stage 4. The flag/owner pairs are R/NX header, R/X text, R/NX
rodata and RW/NX data+BSS.

The callbacks themselves are abstract here; the pre-existing BootSection
rounding and BootRange publication proofs remain scoped. Physical RSP
translation, CALL/RET, callee preservation, actual diagnostic stores,
nonwrapping relocation and mapped snapshots still need implementation
refinement. This is not a complete kernel-section or planner proof.
No production instruction changes or test retirements. Next certify
the BootInfo page descriptor/cache/range emission sequence.

Local objdump and Python extraction used the successful M547 native
KERNEL.BIN and kernel.map artifact. All 201 bytes, 36 instruction
boundaries, 20 relative targets and four stage/flag/owner tuples were
checked against the artifact. NASM, Lean and QEMU are unavailable
locally; exact-head CI is authoritative.

M551 exact-head validation: PR #481, head 8e6c00ff9efc0996af6d89853e202d129b726cf9,
Actions run 50043303907. Lean 4.37.0 built 109 jobs, axiom audit checked
5,546 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 704bf31d01327433f67b5ffd69f797da7f79a3f0.

## BootInfo-page emission sequence (M552)

M552 — BootInfo-page emission sequence

BootPlannerBootInfoPage.lean binds the 117-byte linked slice at planner
PC 0x7f4 through 0x869 (exclusive), including 25 instructions, one stage
store, three helper CALLs and four rejection branches. The kernel checks
the eight relative destinations and immediate operands, including
stage 5, the alignment mask, 4096-byte lengths, EFI_LOADER_DATA and R/NX
loader-data publication flags/owner. The Lean model ties the three
argument records to the prior context inputs, proves the ordered
descriptor lookup, WB-cache requirement and range emission results, and
proves misalignment, missing-descriptor, cache-error, emit-error and
successful fallthrough paths with typed QWORD/DWORD helper returns.

The physical frame/context reads, R12 and RBX preservation, hardware
stage store, mapped page bounds and actual callback semantics are still
premises. No production instructions change or tests retire. Next cover
the raw memory-map page-rounded extent and its descriptor/cache/emission
sequence. Local objdump/Python extraction of the validated M547 artifact
checked 117 bytes and 25 instruction boundaries, and signed displacement
and immediate checks confirmed all eight targets and operands. NASM,
Lean and QEMU are unavailable locally; exact-head CI is authoritative.

M552 exact-head validation: PR #482, head 3ab414362933db24cc25e216e9d45599b8eec523,
Actions run 50044350495. Lean 4.37.0 built 112 jobs, axiom audit checked
5,784 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit c232d52d26551e73859d2badfa70fc6bf7bf53d1.

## Raw memory-map page-rounded extent and emission (M553)

M553 — Raw memory-map page-rounded extent and emission

BootPlannerRawMapPage.lean binds the 193-byte slice at planner PC 0x869
through 0x92a (exclusive), containing 41 instructions, the stage-6
diagnostic write, three helper CALLs and seven rejection branches.
The kernel checks 11 relative destinations and seven immediate operands,
including both sign-extended page masks and the rounding addend. The
model records the saved base before either carry guard and the saved
length only on the ready path. It connects the prior M544 BootInfo
snapshot and raw extent to the rounded-page request, proves both carry
rejections, the zero-pointer/size rejection, containment, positive
page-aligned length and nonwrapping end, and composes the descriptor
lookup, WB check and range publication with explicit short-circuit
outcomes. The rounded ADD still requires its independent carry guard.

The model uses natural-number page-floor semantics for the two ANDs.
Mapped snapshot stability, actual register/flag correspondence, physical
scratch locals, CALL/RET and callee semantics and diagnostic stores
remain explicit refinement obligations. No production instructions change
or tests retire. Next certify the optional SIPI/AP trampoline page
descriptor/cache/emission sequence.

Local objdump and Python extraction from the successful M547 native
artifact verified all 193 bytes and 41 instruction boundaries; signed
displacement and immediate checks confirmed all 11 targets and seven
operands. NASM, Lean and QEMU are unavailable locally; exact-head CI is
authoritative.

M553 exact-head validation: PR #483, head 1b3b54f9d966464514398ee60c0188fbf6bfe605,
Actions run 50045462884. Lean 4.37.0 built 115 jobs, axiom audit checked
6,052 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 3936550c0e5159bf13f4be08a49f30e73fa3806a.

## Optional AP trampoline page emission (M554)

M554 — Optional AP trampoline page emission

BootPlannerApPage.lean binds the contiguous 221-byte slice at planner
PC 0x92a through 0xa07 (exclusive), including the stage-16 store,
presence flag, size, low-memory bounds and alignment checks, descriptor
lookup, WB requirement and range emission, and the absent-path zero
field checks. It decodes 15 relative destinations (including the short
jump) and 11 immediate operands. The model proves absent and invalid
paths, the accepted page bounds, and the ordered callback outcomes.
Physical context reads, register preservation, flags, stage stores,
mapping and callee behavior remain explicit refinement obligations.
No production instructions change or tests retire. Next certify the ACPI
descriptor enumeration and emission loop.

Local objdump and byte extraction from the successful M547 kernel artifact,
and independent displacement and immediate decoding, checked the candidate
window. NASM, Lean and QEMU are unavailable locally; exact-head CI is
authoritative.

M554 exact-head validation: PR #484, head 43225e26ee7c6c6c69e0c090c3abac2555db1239,
Actions run 50046417104. Lean 4.37.0 built 118 jobs, axiom audit checked
6,242 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit aa6362c6eb1c15746fd060f3ab0db1c18c81b0e2.

## ACPI descriptor enumeration and emission (M555)

M555 — ACPI descriptor enumeration and emission

BootPlannerAcpiLoop.lean binds the 187-byte slice from planner PC 0xa07
through 0xac2 (exclusive). It checks 13 relative destinations and nine
immediate operands. The model covers descriptor selection, the three
extent guards, ordered WB and range-emission callbacks, saved extent
locals, skipped records, first-error termination, and completed-loop
count. M546 supplies descriptor address and DWORD increment bounds.

The loop model consumes a stable snapshot of exactly storedCount records;
physical reads, actual register preservation, stage and stack stores,
CALL/RET, and callback implementation refinement remain premises. No
production instructions change or tests retire. Next certify the
framebuffer mapping sequence.

Local objdump extraction from the M547 successful linked artifact and
independent displacement/immediate decoding checked the 187 bytes.
NASM, Lean and QEMU are unavailable locally; exact-head CI is authoritative.

M555 exact-head validation: PR #485, head 1382b9b7dd1862bd25215543abbb213306f7e4d8,
Actions run 50047629709. Lean 4.37.0 built 121 jobs, axiom audit checked
6,525 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 27ec22abaa054f559344b321fe0f8e10f1414409.

## Framebuffer page-rounded mapping sequence (M556)

M556 — Framebuffer page-rounded mapping sequence

BootPlannerFramebuffer.lean binds the 209-byte slice from planner PC
0xac2 through 0xb93 (exclusive). It checks 12 relative destinations,
including the overlap-count diagnostic read, and 12 immediate operands.
The model composes M553's page-rounded extent and independent carry
guards, with M549's captured PAT[3] UC premise. It proves missing,
both overflow, overlapping-descriptor, non-UC and emission error paths,
and successful publication with the decoded MMIO type, RW/NX/PWT/PCD
flags and framebuffer owner. It models both descriptor-present and
descriptor-absent provenance updates, including the saved frame locals.

The descriptor result and overlap diagnostic must correspond to the
same actual helper invocation; mapped BootInfo/cache snapshots, physical
registers/stack, actual diagnostic and provenance stores, and callee
implementation refinement remain explicit premises. No production
instructions change and no tests retire. Next certify normalization,
table estimation and final planner sealing.

Local objdump extraction from the successful M547 native artifact and
independent displacement/immediate decoding checked the 209-byte window.
NASM, Lean and QEMU are unavailable locally; exact-head CI is authoritative.

M556 exact-head validation: PR #486, head 17e49c17a753cb841fdc984e74c6df8ec2b30a0a,
Actions run 50048806584. Lean 4.37.0 built 124 jobs, axiom audit checked
6,822 declarations with only allowlisted propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed,
including assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 5ede17d2984c08f9de24fb8cc15c863c88986280.

## Normalization, table estimation and planner sealing (M557)

M557 — Normalization, table estimation and final planner sealing

BootPlannerSeal.lean binds the 157-byte contiguous slice at planner PC
0xb93 through 0xc30 (exclusive), covering 34 instructions, 19 relative
destinations and 14 decoded immediate/field offsets. The model proves
the ordered normalization and table-estimation calls, failure-stage and
helper-status propagation, publication of total/range/table counts before
the nonempty guard, empty-plan rejection, and successful PLAN_ONLY sealing
with the optional GOP framebuffer provenance flag and cleared last error.
The earlier saved plan and range pointers are carried forward and the
framebuffer provenance local is preserved in the abstract frame.

The two helpers' actual plan updates, stable context and physical plan
and scratch bytes, CALL/RET preservation and diagnostic stores remain
explicit refinement premises. The shared rejection dispatcher and
physical epilogue are outside this window and are next. No production
instructions change and no tests retire.

Local objdump and Python extraction from the archived linked kernel
confirmed the 157 bytes and instruction boundaries; all relative targets
and immediate/field operands were checked. NASM, Lean and QEMU are not
available locally; exact-head CI is authoritative.

M557 exact-head validation: PR #487, head 07f52a1b0bd5e24985e17f63d45e6e8256457674,
Actions run 50050332800. Lean 4.37.0 built 127 jobs; axiom audit checked
7,082 declarations within propext, Classical.choice and Quot.sound;
unchecked-proof fixture rejected. Both mandatory jobs passed, including
native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit eec99c5ec813bfcc620d6055dc0a898aecbd5094.

## Common planner rejection dispatcher and return epilogue (M558)

M558 — Common planner rejection dispatcher and return epilogue

BootPlannerReturn.lean binds the 106-byte contiguous slice at planner
PC 0xc30 through 0xc9a (exclusive). It decodes ten fixed error codes,
helper-status forwarding, eleven short-branch destinations, failure-store
offsets and flags, the 56-byte local reservation and frameless input
return. It proves exact failure-field bytes and preservation outside the
eight-byte failure footprint, and composes the six PUSH-byte encoding
with the POP/RET model and conditional failure stores. The original return
address is read from the incoming byte snapshot.

The middle must preserve the six saved QWORDs and return word. Physical
mapping, nonwrapping stack and plan addresses, actual register
correspondence, callbacks and disjoint failure stores remain premises.
This closes contiguous planner certificate coverage, not whole-planner
implementation refinement. No production instructions change or tests
retire. Next certify descriptor lookup and cache callbacks.

Local objdump of the archived native kernel and linker-map inspection
checked all 106 bytes; independent displacement and operand checks
matched the targets and error constants. NASM, Lean and QEMU are
unavailable locally; exact-head CI is authoritative.

M558 exact-head validation: PR #488, head e209f258d0b0223ffca843d79a8ddc0b9f92b4e4,
Actions run 50051889893. Lean 4.37.0 built 130 jobs; axiom audit checked
7,194 declarations within propext, Classical.choice and Quot.sound;
unchecked-proof fixture rejected. Both mandatory jobs passed, including
native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 76d585d86bbdc815a36bb57c76891288ca4d9d90.

## Descriptor lookup preflight (M559)

M559 — Descriptor lookup preflight

BootDescriptorPreflight.lean binds 250 bytes at boot_map_descriptor_find
entry through descriptor_loop (exclusive), including 13 rejection branches
and eight diagnostic destinations. Decodes the guards, local reservation,
metadata offsets and count limits. Models early rejection before any writes,
six PUSH byte stores, eight ordered diagnostic stores, requested-end carry
guard and metadata checks; proves ready/rejected outcomes and byte
preservation outside the diagnostics. Derives saved-frame preservation
under explicit diagnostic separation and record bounds under a separate
array no-wrap premise (the helper itself does not check this).

Stable metadata and mapped byte correspondence, actual register/flag
semantics, stack nonwrap, diagnostic separation and scan/return refinement
remain open. No production instructions change or tests retire. Next
certify the descriptor scan and return.

Local objdump extraction of the archived M547 linked kernel checked all
250 bytes and 21 signed relative destinations and 11 operands.
NASM, Lean and QEMU unavailable locally; exact-head CI is authoritative.

M559 exact-head validation: PR #489, head 21be3968363366edd3dca31bd4d7f8ca6219d875,
Actions run 50053636578. Lean built 133 jobs with warnings fatal; axiom
audit checked 7,381 declarations within propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed, including assembly/link, QEMU/OVMF boot and fault-path checks.
Auto-merge commit d4975db7d8f5d8c403594ac464fcedf82633391a.

## Descriptor scan and helper return (M560)

M560 — Descriptor scan, overlap diagnostics and helper return

BootDescriptorScan.lean binds the 164-byte slice at descriptor lookup
entry +250 through +414 (exclusive): 50 instructions, 17 relative
destinations and nine decoded operand/field offsets. It models valid,
nonempty, nonwrapping overlapping descriptors, five ordered diagnostic
writes, exact type/alignment/containment selection, first qualifying
index, null return, selected record bounds, and frame preservation
through initialization and scanning. The existing six-POP/RET model
restores the original return word and registers under stated premises.

The list is a stable snapshot of exactly the stored count; RecordBytes
describes DWORD/QWORD loads but physical address/mapping correspondence,
stable reads, diagnostic nonaliasing, register/flag refinement and stack
nonwrap remain external obligations. No production instructions change
and no tests retire. Next certify the WB cache helper.

Local objdump extraction of the archived native kernel matched all
164 bytes and 50 instruction boundaries; signed displacements and
operand offsets were checked independently. NASM, Lean and QEMU
are unavailable locally; exact-head CI is authoritative.

M560 exact-head validation: PR #490, head 4269b219defff4c925778fc88c03bb5c53a95432,
Actions run 50055988524 (#3851). Run #3850 failed on 15 deprecated
conditional rewrite lemma references; replaced with ite_eq_left/right.
Lean built 136 jobs with warnings fatal; axiom audit checked 7,575
declarations within propext, Classical.choice and Quot.sound;
unchecked-proof fixture rejected. Both mandatory jobs passed, including
native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge commit 419de5c92faf61a52514f53870418d1d9459973d.

## Linked write-back cache wrapper (M561)

M561 — Linked write-back cache wrapper

BootCacheWrapper.lean binds the complete 40-byte boot_map_require_wb
wrapper (13 instructions, four rejection branches and one tail jump).
Decodes five immediates: pointer alignment mask, zero comparison,
required flag mask and comparison, and rejection error. The grouped
execution proves exact guard acceptance, the error-9 return with the
original return word and RSP+8, and the tail transfer with RAX=11,
unchanged RDI/RSI/RDX/RSP, under byte-snapshot, width and stack premises.
The actual cache_policy_range_is_wb result and physical mappings remain
unproved; no production instructions change and no tests retire.

Local extraction from M560's successful native artifact 17119005419
checked all 40 bytes, 13 instruction boundaries, five signed relative
destinations and five immediates. NASM, Lean and QEMU are unavailable
locally; exact-head CI is authoritative. Next certify the cache-policy
range callee.

M561 exact-head validation: PR #491, head 4797569289d4654aa5ad10474f47c22a6dc92db1,
Actions run 50057389611 (#3852). Lean built 139 jobs with warnings fatal;
axiom audit checked 7,682 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed, including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge commit e3e04b6a20369a685c8f05e80f808100c6a460c7.

## Linked WB cache range preflight (M562)

M562 — Linked WB cache range preflight

BootCacheRangePreflight.lean binds 121 bytes at cache_policy_range_is_wb
through the reserved-field guard (29 instructions, eight relative
destinations and ten decoded immediate/field operands). The WB entry
saves six incoming registers in byte memory, sets the required type to
6, reserves 40 unwritten local bytes and copies the arguments. The model
proves frame size/alignment, saved-word view and preservation of the
return word and of flags/reserved loads under explicit separation.
It models the five ordered input checks and the required, unknown and
reserved metadata flag checks with distinct error edges and masked RAX.

The shared UC entry, CR0/PAT/MTRR snapshot and range/segment validation,
error epilogue, real register/flag semantics, nonwrapping runtime stack
and actual memory mappings remain obligations. No production instructions
change and no tests retire. Next certify the CR0/physical-width guards.

Local objdump extraction and comparison of M560 and M561 archived native
kernels matched all 121 bytes; eight signed relative destinations and ten
operands were independently checked against M561 artifact 17118258027.
NASM, Lean and QEMU unavailable locally; exact-head CI is authoritative.

M562 exact-head validation: PR #492, head 1d3200d1b6abe2e65aa108f71d5ebe2f8f8568f4,
Actions run 50058790601 (#3853). Lean built 142 jobs with warnings fatal;
axiom audit checked 7,840 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed, including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge commit 617aac096904531ef7a70a71d22eea086750ab8c.

## WB range CR0, physical-width and PAT setup (M563)

M563 — WB range CR0, physical-width and PAT setup

BootCacheCr0Width.lean binds the 101-byte slice at WB entry +121
through the PAT-loop entry (23 instructions, five relative destinations
and ten decoded operands). Models masked CR0 snapshot comparison,
PG/CD/NW guards, unsigned 32..52 width checks, the 64-bit SHL,
little-endian physical-limit local store and PAT snapshot setup.
Proves each rejection path, accepted fallthrough, nonwrapping power
of two, stored limit, preservation outside the local and conditional
PAT snapshot correspondence. The actual CR0 read and byte mappings,
register/flag semantics and stack/address nonwrap remain premises.
The PAT loop, live MSR checks, remaining MTRR/range checks, UC entry
and epilogue remain open. No production changes or test retirements.

Local objdump extraction from M562 native artifact 17117549635,
independent signed target and operand checks matched all 101 bytes.
NASM, Lean and QEMU unavailable locally; exact-head CI is authoritative.
Next certify the PAT loop and live PAT read.

M563 exact-head validation: PR #493, head 0570279eec6e328862618394acdb29274879b84f,
Actions run 50060941421 (#3855). Initial run #3854 failed Lean on two
record-construction syntax errors and a PAT snapshot proof elaboration
timeout; corrected without changing obligations. Lean built 145 jobs with
warnings fatal; axiom audit checked 7,953 declarations within propext,
Classical.choice and Quot.sound; unchecked-proof fixture rejected. Both
mandatory jobs passed including native assembly/link, QEMU/OVMF boot
and fault-path validation. Auto-merge d2b99f18a54fe608d3ba759295ca28137e88f190.

## WB range PAT validation and live read (M564)

M564 — WB range PAT validation and live read

BootCachePat.lean binds 106 contiguous bytes from WB entry +222
through the live-PAT comparison, plus the five-byte out-of-line WC
trampoline (31 instructions, ten relative destinations and fifteen
decoded operands). Models all eight PAT type checks, the first invalid
index, WC acceptance via the actual JMP, entry-zero WB check, RDMSR
selector and EDX:EAX reconstruction, and distinct rejection edges.
Proves the scan succeeds iff all eight types pass, first-bad bounds,
exact in-range byte index, accepted/rejected outcomes, and preservation
of the saved frame and byte memory. The linked model requires R11=0,
stable mapped reads, bounded register inputs and a successful live MSR
read with supplied halves. Actual hardware/register/flag refinement,
MTRR/segment checks, UC entry and epilogue remain open. No production
instructions change and no tests retire.

Local objdump extraction, byte comparison of the M562/M563 native
kernels and independent signed destination and operand checks against
M563 artifact 17118889823 passed. NASM, Lean and QEMU unavailable
locally; exact-head CI authoritative. Next certify MTRR default-type
and capability guards.

M564 exact-head validation: PR #494, head f5cbe3699b025970eab2b830e2647944d01c113f,
Actions run 50062398645 (#3856). Lean built 148 jobs with warnings fatal;
axiom audit checked 8,122 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 9e658b873995862ecbf8e4c86e973e242d4fdfca.

## WB range MTRR default-type and capability validation (M565)

M565 — WB range MTRR default-type and capability validation

BootCacheMtrrCapability.lean binds 190 contiguous bytes from WB entry
+328 and the 13-byte default-WC capability branch, 51 instructions,
13 relative destinations and 20 decoded operands. Models sign-extended
reserved-mask AND, enable check, fixed-type bit/flag equality, variable
count and fixed/WC capability checks, default type comparisons and the
WC-only capability branch. Proves ordered rejection, acceptance under
the modeled metadata contract, WC flag requirement and frame preservation.
Reads assume stable mapped byte memory and architectural register/flag
semantics. Remaining storage/record/segment validation, UC entry,
epilogue and hardware/mapping refinement are open. No production
instruction changes or test retirements.

Local objdump extraction from M564 artifact 17121960192, full binary
comparison against M563 and independent signed-target/operand checks
passed. NASM, Lean and QEMU unavailable locally; exact-head CI is
authoritative. Next certify variable-array storage and disjointness.

M565 exact-head validation: PR #495, head a2fb98083df07d80b61440f749610cc190208b8e,
Actions run 50064868451 (#3859). Initial runs #3857 and #3858 failed
on type-case simplification/generalization and frame-proof elaboration.
Corrected with direct guard proofs and a factored frame lemma (local
heartbeat budget only). Lean built 151 jobs with warnings fatal; axiom
audit checked 8,297 declarations within propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed
including native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge 8bcc8442fd4f9b39bfb2012a94f4282b3dba0732.

## WB range variable-array storage and disjointness (M566)

M566 — WB range variable-array storage and disjointness

BootCacheArrayStorage.lean binds 107 contiguous bytes from WB entry
+518 through storage-disjoint fallthrough (25 instructions, nine relative
destinations and ten decoded operands). Models count/capacity checks,
array pointer guard, modular IMUL/ADD, the two ordered local QWORD
stores and context-end carry and disjointness branches. Proves guarded
record bounds, exact extent under DWORD-width premise, exact endpoint
loads, preservation outside the local stores, and conditional disjointness.
Stable mapped byte reads, nonwrapping stack, bounded architectural
registers, instruction/flag semantics and physical correspondence are
external obligations. Fixed/variable record and segment checks, UC entry
and epilogue remain open. No production changes or test retirements.

Local objdump extraction of M565 artifact 17120219406 and byte comparison
against M564 kernel passed; nine signed destinations and ten immediate/
field operands independently checked. NASM, Lean and QEMU unavailable
locally; exact-head CI authoritative. Next certify fixed MTRR type scan.

M566 exact-head validation: PR #496, head 73252daec072f16d581bbb41a5df7c50f354089b,
Actions run 50066222469 (#3860). Lean built 154 jobs with warnings fatal;
axiom audit checked 8,434 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 8d87b3ad1dcaf60ae527fcff2077144fc3822b6f.

## WB range fixed MTRR type scan (M567)

M567 — WB range fixed MTRR type scan

BootCacheFixedScan.lean binds 103 contiguous bytes at WB entry +625
through the variable-loop entry (31 instructions, eleven relative
destinations and thirteen decoded operands). Models fixed-disabled skip,
eleven register reads, eight byte checks each, distinct WC-capability
guard, nested counter progression in register-major order, first
invalid index and the final R15 reset. Proves scan completeness,
first-invalid bounds, counter reconstruction and transitions, exact
byte extraction, fixed register bounds, WC guard and memory/RSP
preservation. Stable mapped snapshot, bounded register/address
inputs and architectural flag/register semantics remain premises.
Variable record/segment checks, UC entry, return and hardware/mapping
refinement remain open. No production changes or test retirements.

Local objdump extraction from M566 native artifact 17123165637, full
kernel byte comparison against M565 and independent branch/operand
checks passed. NASM, Lean and QEMU unavailable locally; exact-head CI
authoritative. Next certify variable-record validation.

M567 exact-head validation: PR #497, head de1baa9cbecc558545c5a024bb5b4c7ec705b14b,
Actions run 50068636633 (#3863). Runs #3861 and #3862 failed on
memory/completion-state preservation elaboration; corrected by composing
state preservation lemmas with theorem-local heartbeat budgets. Lean
built 157 jobs with warnings fatal; axiom audit checked 8,602 declarations
within propext, Classical.choice and Quot.sound; unchecked-proof fixture
rejected. Both mandatory jobs passed including native assembly/link,
QEMU/OVMF boot and fault-path validation. Auto-merge
b419b6503de891a67add07ef0bc0605ce8cf5191.

## WB range variable MTRR record validation (M568)

M568 — WB range normalized variable MTRR record validation

BootCacheVariableScan.lean binds 167 contiguous bytes at WB entry +728
through the variable-scan exit (44 instructions, sixteen relative
destinations and fifteen decoded operands). Models disabled-record skip,
exact flag validation, base alignment, ordered nonempty endpoints,
physical limit, size-minus-one bit tests, type and WC-capability
checks, the bounded loop and per-path RAX/RCX/RDX/R8/R9/R15 results.
Proves active guard contract, bounded index/address arithmetic,
all-record acceptance, first-invalid index and memory/RSP preservation.
Stable mapped snapshot, nonwrapping field addresses, width and
architectural register/flag semantics remain premises; bit-mask tests
are modeled directly, not a separate power-of-two equivalence proof.
Requested-range/segment evaluation, UC entry, return and hardware/
mapping refinement remain open. No production changes or test retirements.

Local objdump extraction from M567 native artifact 17123948077, full
kernel byte comparison against M566 and independent signed relative
target/operand checks passed. NASM, Lean and QEMU unavailable locally;
exact-head CI authoritative. Next certify requested range and segment
loop.

M568 exact-head validation: PR #498, head 3ac049567b8e0c90903237ee44bc11043ef9fdaf,
Actions run 50070915093 (#3865). Initial run #3864 failed on two
simplified conjunctions in the scan-result theorems; corrected with
explicit proofs. Lean built 160 jobs with warnings fatal; axiom audit
checked 8,870 declarations within propext, Classical.choice and
Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs passed
including native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge cbbee49791a151089782613434ec9c6e4909415b.

## WB requested range and segment loop (M569)

M569 — WB requested range and segment loop

BootCacheSegmentLoop.lean binds 83 contiguous bytes at WB entry +895
through the success jump (24 instructions, eight relative destinations
including the actual segment helper, seven decoded operands). Models
requested endpoint carry/limit rejection, ordered END/CURSOR QWORD
stores, actual helper argument addresses, returned EAX comparison,
strict NEXT progress, clamping and cursor store. Proves exact local
loads, preservation outside caller stores, loop backedge progress,
completion clamping, absence of model-only fuel exhaustion for
nonempty ranges, and successful traversal under the reply contract.
The helper's actual semantics and side effects are not proved: its
reply oracle and stable END/CURSOR, restored register/RSP, mapping,
width and architectural call semantics remain explicit premises.
UC entry, shared error/return epilogue, segment helper and remaining
hardware/mapping refinement are open. No production instruction
changes or test retirements.

Local objdump extraction from M568 native artifact 17123818424, full
kernel byte comparison against M567 and independent signed target/
operand checks passed. NASM, Lean and QEMU unavailable locally;
exact-head CI authoritative. Next certify shared rejection and return.

M569 exact-head validation: PR #499, head 5c55ae46aecddaa4529cc64ad8aa43c86c7a403e,
Actions run 50072962458 (#3867). Initial run #3866 failed on reserved
Lean identifiers and two closed-option cases; corrected without
changing obligations. Lean built 163 jobs with warnings fatal; axiom
audit checked 9,169 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge c3d3a4b92c33813e30a55f35abf63258cdb8711f.

## WB range error dispatcher and shared return (M570)

M570 — WB range error dispatcher and shared return

BootCacheRangeReturn.lean binds 48 contiguous bytes at WB entry +996
through RET (17 instructions, four relative destinations and six
decoded operands). Models the five exact zero-extended EAX error
codes, unchanged success RAX, ADD RSP,40, six POPs and RET. Composes
existing saved-byte/word restoration theorems with the 88-byte
incoming frame, proving restored saved registers, return address,
RSP and unchanged memory under the saved-frame preservation premise.
The complete intervening caller/helper stack preservation, physical
stack mapping and architectural POP/RET refinement remain open.
The separate UC callee and segment helper remain uncovered. No
production instruction changes or test retirements.

Local objdump extraction from M569 native artifact 17125268715, full
kernel byte comparison against M568 and signed target/immediate
checks passed. NASM, Lean and QEMU unavailable locally; exact-head
CI authoritative. Next certify separate UC range callee.

M570 exact-head validation: PR #500, head b63365e4919d68656fbd814b0a3b47fb06656348,
Actions run 50074245361 (#3868). Lean built 166 jobs with warnings fatal;
axiom audit checked 9,259 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 125947cce196235f837137de185ecd26d90d4382.

## UC range entry and metadata preflight (M571)

M571 — UC range entry and metadata preflight

BootCacheUcPreflight.lean binds 112 bytes from cache_policy_range_is_uc
through the CR0 entry (27 instructions, eight relative destinations,
eight decoded operands). Models the six ordered pushes, unchanged RBP,
argument register copies and exact input/metadata checks on the
post-PUSH snapshot. Reuses the identical WB metadata guard semantics
but proves the distinct 48-byte UC frame geometry, saved-word view,
return-word preservation and context preservation conditional on
separation. Mapped nonwrapping stack and context reads, register
widths and architectural instruction semantics remain premises.
UC CR0/width/end, live PAT and return, segment helper and complete
implementation refinement remain open. No production changes or
test retirements.

Local objdump extraction from M570 artifact 17125459208 and full
kernel comparison against M569 passed, along with signed destination
and operand checks. NASM, Lean and QEMU unavailable locally;
exact-head CI authoritative. Next certify UC CR0 and range endpoints.

M571 exact-head validation: PR #501, head 885142fbbccdf82cfcb8f273f67b0fc37ba6d445,
Actions run 50076024033 (#3870). Initial run #3869 failed on
stack-lemma premise/argument ordering and an unused simp argument.
Corrected with the reused lemmas' 56-byte incoming-room premise
(the UC prologue itself uses 48 bytes). Lean built 169 jobs with
warnings fatal; axiom audit checked 9,345 declarations within propext,
Classical.choice and Quot.sound; unchecked-proof fixture rejected.
Both mandatory jobs passed including native assembly/link,
QEMU/OVMF boot and fault-path validation. Auto-merge
e8417af9c29f3ba44fc737ed30976116c544d134.

## UC CR0, physical width and range endpoints (M572)

M572 — UC CR0, physical width and requested-range endpoints

BootCacheUcEndpoints.lean binds 89 contiguous bytes from UC entry +112
through the live-PAT entry (26 instructions, eight relative destinations,
eight decoded operands). Models masked CR0 snapshot/live comparison,
paging/cache mode guards, width 32..52, exact masked shift in R15,
R14 ADD and carry, strict base bound and inclusive exclusive-end bound.
Proves ordered rejection, acceptance, exact endpoint registers and
read-only memory/RSP preservation. Reuses common CR0/width semantics
but does not perform the WB local stores. Successful hardware reads,
stable mapped snapshot, register widths and architectural flag/shift
semantics remain premises. UC PAT/return, segment helper, physical
mapping and full caller/callee refinement remain open. No production
changes or test retirements.

Local objdump extraction from M571 native artifact 17127442575,
full kernel comparison against M570 and independent signed branch
and operand checks passed. Lean, NASM and QEMU unavailable locally;
exact-head CI authoritative. Next certify UC PAT and return.

M572 exact-head validation: PR #502, head 8350114a24760e0a3d1eabd8c5a302ce4206e0ea,
Actions run 50077512528 (#3871). Lean built 172 jobs with warnings fatal;
axiom audit checked 9,474 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 8ba4c515cc6497e4dacc8ff47475fc655f0e7bdd.

## UC live PAT validation and return (M573)

M573 — UC live PAT validation and return

BootCacheUcPatReturn.lean binds 95 contiguous bytes from UC entry +201
through RET (32 instructions, eight relative destinations, thirteen
decoded operands). Models RDMSR EDX:EAX reconstruction, captured PAT
comparison, PAT[0] WB and PAT[3] UC guards, scratch register results,
five error entries and shared six-POP/RET restoration. Proves accepted
and rejected PAT outcomes, read-only frame preservation and conditional
restoration of saved registers, return word and RSP under preserved
saved-word premise. Successful architectural MSR read, stable mapped
snapshot, nonwrapping stack addresses, widths and instruction semantics
remain external premises. UC whole-path composition, segment helper,
WB callback and hardware/mapping refinement remain open. No production
changes or test retirements.

Local objdump extraction from M572 native artifact 17127767382, full
kernel comparison against M571, signed target and immediate checks
passed. NASM, Lean and QEMU unavailable locally; exact-head CI
authoritative. Next certify segment-helper entry and initial guards.

M573 exact-head validation: PR #503, head c676ba34bd1a229b6059770a7f20cca4cb854972,
Actions run 50078736980 (#3872). Lean built 175 jobs with warnings fatal;
axiom audit checked 9,621 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 0fc75f46f53d9ae816a3e2793deaafb8dea29dbf.

## Cache segment helper entry and routing (M574)

M574 — Cache segment helper entry and routing

BootCacheSegmentEntry.lean binds 87 contiguous bytes at
cache_policy_type_at_segment (20 instructions, three relative
destinations, nine decoded operands). Models the five ordered
register saves, 16-byte local reservation, argument register copies,
sign-extended all-ones NEXT initialization, DWORD count initialization,
default-type load, fixed-enable and address-bound routing. Proves
exact local reads, stack geometry, read-only context preservation
conditional on disjointness, unchanged return word, preservation of
saved bytes by the local stores, and ordered branch outcomes.
Mapped nonwrapping stack/context reads and architectural semantics
remain premises. Fixed and variable selection, overlap resolution,
helper return, caller/callee composition and physical mapping
refinement remain open. No production changes or test retirements.

Local objdump extraction from M573 artifact 17128207999, full kernel
comparison against M572 and signed target/operand checks passed.
Lean, NASM and QEMU unavailable locally; exact-head CI authoritative.
Next certify fixed range index and boundary selection.

M574 exact-head validation: PR #504, head cdf304377e69584d758e9d83440bec468da0c29c,
Actions run 50080100912 (#3873). Lean built 178 jobs with warnings fatal;
axiom audit checked 9,783 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge 76efeba185b80102ccea3a23d5887692c1a4f7c6.

## Fixed MTRR range selection and low-slot correction (M575)

M575 — Fixed MTRR range selection and low-slot correction

The M574 disassembly exposed an extra SHL R11D,16 in the first
fixed-register branch: the later SHL ECX,3 and masked SH RAX,CL count
selected byte zero for all eight 64-KiB slots. Replace it with the
same-length AND R11D,7, retaining the correct index. GNU as/objdump
confirmed the four-byte replacement encoding; all other linked bytes
are expected unchanged (exact-head CI verifies the actual artifact).

BootCacheFixedSelection.lean binds 228 bytes at helper entry +87
(57 instructions, six relative destinations, 27 decoded operands)
for the four fixed branches and common extraction/NEXT store. Models
actual local store/read ordering, masked shift, selected fixed word,
and output store; proves first-region byte index and shift, bounds
and progress for the first three regions, fourth-region index bounds,
and exact NEXT store under width and mapping premises. The fourth
region's high-mask/page-floor equivalence remains explicit, as do
architectural instruction semantics and caller separation; variable
scan, overlap, helper return and end-to-end composition remain open.
No tests retired.

Local comparison: M574 artifact 17129416193 kernel identical to M573.
Executed only the linked, nonprivileged helper in an isolated x86-64
container with synthetic 152-byte contexts and a writable NEXT word,
selecting each of 88 fixed slots at both endpoints (176 checks).
Old linked bytes failed 14 cases (slots 1..7); locally patched four
bytes passed all 176. This was a patched binary fixture, NOT a native
build of this PR. Added reference vectors for all slots and linked
byte/target mutation tests. Lean, NASM and QEMU unavailable locally;
exact-head CI authoritative. Next certify variable range selection.

M575 exact-head validation: PR #505, head 49d8f0cd188280a3110532398474e7601bb68215,
Actions run 50082193931 (#3874). Lean built 181 jobs with warnings fatal;
axiom audit checked 9,989 declarations within propext, Classical.choice
and Quot.sound; unchecked-proof fixture rejected. Both mandatory jobs
passed including native assembly/link, QEMU/OVMF boot and fault-path
validation. Auto-merge d3615d7e69814cd0c290202a0a0808d34e798e43.
M575 native artifact 17130148760: full binary comparison against M574
confirmed only the two changed bytes of the same-length instruction.
The actual rebuilt nonprivileged helper (not a patched fixture) passed
all 176 synthetic fixed-slot endpoint checks in an isolated local
x86-64 process.

## Cache segment helper variable scan entry and membership (M576)

M576 — Cache segment helper variable scan entry and membership

BootCacheVariableSelection.lean binds 61 contiguous bytes at helper
entry +315 (16 instructions, four relative destinations, nine decoded
operands). Models initial R8D/R9D zero, unsigned count test, exact
modular row address, valid-record check, base/end/type loads and
before/inside/after half-open membership. Proves all ordered outcomes,
counter initialization, exact address under nonwrap, allocated row
bounds under the preceding capacity premise, and memory/RSP/counter
preservation. Mapped stable byte reads, DWORD counter invariant,
nonwrapping fields and architectural instruction/flag semantics remain
premises. Overlap resolution, boundary update/backedge, helper return
and caller/callee composition remain open. No production changes or
test retirements.

Local objdump extraction from M575 native artifact 17130148760;
signed target and operand checks passed. NASM, Lean and QEMU
unavailable locally; exact-head CI authoritative. Next certify
overlap resolution.

M576 exact-head validation: PR #506, head eaf8459eb103a739ae1cac96825ac054a73fdc94,
Actions run 50084564235 (#3876). Initial run #3875 passed native but
failed Lean on two preservation elaboration timeouts; corrected with
explicit record unfolding and theorem-local budgets. Lean built 184
jobs with warnings fatal; axiom audit checked 10,135 declarations within
propext, Classical.choice and Quot.sound; unchecked-proof fixture
rejected. Both mandatory jobs passed including native assembly/link,
QEMU/OVMF boot and fault-path validation. Auto-merge
e412183d5c3f80f8962e8a27356e6af287e8cc26.

## Cache segment helper variable overlap resolution (M577)

M577 — Cache segment helper variable overlap resolution

BootCacheOverlapResolve.lean binds 79 contiguous bytes at segment
helper entry +376 (25 instructions, eleven relative destinations,
ten decoded operands). Models the first matching range, identical
types, both UC dominance branches, both WB/WT orders, undefined
pairs, and exact DWORD match-count update. Proves the admitted
five-by-five two-type table, rejection of undefined pairs, bounded
count increments, and memory/RSP/index preservation. Inputs are
zero-extended DWORDs; the earlier scan/metadata proofs and architectural
instruction semantics remain premises. Ordered multi-record resolution,
boundary update/backedge, return, whole-helper/caller composition and
physical mapping refinement remain open. No production changes or
test retirements.

Local objdump extraction from M576 native artifact 17128819158,
full kernel comparison against M575 and independent signed target
and operand checks passed. NASM, Lean and QEMU unavailable locally;
exact-head CI authoritative. Next certify boundary update and loop.

M577 exact-head validation: PR #507, head 952543f6ca24b1a11595ec6f13aa663509e4d1fc,
Actions run 50086456245 (#3878). Initial run #3877 failed Lean on
conditional simplification and redundant rewrites following cases.
Corrected with normalized conditionals and direct case results.
Lean built 187 jobs with warnings fatal; axiom audit checked 10,259
declarations within propext, Classical.choice and Quot.sound;
unchecked-proof fixture rejected. Both mandatory jobs passed including
native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge d7a128189cad8e802af5fdc14292587aba75cb90.

## Cache segment helper boundary update, backedge and exits (M578)

M578 — Cache segment helper boundary update, backedge and exits

BootCacheBoundaryUpdate.lean binds 47 contiguous bytes at segment
helper entry +455 (14 instructions, five relative destinations,
one decoded immediate). Models the matching-range end and future-range
base minimum stores, no-store skip, exact DWORD index increment and
backedge, DONE's NEXT read/output write and EAX result, and undefined
overlap's no-store 0xffffffff error. Proves exact minimum and monotone
progress under width and cursor premises, preservation outside local
and output stores, bounded index increment, output and rejection.
Mapped nonwrapping reads/writes, actual register widths and architectural
instruction/flag semantics remain premises. Five-register epilogue,
ordered variable traversal composition, caller/callee and physical
mapping refinement remain open. No production changes or test retirements.

Local objdump extraction from M577 native artifact 17131338959,
full kernel comparison against M576 and independent signed destination
and immediate checks passed. NASM, Lean and QEMU unavailable locally;
exact-head CI authoritative. Next certify the helper's return.

M578 exact-head validation: PR #508, head 24358ae978db70eeebb7ef41d318ab7933766b41,
Actions run 50088988892 (#3880). Initial run #3879 passed native but
failed Lean on boundary/publication elaboration and record syntax.
Corrected with explicit record reductions and theorem-local budgets.
Lean built 190 jobs with warnings fatal; axiom audit checked 10,384
declarations within propext, Classical.choice and Quot.sound;
unchecked-proof fixture rejected. Both mandatory jobs passed including
native assembly/link, QEMU/OVMF boot and fault-path validation.
Auto-merge f64487a20dbd29471df61aa8b36d47f5dbf07226.

## Cache segment helper five-register return (M579)

M579 — Cache segment helper five-register return

BootCacheSegmentReturn.lean binds 14 contiguous linked bytes at
helper entry +502, seven instructions ending at the next function.
Decodes ADD RSP,16 and models five POPs and RET, preserving RBP,
RAX and byte memory. Proves exact saved words from the distinct
five-store entry, return-word integrity, local reservation/store
preservation, and arbitrary disjoint-store preservation of the
saved/return span. Conditional restoration uses the actual incoming
return word and all saved registers. Mapped nonwrapping stack
addresses, RBP preservation and intervening saved-span integrity,
architectural instruction semantics, ordered scan composition and
whole caller/callee refinement remain premises or open obligations.
No production changes or test retirements.

Local objdump extraction from M578 native artifact 17132888301,
full kernel comparison against M577 and exact epilogue bytes,
immediate and next-function boundary checks passed. NASM, Lean
and QEMU unavailable locally; exact-head CI authoritative.
Next compose ordered variable traversal and prove saved-span integrity.

M579 exact-head validation: PR #509, head ee9f3071db45922a851253064ead3976e4faaead,
Actions run 50092411158 (#3883). Initial run #3881 passed native but
failed Lean on a stack-address rewrite under a let; #3882 exposed
redundant trailing tactics after the equality closed. Both corrected
without changing theorem statements. Lean built 193 jobs with warnings
fatal; axiom audit checked 10,471 declarations within propext,
Classical.choice and Quot.sound; unchecked-proof fixture rejected.
Both mandatory jobs passed including native assembly/link, QEMU/OVMF
boot and fault-path validation. Auto-merge
651a1d062275fd8ccba19e8a4ecdc64d3444cbca.

## Ordered variable helper traversal composition (M580)

M580 — Ordered variable helper traversal composition

BootCacheOrderedTraversal.lean composes the existing 61-byte selection,
79-byte overlap and 47-byte boundary certificates (187 linked bytes,
no new instruction bytes). Shared relative target geometry drives
dispatch directly from the selected PC; missing certificates, unknown
targets, failed DWORD width guards and exhausted fuel are model-only
sentinels, not additional production errors. Links the actual guarded
slice functions and their specification counterparts for each tick
and a fuel-bounded ordered traversal initialized by the decoded counter
instructions. Proves selection/overlap state stability, exact backedge
index increment under the 32-record bound, and saved-span integrity
for each completed tick under local/output separation. A full loop
invariant establishing stable count/row storage, all width premises,
termination and output separation across iterations is still open;
so are whole-helper return composition, caller connection, and
architectural instruction/mapped-memory semantics. No production
changes or test retirements.

Existing linked certificates and artifact mutation regressions remain
mandatory; local Lean, NASM and QEMU unavailable. Exact-head CI is
authoritative. Next establish the traversal invariant and bounded
termination, then compose helper return and the WB caller.

M580 exact-head validation: PR #510, corrected head 81b92b9adc1df5da219fe7131a2836687fabf092,
Actions run 50095653697 (#3885). Run #3884 passed native but failed
Lean on a routed equality, comment placement and boundary reductions.
Corrected without changing theorem statements. Lean built 195 jobs;
axiom audit accepted 10,551 declarations, unchecked-proof fixture rejected.
Native assembly/link, QEMU/OVMF boot and fault-path validation passed.
Automatically merged as e81e8ebf34707a62f3c356ac6b9b7d8d103b6777.

## Variable traversal frame and count invariant (M581)

M581 — Variable traversal frame and count invariant

BootCacheTraversalInvariant.lean derives RSP, R12/R13/R14/RBP
stability from the existing linked slice semantics. Every backedge
preserves all bytes outside the eight-byte local minimum word;
separate count and array-pointer words remain unchanged. Induction
over the M580 ordered model preserves the saved/return span through
all completed iterations and terminal publication, given initial
local/output separation. A trace of completed backedges preserves
frame geometry and outside-local bytes and advances the index
exactly once per row. With count <= 32, initial index in range and
count-word separation, no trace exceeds count minus initial index,
and no backedge follows the DONE comparison. This bounds completed
backedges; it does not prove every tick exists (width and mapping
premises), nor that the count+1 fuel execution cannot return a
model-only sentinel. Full width/row invariants, totality, actual
caller separation, fixed-path and return composition remain open.
No production changes or test retirements.

Local Lean, NASM and QEMU unavailable. Mandatory exact-head CI
authoritative.

M581 exact-head validation: PR #511, head 61c3f96f63b600662d47662145ae33737a4ee79d,
Actions run 50100537024 (#3888). Run #3886 failed Lean on the DONE
rewrite; #3887 failed on a deprecated lemma warning. Both corrected
without changing theorem statements. Lean built 197 jobs; axiom audit
accepted 10,608 declarations and rejected the unchecked-proof fixture.
Native assembly/link, QEMU/OVMF boot and required fault-path checks passed.
Automatically merged as 1bd60874228635e3a82b871d3da9ab1062aaeefa.

## Variable traversal totality and sufficient fuel (M582)

M582 — Variable traversal totality and sufficient fuel

BootCacheTraversalTotality.lean proves byte bounds for little-endian reads
and preservation by stores, overlap result DWORD widths, and preservation
of byte validity/current type/match-count width through every routed tick.
Under initial byte validity and current-type width, the linked tick
returns a loop or terminal result rather than a model-only sentinel.
With count <= 32 and count/local separation, induction on fuel uses
M581's stable count and exact backedge advance to prove count+1 visits
suffice for the linked traversal to reach the return boundary, including
undefined-overlap early exits. No new production instructions or test
retirements. Actual mapping/nonaliasing, row-storage provenance, caller
width/separation derivation, fixed path and whole-helper return composition
remain open. Local Lean, NASM and QEMU unavailable; exact-head CI completed successfully as recorded below.

M582 exact-head validation: PR #512, head
b1c7d42bef3d0a03f8689f8ddfb910d392f1f549, Actions run 50105539648 (#3890).
Lean 4.37.0 built 199 jobs with warnings fatal. The axiom audit checked
10,653 declarations under the allowlist [propext, Classical.choice,
Quot.sound]; the unchecked-proof fixture rejected sorryAx as expected.
Native build/link and QEMU/OVMF boot passed, as did the bad CPL3 write-return,
invalid exit-status, NMI vector-2, machine-check vector-18 and double-fault
vector-8/IST1 tests. The optional Debian login-shell baseline was skipped.
Automatically merged as a6147c4ff93098d82f37e0976713f5fdaa2648d2.


## Linked variable traversal and epilogue composition (M583)

BootCacheTraversalReturn.lean composes the linked 87-byte common entry and
variable-route branch, the linked ordered selection/overlap/boundary slices,
the count+1 totality proof, the saved-span induction and the 14-byte
five-register return sequence. Under explicit post-prologue ByteValid,
current-type DWORD width, count <= 32, count-word separation, output-pointer
disjointness from the 48-byte saved/return span, SavedWidth, stack-room and
SysV entry-alignment premises, the linked scan reaches entry+502 and the
certified epilogue restores RBX/R12/R13/R14/R15, preserves RBP, restores
the original return word and returns with RSP=entry RSP+8. The pre-entry R8/R9/RCX/R10 values are arbitrary because the linked
selection entry initializes the counters and the loop initializes its row
temporaries before use. This is a variable-route theorem only. Fixed-MTRR paths, actual caller derivation of
the width/separation premises, mapped-memory and row-storage provenance,
and normalization/installation/re-walk/block-copy/caller integration remain
open. No production changes or test retirements. Exact-head CI completed successfully; validation evidence follows.

M583 exact-head validation: PR #513, head
fccfe122915a17ed8acc6da734e6acaa52daa916, Actions run 50111218606 (#3892).
Lean 4.37.0 built 201 jobs with --wfail. The axiom audit checked 10,670
declarations under the allowlist [propext, Classical.choice, Quot.sound];
the unchecked-proof fixture rejected sorryAx as expected. Native assembly/link
and QEMU/OVMF boot passed, as did the bad CPL3 write-return, invalid
exit-status, NMI vector-2, machine-check vector-18 and double-fault
vector-8/IST1 tests. The optional Debian login-shell baseline was skipped.
Automatically merged as 0416cf77577716638208e9fa3b10498dba710dac.


## Cache-policy capture prologue and argument binding (M584)

BootCacheCaptureEntry.lean binds the first 32 linked bytes of
cache_policy_capture: six callee-saved PUSH instructions, SUB RSP,144 and
five argument-register MOVs. Its linked execution model refines the 192-byte
stack reservation, the original six saved words, R14 preservation and the
RDI/RSI/RDX/RCX/R8D argument bindings. The byte-stack theorem proves the
saved-word QWORD view under explicit nonwrapping stack-room, entry-alignment
and saved-register-width premises. The 144-byte local reservation is not
assumed initialized. This is an entry-slice proof only; pointer validation,
pairwise storage separation, output initialization, PAT/MTRR capture,
variable-range normalization, live re-walk, block-copy behavior and caller
provenance remain open. No production instructions change and no tests are
retired. Exact-head CI pending.

M584 exact-head validation: PR #514, head
21c030510146fe8d708d7b5f60b970bdf70a1948, Actions run 50121765867.
Lean built 203 jobs; axiom audit checked 10,741 declarations under the
allowlist [propext, Classical.choice, Quot.sound]. The unchecked-proof
fixture rejected sorryAx. Native assembly/link, QEMU/OVMF boot, bad CPL3
write-return, invalid exit-status, NMI, machine-check and double-fault
checks passed. Optional Debian baseline skipped. Auto-merge run
50124293222 succeeded; merged as 152d3a884f5aef736689ba3285a38bd92eff9a4c.

## Cache-policy capture pointer and capacity guards (M585)

BootCacheCaptureGuards.lean certifies the next 119 linked bytes of
cache_policy_capture: the zero store to CAP_INFO_SAFE, four non-null and
8-byte alignment guards and the capacity range 1–32. The certificate
normalizes only the ten rel32 fields; each is independently decoded and
checked against its actual linked rejection symbol, so no branch bytes
are ignored. The proof states the exact accepted predicate in the model,
the local zero store and unchanged bytes outside that local, conditional
on the preceding prologue and mapped, nonwrapping stack and register
premises. Pointer endpoints, all six disjointness checks, actual storage
provenance, subsequent output writes and PAT/MTRR capture remain open.
The exact-head gate passed on PR #516, head e0288e4dc034e8a154dedc532e66c3e66d2e0ad5,
Actions run 50132600686: Lean 4.37.0 built 205 jobs with --wfail; the
axiom audit checked 10,861 declarations under [propext, Classical.choice,
Quot.sound], and the unchecked-proof fixture rejected sorryAx. Native
build/link, QEMU/OVMF boot, CPL3 write-return, invalid exit, NMI,
machine-check and double-fault checks passed. The optional Debian
baseline was skipped. Auto-merged as 3cf3fbeb40c6edf99f5a76fc4c93210cf49327c7.
No production instruction changes or test retirements.


## Cache-policy capture extents and pairwise disjointness (M586)

BootCacheCaptureExtents.lean provides a typed 63-instruction listing for
the 267-byte slice immediately following M585. Its encoder proves the
listing is contiguous, its twelve short JAE edges land on the next pair
check or the continuation, and its rendered bytes match the certificate.
The linked-image predicate binds the normalized 267-byte window and all
ten rel32 fields to the four overflow branches and six input-rejection
branches. The artifact verifier independently checks those ten near
targets and all twelve short local targets.

The instruction interpreter models each checked endpoint calculation,
including the CPU, paging, cache-info and range-array local stores, then
models all six inlined two-compare/JAE/JMP overlap checks. Each phase has
a machine-checked program-counter theorem; each successful endpoint phase
also proves the corresponding start/end QWORDs in the stack-local word
memory. The range multiplication is exact under the M585 capacity bound
of 1–32. The local stack prefix must be mapped and disjoint from caller
objects before local writes can be separated from those objects; pointer
register values are interpreted as architectural 64-bit values. Caller
and alternate direct-map arena provenance, normalization, hardware reads,
live re-walk, block copy, reference updates, pinning and reclamation remain
open. No production instructions change and no tests are retired.
Exact-head validation pending.

## Cache-policy capture CPU and paging metadata guards (M587)

BootCacheCaptureCpuPaging.lean binds the next 95 linked bytes at
cache_policy_capture +418 to a typed 15-instruction listing. Seven rel32
fields are normalized only after their CPU/paging rejection destinations
are checked against the linker map. The Lean linked-window premise includes
all seven destinations and the +513 continuation. Execution models TEST,
MOVZX, CMP and the corresponding JZ/JB/JA/JNE branches, in listing order.
The execution_spec theorem establishes the ordered rejection route and R14
value, ready_iff characterizes acceptance (MSR, MTRR, PAT, valid paging,
CPU width 32–52 inclusive, and matching paging DWORD width), and
accepted_width proves R14 contains the zero-extended CPU width on acceptance.
The byte-memory context is read-only; mapped, valid, nonwrapping record
addresses and stability during these reads remain premises, as does the
architectural interpretation of byte values. The linked certificate does
not prove hardware feature truth, caller provenance, CR0, normalization or
whole-function refinement. No production instructions or tests are removed.


M587 exact-head validation: PR #518, head
a1593e62ab954f003ad36dcdc2a876598c4f619b, Actions run 50180205157.
The Lean build completed 211 jobs with warnings treated as errors; the
axiom audit succeeded and the unchecked-proof fixture rejected sorryAx.
The native job passed source/ABI/build audits, boot/artifact regression,
build-transaction, firmware and memory tests, native assembly/link,
QEMU/OVMF boot, CPL3 write-return and invalid-exit negative tests, NMI,
machine-check and double-fault delivery. Optional Debian baseline skipped.
Auto-merged as e0894a94fd190041fd552bf144f42bd51c839a40.

## Cache-policy capture live CR0 guards and output initialization (M588)

`BootCacheCaptureCr0Init.lean` encodes and executes 29 instructions in
`cache_policy_capture` at offsets [513, 639). The encoder derives the
three rel32 field positions from the listing. The post-link check validates
all 126 bytes, including signed jump destinations against the in-text
`capture_paging` symbol. Only the three displacements are normalized.

`execution_spec` derives the ordered CMP and TEST exits, including CF and
ZF at each rejection. `ready_iff_snapshot` requires agreement on CR0.PG,
CD and NW, with PG set and both CD and NW clear. The live value is an
input to MOV from CR0. The model executes both CLDs and REP STOSQs.
`linked_accepts` derives the +639 continuation, all 152 output bytes
(including the reloaded, unmasked CR0), the low-DWORD safe flag, a zero
range array of 24 times the R15D capacity, and the final RAX, RCX, RDI
and DF. `accepted_outside` preserves each byte outside those spans and
the local CR0 save. `linked_rejects` allows exactly that save before
transfer to the paging error handler. `rejected_output_unchanged`
separates it from the output record.

The caller supplies architectural register widths, a stable 64-bit CR0,
mapped, nonwrapping memory and a valid stack. The save must miss the
paging snapshot. Output bytes require separation from the two stack locals
and range array. The range clear must miss the safe flag for the flag
result. The M586 caller-object checks alone do not establish stack
separation. The typed x86 semantics, link map and artifact verifier remain
trusted. The error handler, variable-MTRR normalization, live re-walk,
block copy and caller/direct-map provenance remain open. No production
instructions or Python tests were removed.


## Variable-MTRR raw slot capture and valid-bit routing (M591)

`BootCacheCaptureVariableRead.lean` certifies the 69 linked bytes at
`cache_policy_capture.capture_variable_loop`. The typed listing covers the
slot index load and count exit, the PHYSBASE MSR index calculation, both
RDMSR low/high-word reconstructions and frame-local stores, and the
PHYSMASK.V test. Under the prior capacity bound (at most 32 slots) and an
in-range index, it proves the reads use indices `0x200 + 2*i` and
`0x201 + 2*i`. A clear V bit routes to the next slot; a set V bit enters
normalization. The linked certificate normalizes only the two rel32 fields,
and the artifact verifier checks both destinations against linker symbols.

The MSR values are inputs to the instruction model; this slice does not
prove hardware register contents. The preceding M588 slice supplies the
frame and argument setup, but this theorem takes the current slot index and
variable count as inputs rather than proving the loop initializer/backedge.
Mask reserved-bit checks, memory-type legality, canonical contiguous-mask
validation, size/alignment and physical-limit arithmetic, range publication,
live re-walk, and caller/direct-map provenance remain open. No production
instructions or Python tests were changed or retired. Exact-head CI is
required before treating this proof slice as validated.

## Variable-MTRR mask legality and normalized extent arithmetic (M592)

`BootCacheCaptureVariableNormalize.lean` covers the 229 bytes beginning
69 bytes after `cache_policy_capture.capture_variable_loop`. The guard
listing occupies 100 bytes. Its UC, WT and WP branches must land at the
first arithmetic instruction, the WB fallthrough. Both `Linked.joinPoint`
and the artifact verifier enforce this even if the symbol and jumps move
together. The model derives the fourteen displacement fields from the typed
listing. The verifier checks each target against the in-text linker symbol
and compares all remaining bytes with the certificate.

For word-sized PHYSBASE, PHYSMASK, physical mask and exclusive physical
limit, `linked_accepts_iff` characterizes direct acceptance exactly. Both
reserved-bit checks and one of the four direct memory types must pass.
The computed size must fit a word, be nonzero and pass the power-of-two
test. The reconstructed mask must match the masked raw input. The base must
be aligned to the size and the sum must fit a word and be at most the
physical limit. `accepted_spec` gives the size in RAX, base in R8 and
exclusive end in RDX. The modeled JA uses the carry and zero flags from
CMP, including the equal-end case. `rejected_spec` covers every non-WC
failure. Reserved bits also reject WC. Otherwise `wc_type_delegates`
stops at the capability handler.

The caller supplies a valid slot and the four stable frame values. This
proof does not derive MAXPHYADDR, establish hardware MSR contents, or
connect the preceding raw reads to those inputs. The instruction semantics,
link map and artifact verifier remain trusted. WC capability handling,
range publication, the loop backedge, live re-walk, block copying and
caller/direct-map provenance remain open. No kernel instructions or
existing tests were removed. The new results use at most `propext`,
`Classical.choice` and `Quot.sound`.


## Fixed-MTRR selection through the linked epilogue (M594)

`BootCacheFixedTraversalReturn.lean` composes the linked common segment
entry, the 228-byte fixed-selection block and the 14-byte five-register
return epilogue. It proves that enabled fixed MTRRs route addresses below
512 KiB to the first selection instruction and addresses from 512 KiB
through 1 MiB to the 512-KiB dispatch within that block. Under the
fixed-range mask-rounding premise, the selected 64-KiB, 16-KiB or 4-KiB
range has a register index below 11, byte slot below 8 and a strictly
advancing next boundary no greater than 1 MiB.

The composed result connects fixed-word byte extraction and NEXT
publication to the linked return, preserving ByteValid memory, the
five-register saved span and the caller return word. It requires explicit
stack room/alignment, saved-register width, mapped byte-valid memory,
fixed-word/local and output/saved-span separation, and the high-range
mask-rounding premise. Actual caller derivation of these premises,
hardware MSR provenance, the full capture-to-normalization path, live
re-walk, block-copy and direct-map arena provenance remain open. This is a
proof-only slice; no production instructions or Python tests were removed.
Exact-head CI validation is pending.

## M598: linked ELF initial-stack AT_BASE store

At the M598 exact head, `ProjectAssembly.ElfStackAtBase` certified the NASM
encoding of `mov qword [r14 + 104], 0`. The post-link verifier resolved the
local `kernel_elf64_prepare_linux_stack.at_base_store` map symbol and compared
the production flat-kernel bytes with the committed certificate. The
artifact-verifier regression rejected a mutated instruction byte. M598 was a
prerequisite-only proof; its exact-head validation and merge are recorded in
`docs/progress/assembly-m598-progress-info.txt`.

## M599: linked interpreter-base argument to AT_BASE

The current `ProjectAssembly.ElfStackAtBase` certificate covers the exact
eight-byte window containing `mov rax, [r13 + 64]` followed by
`mov [r14 + 104], rax`. The first instruction reads the qword
`ELF64_EXEC_ARGS.interp_base`; the second writes that value into the AT_BASE
auxiliary-vector slot. `verify_artifacts.py` resolves the local
`kernel_elf64_prepare_linux_stack.at_base_load_store` map symbol and compares
the production flat-kernel bytes at that address with the certificate.
A mutation regression requires rejection when any certified byte changes.

The Lean theorem proves that, when the argument field contains the supplied
base value, the certified two-instruction effect writes its eight little-endian
bytes to the AT_BASE slot. The theorem is conditional on readable argument
memory and writable stack memory. It does not prove the field's producer,
interpreter mapping, instruction reachability, or the x86 decoder/hardware
execution semantics. Those remain explicit assumptions and trusted
components. The current static caller leaves interp_base zero; no dynamic
interpreter is loaded by M599.


## M600: linked PT_INTERP path copy

`ProjectAssembly.ElfInterpreterPathCopy` certifies the three linked bytes
`cld; rep movsb` at
`kernel_elf64_copy_interpreter_path.interpreter_path_copy_instruction`.
The post-link artifact verifier binds that linker-map symbol to the committed
hex certificate, and a mutation regression rejects changes to the instruction
window. The Lean theorem proves byte correspondence for a disjoint source and
destination range, assuming RSI, RDI and RCX already contain the validated
source, destination and path length. The helper's register setup, branch
sequence, source/destination mapping and the x86 instruction semantics remain
explicit assumptions/trusted components. The QEMU dynamic-PIE fixture exercises
the real kernel path-copy helper through `kernel_run_init`.

## M601: linked interpreter plan-pair acceptance predicate

`ProjectAssembly.ElfInterpreterPair` certifies the exact 35-byte linked
predicate `kernel_elf64_interpreter_plan_is_acceptable`. It checks that the
candidate is ET_DYN, has no nested PT_INTERP, and that the combined PT_LOAD
count is at most thirteen, leaving three slots for process reserves. The
post-link verifier binds the function symbol to `ElfInterpreterPair.hex`;
the mutation regression rejects changed bytes. The Lean theorem characterizes
the accepted result under the parser preconditions that each individual
segment count is at most sixteen, which also proves the 32-bit addition cannot
carry.

The theorem covers only this linked pair predicate. It does not prove ext4
namespace traversal, permission decisions, row materialization, the ELF parser,
or the caller's plan provenance and register setup. The QEMU fixture exercises
those production paths for missing, static, non-executable and valid interpreter
targets. Interpreter rebasing, mapping, entry and AT_BASE publication remain open.


## M602: linked interpreter rebase arithmetic

`ProjectAssembly.ElfInterpreterPlacement` certifies the three linked bytes
of `add rax,r12` at
`kernel_elf64_place_interpreter_plan.interpreter_rebase_entry_add_instruction`.
The post-link artifact verifier binds that local map symbol to
`ElfInterpreterPlacement.hex`, and mutation tests reject changed bytes.
The Lean theorem proves that the modeled 64-bit ADD returns the exact sum with
CF clear when the validated entry-plus-delta is below (2^{64}).

This is one arithmetic slice of the placement helper, not a proof of its
scans, arena bounds, two-pass commit, register setup, or caller provenance.
The theorem assumes RAX already contains the interpreter entry and R12 the
nonnegative rebase delta; x86 decoding/execution and the artifact verifier
remain trusted. The QEMU synthetic planner regression and the real Debian
init path exercise the production helper, including rejection when the main
image plus brk heap collides with the interpreter arena. No existing tests or
production instructions were removed. Backing allocation, page-table mapping,
relocation, interpreter entry and AT_BASE publication remain unproved and
unimplemented.


## M603 combined interpreter page-plan boundary

M603 adds the linked NASM helper `kernel_elf64_combine_page_plans`. The
synthetic QEMU path exercises successful combination, preservation of the
main entry point, exact segment/page totals, and fail-closed rejection of a
cross-image page overlap. Python tests independently exercise the reference
model's combination, bounds, capacity and entry invariants. These tests do not
constitute a machine-checked refinement proof of the helper. The helper's
register/control-flow behavior, input-pointer provenance and full range-scan
implementation remain outside Lean coverage. M603 closes the documented
prerequisite of constructing one disjoint page plan for both images and the
main process reserves. M604 now materializes both images' backing in one
allocator-generation/page-access registry operation; process-root mapping,
relocations and interpreter entry remain outside this milestone. No claim is
made that dynamic linking or the ELF loader is formally verified.


## M604 multi-image ELF backing

M604 adds a per-page-segment source index and a bounded two-entry source table.
The linked NASM materializer is exercised by the real dynamic init path
against the main executable and its separately resolved interpreter. The
path verifies one combined allocation/page-access generation, exact source
bounds for each segment, direct-map alias registration, zero initialization,
file-byte equality, BSS zeroes and page padding. Python reference tests check
the same source selection and short-source rejection.

There is not yet a Lean implementation-refinement theorem for the multi-source
materializer or its allocator/page-access interactions. The NASM register
setup, source-table provenance, loop/control-flow, allocator ownership,
generation transitions, direct-map resolution, memory writes and hardware
semantics remain trusted/unproved components. The QEMU regression is runtime
evidence, not a formal proof. No claim is made that ELF backing or dynamic
linking is formally verified.

## M605: combined dynamic-image process-root mapping

M605 extends the dynamic /init path to prepare the main executable's Linux
entry stack over the combined main/interpreter backing, invoke the existing
inactive-root mapper for every combined segment, retain the verified root,
and seal its mapping ledger. The QEMU dynamic-interpreter case exercises the
actual linked caller and mapper with separate main/interpreter sources.

ProjectAssembly.ElfDynamicAtBaseZero certifies the exact eight-byte linked
instruction mov qword [r13+64], 0 in kernel_run_init. Its theorem proves that
the certified store clears all eight bytes of the interp_base field. The
artifact verifier binds the certificate to the linked image and rejects
instruction mutation. The theorem assumes R13 already points to
kernel_init_exec_args and that the instruction executes; pointer setup,
caller control flow and the x86 decoder/hardware semantics remain trusted.

The existing kernel_elf64_map_backing_smoke implementation, including
allocator ownership, page-table transactions, mapping-ledger publication,
permission walks, kernel continuity mappings, page-access generation refresh
and root sealing, remains outside Lean implementation-refinement coverage.
QEMU provides runtime evidence for the combined dynamic-image call path, not
a mathematical proof of the mapper or the ELF loader. Relocations,
interpreter entry and nonzero AT_BASE remain unimplemented. No claim is made
that dynamic linking or the process-root mapper is formally verified.

## M606: bounded symbol-free relative relocations

M606 adds a bounded PT_DYNAMIC/DT_RELA reader for both ET_DYN source images.
The supported entry is exactly R_X86_64_RELATIVE with symbol index zero and
a 24-byte ELF64_RELA record. The kernel requires one complete DT_RELA,
DT_RELASZ and DT_RELAENT descriptor, a DT_NULL terminator, a bounded entry
count, a file-backed relocation table, unique aligned targets inside one
writable PT_LOAD, and rebased values inside the lower user range. REL, RELR,
PLT, text relocations and all other relocation types are rejected.

All entries are preflighted before mutation while the global allocator
mutation lock is held. Each target is resolved through the matching combined
page-plan/backing-plan descriptor, checked against the allocator owner ledger,
and resolved to exactly one current writable PAGE_ACCESS_RANGE. The store
instruction is bound to the exact linked bytes 48 89 07 by the artifact
verifier and ProjectAssembly.ElfRelativeRelocationStore.lean. Its theorem
proves the modeled eight-byte write effect assuming RDI is already the
verified target alias, RAX contains the rebased value and the instruction
executes. It does not prove the assembly parser, page-plan search, lock
discipline, alias provenance, x86 decoder/hardware semantics or allocator
implementation. The QEMU synthetic case exercises one relocation in each
image, not a full Debian dynamic-linker relocation set.

Symbol lookup, GLOB_DAT/JUMP_SLOT, PLT binding, REL/RELR, TLS, interpreter
entry, nonzero AT_BASE and the Debian login-shell acceptance test remain
incomplete. No claim is made that dynamic linking or the ELF loader is
formally verified.


## M607: dynamic interpreter handoff

M607 changes the dynamic `/init` path to publish the validated interpreter
load bias in `ELF64_EXEC_ARGS.interp_base`, preserve the main executable's
entry in `AT_ENTRY`, select the interpreter's validated page-plan entry as
the process entry, seal the combined root and enter user mode. The synthetic
interpreter checks `AT_BASE` and `AT_ENTRY` from its initial stack before
exiting successfully.

`ProjectAssembly.ElfInterpreterBasePublish` certifies the linked
`mov [r13+64],rax` store into the exec-argument record.
`ProjectAssembly.ElfInterpreterEntryStore` certifies the linked
RIP-relative store into `ELF64_PROCESS_STATE.entry_point`; the post-link
artifact verifier additionally checks that its displacement resolves to the
entry-point field, not merely to arbitrary writable memory.

These theorems prove only the modeled stores, assuming the validated
interpreter load bias or entry address is already in RAX, the destination
pointer/target is correct, and the instruction executes. The load-bias and
entry-plan validation, caller control flow, process-root mapping and sealing,
stack construction, IRETQ transition, SYSCALL dispatch, x86 decoding and
hardware execution remain trusted or runtime-tested rather than covered by
these store theorems. The QEMU fixture proves the synthetic interpreter
handoff and auxv values, not compatibility with the full glibc dynamic linker.
Symbol-based relocations, GLOB_DAT/JUMP_SLOT, PLT binding, shared-library
mapping and the Debian login-shell acceptance test remain incomplete. No
claim is made that dynamic linking or the ELF loader is formally verified.


## M610: linked bootstrap-task identity reads

M610 defines a five-DWORD task-identity record for the bootstrap task and
routes the Linux PID/TID/parent/process-group/session queries through a common
`MOV EAX,[RDI+RSI]` field read. The Lean module
`ProjectAssembly.LinuxTaskIdentity` certifies the record bytes, the RIP-relative
record-base opcode form and the DWORD-read instruction. Under explicit
byte-memory premises, `readLE_of_digits` proves the PID, TID, PPID, PGID and
SID field values. The post-link artifact verifier checks the actual record
bytes, verifies that the LEA displacement resolves to the record symbol, and
checks the linked load opcode. Static and dynamic QEMU probes exercise the
syscall behavior, including ESRCH for non-current PIDs passed to getpgid/getsid.

This is an initial identity record, not a multi-process implementation. The
record is immutable and describes only PID/TID 1 with PPID 0. The syscall
dispatcher and its register/privilege plumbing, x86 decoding and hardware
execution remain trusted or runtime-tested. fork/vfork/clone, PID allocation,
mutable task records, copied/COW address spaces, per-task descriptor tables,
execve, wait/reap and scheduling remain unimplemented. No claim is made that
process lifecycle or the Stage 7 process model is formally verified.

## M611 — Task identity record mapping

`LinuxTaskIdentity.memory_of_linked_record` derives all five field byte
premises from `LinkedIdentityRecord` and `RecordMapped`. The latter assumes
that the 20 linked bytes appear unchanged at the supplied runtime base.
`linked_identity_fields` composes the result with the little-endian reads
to obtain PID/TID/PPID/PGID/SID = 1/1/0/1/1. The post-link verifier still
checks the image. The loader, runtime base, instruction execution and
dispatch remain trusted or tested. No new axioms or test removals.

## M613 — Relocation readback

`ElfRelativeRelocationStore.linked_relative_store_user_read` proves a
little-endian user read returns the full 64-bit value given the linked
store, a fitting value, and correspondence of all eight alias bytes.
The synthetic interpreter exercises two actual user addresses. Computing
the target and value, paging correspondence and x86 execution remain
unproved. No additional axioms or test removals.

## M615 — Relocation store and comparison traces

`ElfRelativeRelocationStore.LinkedPair` binds the store and the next
three bytes of CMP to certificates checked against the linked kernel.
`linked_compare_mismatch` and `linked_store_compare_zero` give the ZF
outcomes for unequal words and immediate readback. `checked_trace_success`
reduces sequential successful visits to the store trace for fitting values.
`checked_trace_postconditions` combines successful comparisons, final
word values and preservation of untouched memory. `linked_two_image_read`
covers either image after concatenating the two passes, given aligned,
distinct alias targets and byte correspondence at the user address.

`linked_alias_read` derives the readback for an offset-preserving
4 KiB page map injective on target pages. The supplied map is a premise.

The trace is supplied. These theorems do not derive it from NASM control
flow or prove x86 execution, JNE, preflight, alias resolution, paging or
absence of concurrent modification. No new axioms or test removals.

## M616 — Backing descriptor width

`ElfBackingReserved` binds the linked CMP DWORD [RDI+28],0. The ZF model
accepts zero and rejects all nonzero 32-bit values under explicit field
byte premises. The next descriptor's physical base can change without
affecting ZF. The widened-read decomposition quantifies the former bug.
The verifier also checks the adjacent JNE opcode, its actual rel32 target
and the XOR/ADD/RET failure block. Given saved return bytes and readable
memory, the branch and return model shows nonzero values reach that
block and return zero. Register provenance, descriptor selection,
memory faults, stack bounds and hardware semantics remain open. No new axioms or test removals.

## Complete ECAM physical-width function (M618)

`EcamWidth.lean` covers all 52 bytes of `pcie_ecam_validate_physical_address`.
Unlike earlier windows whose semantics were stated directly as the intended
result, it decodes the certified bytes, executes the decoded instructions and
proves the outcome equal to a separate specification for every input
(`refines_spec`, `linked_refines_spec`). Trusted: the decoder and instruction
effects, the assembler and post-link binding, RET's control transfer and
fault-free CPU_INFO reads. Its callers in `pcie_ecam_uc.asm` are not covered.

## Production coverage ledger (verification freeze)

The owner's verification freeze (`docs/VISION.md`) ends only when no
production code is uncovered. The ledger of what is covered is generated, not
hand-maintained:

- `tools/verify_artifacts.py` passes the linked kernel to every certificate
  validator through a recording view and records each byte those validators
  compare against a Lean certificate (including relocation-masked fields,
  which are checked against their symbol targets separately).
- It writes `build/certificate-coverage.txt`: certified bytes out of all
  kernel `.text` bytes, then one row per top-level symbol (NASM local labels
  stay inside their parent) with its size and certified byte count. The CI
  run uploads it with the native validation diagnostics and prints the two
  summary lines in the build log.
- The number is an upper bound on verified code. A byte inside a certificate
  window has an exact encoding certificate; it is verified only where the
  milestone record for that window states a refinement proof of its
  behavior. A row with zero certified bytes is definitely unverified.
- Not yet in the ledger, and entirely uncovered: the UEFI loader
  (`BOOTX64.EFI`, built from `boot/`), the standalone AP trampoline
  (`APTRAMP.BIN`) and kernel `.rodata`/`.data` contents other than the
  certified task-identity record.

The freeze cannot end while any row is below its size, while the loader or
trampoline are outside the ledger, or while a certified window lacks a
recorded refinement proof.

## Direct-map overlap helper (M620)

`direct_map_install_ranges_overlap` assembles to the same 41 bytes as
`boot_map_ranges_overlap`. The artifact verifier now binds it to
`BootOverlap.hex`, so `BootOverlap.Linked` and every theorem stated over it
hold at the direct-map entry too, with the same trusted components and
premises. No Lean source changes.

## Shared x86 subset and canonical-address check (M619)

`X86Subset.lean` is a shared decoder and executor for register-only
instructions on RAX–RDI, CMP/MOV/SUB/XOR, SHL/SAR by CL, forward rel8 Jcc and
RET, modeling ZF and CF only; unmodeled bytes fault. `PagingCanonical.lean`
uses it to prove all 40 bytes of `paging_smp_is_canonical`: it returns 1
exactly for width 48 or 57 and an address canonical for that width. Trusted:
the subset's decoder and effects, the assembler, post-link binding and RET.


## Bucket-delta clamp and count tail (M632, validation pending)

`BucketDeltaTail.lean` models the 36-byte common instruction window from
TEST R8D,R8D through the two successful RET boundaries in both
`boot_map_bucket_delta` and `direct_map_install_bucket_delta`. The post-link
verifier checks the exact bytes at each entry plus 37 and confirms the
clamp join label at window offset 18. The proof target is the natural-number
count of buckets after a possible previous last bucket, including wrap of
INC R10 with ZF set. Inputs are the incoming first/last/previous bucket
numbers and the low-DWORD validity predicate. Previous must fit a word;
last+1 must fit a word. The certificate is an instruction-boundary scalar
model, not an independent general x86 decoder. Preceding interval guards,
shifts, the RDX publication, caller provenance, RET stack transfer, hardware
semantics and all unrelated production code remain unproved. No production
instructions or existing tests are removed. Exact-head CI is pending.

## Decoded whole-function proofs with the shared x86 subset (M621–M629, M634)

`X86Subset.lean` grows to REX register forms (all sixteen registers),
ADD/SUB/TEST/INC/DEC/SHR on 64-bit registers, TEST/MOV with sign-extended
imm32, MOV/TEST/OR on 32-bit registers, SETZ, JBE, signed rel8 and JMP rel32,
PUSH/POP and ADD r8 over one little-endian byte memory, and an explicit "exited"
outcome for jumps that leave the certified bytes. Each function below is
certified byte-for-byte, decoded and executed, and proved against a separate
specification for every input; the verifier binds every listed symbol:

- `paging_space_ranges_disjoint` — nonempty, non-wrapping, disjoint ranges.
- `boot_map_bucket_delta`, `direct_map_install_bucket_delta` — new bucket
  count and last bucket, after the M622 wrap fix.
- `ap_trampoline_validate_canonical`, `page_access_is_canonical` — same
  contract as `paging_smp_is_canonical`; the latter also restores RCX/RSP.
- `ext4_read_uses_disk` — disk read exactly when dirty and failure are zero.
- 58 tail-call/fall-through wrappers and interrupt entry stubs — exact
  register and stack effects before the transfer, and the transfer target.
- `acpi_checksum`, `fadt_checksum` — byte sum modulo 256 for 1 ≤ ECX < 2^32,
  proved by induction over the loop.
- `page_allocator_process_root_release` — owner check and tail call.

Trusted: the subset's decoder and effects (pushes are 8-byte little-endian
stores into the same byte memory that loads read, so stack and data alias as
on the CPU), the assembler, post-link binding and RET. Callers and jump targets are separate
functions. These files disable only the unused-simp-argument linter, because
their case splits share one simp set; all proofs are checked and audited.

