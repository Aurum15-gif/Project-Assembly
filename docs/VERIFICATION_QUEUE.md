# Verification queue

Under the verification freeze, this is the work list. Take the first item
that no open PR already covers. When your PR for an item merges, delete
that item in the same PR or the next one. Add newly found targets at the
end. The rule in `AGENTS.md` is to push a real change every turn, and this
file tells you where to start without a survey.

## How to do one item

1. Read the function's source in `kernel/` and one finished proof of the
   same shape (for a loop, `formal/ProjectAssembly/Checksum.lean`; for
   straight-line code, `PagingCanonical.lean`; for a tail call,
   `TailWrappers.lean`).
2. Write `formal/ProjectAssembly/<Name>.hex` with the function's exact
   bytes and `<Name>.lean` with the decoded whole-function proof over
   `X86Subset.lean`. Add instruction forms to `X86Subset.lean` when needed.
3. Import the module in `formal/ProjectAssembly.lean`, bind the symbol to
   the `.hex` in `tools/verify_artifacts.py`, and add a test for that
   binding in `tools/test_artifact_verifier.py`.
4. Push and open the PR. Do not build or run anything locally; the
   exact-head Actions run checks it. Fix what it reports.

If a step is too large for one turn, push the part you finished (for
example the `.hex` file plus decode lemmas) and continue next turn.

## Queue

1. `ext4_namespace_find`: search loop over 64-byte rows.
   `formal/ProjectAssembly/Ext4NamespaceFind.hex` is ready; the proof is
   not. Specification: with the row count at `[rdi+0x30]` and rows from
   `rdi+0x38`, return the address of the first row whose first 32-bit
   field equals ESI, or 0 when ESI is 0, the count exceeds 128, or no row
   matches.
2. Finish the draft proofs from PR #575 that did not yet check in Lean.
   They are in that PR's history (`git fetch origin pull/575/head`, in the
   commit before "Land only the proofs that check"): `BucketDelta.lean`
   (both bucket_delta helpers), `ApCanonical.lean`,
   `PageAccessCanonical.lean`, `TailWrappers.lean` (58 wrappers and ISR
   stubs), `Checksum.lean` (acpi_checksum, fadt_checksum) and
   `ProcessRootRelease.lean`, each with its `.hex`, verifier binding and
   tests. Restore one at a time, fix what the exact-head Lean job reports,
   and land it.
3. Any `global` function in `kernel/` whose symbol has no binding in
   `tools/verify_artifacts.py`. To find them, compare the `global` labels
   in `kernel/**/*.asm` with the symbol names that verifier binds, and
   choose the shortest leaf function first (no `call`, no `rep`).
4. Earlier certificates that use "trusted interpretation" semantics
   rather than decoded execution: re-prove them over `X86Subset.lean`,
   keeping the existing `.hex` bytes.
