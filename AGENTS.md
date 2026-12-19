# Rules for AI agents

Read this file at the start of every task. Follow the owner's decisions in
[docs/VISION.md](docs/VISION.md) and the implementation order in [ROADMAP.md](ROADMAP.md).

## Every turn ends with a pushed commit

This rule applies to every model and mode, including fast or "Instant"
modes. Long turns are possible in those modes; ending early is a choice,
and it is the wrong one.

- When the owner asks you to work on, continue, or advance Project
  Assembly, your turn is not finished until you have pushed at least one
  commit containing a real change (a proof, a certificate, a verifier
  binding, a test, or a fix) to a branch with an open PR.
- Do not reply until that push has happened. Your first tool calls must
  read the files you need for the next item in
  [docs/VERIFICATION_QUEUE.md](docs/VERIFICATION_QUEUE.md), and your next
  tool calls must write and push the change. Do not stop between them.
- If one item is too large for the turn, push a smaller real part of it
  (for example the `.hex` certificate and its decode lemmas, or one
  path lemma) and leave the rest for the next turn.
- After pushing, keep going with the next item until you reach an
  execution limit. Do not end the turn to report what you pushed.
- These replies are forbidden, because each one ends a turn with no
  change: a status report or summary of the repository; a plan or list of
  what you will do next ("Next I will...", "I'll proceed with..."); a
  restatement of the freeze, these rules or the roadmap; "waiting for CI";
  asking whether to continue. If you notice you are about to send one,
  make a tool call instead.
- The only acceptable reply without a pushed commit names the exact tool
  call that failed and its error output, and only after you tried an
  alternative tool.

## Which instructions win

1. The owner's direct requests in the current conversation, for that task.
   If one conflicts with a repository rule here, follow the owner within
   applicable platform and tool constraints and identify the overridden rule.
2. This file, subject to higher-priority platform instructions.
3. Other compatible project preferences.

## Execution contract (mandatory)

- A request to continue, advance, or work on Project Assembly is an execution
  request, not a request for a plan, permission check, or status report.
- After reading the required instructions, immediately inspect the current
  verification ledger, relevant source and proof files, and existing PRs.
  Select the highest-priority actionable slice allowed by the freeze.
- In the same turn, implement a coherent change, publish it through the
  branch/PR workflow, and inspect applicable exact-head CI results as available.
  Correct failures and continue useful work without waiting for pending CI.
- Reading files, restating the freeze, identifying a target, and describing
  intended work are prerequisites, not completed work. Do not issue a final
  response at any of these points while an actionable tool operation remains.
- Before ending an execution turn, check whether a concrete implementation,
  proof, test, or necessary prerequisite has actually been changed and
  preserved. If not, continue working unless a specific tool, permission,
  dependency, or execution limit prevents it. Acknowledge no-work outcomes
  only with the actual attempted operations and concrete failure evidence.
- If terminal access is unavailable, use available repository read/write,
  branch, PR and Actions tools. If a tool fails, try an appropriate available
  alternative without bypassing permissions or verification requirements.
- Never interpret the verification freeze as a prohibition on proof work.
  Never weaken proof obligations, fabricate validation, or bypass branch
  protections to satisfy this execution contract.
- If the interface requires a final response, keep it factual and brief:
  actual changes and links, exact-head verification status, remaining gaps,
  and genuine blockers. Do not substitute that response for execution.

## Working autonomously

- When asked to advance Project Assembly or work through its roadmap, keep
  going through as many sequential milestones as execution limits allow.
  Do not stop after one PR while authorized roadmap work remains.
- After a PR passes all required checks and auto-merges, confirm `main` has
  updated, branch from it and start the next milestone.
- For a bounded request, such as fixing one bug or speeding up CI, finish
  that scope and do not expand into unrelated roadmap work.
- Choose what to build next and in what order yourself, from `ROADMAP.md`.
  Do not ask the owner to pick between next steps.
- While the verification freeze is in effect, "roadmap work" means proof
  work under the freeze rules, not new functionality.
- Stop only near execution limits, at a genuine blocker, or for a decision
  these files cannot reasonably settle. Pending CI is none of these.

## Communication with the owner

- The owner does not write code; do not ask him to write, edit or run it.
  Ask him to try something only when it needs his hardware.
- Do not message the owner unless he asked a question or something needs
  his attention: a decision only he can make, a blocker you cannot resolve,
  or a request that needs his hardware. No progress updates, status reports,
  or end-of-run summaries. Completion takes weeks; he does not want updates.
- When you must message him, keep it short: what needs his attention and
  what you need from him. Answer his questions directly.
- Record progress in the repository instead: PR descriptions, milestone
  progress notes and `README.md`. Never claim a check passed unless the
  exact-head Actions check did.

## Efficient tool use

- Batch independent GitHub operations. Avoid re-reading unchanged files.
- Poll a workflow run at sensible intervals and only for real status
  changes; do not repeat identical rapid requests.
- Fetch CI logs only to diagnose a failure or an unexpected result.
- Prefer complete, coherent commits over many small ones.

## Project decisions and scope

- Project Assembly targets only the exact HP Pavilion Gaming Desktop TG01-2260xt
  and accessories listed in `docs/VISION.md`. Do not add support for other
  computers or devices.
- No Bluetooth and no Wi-Fi, ever. Networking uses the target PC's wired
  Realtek RTL8111/8168 adapter.
- Lowest end-to-end input, display, and audio latency is the top priority.
  Performance follows; generality and visual polish do not outrank them.
- Applications required for 1.0 are Firefox, Discord, Steam, and Aim Lab.
- Read `docs/VISION.md` before changing hardware support, performance policy,
  desktop design, or 1.0 scope.

## What to work on

- Read `ROADMAP.md` and work on the earliest unfinished **stage**. Stage order,
  not milestone number, determines priority.
- **Verification freeze (owner decision, overrides stage order).** Make no
  roadmap progress and add no new production assembly until every existing
  production instruction is covered by machine-checked implementation
  refinement proofs. Production means code in `boot/`, `kernel/` and
  `include/` that is linked into the shipped UEFI loader or kernel image.
  Python models and tests, `tools/`, CI, and test-only fixtures or probes are
  out of scope and are not to be formally verified.
  - Allowed while frozen: Lean proofs and proof infrastructure, certificate
    and verifier work, behavior-preserving refactors of existing assembly
    that make it provable, fixes for bugs the proofs or tests find, and the
    tests those changes need.
  - Not allowed while frozen: new features, new syscalls, new subsystems,
    Stage 7 functionality, or any other new production assembly.
  - Choose proof targets yourself, keep each PR a coherent slice, and record
    covered and uncovered production code in `docs/FORMAL_VERIFICATION.md`.
  - The freeze ends only when that record shows no uncovered production
    code and exact-head CI passes. Then resume the current stage below.
- **Current stage: Stage 7 (dynamic linking, `/proc`, `/sys`, `/dev`).** The
  done-when test is an unmodified Debian userland booting to a login shell
  under QEMU (`make debian-test`, M473). Read "Stage 7 status and next
  steps" in `ROADMAP.md` before choosing work. It records the measured
  baseline, missing functionality and implementation order.
- **Do not add more error-only syscall stubs.** Implement the real filesystem,
  process, signal, and thread behavior needed by the Stage 7 test.
- Do not treat an open PR or a source-level stub as a completed milestone.
  A stage is complete only when its stated done-when test passes.
- If the current stage needs an earlier missing capability, implement it as
  part of the current stage instead of opening an unrelated side project.

## How to make changes

- Keep each PR to one small, coherent slice. Prefer the smallest implementation
  that advances the stage and preserves existing behavior.
- For code work, make a real behavior change or add a test of real behavior.
  Documentation-only work is valid when documentation is the requested task
  or when behavior/contract changes require it.
- Do not add tests that merely search source text for expected lines. Test
  behavior through reference models, executable fixtures, or QEMU where
  appropriate.
- Do not build, test, or run proofs locally before pushing, and do not install
  toolchains (NASM, QEMU, OVMF, Lean) to reproduce CI. GitHub Actions selects affected
  checks for each PR head; pre-checking the same thing is redundant. Push and
  let Actions validate. Reproduce a failure locally only when the Actions logs
  do not explain it.
- Never claim a build, test, proof, or hardware behavior passed unless the
  exact-head Actions check passed. Do not invent a passing result or add an
  empty commit just to trigger automation.
- Never stop at a status report or end with an unperformed "next step".
  Choose a reasonable implementation when details are underspecified and
  continue, unless genuinely blocked.

## Formal verification claim discipline

- Keep regression tests, bounded exhaustive testing, model checking,
  machine-checked model proofs, and implementation refinement proofs distinct.
  M497/M499 are bounded exhaustive tests, not mathematical proofs.
- A machine-checked proof claim requires proof-assistant source, a pinned
  toolchain, a successful proof build with warnings treated as errors, and an
  axiom audit. Do not use project axioms, sorry, admit, native_decide, or
  other unchecked proof shortcuts.
- A theorem about an abstract model proves only that model. Do not describe
  the NASM kernel or Project Assembly as formally verified until a
  machine-checked refinement argument connects the actual implementation to
  the specification and states all assumptions and trusted components.
- Owner requirement: all implementation code must be formally verified.
  Every milestone must extend machine-checked implementation proofs or close
  a documented prerequisite. Model-only theorems and runtime tests do not
  satisfy this requirement; record uncovered code and trusted components, and
  never claim complete verification while any implementation remains open.
- The Lean proof job is mandatory in the Native build and UEFI boot validation
  workflow. Auto-merge independently requires the named proof check to be
  completed successfully on the exact PR head SHA; missing, skipped, stale,
  queued, or failed proof checks block merging.
- Update docs/FORMAL_VERIFICATION.md and the milestone progress note whenever
  theorem scope, assumptions, axiom dependencies, or refinement gaps change.


## Formal verification replacing redundant Python tests

- Python reference models and tests remain valuable for behavior not yet covered
  by implementation proofs. Do not remove them merely because a similar abstract
  Lean model has been proved.
- A Python test may be retired only when a machine-checked implementation-refinement
  theorem covers the same production instruction path, its complete tested input
  domain and preconditions, accepted and rejected cases, and observable outputs.
  The actual linked instruction bytes must be connected to the theorem through
  the repository's linked-image certificate.
- The pinned Lean proof build with warnings treated as errors, theorem axiom audit,
  and unchecked-proof rejection fixture must all pass on the exact PR head before
  the deletion can merge.
- Record each removed test's path and name, the replacement theorem, and the exact
  validation evidence in docs/FORMAL_VERIFICATION.md and the milestone progress
  note. Remove test-only assembly wrappers and Python bindings only when no other
  test or tool uses them.
- Retain tests for uncovered code, hardware behavior, memory mapping and faults,
  integration, QEMU boot, build and binary integrity, and proof-pipeline integrity.
  Keep Python reference models while other tests or tools still depend on them;
  retire unused functions incrementally rather than deleting a whole model module.

## Repository map

- `boot/` — UEFI bootloader and boot information block.
- `kernel/` — kernel entry, memory management, firmware discovery, bus,
  processor, syscall, and other kernel subsystems.
- `include/` — shared assembly structures and constants.
- `tools/` — source audits, Python reference models/tests, and QEMU tests.
- `docs/` — subsystem contracts and design records.
- `docs/progress/` — per-milestone implementation and validation notes, including backfilled older records.
- `docs/MILESTONES.md` — the canonical milestone index.

## When changing one area, update its contract and tests

- A `struc` in `include/` → update its size assertion and every assembly
  consumer.
- A kernel algorithm → update the matching reference model and add a real-behavior
  test for new behavior, unless a machine-checked implementation-refinement proof
  over the linked production instructions already subsumes that test; in that case,
  document the replacement theorem and retire the redundant test.
- A new or reordered boot serial message → update the markers in the QEMU boot
  test.
- A subsystem contract or externally visible behavior → update its relevant
  document in `docs/`.
- A started milestone → create or update its progress note at
  `docs/progress/assembly-m<N>-progress-info.txt`. Add its row to
  `docs/MILESTONES.md` when it merges to `main`; update the note with the
  exact validation results before or at merge.
- The current project snapshot → update the current-status section at the top
  of `README.md`; put completed milestone detail in its `docs/progress/` note.

## Known implementation pitfalls

- Physical address 0 means "no allocation". Never put page 0 on a free list or
  return it from an allocator, even if firmware reports it as usable.
- UEFI/QEMU memory maps vary. Treat firmware data as untrusted; do not assume a
  fixed memory layout.
- Exported assembly code must live in `.text`; `make check-audit` checks this.
- Preserve the SysV ABI, including callee-saved registers and 16-byte stack
  alignment before every `call`.
- When a QEMU test fails, inspect its serial log and distinguish expected
  negative-test rejection messages from unexpected failures.

## Branches and pull requests

- Branch from the latest `main`. Never push directly to `main`.
- Use one branch and one PR per coherent change. Name branches
  `m<milestone>/<short-kebab-description>`; do not use tool or agent prefixes
  such as `chatgpt/`, `claude/`, `codex/`, or `work/`.
- Target `main`; do not stack a PR on another unmerged PR. Finish and merge
  prerequisite work before building on it.
- Open completed, validated PRs as ready for review, not draft. Use a draft
  only when the change is knowingly incomplete or temporarily broken.
- Fill in the PR template. Describe the behavior change, tests actually run,
  and any validation limitations. PR titles should identify the milestone
  (for example, `M388: validate ext4 directory entries`).
- Do not merge PRs yourself. The repository's Auto-merge workflow
  squash-merges a ready, non-draft PR only when the Native build and UEFI boot
  validation workflow and the exact-head machine-checked Lean proof check both
  pass. Do not ask the owner whether to merge.
- **Never stop working or end your turn because CI is running.** A pending
  check is never a reason to wait, idle, or hand control back to the owner.
  CI takes many minutes; keep doing real work the whole time.
- After every push, immediately start the next piece of work. Check the
  exact-head CI status only between work steps, not in a waiting loop.
- **Never block on CI.** Do not run sleep/poll loops, foreground waits, or
  any command whose purpose is waiting for a check, merge or workflow run,
  and do not stop to say you are waiting. Either check status once and move
  on, or run the monitor in the background while you keep working. There is
  always other work: the next proof target, the next independent PR, or
  drafting proofs and tests in scratch space.
- While a PR's checks run:
  - If the next roadmap slice does not depend on the pending PR, branch it
    from `main`, implement it and open its own PR. Several independent PRs
    may be open at once; that is not stacking.
  - If it depends on the pending PR, write it now on a local branch from the
    pending PR's head (do not push it as a PR targeting that branch), then
    rebase it onto `main` and publish it as soon as the pending PR merges.
  - Otherwise review the diff and proof assumptions, derive missing proof
    cases, and draft tests or Lean proofs for upcoming milestones.
- On failure, switch to the failing PR immediately. Read the relevant logs,
  diagnose the cause, push the correction and keep working while the new
  head runs. Never weaken checks or use empty commits.
- Before publishing dependent work after a merge, confirm `main` updated and
  reconcile the local branch with the merged sources.

## Validation commands

Agents do not run these before pushing; GitHub Actions runs them on every PR
head. They are listed so a failure in the Actions logs can be traced to its
make target, and for the owner's own use. The standard `make check` target
includes the pinned Lean `formal-check`:

```sh
make check
make native-build
make busybox-test   # Stage 6 shell milestone
```

`make doctor` reports missing prerequisites.

**GitHub Actions is the authoritative validation for this repository.** Every
workflow runs on a standard GitHub-hosted `ubuntu-24.04` runner. No self-hosted
runner is used. Both jobs select affected steps from the full PR diff or
pre-push tree. Report skipped steps as skipped, even if the enclosing job
succeeds. When selected, the native job installs missing NASM, QEMU, OVMF, and filesystem
tools with the guarded `tools/bootstrap_toolchain.sh` script. Native build/UEFI
boot validation and Lean formal verification run as independent jobs. Never
report the build, QEMU tests, or proofs as passing unless the exact PR-head
checks passed. If a hosted job remains queued, inspect its Actions status and
report the actual queue or service issue; do not assume a local runner is involved.

## Documentation

- Keep owner decisions in `docs/VISION.md`, implementation order and done-when
  tests in `ROADMAP.md`, and concise current status in `README.md`.
- Keep subsystem invariants in their focused `docs/*.md` contracts.
- Treat old status snapshots as historical records, not as the current source
  of truth. Use `ROADMAP.md` for the current stage and implementation order.
