# Rules for AI agents

Read this file at the start of every task. Follow the owner's decisions in
[docs/VISION.md](docs/VISION.md) and the work list in [STATUS.md](STATUS.md).

## Which instructions win

1. The owner's direct requests in the current conversation, for that task.
   If one conflicts with a repository rule here, follow the owner within
   applicable platform and tool constraints and identify the overridden rule.
2. This file, subject to higher-priority platform instructions.
3. Other compatible project preferences.

## Execution contract (mandatory)

- A request to continue, advance, or work on Project Assembly is an execution
  request, not a request for a plan, permission check, or status report.
- After reading the required instructions, list the open PRs first. If any
  exist, the work for this turn is to get them merged, oldest first (see
  "Finish open PRs before starting new ones"). Only when no open PR remains,
  inspect `STATUS.md` and the relevant source files and select the
  highest-priority actionable slice.
- In the same turn, implement a coherent change, publish it through the
  branch/PR workflow, and inspect applicable exact-head CI results as available.
  Correct failures. While CI runs, prepare the next change locally; do not
  publish it until the current PR has merged.
- Reading files, identifying a target, and describing
  intended work are prerequisites, not completed work. Do not issue a final
  response at any of these points while an actionable tool operation remains.
- Before ending an execution turn, check whether a concrete implementation,
  test, or necessary prerequisite has actually been changed and
  preserved. If not, continue working unless a specific tool, permission,
  dependency, or execution limit prevents it. Acknowledge no-work outcomes
  only with the actual attempted operations and concrete failure evidence.
- If terminal access is unavailable, use available repository read/write,
  branch, PR and Actions tools. If a tool fails, try an appropriate available
  alternative without bypassing permissions or verification requirements.
- Never weaken tests, fabricate validation, or bypass branch protections to
  satisfy this execution contract.
- If the interface requires a final response, keep it factual and brief:
  actual changes and links, exact-head verification status, remaining gaps,
  and genuine blockers. Do not substitute that response for execution.

## Working autonomously

- After a coherent PR is ready for review, enable GitHub native auto-merge
  with the `squash` method. The repository has Allow auto-merge enabled.
  GitHub merges the PR after all required checks and approvals pass. Do not
  wait for the owner to perform a manual merge. After the merge, confirm
  `main` updated and continue from its new head.
- Auto-merge does not bring a PR up to date. `main` requires branches to be
  up to date before merging, so every merge leaves every other open PR
  "behind", and auto-merge then waits forever. A PR is finished only when it
  has merged, not when it is opened, green, or has auto-merge enabled.
- If GitHub refuses auto-merge because of a concrete permission, approval or
  branch-protection requirement, report that exact blocker; do not create
  another branch or PR to work around it.
- For a bounded request, such as fixing one bug or speeding up CI, finish
  that scope and do not expand into unrelated work.
- Choose what to build next and in what order yourself, from `STATUS.md`.
  Do not ask the owner to pick between next steps.
- Stop only at a genuine blocker, or for a decision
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
- Record progress in the repository instead: PR descriptions and
  `STATUS.md`. Never claim a check passed unless the exact-head Actions
  check did.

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

- `STATUS.md` is the only work list: what exists, what is being built now
  and what still needs to be built, in order, each with the test that
  decides it. There are no milestone numbers.
- **Current priority: the Rust port** (owner decision, December 2026). All
  NASM code is rewritten in Rust, in the order of the "Still assembly" table
  in `STATUS.md`, before other new work. See also the Languages section of
  `docs/VISION.md`.
- Do not write new kernel features in NASM. New code is Rust.
- After the port, work on the first unfinished item under "Still to build"
  in `STATUS.md` (next: a Debian userland booting to a login shell,
  `make debian-test`).
- **Do not add more error-only syscall stubs.** Implement the real filesystem,
  process, signal, and thread behavior needed by the Debian login test.
- Do not treat an open PR or a source-level stub as finished work. An item
  is done only when its stated test passes.
- If the current item needs a missing capability from a later item, build
  that piece as part of the current item instead of opening an unrelated
  side project.

## Rust port rules

- The kernel crate lives in `kernel/rust/`: `#![no_std]`, target
  `x86_64-unknown-none`, toolchain pinned in `rust-toolchain.toml`. It builds
  as a static library that `build.sh` links into the same flat kernel image
  as the remaining NASM objects.
- Port one module (or one coherent group of functions) per PR. The Rust
  replacement exports the same symbols with `extern "sysv64"` and the same
  behavior, so remaining NASM callers keep working; delete the NASM source in
  the same PR. Never leave two live implementations of one function.
- **No regressions.** Every existing behavior test and QEMU test must keep
  passing unchanged unless it only inspected NASM source text. Tests that drive a NASM object through a native harness
  are retargeted at the Rust implementation, not deleted: add the module to
  `kernel/rust/host-harness` (self-contained modules only) and load it with
  `tools/rust_harness.py`.
- Keep `unsafe` to the smallest blocks that need it (MMIO, port I/O, page
  tables, raw firmware data) and give each one a `// SAFETY:` comment.
  Firmware and user data remain untrusted: no panics on malformed input;
  return the existing status codes.
- Kernel Rust must be panic-free: use `get()`, `checked_*` and early returns
  instead of indexing or slicing that can panic. A panic path pulls in
  `core::panicking` and absolute-relocated location data, which the flat
  image's relocation audit rejects.
- Remaining NASM routines are declared in `extern "sysv64"` blocks and
  called directly; `-C relro-level=off` (kernel/rust/.cargo/config.toml)
  keeps those calls and LLVM's memset/memcpy calls PC-relative instead of
  GOT-indirect. Do not remove it.
- The goal is 100% Rust source: no `.asm` files remain, including `boot/`.
  Instructions Rust cannot express go in `core::arch::asm!`, `global_asm!`
  or naked functions inside Rust files, kept as small as possible.
- No heap allocator until a ported module truly needs one; no external crates
  unless they are `no_std`, small, and pinned in `Cargo.lock`.

## How to make changes

- Keep each PR to one small, coherent slice. Prefer the smallest implementation
  that advances the current item and preserves existing behavior.
- For code work, make a real behavior change or add a test of real behavior.
  Documentation-only work is valid when documentation is the requested task
  or when behavior/contract changes require it.
- Do not add tests that merely search source text for expected lines, and do
  not add Python tests that only check a Python copy of a kernel algorithm
  (owner decision, December 2026): such tests never run the kernel code.
  Test the real code through Rust `cargo test`, the native harness
  (`tools/rust_harness.py`), executable fixtures, or QEMU.
- Do not build or test locally before pushing, and do not install
  toolchains (NASM, Rust, QEMU, OVMF) to reproduce CI. GitHub Actions selects affected
  checks for each PR head; pre-checking the same thing is redundant. Push and
  let Actions validate. Reproduce a failure locally only when the Actions logs
  do not explain it.
- Never claim a build, test, or hardware behavior passed unless the
  exact-head Actions check passed. Do not invent a passing result or add an
  empty commit just to trigger automation.
- Never stop at a status report or end with an unperformed "next step".
  Choose a reasonable implementation when details are underspecified and
  continue, unless genuinely blocked.

## Repository map

- `boot/` — UEFI bootloader and boot information block.
- `kernel/` — kernel entry, memory management, firmware discovery, bus,
  processor, syscall, and other kernel subsystems (NASM being ported).
- `kernel/rust/` — the Rust kernel crate that replaces the NASM modules.
- `include/` — shared assembly structures and constants.
- `tools/` — build and source audits, native harness tests, ELF/ext4 fixture
  models, and QEMU tests.
- `docs/` — subsystem contracts and design records.
- `STATUS.md` — what exists, what is being built, what still needs building.

## When changing one area, update its contract and tests

- A `struc` in `include/` → update its size assertion and every assembly
  consumer.
- A kernel algorithm → add or update a test that runs the real code
  (`cargo test` or the native harness) for the new behavior.
- A new or reordered boot serial message → update the markers in the QEMU boot
  test.
- A subsystem contract or externally visible behavior → update its relevant
  document in `docs/`.
- Something added, finished or found missing → update `STATUS.md` in the
  same PR (for a port, remove the file's row from the "Still assembly"
  table and add it to "Already Rust"). Keep it a list of facts, not a
  history: no dates, PR numbers or per-change notes.
- Do not use milestone numbers (`M123`) anywhere: not in branch names, PR
  titles, commit messages, docs or code comments. When you edit text that
  still cites one, reword it so it stands on its own.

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
  `<short-kebab-description>` (for example `port-paging-commit`); do not use
  tool or agent prefixes such as `chatgpt/`, `claude/`, `codex/`, or `work/`.
- **One item, one branch, one PR, for its whole life.** Never create a second
  branch or PR for a change that already has one. To rebase onto a newer
  `main`, resolve conflicts, fix CI or address review, update the existing
  branch in place (`git push --force-with-lease` after a rebase) so its PR
  picks up the new head. Branch names never get retry suffixes such as
  `-main2`, `-main3`, `-rebased`, `-current`, `-fix` or `-v2`.
- Before starting an item, list open PRs and remote branches. If one already
  covers the item, continue that branch instead of starting another. Do not
  start an item another open PR is working on.
- **Branch-creation gate (mandatory):** before calling `create_branch`, inspect
  the complete remote branch list and open PRs, including each PR's head branch,
  title, description and changed files. Determine whether the same functions,
  files or behavior are already being worked on; similar wording alone does not
  make distinct syscall slices duplicates.
- Choose one canonical short-kebab branch name only after that inspection. If
  the canonical branch already exists, fetch and continue that branch; do not
  call `create_branch` again. If an open PR already covers the same work under
  another branch name, continue that PR's existing head branch instead of
  creating a parallel branch or PR.
- Call `create_branch` exactly once for a genuinely new item. If the call
  returns ambiguously, re-list branches and inspect the intended ref before
  retrying. Never work around uncertainty by adding a prefix, number, version,
  retry, rebased or other suffix. Never create alternate names for the same
  item. A branch name is immutable for the entire life of its one PR.
- **Branch cleanup:** the repository has GitHub's Automatically delete head
  branches setting enabled. On a successful PR merge, GitHub deletes the
  merged PR's head branch; do not perform a second manual deletion. If an
  unmerged PR becomes obsolete because its change landed elsewhere or was
  abandoned, close it with a one-line reason and delete its head branch in the
  same step. GitHub's automatic deletion setting does not apply to PRs closed
  without merging. The only long-lived branch is `main`.
- Target `main`; do not stack a PR on another unmerged PR. Finish and merge
  prerequisite work before building on it.
- Open completed, validated PRs as ready for review, not draft. Use a draft
  only when the change is knowingly incomplete or temporarily broken.
- Fill in the PR template. Describe the behavior change, tests actually run,
  and any validation limitations. Title PRs with a plain description of
  the change (for example, `Port paging_commit to Rust`).
- Use GitHub's native auto-merge; do not install a custom PR-merge workflow.
  Enable squash auto-merge on each ready, non-draft PR and let GitHub enforce
  the required exact-head checks and approvals before merging.
### Finish open PRs before starting new ones (mandatory)

Almost every port edits the same shared files (`syscall/dispatch.rs`,
`syscall/nr.rs`, `syscall/mod.rs`, `host-harness/src/lib.rs`,
`kernel/entry.asm`, `include/elf64.inc`, `Makefile`, `STATUS.md`). Parallel
PRs therefore always conflict: as soon as one merges, the others become
"behind" or conflicted, and auto-merge cannot merge them. Opening one PR
after another without finishing them is what left dozens of stranded PRs
and branches in this repository. So:

- **At most one open PR at a time** across the repository. Do not push a
  new branch or open a new PR while any other PR is open.
- At the start of every turn, and before any new work, take each open PR,
  oldest first, and drive it to merged:
  - Conflicted ("dirty"): merge or rebase the latest `main` into that same
    branch, resolve the conflicts keeping both sides' changes, and push to
    that same branch.
  - Behind (clean but out of date): merge the latest `main` into that same
    branch and push, so the required check runs on the new head.
  - Failing: read the logs, fix it on that same branch.
  - Green and current with auto-merge on: it will merge; confirm it did.
  - Obsolete (its work already landed or is no longer wanted): close it with
    a one-line reason and delete its branch.
- A remote branch with no open PR is either opened as that item's one PR
  (when it is the next item to finish) or deleted if obsolete. Never leave it.
- **Never block on CI.** Do not run sleep/poll loops, foreground waits, or
  any command whose purpose is waiting for a check, merge or workflow run,
  and do not stop to say you are waiting. Check status once, then keep
  working locally: review the diff, and draft the next Rust module and its
  tests on a local branch. Do not push that local branch or open its PR
  until the current PR has merged; then update it onto the new `main` and
  publish it. Publishing it is its first and only push as a new branch.
- Before ending a turn, leave at most one open PR, and leave it up to date
  with `main`, with its exact-head checks passing or running, and auto-merge
  on. Never end a turn with a PR that is conflicted, behind or failing
  unless you report the concrete blocker.
- On failure, switch to the failing PR immediately. Read the relevant logs,
  diagnose the cause, push the correction to that same branch and keep
  working while the new head runs. Never weaken checks or use empty commits.
- Before publishing dependent work after a merge, confirm `main` updated and
  reconcile the local branch with the merged sources.

## Validation commands

Agents do not run these before pushing; GitHub Actions runs them on every PR
head. They are listed so a failure in the Actions logs can be traced to its
make target, and for the owner's own use:

```sh
make check
make native-build
make busybox-test   # BusyBox shell test
```

`make doctor` reports missing prerequisites.

**GitHub Actions is the authoritative validation for this repository.** Every
workflow runs on a standard GitHub-hosted `ubuntu-24.04` runner.
Both jobs select affected steps from the full PR diff or
pre-push tree. Report skipped steps as skipped, even if the enclosing job
succeeds. When selected, the native job installs missing NASM, Rust, QEMU, OVMF, and
filesystem tools with the guarded `tools/bootstrap_toolchain.sh` script. Never
report the build or QEMU tests as passing unless the exact PR-head checks
passed. If a hosted job remains queued, inspect its Actions status and
report the actual queue or service issue; do not assume a local runner is involved.

## Documentation

- Keep owner decisions in `docs/VISION.md`; what exists, what is in
  progress, what is missing and each item's test in `STATUS.md`; and a short
  overview in `README.md` that points to `STATUS.md`.
- Keep subsystem invariants in their focused `docs/*.md` contracts.
