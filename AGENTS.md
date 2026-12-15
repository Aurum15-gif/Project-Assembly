# Rules for AI agents (ChatGPT/Codex, Claude, and others)

These rules keep the repository clean and the kernel correct. Follow them on
every task. Keep each task to one milestone step; small PRs are easier to
check and merge.

## Owner decisions
Read [docs/VISION.md](docs/VISION.md) first. It lists the only supported
computer and devices, hard exclusions (no Bluetooth, no Wi-Fi), and the
latency/performance priority. Never add support for other hardware.

## What to work on
Read [ROADMAP.md](ROADMAP.md). Work on the earliest ROADMAP **stage** whose
Status column is empty. **Stages, not milestone numbers, decide what is next.**
A stage is done only when its automated test passes; never claim a stage or
1.0 is reached without that test.

- **Current stage: Stage 6 (Linux syscall ABI core).** Stages 0-5 are done
  (M181, M184, M187, M204, M217, M226). The latest milestone is M383; the next
  milestone number is M384. Read "Stage 6 status and next steps" in
  [ROADMAP.md](ROADMAP.md) before starting: it says what exists, what is
  missing, and the order to work in. **Do not add more error-only syscall
  stubs**; build the BusyBox test and the real file/process/signal support.
- **M182 (firmware-table aperture) is closed and is not required by any stage.**
  Do not continue it, and do not treat it as blocking anything. M183-M185
  completed Stage 1; M187 completed Stage 2.
- If a stage needs something earlier code lacks, add it as part of that stage's
  work; do not go back and open a new side project.

## Do real work every time — owner's standing order
- Every session should move the current stage forward with **a change to
  kernel behaviour, or a test of real behaviour**, in an open PR. Docs-only or
  "status report" sessions are failures.
- **Quality over commit count.** One tested commit that fixes or adds behaviour
  beats many small ones. Do not push tests that only assert that source text
  contains certain lines; they prove nothing about whether the kernel works.
  Do not push a commit just so the session "ends with a push".
- **Know whether your change works.** Run the checks yourself if you can. If
  you cannot run code, push and then read the CI result for your PR (see
  below) before calling the work done, and say plainly in the PR what you
  could not verify.
- **Never close a PR to "wait"** or because it is "out of sequence". If an
  Automated check failed, fix it in the same PR. Close a PR only if a newer PR
  replaces it, and say which.
- **Never stop to ask the owner**, and never end with "the next step is…"
  without doing that step. If unsure between two reasonable options, pick one,
  note it in the PR description, and continue.
- If a check from an earlier milestone forbids what the current stage needs
  (e.g. "must not be enabled in startup yet"), update that check to describe
  the new intended behaviour in the same PR. Old guards are not a reason to stop.
- Prefer the smallest change that makes the stage's done-when test pass. Do not
  add extra verification layers, sealed manifests or generation checks unless
  the test needs them.

## Repository map
- `boot/` — UEFI bootloader (PE/COFF), builds the boot information block.
- `kernel/entry.asm` — kernel entry, startup order, and all serial messages.
- `kernel/mm/` — physical page allocator, paging, direct map, address spaces,
  root-set activation.
- `kernel/firmware/` — UEFI memory map, ACPI, MADT, FADT, MCFG, AML.
- `kernel/bus/` — PCI and PCIe ECAM.
- `kernel/cpu/` — CPUID, APIC, AP trampoline and AP resources.
- `include/*.inc` — shared structs and constants; every `struc` has a size
  assertion.
- `tools/` — source audits (`check_*.py`), Python reference models of the
  kernel algorithms (`test_*.py`), and QEMU boot tests (`qemu_*_test.py`).
- `docs/` — design contracts per subsystem; `docs/progress/` holds milestone
  notes; `docs/MILESTONE_HISTORY.md` holds earlier milestone summaries.

## When you change X, also update Y
- A `struc` in `include/` → its size assertion and every `.asm` user.
- Kernel algorithm in `kernel/mm/` or `kernel/firmware/` → the matching Python
  reference model in `tools/test_*.py`, with a test for the new case.
- A new or reordered boot serial message → `tools/test_qemu_boot.py` markers.
- A subsystem contract → its document in `docs/`.
- The current milestone → the top of `README.md`; move the previous one to
  `docs/MILESTONE_HISTORY.md`.

## Known pitfalls
- Physical address 0 means "no allocation" everywhere. Never put PA 0 on a
  free list or return it from an allocator; some firmware reports page 0 as
  usable memory.
- Different OVMF/QEMU versions produce different memory maps. Do not assume a
  fixed layout; treat firmware data as untrusted input.
- Exported code must live in `.text`; `make check-audit` rejects it elsewhere.
- Keep the SysV ABI: preserve callee-saved registers and 16-byte stack
  alignment before every `call`.
- When the QEMU boot test fails, read `build/boot-test.serial.log`: search for
  `fail|reject|invalid`. Some "rejected" lines are expected negative tests.

## Branches
- Branch from the latest `main`. Never push to `main` directly.
- Name branches `m<milestone>/<short-kebab-description>`, for example
  `m183/aperture-slot-verification`. No tool or agent prefixes
  (`chatgpt/`, `claude/`, `codex/`, `work/`).
- One branch and one pull request per change. To revise a change, push more
  commits to the same branch. Never open `-v2`/`-v3` copies of a branch or PR.
- If you abandon a change, close its PR and say why in the PR.

## Automated reverts — fix these before anything else

- If a merged PR turns `main` red, the `Revert red main` workflow reverts that
  commit and comments on the PR: `Automated revert (head <sha>): ...` with a
  link to the failing run.
- **At the start of every session, check your recently merged PRs for an
  `Automated revert` comment.** If there is one, that work is no longer on
  `main`: read the failing step in the linked run, make a new branch from
  current `main`, re-apply the change with the fix, and open a new ready PR.
  Do this before starting new work.
- A revert is not a punishment and needs no discussion; just fix and re-open.

## Automated check comments — read these first, every time

- An hourly bot (Claude) is the CI for this repo. It runs `make check` and `make native-build` on every open PR, **merges PRs that pass**, and posts a comment starting `Automated check (head <sha>): FAILED` on PRs that don't.
- **Before starting any new work, read every "Automated check" comment on your open PRs and fix those PRs first.** A failing or conflicting PR blocks everything after it.
- A PR that says "PASSED ... merge conflict" only needs main merged into it.
- After you push a fix, do not wait: the next hourly run re-tests and merges it. Move on to the next PR or task.

## CI runs on the owner's self-hosted runner — read your results

- GitHub Actions now runs on the owner's own machine (a self-hosted runner in
  an isolated Ubuntu container). The **Native build and UEFI boot validation**
  workflow runs on every push to `main` and every pull request (changes that
  touch only `*.md` files or `docs/` do not trigger it). It runs
  `make doctor`, every `make check-*` group, `make native-build`, and the QEMU
  boot, NMI, machine-check and double-fault tests.
- **After you push, read the CI result for your PR** (the PR's Checks tab, or
  the workflow run log). The "Enforce required native validation outcomes"
  step lists every failed gate. The QEMU serial log is in the
  `project-assembly-native-validation` artifact. Fix every failure in the same PR.
- A run that stays **queued** means the owner's machine is off or the runner
  is stopped. That is not a code problem: do not push empty commits to
  retrigger it. Move on to other work and check again later.
- The gate is still the repo's own checks: `make check` and `make
  native-build`. Run them before pushing if you can. If your change
  intentionally does something an old check forbids (e.g. "must not be enabled
  in startup yet"), **update that check** to describe the new intended
  behaviour, in the same PR. Do not delete checks wholesale.

## Pull requests and merging — the owner never decides merges
**The repository owner will never tell you when to merge. Deciding and doing it
is your job.** Do not ask "should I merge?", do not leave finished work waiting
for approval, and do not end a task with an unmerged finished PR.

- Target `main`. Do not stack PRs on other unmerged PRs; if your work needs an
  unmerged PR, finish and merge that PR first.
- **One PR = one slice, not one milestone.** A slice that builds and keeps the
  boot test passing is complete, even if the milestone or stage is not. Open
  it **ready, not draft**, so it merges; start the next slice in a new PR.
  Never keep adding to one long-lived draft PR. Use a draft only for a push
  you know is broken.
- **You can see the test results.** CI runs on every push on the owner's
  self-hosted runner (native build + QEMU boot). Read them with the GitHub API:
  `GET /repos/Aurum15-gif/Project-Assembly/commits/<head-sha>/check-runs`
  (`conclusion`: success/failure). Do not write "I could not run the checks";
  check this endpoint a few minutes after pushing and fix any failure.
- **Passing PRs merge automatically.** The Auto-merge workflow squash-merges a
  ready (non-draft) PR about a minute after its native validation passes on
  the PR's latest commit. Opt a PR out with the `do-not-merge` label.
- **Keep the pipeline moving.** Do not wait for a merge before starting the
  next PR. When an earlier PR of yours merges and a later one conflicts with
  `main`, merge `main` into the later PR, fix conflicts and any test that the
  combination breaks, and push; CI and auto-merge then run again.
- **Do not merge PRs yourself.** The Auto-merge workflow squash-merges every
  ready, passing, mergeable, non-`do-not-merge` PR. Drafts are never merged. On 2026-12-13 four
  self-merged PRs (#61, #63, #64, #71) broke `main` and had to be reverted.
- So: push, mark the PR ready, and move on to the next piece of work. Never
  wait for the merge.
- If checks fail (an Automated check comment or a red CI run), fix them and
  keep going. Only stop and report when you are
  truly blocked, and say exactly what blocks you.
- Fill in the PR template. PRs are squash-merged, so the PR title becomes the
  commit on `main`: start it with the milestone, e.g. `M183: verify aperture slots`.

## Files
- Milestone progress notes go in `docs/progress/assembly-m<N>-progress-info.txt`.
  Never add files to the repository root.
- Design and contract documents go in `docs/`.

## Checks before every push
```
make check
make native-build
```
`make check` runs every fast source/reference check. If the tools are missing,
run `sudo tools/bootstrap_toolchain.sh --apply` (Debian/Ubuntu) first; on
other distributions install NASM, QEMU, OVMF, LLVM lld, make and Python with
the system package manager.
Report in the PR which checks you ran and which you could not run (for example
the QEMU boot tests when QEMU/OVMF is unavailable).

## Milestone index

Every milestone must have a row in `docs/MILESTONES.md`. When you start or finish a milestone, add or update its row in the same PR.
