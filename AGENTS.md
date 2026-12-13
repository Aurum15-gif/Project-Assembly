# Rules for AI agents (ChatGPT/Codex, Claude, and others)

These rules keep the repository clean. Follow them on every task.

## Branches
- Branch from the latest `main`. Never push to `main` directly.
- Name branches `m<milestone>/<short-kebab-description>`, for example
  `m183/aperture-slot-verification`. No tool or agent prefixes
  (`chatgpt/`, `claude/`, `codex/`, `work/`).
- One branch and one pull request per change. To revise a change, push more
  commits to the same branch. Never open `-v2`/`-v3` copies of a branch or PR.
- If you abandon a change, close its PR and say why in the PR.

## Pull requests
- Target `main` unless a stacked base is required; say so in the description.
- Fill in the PR template. PRs are squash-merged, so the PR title becomes the
  commit on `main`: start it with the milestone, e.g. `M183: verify aperture slots`.

## Files
- Milestone progress notes go in `docs/progress/assembly-m<N>-progress-info.txt`.
  Never add files to the repository root.
- Design and contract documents go in `docs/`.

## Checks before every push
```
make check-audit check-boot check-build-transaction check-firmware check-memory
make native-build
```
Report in the PR which checks you ran and which you could not run (for example
the QEMU boot tests when QEMU/OVMF is unavailable).
