#!/usr/bin/env python3
"""Revert a commit that turned main red, and tell its PR author what broke.

Runs after "Native build and UEFI boot validation" fails for a push to main.
It reverts only when it is safe and unambiguous:
  * the failed commit has exactly one parent, and
  * that parent's own validation succeeded (main was green just before), so a
    pre-existing or infrastructure failure never triggers a revert chain.
The revert is pushed to main and a comment on the commit's pull request
explains the failure so the agent can fix it in a new PR.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen

API_URL = "https://api.github.com"
CHECK_NAME = "Assemble, link, and boot with OVMF"


def api(path: str, token: str, *, method: str = "GET", body: dict | None = None):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(f"{API_URL}{path}", data=data, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
    })
    with urlopen(request, timeout=20) as response:
        payload = response.read()
    return json.loads(payload) if payload else {}


def check_conclusion(repo: str, sha: str, token: str) -> str | None:
    runs = api(f"/repos/{repo}/commits/{quote(sha)}/check-runs?check_name={quote(CHECK_NAME)}", token)
    conclusions = [run.get("conclusion") for run in runs.get("check_runs", []) if run.get("conclusion")]
    if "success" in conclusions:
        return "success"
    return conclusions[0] if conclusions else None


def should_revert(parents: list[str], parent_conclusion: str | None) -> tuple[bool, str]:
    if len(parents) != 1:
        return False, "commit is not a single-parent squash commit"
    if parent_conclusion != "success":
        return False, f"main was not green before this commit (parent: {parent_conclusion})"
    return True, "main was green before this commit and red after it"


def git(*args: str) -> str:
    return subprocess.run(("git", *args), check=True, capture_output=True, text=True).stdout.strip()


def main() -> int:
    token, repo = os.environ["GITHUB_TOKEN"], os.environ["REPO"]
    sha, run_url = os.environ["HEAD_SHA"], os.environ.get("RUN_URL", "")
    commit = api(f"/repos/{repo}/commits/{sha}", token)
    parents = [parent["sha"] for parent in commit.get("parents", [])]
    parent_conclusion = check_conclusion(repo, parents[0], token) if len(parents) == 1 else None
    revert, reason = should_revert(parents, parent_conclusion)
    print(f"{sha[:7]}: {reason}")
    if not revert:
        return 0

    git("config", "user.name", "github-actions[bot]")
    git("config", "user.email", "41898282+github-actions[bot]@users.noreply.github.com")
    git("fetch", "origin", "main")
    git("checkout", "-B", "main", "origin/main")
    try:
        git("revert", "--no-edit", sha)
    except subprocess.CalledProcessError:
        print("revert does not apply cleanly on current main; leaving main for a human/agent fix")
        return 0
    git("commit", "--amend", "-m",
        f"Revert {sha[:7]}: it failed native validation on main\n\n"
        f"Automatic revert (main was green before this commit). Failing run: {run_url}")
    git("push", "origin", "main")
    revert_sha = git("rev-parse", "HEAD")
    # Pushes made with the workflow token do not start workflows; validate the
    # revert explicitly so main has a result for the next commit's parent check.
    api(f"/repos/{repo}/actions/workflows/native-validation.yml/dispatches", token,
        method="POST", body={"ref": "main"})

    pulls = api(f"/repos/{repo}/commits/{sha}/pulls", token)
    title = commit.get("commit", {}).get("message", "").splitlines()[0]
    body = (
        f"Automated revert (head {sha[:7]}): this PR was merged but **failed native validation "
        f"on main**, so it was reverted in {revert_sha[:7]} to keep main green.\n\n"
        f"- Failing run: {run_url}\n- Commit: {title}\n\n"
        "Fix it: read the failing step in the run log, reproduce the fix on a new branch from "
        "current main, re-apply this change with the fix, and open a new ready PR. "
        "Do this before any other work (see AGENTS.md)."
    )
    for pull in pulls:
        api(f"/repos/{repo}/issues/{pull['number']}/comments", token, method="POST", body={"body": body})
        print(f"commented on #{pull['number']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
