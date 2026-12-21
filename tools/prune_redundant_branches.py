#!/usr/bin/env python3
"""Delete only explicitly allowlisted branches proven redundant with main.

This is intentionally fail-closed. A candidate is retained if it is protected,
has an open PR, contains commits not in main, or moves while being inspected.
"""
from __future__ import annotations

import json
import os
import sys
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

OWNER = "Aurum15-gif"
REPOSITORY = "Project-Assembly"
API_ROOT = f"https://api.github.com/repos/{OWNER}/{REPOSITORY}"
MAIN_BRANCH = "main"

# These branches were individually compared with main: each has zero unique
# commits and no open PR. Never widen this list without a fresh repository audit.
CANDIDATE_BRANCHES = (
    "port-console-ioctl",
    "port-xattr-syscalls",
)


class GitHubApiError(RuntimeError):
    """A GitHub API request failed."""


def request_json(token: str, path: str, method: str = "GET") -> object:
    request = Request(
        API_ROOT + path,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "Project-Assembly-branch-cleanup",
        },
    )
    try:
        with urlopen(request, timeout=20) as response:
            payload = response.read()
            return json.loads(payload) if payload else None
    except (HTTPError, URLError, TimeoutError) as exc:
        detail = ""
        if isinstance(exc, HTTPError):
            detail = exc.read().decode("utf-8", errors="replace")
        raise GitHubApiError(f"{method} {path} failed: {exc} {detail}") from exc


def deletion_decision(
    name: str,
    initial: dict,
    comparison: dict,
    open_pulls: list,
    confirmation: dict,
) -> tuple[bool, str]:
    """Return whether the exact branch snapshot is safe to delete."""
    if name not in CANDIDATE_BRANCHES:
        return False, "not in the explicit cleanup allowlist"
    if initial.get("protected") or confirmation.get("protected"):
        return False, "branch is protected"
    if open_pulls:
        return False, "branch has an open pull request"
    if comparison.get("ahead_by") != 0:
        return False, "branch contains commits not in main"
    initial_sha = initial.get("commit", {}).get("sha")
    confirmed_sha = confirmation.get("commit", {}).get("sha")
    if not initial_sha or initial_sha != confirmed_sha:
        return False, "branch head changed while being inspected"
    return True, "unprotected, no open PR, no unique commits, unchanged head"


def prune_one(token: str, name: str) -> bool:
    encoded = quote(name, safe="")
    initial = request_json(token, f"/branches/{encoded}")
    if not isinstance(initial, dict):
        raise GitHubApiError(f"GitHub returned no branch data for {name}")

    owner_branch = quote(f"{OWNER}:{name}", safe="")
    pulls = request_json(
        token, f"/pulls?state=open&head={owner_branch}&per_page=100"
    )
    if not isinstance(pulls, list):
        raise GitHubApiError(f"GitHub returned invalid pull request data for {name}")

    comparison = request_json(
        token, f"/compare/{quote(MAIN_BRANCH, safe='')}...{encoded}"
    )
    if not isinstance(comparison, dict):
        raise GitHubApiError(f"GitHub returned invalid comparison data for {name}")

    # Re-read the ref immediately before deletion to avoid deleting a branch
    # that received a new commit during the comparison/API checks.
    confirmation = request_json(token, f"/branches/{encoded}")
    if not isinstance(confirmation, dict):
        raise GitHubApiError(f"Could not re-confirm branch head for {name}")

    safe, reason = deletion_decision(
        name, initial, comparison, pulls, confirmation
    )
    if not safe:
        print(f"KEEP {name}: {reason}")
        return False

    request_json(token, f"/git/refs/heads/{encoded}", method="DELETE")
    print(f"DELETED {name}: {reason}")
    return True


def main() -> int:
    token = os.environ.get("GITHUB_TOKEN", "")
    if not token:
        print("GITHUB_TOKEN is required", file=sys.stderr)
        return 2

    failures = 0
    for branch in CANDIDATE_BRANCHES:
        try:
            prune_one(token, branch)
        except GitHubApiError as exc:
            # 404 means the branch is already gone; any other API failure is
            # reported and fails the workflow rather than assuming deletion.
            if "HTTP Error 404" in str(exc):
                print(f"SKIP {branch}: branch no longer exists")
            else:
                print(f"ERROR {branch}: {exc}", file=sys.stderr)
                failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
