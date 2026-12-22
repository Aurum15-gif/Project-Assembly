#!/usr/bin/env python3
"""Delete only explicitly allowlisted branches proven redundant.

This is intentionally fail-closed. A candidate is retained if it is protected,
has an open PR, fails its branch-specific redundancy proof, or moves while
being inspected. The useful in-progress UEFI port is deliberately not listed.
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

# Each entry has an independently verified reason that its work is obsolete.
# Do not add a branch without first auditing its PRs, commits, and current use.
CANDIDATE_PROOFS = {
    "Aurum15-gif-patch-1": {
        "kind": "obsolete_file_deletion",
        "path": ".github/workflows/delete-merged-branches.yml",
    },
    "port-fstatat-syscalls": {
        "kind": "covered_by_open_pr",
        "ref": "port-stat-syscalls",
    },
    "port-newfstatat-syscalls": {
        "kind": "covered_by_open_pr",
        "ref": "port-stat-syscalls",
    },
    "port-syslog-syscall": {
        "kind": "closed_duplicate_pr",
        "duplicate_pr": 857,
        "covering_pr": 845,
    },
    "xhci-pci-discovery": {
        "kind": "merged_ancestor",
    },
}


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


def prove_redundancy(token: str, name: str, initial: dict) -> tuple[bool, str]:
    """Verify the specific reason this candidate no longer has useful work."""
    proof = CANDIDATE_PROOFS.get(name)
    if proof is None:
        return False, "not in the explicit cleanup allowlist"

    kind = proof["kind"]
    sha = initial.get("commit", {}).get("sha")
    if not sha:
        return False, "branch head SHA is unavailable"

    if kind == "merged_ancestor":
        comparison = request_json(
            token,
            f"/compare/{quote(MAIN_BRANCH, safe='')}...{quote(name, safe='')}",
        )
        if not isinstance(comparison, dict) or comparison.get("ahead_by") != 0:
            return False, f"{name} contains commits that are not reachable from main"
        return True, f"all commits on {name} are already reachable from main"

    if kind == "covered_by_open_pr":
        covering_ref = proof["ref"]
        encoded_head = quote(f"{OWNER}:{covering_ref}", safe="")
        covering_pulls = request_json(
            token, f"/pulls?state=open&head={encoded_head}&per_page=100"
        )
        if not isinstance(covering_pulls, list) or not covering_pulls:
            return False, f"covering branch {covering_ref} has no open PR"
        comparison = request_json(
            token,
            f"/compare/{quote(covering_ref, safe='')}...{quote(name, safe='')}",
        )
        if not isinstance(comparison, dict) or comparison.get("ahead_by") != 0:
            return False, f"{name} contains work not present in {covering_ref}"
        return True, f"all branch commits are contained in open PR branch {covering_ref}"

    if kind == "obsolete_file_deletion":
        path = proof["path"]
        comparison = request_json(
            token,
            f"/compare/{quote(MAIN_BRANCH, safe='')}...{quote(name, safe='')}",
        )
        if not isinstance(comparison, dict):
            return False, "could not compare obsolete workflow change"
        if comparison.get("ahead_by") != 1 or comparison.get("total_commits") != 1:
            return False, "branch is not limited to the one obsolete workflow commit"
        commit = request_json(token, f"/commits/{quote(sha, safe='')}")
        files = commit.get("files", []) if isinstance(commit, dict) else []
        removed = [
            item for item in files
            if item.get("filename") == path and item.get("status") == "removed"
        ]
        if len(files) != 1 or len(removed) != 1:
            return False, "branch commit does not only remove the obsolete workflow"
        try:
            request_json(
                token,
                f"/contents/{quote(path, safe='/')}?ref={quote(MAIN_BRANCH, safe='')}",
            )
        except GitHubApiError as exc:
            if "HTTP Error 404" not in str(exc):
                raise
        else:
            return False, "the supposedly obsolete workflow still exists on main"
        return True, f"its only change deletes {path}, which is already absent from main"

    if kind == "closed_duplicate_pr":
        duplicate_number = proof["duplicate_pr"]
        covering_number = proof["covering_pr"]
        duplicate = request_json(token, f"/pulls/{duplicate_number}")
        covering = request_json(token, f"/pulls/{covering_number}")
        if not isinstance(duplicate, dict) or not isinstance(covering, dict):
            return False, "duplicate/covering PR metadata is unavailable"
        duplicate_head = duplicate.get("head", {}).get("ref")
        duplicate_body = (duplicate.get("body") or "").lower()
        if (
            duplicate_head != name
            or duplicate.get("state") != "closed"
            or duplicate.get("merged_at") is not None
            or "duplicate" not in duplicate_body
            or f"#{covering_number}" not in duplicate_body
        ):
            return False, "closed PR does not verify the recorded duplicate relationship"
        if covering.get("state") != "closed" or covering.get("merged_at") is None:
            return False, f"covering PR #{covering_number} is not merged"
        return True, f"closed duplicate PR #{duplicate_number} is covered by merged PR #{covering_number}"

    return False, "unknown redundancy proof type"


def deletion_decision(
    name: str,
    initial: dict,
    proof_verified: bool,
    proof_reason: str,
    open_pulls: list,
    confirmation: dict,
) -> tuple[bool, str]:
    """Return whether the exact branch snapshot is safe to delete."""
    if name not in CANDIDATE_PROOFS:
        return False, "not in the explicit cleanup allowlist"
    if initial.get("protected") or confirmation.get("protected"):
        return False, "branch is protected"
    if open_pulls:
        return False, "branch has an open pull request"
    if not proof_verified:
        return False, proof_reason or "branch redundancy could not be proven"
    initial_sha = initial.get("commit", {}).get("sha")
    confirmed_sha = confirmation.get("commit", {}).get("sha")
    if not initial_sha or initial_sha != confirmed_sha:
        return False, "branch head changed while being inspected"
    return True, proof_reason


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

    proof_verified, proof_reason = prove_redundancy(token, name, initial)

    # Re-read the ref immediately before deletion to avoid deleting a branch
    # that received a new commit during the comparison/API checks.
    confirmation = request_json(token, f"/branches/{encoded}")
    if not isinstance(confirmation, dict):
        raise GitHubApiError(f"Could not re-confirm branch head for {name}")

    safe, reason = deletion_decision(
        name, initial, proof_verified, proof_reason, pulls, confirmation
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
    for branch in CANDIDATE_PROOFS:
        try:
            prune_one(token, branch)
        except GitHubApiError as exc:
            # 404 means the branch is already gone; other API failures fail closed.
            if "HTTP Error 404" in str(exc):
                print(f"SKIP {branch}: branch no longer exists")
            else:
                print(f"ERROR {branch}: {exc}", file=sys.stderr)
                failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
