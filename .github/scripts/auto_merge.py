#!/usr/bin/env python3
"""Merge only an authorized, ready PR whose exact head passed native and formal CI."""
from __future__ import annotations

import json
import os
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen


API_URL = "https://api.github.com"
ALLOWED_PR_AUTHORS = frozenset({"Aurum15-gif"})
REQUIRED_NATIVE_CHECK = "Assemble, link, and boot with OVMF"
REQUIRED_FORMAL_CHECK = "Machine-checked Lean proofs and axiom audit"
MAIN_VALIDATION_WORKFLOW = "native-validation.yml"


def _request_json(
    url: str,
    token: str,
    *,
    method: str = "GET",
    body: dict | None = None,
    opener=None,
):
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = Request(
        url,
        data=data,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
        },
    )
    open_url = urlopen if opener is None else opener
    with open_url(request, timeout=20) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8")) if payload else {}


def merge_passing_pull_request(
    repo: str,
    head_sha: str,
    token: str,
    *,
    api_url: str = API_URL,
    opener=None,
) -> str:
    """Merge only an open, ready, owner-authored PR whose exact head passed both required checks."""
    repo_path = quote(repo, safe="/")
    sha_path = quote(head_sha, safe="")
    pulls = _request_json(
        f"{api_url}/repos/{repo_path}/commits/{sha_path}/pulls?per_page=100",
        token,
        opener=opener,
    )
    main_pulls = [
        item for item in pulls
        if item.get("state") == "open" and item.get("base", {}).get("ref") == "main"
    ]
    if not main_pulls:
        print(f"No open main pull request for {head_sha}.")
        return "no-open-pr"

    pull = next(
        (item for item in main_pulls if item.get("head", {}).get("sha") == head_sha),
        None,
    )
    if pull is None:
        print(f"Open main pull request has a newer head than {head_sha}; skipping.")
        return "stale-head"

    number = pull["number"]
    author = (pull.get("user") or {}).get("login")
    if author not in ALLOWED_PR_AUTHORS:
        print(f"#{number} is authored by {author!r}, which is not an authorized contributor; skipping.")
        return "unauthorized-author"
    if pull.get("draft"):
        print(f"#{number} is a draft; skipping.")
        return "draft"
    labels = {label.get("name") for label in pull.get("labels", [])}
    if "do-not-merge" in labels:
        print(f"#{number} is labeled do-not-merge; skipping.")
        return "opted-out"

    check_data = _request_json(
        f"{api_url}/repos/{repo_path}/commits/{sha_path}/check-runs?per_page=100",
        token,
        opener=opener,
    )
    required_checks = (
        (REQUIRED_NATIVE_CHECK, "missing-native-check", "native-check-not-success"),
        (REQUIRED_FORMAL_CHECK, "missing-formal-check", "formal-check-not-success"),
    )
    for check_name, missing_result, failed_result in required_checks:
        matching_checks = [
            check for check in check_data.get("check_runs", [])
            if check.get("name") == check_name
        ]
        if not matching_checks:
            print(f"#{number} has no {check_name!r} check on {head_sha}; skipping.")
            return missing_result
        latest_check = max(matching_checks, key=lambda check: check.get("id", 0) or 0)
        if latest_check.get("status") != "completed" or latest_check.get("conclusion") != "success":
            print(f"#{number} {check_name!r} check is not successful on {head_sha}; skipping.")
            return failed_result

    result = _request_json(
        f"{api_url}/repos/{repo_path}/pulls/{number}/merge",
        token,
        method="PUT",
        body={"merge_method": "squash", "sha": head_sha},
        opener=opener,
    )
    if result.get("merged") is not True:
        raise RuntimeError(f"GitHub did not merge PR #{number}: {result!r}")
    print(f"Merged PR #{number} at validated head {head_sha}.")
    return "merged"


def dispatch_main_validation(
    repo: str,
    token: str,
    *,
    api_url: str = API_URL,
    opener=None,
) -> None:
    """Select validation for the squash commit on main after a merge.

    A squash merge made with the workflow token does not trigger push
    workflows, so main would otherwise never be validated or rebuild the
    proof cache that later pull requests restore. A workflow_dispatch run is
    allowed from the workflow token, and Revert red main ignores it.
    """
    repo_path = quote(repo, safe="/")
    _request_json(
        f"{api_url}/repos/{repo_path}/actions/workflows/{MAIN_VALIDATION_WORKFLOW}/dispatches",
        token,
        method="POST",
        body={"ref": "main"},
        opener=opener,
    )
    print("Started change-scoped validation of main.")


def delete_merged_branches(
    repo: str,
    token: str,
    *,
    api_url: str = API_URL,
    opener=None,
) -> list[str]:
    """Delete every branch whose work is already on main.

    A branch is deleted when no open pull request uses it and either it had a
    pull request that is now merged or closed (squash merges leave the
    branch's own commits off main; a closed pull request means its work was
    abandoned or superseded) or it has no commits that main lacks. A branch
    with unmerged commits that never had a pull request is kept, because an
    agent may still be preparing one.
    """
    repo_path = quote(repo, safe="/")
    owner = repo.split("/", 1)[0]
    deleted = []
    page = 1
    branches = []
    while True:
        batch = _request_json(
            f"{api_url}/repos/{repo_path}/branches?per_page=100&page={page}",
            token,
            opener=opener,
        )
        branches.extend(batch)
        if len(batch) < 100:
            break
        page += 1
    for branch in branches:
        name = branch.get("name", "")
        if not name or name == "main" or branch.get("protected"):
            continue
        name_path = quote(name, safe="")
        pulls = _request_json(
            f"{api_url}/repos/{repo_path}/pulls?state=all&per_page=100"
            f"&head={quote(owner, safe='')}:{name_path}",
            token,
            opener=opener,
        )
        if any(item.get("state") == "open" for item in pulls):
            continue
        if not pulls:
            comparison = _request_json(
                f"{api_url}/repos/{repo_path}/compare/main...{name_path}",
                token,
                opener=opener,
            )
            if comparison.get("ahead_by") != 0:
                continue
        _request_json(
            f"{api_url}/repos/{repo_path}/git/refs/heads/{quote(name, safe='/')}",
            token,
            method="DELETE",
            opener=opener,
        )
        print(f"Deleted merged branch {name}.")
        deleted.append(name)
    return deleted


def main() -> int:
    repo = os.environ.get("REPO", "")
    if os.environ.get("MODE") == "delete-merged-branches":
        token = os.environ.get("GITHUB_TOKEN", "")
        if not repo or not token:
            print("REPO and GITHUB_TOKEN are required.", file=sys.stderr)
            return 2
        try:
            delete_merged_branches(repo, token)
        except Exception as error:
            print(f"Branch cleanup failed: {error}", file=sys.stderr)
            return 1
        return 0
    head_sha = os.environ.get("HEAD_SHA", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not repo or not head_sha or not token:
        print("REPO, HEAD_SHA, and GITHUB_TOKEN are required.", file=sys.stderr)
        return 2
    try:
        if merge_passing_pull_request(repo, head_sha, token) == "merged":
            dispatch_main_validation(repo, token)
            delete_merged_branches(repo, token)
    except Exception as error:  # GitHub/API failures must fail the workflow visibly.
        print(f"Auto-merge failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
