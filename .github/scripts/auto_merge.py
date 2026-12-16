#!/usr/bin/env python3
"""Merge the PR whose exact head passed native validation, without gh CLI."""
from __future__ import annotations

import json
import os
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen


API_URL = "https://api.github.com"
REQUIRED_FORMAL_CHECK = "Machine-checked Lean proofs and axiom audit"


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
    """Merge only an open, ready PR whose exact head passed native and formal CI."""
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
    proof_checks = [
        check for check in check_data.get("check_runs", [])
        if check.get("name") == REQUIRED_FORMAL_CHECK
    ]
    if not proof_checks:
        print(f"#{number} has no {REQUIRED_FORMAL_CHECK!r} check on {head_sha}; skipping.")
        return "missing-formal-check"
    latest_proof_check = max(proof_checks, key=lambda check: check.get("id", 0) or 0)
    if latest_proof_check.get("status") != "completed" or latest_proof_check.get("conclusion") != "success":
        print(f"#{number} formal verification check is not successful on {head_sha}; skipping.")
        return "formal-check-not-success"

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


def main() -> int:
    repo = os.environ.get("REPO", "")
    head_sha = os.environ.get("HEAD_SHA", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not repo or not head_sha or not token:
        print("REPO, HEAD_SHA, and GITHUB_TOKEN are required.", file=sys.stderr)
        return 2
    try:
        merge_passing_pull_request(repo, head_sha, token)
    except Exception as error:  # GitHub/API failures must fail the workflow visibly.
        print(f"Auto-merge failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
