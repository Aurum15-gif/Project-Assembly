#!/usr/bin/env python3
"""Delete stale pull-request branches and branches already contained in main."""
from __future__ import annotations

import json
import os
import sys
from urllib.parse import quote
from urllib.request import Request, urlopen


API_URL = "https://api.github.com"


def _request_json(
    url: str,
    token: str,
    *,
    method: str = "GET",
    opener=None,
):
    request = Request(
        url,
        method=method,
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {token}",
            "X-GitHub-Api-Version": "2022-11-28",
        },
    )
    open_url = urlopen if opener is None else opener
    with open_url(request, timeout=20) as response:
        payload = response.read()
    return json.loads(payload.decode("utf-8")) if payload else {}


def _all_branches(repo_path: str, token: str, *, api_url: str, opener=None):
    branches = []
    page = 1
    while True:
        batch = _request_json(
            f"{api_url}/repos/{repo_path}/branches?per_page=100&page={page}",
            token,
            opener=opener,
        )
        if not isinstance(batch, list):
            raise RuntimeError("GitHub returned an invalid branch list")
        branches.extend(batch)
        if len(batch) < 100:
            return branches
        page += 1


def delete_merged_branches(
    repo: str,
    token: str,
    *,
    api_url: str = API_URL,
    opener=None,
) -> list[str]:
    """Delete closed-PR branches and PR-less branches fully contained in main.

    Branches with an open PR, protected branches, and PR-less branches that
    contain commits missing from main are retained. A closed PR branch is
    considered obsolete whether the PR was merged or intentionally closed.
    """
    if "/" not in repo:
        raise ValueError("repository must be in owner/name form")
    repo_path = quote(repo, safe="/")
    owner = repo.split("/", 1)[0]
    deleted: list[str] = []

    for branch in _all_branches(repo_path, token, api_url=api_url, opener=opener):
        name = branch.get("name", "")
        if not name or name == "main" or branch.get("protected"):
            continue

        pulls_url = (
            f"{api_url}/repos/{repo_path}/pulls?state=all&per_page=100"
            f"&head={quote(owner, safe='')}:{quote(name, safe='')}"
        )
        pulls = _request_json(pulls_url, token, opener=opener)
        if any(item.get("state") == "open" for item in pulls):
            continue

        if not pulls:
            name_for_compare = quote(name, safe="")
            comparison = _request_json(
                f"{api_url}/repos/{repo_path}/compare/main...{name_for_compare}",
                token,
                opener=opener,
            )
            if comparison.get("ahead_by") != 0:
                continue

        ref_path = quote(name, safe="/")
        _request_json(
            f"{api_url}/repos/{repo_path}/git/refs/heads/{ref_path}",
            token,
            method="DELETE",
            opener=opener,
        )
        deleted.append(name)
    return deleted


def main() -> int:
    repo = os.environ.get("REPO", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if not repo or not token:
        print("REPO and GITHUB_TOKEN are required.", file=sys.stderr)
        return 2
    try:
        deleted = delete_merged_branches(repo, token)
    except Exception as error:
        print(f"Branch cleanup failed: {error}", file=sys.stderr)
        return 1
    print(f"Deleted {len(deleted)} stale branch(es).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
