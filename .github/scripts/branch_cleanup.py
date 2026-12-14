#!/usr/bin/env python3
"""Delete finished branches so the repository keeps only main and live work.

A branch (never main) is deleted when:
  * it has no open pull request and at least one closed one (merged or
    replaced), or
  * it never had a pull request and its last commit is older than
    STALE_HOURS (an abandoned attempt).
Branches with an open pull request are always kept.
"""
from __future__ import annotations

import json
import os
import sys
from datetime import datetime, timedelta, timezone
from urllib.error import HTTPError
from urllib.parse import quote
from urllib.request import Request, urlopen

API_URL = "https://api.github.com"
STALE_HOURS = int(os.environ.get("STALE_HOURS", "6"))


def call(url: str, token: str, method: str = "GET"):
    request = Request(url, method=method, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urlopen(request, timeout=20) as response:
        payload = response.read()
    return json.loads(payload) if payload else {}


def paged(url: str, token: str):
    page = 1
    while True:
        items = call(f"{url}{'&' if '?' in url else '?'}per_page=100&page={page}", token)
        if not items:
            return
        yield from items
        page += 1


def decide(has_open: bool, has_closed: bool, last_commit: datetime, now: datetime) -> str | None:
    """Return a deletion reason, or None to keep the branch."""
    if has_open:
        return None
    if has_closed:
        return "pull request closed or merged"
    if now - last_commit > timedelta(hours=STALE_HOURS):
        return f"no pull request and no commits for {STALE_HOURS}h"
    return None


def main() -> int:
    token, repo = os.environ["GITHUB_TOKEN"], os.environ["REPO"]
    base = f"{API_URL}/repos/{quote(repo, safe='/')}"
    owner = repo.split("/")[0]
    now = datetime.now(timezone.utc)
    deleted = 0
    for branch in list(paged(f"{base}/branches", token)):
        name = branch["name"]
        if name == "main":
            continue
        pulls = call(f"{base}/pulls?state=all&head={quote(owner)}:{quote(name, safe='')}", token)
        states = {pull["state"] for pull in pulls}
        commit = call(f"{base}/commits/{branch['commit']['sha']}", token)
        when = datetime.fromisoformat(commit["commit"]["committer"]["date"].replace("Z", "+00:00"))
        reason = decide("open" in states, "closed" in states, when, now)
        if reason is None:
            print(f"keep   {name}")
            continue
        try:
            call(f"{base}/git/refs/heads/{quote(name, safe='/')}", token, method="DELETE")
            deleted += 1
            print(f"delete {name} ({reason})")
        except HTTPError as error:
            print(f"failed {name}: HTTP {error.code}", file=sys.stderr)
    print(f"{deleted} branch(es) deleted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
