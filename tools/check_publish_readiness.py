#!/usr/bin/env python3
"""Read-only preflight for publishing this checkout to a GitHub repository.

The checker never authenticates, contacts a remote, changes Git configuration,
creates commits, or pushes. It deliberately redacts remote URLs so embedded
credentials cannot leak into logs or reports.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = Path(".github/workflows/native-validation.yml")
SCP_GITHUB = re.compile(r"^git@github\.com:([^/:]+)/([^/]+?)(?:\.git)?$")


def run_git(root: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args], cwd=root, text=True, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, check=False,
    )


def parse_github_remote(raw: str) -> tuple[str | None, str | None]:
    """Return (normalized owner/repo, error); never return the raw URL."""
    candidate = raw.strip()
    if not candidate:
        return None, "remote URL is empty"

    scp = SCP_GITHUB.fullmatch(candidate)
    if scp:
        owner, repo = scp.groups()
        if repo.endswith(".git"):
            repo = repo[:-4]
        if not owner or not repo or repo in (".", ".."):
            return None, "GitHub SSH remote must identify owner/repository"
        return f"{owner}/{repo}".lower(), None

    try:
        parsed = urlsplit(candidate)
    except ValueError:
        return None, "remote URL is malformed"

    if parsed.scheme not in ("https", "ssh"):
        return None, "remote is not an HTTPS or SSH GitHub URL"
    if parsed.hostname != "github.com":
        return None, "remote host is not github.com"
    if parsed.password is not None:
        return None, "credentials embedded in remote URL are not permitted"
    if parsed.scheme == "https" and parsed.username is not None:
        return None, "credentials embedded in remote URL are not permitted"
    if parsed.scheme == "ssh" and parsed.username not in (None, "git"):
        return None, "SSH GitHub remotes must use the git account"
    try:
        port = parsed.port
    except ValueError:
        return None, "remote URL contains an invalid port"
    if port is not None or parsed.query or parsed.fragment:
        return None, "remote URL contains unsupported port, query, or fragment"

    path = parsed.path.strip("/")
    parts = path.split("/")
    if len(parts) != 2 or not all(parts):
        return None, "GitHub remote must identify exactly owner/repository"
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[:-4]
    if not owner or not repo or any(ch in owner + repo for ch in "\\%\x00"):
        return None, "GitHub remote contains an invalid owner or repository"
    return f"{owner}/{repo}".lower(), None


def _remote_urls(root: Path, *, push: bool = False) -> tuple[list[str], str | None]:
    args = ["remote", "get-url", "--all"]
    if push:
        args = ["remote", "get-url", "--push", "--all"]
    result = run_git(root, *args, "origin")
    if result.returncode != 0:
        message = result.stderr.strip().splitlines()
        return [], message[-1] if message else "origin URL could not be read"
    return [line.strip() for line in result.stdout.splitlines() if line.strip()], None


def probe_github_read_access(remote_url: str, timeout_seconds: int) -> dict[str, Any]:
    """Perform an opt-in, read-only GitHub ref query without exposing errors."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if remote_url.startswith("git@github.com:") or remote_url.startswith("ssh://"):
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes -o ConnectTimeout=5"
    try:
        result = subprocess.run(
            ["git", "ls-remote", "--heads", remote_url],
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            check=False,
            timeout=timeout_seconds,
            env=env,
        )
    except subprocess.TimeoutExpired:
        return {
            "checked": True,
            "reachable": False,
            "ref_count": 0,
            "timeout_seconds": timeout_seconds,
            "failure_reason": "GitHub remote read-access check timed out",
        }
    except OSError:
        return {
            "checked": True,
            "reachable": False,
            "ref_count": 0,
            "timeout_seconds": timeout_seconds,
            "failure_reason": "Git could not start the remote read-access check",
        }

    if result.returncode != 0:
        return {
            "checked": True,
            "reachable": False,
            "ref_count": 0,
            "timeout_seconds": timeout_seconds,
            "failure_reason": "GitHub remote could not be read (network, repository, or credentials)",
        }

    refs = [line for line in result.stdout.splitlines() if line.strip()]
    return {
        "checked": True,
        "reachable": True,
        "ref_count": len(refs),
        "timeout_seconds": timeout_seconds,
        "failure_reason": None,
    }


def collect_report(
    root: Path = ROOT, *, check_remote: bool = False, remote_timeout: int = 15
) -> dict[str, Any]:
    root = root.resolve()
    problems: list[str] = []

    git_root = run_git(root, "rev-parse", "--show-toplevel")
    if git_root.returncode != 0:
        return {
            "schema_version": 1,
            "ready": False,
            "repository": None,
            "branch": None,
            "commit": None,
            "working_tree_clean": False,
            "workflow_present_and_tracked": False,
            "origin": {"fetch_count": 0, "push_count": 0, "valid": False},
            "blocking_reasons": ["directory is not inside a Git working tree"],
            "network_checked": False,
            "remote_access_checked": False,
            "remote_accessible": None,
            "remote_probe": {"checked": False, "reachable": None, "failure_reason": "not requested"},
            "authentication_checked": False,
            "push_performed": False,
        }

    actual_root = Path(git_root.stdout.strip()).resolve()
    branch_result = run_git(actual_root, "symbolic-ref", "--quiet", "--short", "HEAD")
    branch = branch_result.stdout.strip() if branch_result.returncode == 0 else None
    if not branch:
        problems.append("HEAD is detached; check out the branch intended for publication")

    commit_result = run_git(actual_root, "rev-parse", "--verify", "HEAD")
    commit = commit_result.stdout.strip() if commit_result.returncode == 0 else None
    if not commit:
        problems.append("HEAD does not resolve to a commit")

    status_result = run_git(actual_root, "status", "--porcelain=v1", "--untracked-files=all")
    clean = status_result.returncode == 0 and not status_result.stdout.strip()
    if status_result.returncode != 0:
        problems.append("Git working-tree status could not be read")
    elif not clean:
        changed_count = len(status_result.stdout.splitlines())
        problems.append(f"working tree is not clean ({changed_count} changed or untracked path(s))")

    workflow_path = actual_root / WORKFLOW
    tracked_result = run_git(actual_root, "ls-files", "--error-unmatch", str(WORKFLOW))
    workflow_ready = workflow_path.is_file() and tracked_result.returncode == 0
    if not workflow_ready:
        problems.append("native-validation workflow is missing or not tracked by Git")

    fetch_urls, fetch_error = _remote_urls(actual_root)
    push_urls, push_error = _remote_urls(actual_root, push=True)
    fetch_repo: str | None = None
    push_repo: str | None = None
    remote_errors: list[str] = []

    if fetch_error:
        remote_errors.append("origin fetch URL is not configured or unreadable")
    elif len(fetch_urls) != 1:
        remote_errors.append(f"origin must have exactly one fetch URL (found {len(fetch_urls)})")
    else:
        fetch_repo, error = parse_github_remote(fetch_urls[0])
        if error:
            remote_errors.append(f"origin fetch URL: {error}")

    if push_error:
        remote_errors.append("origin push URL is not configured or unreadable")
    elif len(push_urls) != 1:
        remote_errors.append(f"origin must have exactly one push URL (found {len(push_urls)})")
    else:
        push_repo, error = parse_github_remote(push_urls[0])
        if error:
            remote_errors.append(f"origin push URL: {error}")

    if fetch_repo and push_repo and fetch_repo != push_repo:
        remote_errors.append("origin fetch and push URLs refer to different GitHub repositories")

    remote_valid = not remote_errors and bool(fetch_repo and push_repo and fetch_repo == push_repo)
    if not remote_valid:
        problems.extend(remote_errors or ["origin does not identify one matching GitHub repository"])

    remote_probe: dict[str, Any] = {
        "checked": False,
        "reachable": None,
        "ref_count": 0,
        "timeout_seconds": remote_timeout,
        "failure_reason": "not requested",
    }
    if check_remote:
        if remote_valid and fetch_urls:
            remote_probe = probe_github_read_access(fetch_urls[0], remote_timeout)
            if not remote_probe["reachable"]:
                problems.append(remote_probe["failure_reason"] or "GitHub remote read-access check failed")
        else:
            remote_probe["failure_reason"] = "skipped because origin is not a valid GitHub remote"

    return {
        "schema_version": 1,
        "ready": not problems,
        "repository": fetch_repo if remote_valid else None,
        "branch": branch,
        "commit": commit,
        "working_tree_clean": clean,
        "workflow_present_and_tracked": workflow_ready,
        "origin": {
            "fetch_count": len(fetch_urls),
            "push_count": len(push_urls),
            "fetch_is_github": fetch_repo is not None,
            "push_is_github": push_repo is not None,
            "fetch_push_match": bool(fetch_repo and push_repo and fetch_repo == push_repo),
            "valid": remote_valid,
            "raw_urls_redacted": True,
        },
        "blocking_reasons": problems,
        "network_checked": bool(remote_probe["checked"]),
        "remote_access_checked": bool(remote_probe["checked"]),
        "remote_accessible": remote_probe["reachable"],
        "remote_probe": remote_probe,
        "authentication_checked": False,
        "push_performed": False,
    }


def render_text(report: dict[str, Any]) -> str:
    lines = [
        "Project Assembly publication readiness",
        f"Ready: {'YES' if report['ready'] else 'NO'}",
        f"Branch: {report.get('branch') or 'unavailable'}",
        f"Commit: {report.get('commit') or 'unavailable'}",
        f"GitHub repository: {report.get('repository') or 'not identified'}",
        f"Working tree clean: {'yes' if report.get('working_tree_clean') else 'no'}",
        f"Workflow tracked: {'yes' if report.get('workflow_present_and_tracked') else 'no'}",
        (
            "GitHub remote read access: "
            + ("YES" if report.get("remote_accessible") else "NO")
            if report.get("remote_access_checked")
            else "GitHub remote read-access check: NOT PERFORMED"
        ),
        "Remote write permission: NOT CHECKED",
        "Push: NOT PERFORMED",
    ]
    if report["blocking_reasons"]:
        lines.append("Blocking reasons:")
        lines.extend(f"- {reason}" for reason in report["blocking_reasons"])
    else:
        lines.append("Next step: configure credentials for the identified GitHub repository, review the diff, then push explicitly.")
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT, help="working-tree path (default: project root)")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, default=None, help="optional report output path")
    parser.add_argument(
        "--check-remote", action="store_true",
        help="opt in to a bounded, read-only git ls-remote access check",
    )
    parser.add_argument(
        "--remote-timeout", type=int, default=15, metavar="SECONDS",
        help="read-access probe timeout (1-60 seconds; default: 15)",
    )
    args = parser.parse_args()
    if not 1 <= args.remote_timeout <= 60:
        parser.error("--remote-timeout must be between 1 and 60 seconds")

    report = collect_report(args.repo, check_remote=args.check_remote, remote_timeout=args.remote_timeout)
    output = json.dumps(report, indent=2, sort_keys=True) + "\n" if args.format == "json" else render_text(report)
    if args.output:
        destination = args.output.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0 if report["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
