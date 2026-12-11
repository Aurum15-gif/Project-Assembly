#!/usr/bin/env python3
"""Create a conservative, read-only GitHub publication plan.

The command never runs git push, changes refs, updates remotes, fetches objects,
or checks write permission. It queries only the exact target branch and tag
with git ls-remote, then emits an atomic, exact-ref creation plan for human review.
Empty expected-value leases prevent a ref created after the probe from being
silently fast-forwarded or replaced when the reviewed command is later run.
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

from check_publish_readiness import _remote_urls, collect_report, parse_github_remote, run_git

ROOT = Path(__file__).resolve().parents[1]
HASH_RE = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")
BRANCH_RE = re.compile(r"^work/(milestone-[0-9]+-[A-Za-z0-9][A-Za-z0-9._-]*)$")


def probe_publication_refs(
    remote_url: str, ref_names: list[str], timeout_seconds: int
) -> dict[str, Any]:
    """Read only the requested refs, suppressing raw remote error details."""
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    if remote_url.startswith("git@github.com:") or remote_url.startswith("ssh://"):
        env["GIT_SSH_COMMAND"] = "ssh -o BatchMode=yes -o ConnectTimeout=5"

    try:
        result = subprocess.run(
            ["git", "ls-remote", "--refs", remote_url, *ref_names],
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
            "refs": {},
            "timeout_seconds": timeout_seconds,
            "failure_reason": "GitHub publication-target query timed out",
        }
    except OSError:
        return {
            "checked": True,
            "reachable": False,
            "refs": {},
            "timeout_seconds": timeout_seconds,
            "failure_reason": "Git could not start the publication-target query",
        }

    if result.returncode != 0:
        return {
            "checked": True,
            "reachable": False,
            "refs": {},
            "timeout_seconds": timeout_seconds,
            "failure_reason": "GitHub publication targets could not be read (network, repository, or credentials)",
        }

    expected = set(ref_names)
    refs: dict[str, str] = {}
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != 2 or not HASH_RE.fullmatch(fields[0]):
            return {
                "checked": True,
                "reachable": False,
                "refs": {},
                "timeout_seconds": timeout_seconds,
                "failure_reason": "GitHub returned an invalid publication-target ref response",
            }
        object_id, ref_name = fields
        if ref_name not in expected or ref_name in refs:
            return {
                "checked": True,
                "reachable": False,
                "refs": {},
                "timeout_seconds": timeout_seconds,
                "failure_reason": "GitHub returned an unexpected or duplicate publication-target ref",
            }
        refs[ref_name] = object_id

    return {
        "checked": True,
        "reachable": True,
        "refs": refs,
        "timeout_seconds": timeout_seconds,
        "failure_reason": None,
    }


def _blocked(
    base: dict[str, Any], reasons: list[str], *, timeout_seconds: int,
    tag: str | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "status": "BLOCKED",
        "ready": False,
        "branch": base.get("branch"),
        "commit": base.get("commit"),
        "tag": tag,
        "remote_repository": base.get("repository"),
        "remote_query_checked": False,
        "remote_ref_count": 0,
        "remote_branch_state": "unknown",
        "remote_tag_state": "unknown",
        "branch_push_required": None,
        "tag_push_required": None,
        "push_argv": None,
        "push_command_performed": False,
        "write_permission_checked": False,
        "timeout_seconds": timeout_seconds,
        "blocking_reasons": reasons,
        "remote_urls_redacted": True,
    }


def collect_publish_plan(
    root: Path = ROOT, *, timeout_seconds: int = 15, tag_override: str | None = None
) -> dict[str, Any]:
    """Build a non-executing plan for exactly one branch and one milestone tag."""
    if not 1 <= timeout_seconds <= 60:
        raise ValueError("timeout_seconds must be between 1 and 60")

    root = root.resolve()
    base = collect_report(root, check_remote=False)
    branch = base.get("branch")
    branch_match = BRANCH_RE.fullmatch(branch or "")
    derived_tag = branch_match.group(1) if branch_match else None
    tag = tag_override or derived_tag
    if not base["ready"]:
        return _blocked(
            base,
            [*base["blocking_reasons"], "publication plan requires a clean checkout and one matching GitHub origin"],
            timeout_seconds=timeout_seconds,
            tag=tag,
        )

    commit = base.get("commit")
    if not branch or not commit:
        return _blocked(
            base, ["current branch and commit could not be resolved"],
            timeout_seconds=timeout_seconds, tag=tag_override,
        )

    if not branch_match:
        return _blocked(
            base,
            ["publication branch must use work/milestone-N-name format"],
            timeout_seconds=timeout_seconds,
            tag=tag,
        )

    tag_ref = f"refs/tags/{tag}"
    branch_ref = f"refs/heads/{branch}"
    ref_check = run_git(root, "check-ref-format", tag_ref)
    if ref_check.returncode != 0:
        return _blocked(
            base, ["milestone tag name is not a valid Git ref"],
            timeout_seconds=timeout_seconds, tag=tag,
        )

    local_tag_result = run_git(root, "rev-parse", "--verify", tag_ref)
    local_tag_commit_result = run_git(root, "rev-parse", "--verify", f"{tag_ref}^{{}}")
    if local_tag_result.returncode != 0 or local_tag_commit_result.returncode != 0:
        return _blocked(
            base, [f"required local milestone tag is missing: {tag}"],
            timeout_seconds=timeout_seconds, tag=tag,
        )
    local_tag_object = local_tag_result.stdout.strip()
    local_tag_commit = local_tag_commit_result.stdout.strip()
    if local_tag_commit != commit:
        return _blocked(
            base, ["milestone tag does not resolve to the current HEAD commit"],
            timeout_seconds=timeout_seconds, tag=tag,
        )

    fetch_urls, fetch_error = _remote_urls(root)
    if fetch_error or len(fetch_urls) != 1:
        return _blocked(
            base, ["exactly one GitHub origin fetch URL is required"],
            timeout_seconds=timeout_seconds, tag=tag,
        )
    parsed_repo, parse_error = parse_github_remote(fetch_urls[0])
    if parse_error or parsed_repo != base.get("repository"):
        return _blocked(
            base, ["origin fetch URL failed the GitHub repository identity check"],
            timeout_seconds=timeout_seconds, tag=tag,
        )

    remote = probe_publication_refs(
        fetch_urls[0], [branch_ref, tag_ref], timeout_seconds
    )
    if not remote["reachable"]:
        return _blocked(
            base, [remote["failure_reason"] or "remote publication targets could not be read"],
            timeout_seconds=timeout_seconds, tag=tag,
        )

    remote_refs = remote["refs"]
    remote_branch_oid = remote_refs.get(branch_ref)
    remote_tag_oid = remote_refs.get(tag_ref)
    branch_state = "absent" if remote_branch_oid is None else (
        "same_commit" if remote_branch_oid == commit else "conflict"
    )
    tag_state = "absent" if remote_tag_oid is None else (
        "same_tag_object" if remote_tag_oid == local_tag_object else "conflict"
    )

    conflicts: list[str] = []
    if branch_state == "conflict":
        conflicts.append(
            "remote branch already exists at a different commit; no automatic update is planned"
        )
    if tag_state == "conflict":
        conflicts.append(
            "remote milestone tag already exists with a different tag object; tag replacement is forbidden"
        )
    if conflicts:
        return {
            "schema_version": 1,
            "status": "BLOCKED",
            "ready": False,
            "branch": branch,
            "commit": commit,
            "tag": tag,
            "remote_repository": parsed_repo,
            "remote_query_checked": True,
            "remote_ref_count": len(remote_refs),
            "remote_branch_state": branch_state,
            "remote_tag_state": tag_state,
            "branch_push_required": None,
            "tag_push_required": None,
            "push_argv": None,
            "push_command_performed": False,
            "write_permission_checked": False,
            "timeout_seconds": timeout_seconds,
            "blocking_reasons": conflicts,
            "remote_urls_redacted": True,
        }

    branch_push_required = branch_state == "absent"
    tag_push_required = tag_state == "absent"
    if not branch_push_required and not tag_push_required:
        status = "ALREADY_PUBLISHED"
        push_argv = None
    else:
        status = "READY_FOR_REVIEW"
        # Treat publication as one transaction and as create-only compare-and-swap.
        # An empty lease expectation means the target ref must still be absent at
        # push time. This closes the read/probe-to-push race in which a newly
        # created ancestor branch could otherwise be fast-forwarded by a normal
        # non-force push. The lease never authorizes overwriting an existing ref.
        push_argv = ["git", "push", "--atomic", "--porcelain", "--no-follow-tags"]
        if branch_push_required:
            push_argv.append(f"--force-with-lease={branch_ref}:")
        if tag_push_required:
            push_argv.append(f"--force-with-lease={tag_ref}:")
        push_argv.append("origin")
        if branch_push_required:
            push_argv.append(f"HEAD:{branch_ref}")
        if tag_push_required:
            push_argv.append(tag_ref)

    return {
        "schema_version": 1,
        "status": status,
        "ready": True,
        "branch": branch,
        "commit": commit,
        "tag": tag,
        "remote_repository": parsed_repo,
        "remote_query_checked": True,
        "remote_ref_count": len(remote_refs),
        "remote_branch_state": branch_state,
        "remote_tag_state": tag_state,
        "branch_push_required": branch_push_required,
        "tag_push_required": tag_push_required,
        "push_argv": push_argv,
        "push_command_performed": False,
        "write_permission_checked": False,
        "timeout_seconds": timeout_seconds,
        "blocking_reasons": [],
        "remote_urls_redacted": True,
    }


def render_text(plan: dict[str, Any]) -> str:
    lines = [
        "Project Assembly safe publication plan",
        f"Status: {plan['status']}",
        f"Ready for human review: {'YES' if plan['ready'] else 'NO'}",
        f"GitHub repository: {plan.get('remote_repository') or 'not identified'}",
        f"Branch: {plan.get('branch') or 'unavailable'}",
        f"Commit: {plan.get('commit') or 'unavailable'}",
        f"Milestone tag: {plan.get('tag') or 'unavailable'}",
        f"Remote branch: {plan['remote_branch_state']}",
        f"Remote tag: {plan['remote_tag_state']}",
        f"Read-only remote query: {'YES' if plan['remote_query_checked'] else 'NOT PERFORMED'}",
        "Write permission: NOT CHECKED",
        "Push performed: NO",
    ]
    if plan.get("push_argv"):
        lines.append("Exact atomic, create-only command for human review (not executed):")
        lines.append("  " + " ".join(plan["push_argv"]))
        lines.append("Each missing ref has an empty expected-value lease; if it appears before push, the transaction is rejected.")
    elif plan["status"] == "ALREADY_PUBLISHED":
        lines.append("No push is required; both target refs already match this checkpoint.")
    if plan["blocking_reasons"]:
        lines.append("Blocking reasons:")
        lines.extend(f"- {reason}" for reason in plan["blocking_reasons"])
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", type=Path, default=ROOT, help="working-tree path")
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--output", type=Path, default=None, help="optional report output path")
    parser.add_argument("--remote-timeout", type=int, default=15, metavar="SECONDS")
    parser.add_argument("--tag", default=None, help="explicit milestone tag (default: derive from work/milestone-N-name branch)")
    args = parser.parse_args()
    if not 1 <= args.remote_timeout <= 60:
        parser.error("--remote-timeout must be between 1 and 60 seconds")

    plan = collect_publish_plan(args.repo, timeout_seconds=args.remote_timeout, tag_override=args.tag)
    output = json.dumps(plan, indent=2, sort_keys=True) + "\n" if args.format == "json" else render_text(plan)
    if args.output:
        destination = args.output.expanduser().resolve()
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0 if plan["ready"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
