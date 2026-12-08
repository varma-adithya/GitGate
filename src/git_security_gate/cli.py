"""Command line interface and local Git hook integration."""

from __future__ import annotations

import argparse
import json
import stat
import sys
from pathlib import Path

from .core import GateError, git, load_policy, scan_revision


def _report(repo: Path, revision: str, config: Path | None, output: str) -> int:
    policy = load_policy(repo, config)
    findings, skipped = scan_revision(repo, revision, policy)
    if output == "json":
        print(json.dumps({"revision": revision, "findings": [f.as_dict() for f in findings], "skipped": skipped}, indent=2))
    else:
        for finding in findings:
            print(f"{finding.path}:{finding.line}: {finding.rule_id} {finding.message}")
        for item in skipped:
            print(f"skipped: {item}", file=sys.stderr)
        if not findings and not skipped:
            print(f"Security gate passed: {revision}")
    # Oversized files are a policy failure; a push must not evade checks by adding one.
    return 1 if findings or any("exceeds max_file_bytes" in s for s in skipped) else 0


def _install_hook(repo: Path) -> int:
    hooks = git(repo, "rev-parse", "--git-path", "hooks").decode().strip()
    hook_dir = Path(hooks)
    if not hook_dir.is_absolute():
        hook_dir = repo / hook_dir
    hook_dir.mkdir(parents=True, exist_ok=True)
    hook = hook_dir / "pre-push"
    if hook.exists():
        raise GateError(f"Hook already exists: {hook}. Add 'git-security-gate pre-push' to it manually.")
    hook.write_text("#!/bin/sh\nexec git-security-gate pre-push --repo .\n", encoding="utf-8", newline="\n")
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    print(f"Installed {hook}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check a Git revision against security policy")
    sub = parser.add_subparsers(dest="command", required=True)
    check = sub.add_parser("check", help="Scan one committed revision")
    check.add_argument("--repo", type=Path, default=Path.cwd())
    check.add_argument("--revision", default="HEAD")
    check.add_argument("--config", type=Path)
    check.add_argument("--format", choices=("text", "json"), default="text")
    push = sub.add_parser("pre-push", help="Git pre-push hook: scan every pushed local revision")
    push.add_argument("--repo", type=Path, default=Path.cwd())
    push.add_argument("--config", type=Path)
    push.add_argument("--format", choices=("text", "json"), default="text")
    install = sub.add_parser("install-hook", help="Install a local pre-push hook")
    install.add_argument("--repo", type=Path, default=Path.cwd())
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    try:
        git(repo, "rev-parse", "--show-toplevel")
        if args.command == "check":
            return _report(repo, args.revision, args.config, args.format)
        if args.command == "install-hook":
            return _install_hook(repo)
        revisions = set()
        for raw in sys.stdin:
            fields = raw.split()
            if len(fields) != 4:
                raise GateError("Expected four fields on each pre-push input line")
            local_ref, local_sha, remote_ref, remote_sha = fields
            if not set(local_sha) == {"0"}:  # deletion has no tree to scan
                revisions.add(local_sha)
        results = [_report(repo, revision, args.config, args.format) for revision in sorted(revisions)]
        return int(any(results))
    except GateError as exc:
        print(f"Security gate error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
