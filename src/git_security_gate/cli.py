"""Command line interface and local Git hook integration."""

from __future__ import annotations

import argparse
import json
import re
import shlex
import shutil
import stat
import sys
from pathlib import Path

from .core import GateError, ScanResult, git, scan_revision
from .terminal import TerminalColors
from .progress import ScanProgress


def _scan_with_progress(repo, revision, args):
    with ScanProgress(mode=args.progress, color=args.color, enabled=args.format == "text") as indicator:
        options = {"trivy": args.trivy}
        if indicator.active:
            options["progress"] = indicator.update
        return scan_revision(repo, revision, args.config, args.gitleaks, args.semgrep, **options)


def _report(results: list[ScanResult], output: str, color: str = "auto") -> int:
    code = max((r.exit_code for r in results), default=0)
    if output == "json":
        print(json.dumps({"schema_version": 1, "exit_code": code, "scans": [r.as_dict() for r in results]}, indent=2))
    else:
        colors = TerminalColors(sys.stdout, color)
        error_colors = TerminalColors(sys.stderr, color)
        for result in results:
            for finding in result.findings:
                location = f"{finding.path}:{finding.line}" if finding.line else f"{finding.path} (line unavailable)"
                if finding.column:
                    location += f":{finding.column}"
                severity_style = {"critical": "highlight", "high": "error", "medium": "warning", "low": "location",
                                  "unknown": "warning", "warning": "warning", "info": "location"}.get(finding.severity.lower(), "error")
                print("\n" + colors.paint(location, "location") + ": " +
                      colors.paint(finding.title or "Security finding", severity_style) + " " +
                      colors.paint(f"[{finding.scanner}/{finding.rule_id}]", "muted"))
                if finding.package:
                    score = f" | CVSS: {finding.cvss_score:g} ({finding.cvss_source})" if finding.cvss_score is not None else " | CVSS: unavailable"
                    print(colors.paint(f"  Severity: {finding.severity.upper()}{score}", severity_style))
                    print(f"  Package: {finding.package} {finding.installed_version} ({finding.ecosystem})")
                    if finding.reference:
                        print(f"  Advisory: {finding.reference}")
                if finding.commit:
                    print(colors.paint(f"  Commit: {finding.commit[:12]} (line numbers refer to this committed version)", "muted"))
                print(colors.paint(f"  Why: {finding.message}", "warning"))
                if finding.recommendation:
                    print(colors.paint(f"  Fix: {finding.recommendation}", "fix"))
                if finding.context and finding.scanner != "trivy":
                    print(colors.paint("  Committed source (file line numbers; sensitive values redacted):", "label"))
                    for row in finding.context:
                        marker = ">" if row["highlight"] else " "
                        line = f"  {marker} {row['line']:4} | {row['code']}"
                        print(colors.paint(line, "highlight" if row["highlight"] else "muted"))
                if finding.context_note and finding.scanner != "trivy":
                    print(colors.paint(f"  Preview: {finding.context_note}", "muted"))
                elif finding.scanner == "gitleaks":
                    print(colors.paint("  Code hidden to avoid exposing credentials; open the file at the commit shown.", "muted"))
            for error in result.errors:
                print(error_colors.paint(f"Security gate error: {error}", "error"), file=sys.stderr)
            if result.dependencies:
                coverage = result.dependencies
                print(colors.paint(f"\nDependency coverage: {coverage['status']} | {coverage.get('packages_scanned', 0)} package versions checked", "label"))
                counts = coverage.get("severity_counts", {})
                if any(counts.values()):
                    print("  Vulnerabilities: " + " | ".join(f"{severity.upper()}: {count}" for severity, count in counts.items()))
                elif coverage.get("packages_scanned", 0) > 0 and coverage["status"] in {"complete", "partial"}:
                    print("  No known vulnerabilities found in the package versions checked.")
                elif coverage["status"] in {"complete", "partial"}:
                    print("  No package versions were assessed for known vulnerabilities.")
                for note in coverage.get("notes", []):
                    print(f"  Dependency note: {note}")
                packages = coverage.get("packages", [])
                for package in packages[:20]:
                    level = package["highest_severity"]
                    label = "NO KNOWN VULNS" if level == "none_reported" else level.upper()
                    style = {"critical": "highlight", "high": "error", "medium": "warning", "low": "location", "unknown": "warning"}.get(level, "muted")
                    print("  " + package["name"] + " " + package["version"] + " | " + colors.paint(label, style) +
                          f" | {package['vulnerability_count']} advisories | {package['path']}")
                if len(packages) > 20:
                    print(f"  {len(packages) - 20} more package versions are available in the JSON report.")
                for warning in coverage.get("warnings", []):
                    print(colors.paint(f"  Coverage note: {warning}", "warning"))
            summary = f"Security gate {result.as_dict()['status']}: {result.revision} ({len(result.findings)} findings)"
            print("\n" + colors.paint(summary, "success" if result.exit_code == 0 else "error"))
        if not results:
            print(colors.paint("No revisions to scan (deletion-only or empty push)", "muted"))
    return code


def _install_hook(repo: Path, gitleaks: str = "gitleaks", semgrep: str = "semgrep", trivy: str = "trivy") -> int:
    hooks = git(repo, "rev-parse", "--git-path", "hooks").decode().strip()
    hook_dir = Path(hooks)
    if not hook_dir.is_absolute():
        hook_dir = repo / hook_dir
    hook_dir.mkdir(parents=True, exist_ok=True)
    hook = hook_dir / "pre-push"
    if hook.exists() or hook.is_symlink():
        raise GateError(f"Hook already exists: {hook}. Add 'git-security-gate pre-push' to it manually.")
    resolved = []
    for executable in (gitleaks, semgrep, trivy):
        found = shutil.which(executable)
        if found is None:
            suffix = ".exe" if sys.platform == "win32" else ""
            sibling = Path(sys.executable).parent / f"{executable}{suffix}"
            found = str(sibling) if sibling.is_file() else None
        if found is None:
            raise GateError("Install all three scanners before installing the hook, or pass their executable paths")
        resolved.append(str(Path(found).resolve()).replace("\\", "/"))
    # Bind to the installed interpreter so GUI Git clients need no activated venv.
    invocation = " ".join(shlex.quote(s) for s in [sys.executable.replace("\\", "/"), "-m", "git_security_gate", "pre-push", "--repo", ".",
                                                "--gitleaks", resolved[0], "--semgrep", resolved[1], "--trivy", resolved[2]])
    hook.write_text(f"#!/bin/sh\nexec {invocation}\n", encoding="utf-8", newline="\n")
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
    for command in (check, push):
        command.add_argument("--progress", choices=("auto", "always", "never"), default="auto", help="Live step progress on stderr (disabled for JSON)")
        command.add_argument("--color", choices=("auto", "always", "never"), default="auto", help="Terminal color mode (JSON is always plain)")
        command.add_argument("--gitleaks", default="gitleaks", help="Gitleaks executable path")
        command.add_argument("--semgrep", default="semgrep", help="Semgrep executable path")
        command.add_argument("--trivy", default="trivy", help="Trivy executable path for dependency checks")
    install = sub.add_parser("install-hook", help="Install a local pre-push hook")
    install.add_argument("--repo", type=Path, default=Path.cwd())
    install.add_argument("--gitleaks", default="gitleaks", help="Gitleaks executable path to bind into hook")
    install.add_argument("--semgrep", default="semgrep", help="Semgrep executable path to bind into hook")
    install.add_argument("--trivy", default="trivy", help="Trivy executable path to bind into hook")
    args = parser.parse_args(argv)
    repo = args.repo.resolve()
    try:
        repo = Path(git(repo, "rev-parse", "--show-toplevel").decode().strip()).resolve()
        if args.command == "check":
            return _report([_scan_with_progress(repo, args.revision, args)], args.format, args.color)
        if args.command == "install-hook":
            return _install_hook(repo, args.gitleaks, args.semgrep, args.trivy)
        revisions = set()
        for raw in sys.stdin:
            fields = raw.split()
            if len(fields) != 4:
                raise GateError("Expected four fields on each pre-push input line")
            local_ref, local_sha, remote_ref, remote_sha = fields
            if not re.fullmatch(r"(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})", local_sha):
                raise GateError("Invalid local commit ID in pre-push input")
            if set(local_sha) != {"0"}:  # deletion has no tree to scan
                revisions.add(local_sha)
        results = []
        for revision in sorted(revisions):
            try:
                results.append(_scan_with_progress(repo, revision, args))
            except GateError as exc:
                results.append(ScanResult(revision, errors=[str(exc)]))
        return _report(results, args.format, args.color)
    except GateError as exc:
        if getattr(args, "format", "text") == "json":
            return _report([ScanResult(getattr(args, "revision", ""), errors=[str(exc)])], "json", args.color)
        colors = TerminalColors(sys.stderr, getattr(args, "color", "auto"))
        print(colors.paint(f"Security gate error: {exc}", "error"), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
