"""Shared contracts, committed snapshots, and scanner orchestration."""
from __future__ import annotations

import fnmatch
import json
import subprocess
import tempfile
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import asdict, dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable


class GateError(Exception):
    """The gate could not complete its checks."""


@dataclass(frozen=True)
class Finding:
    scanner: str
    rule_id: str
    severity: str
    path: str
    line: int
    message: str
    commit: str = ""
    title: str = ""
    recommendation: str = ""
    end_line: int = 0
    column: int = 0
    end_column: int = 0
    context: list[dict] = field(default_factory=list)
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    ecosystem: str = ""
    cvss_score: float | None = None
    cvss_source: str = ""
    reference: str = ""
    context_note: str = ""

    def as_dict(self) -> dict:
        data = asdict(self)
        if self.scanner == "trivy":
            data["context"] = []
            data["context_note"] = ""
        return data


@dataclass
class ScanResult:
    revision: str
    findings: list[Finding] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    dependencies: dict = field(default_factory=dict)

    @property
    def exit_code(self) -> int:
        return 2 if self.errors else int(bool(self.findings))

    def as_dict(self) -> dict:
        return {"revision": self.revision, "status": "error" if self.errors else "fail" if self.findings else "pass",
                "findings": [f.as_dict() for f in self.findings], "skipped": self.skipped, "errors": self.errors,
                "dependencies": self.dependencies}


Checker = Callable[[Path, dict], Iterable[Finding]]
DEFAULT_EXCLUDES = [".git/**", ".venv/**", "venv/**", "node_modules/**", "dist/**", "build/**", "coverage/**", "*.min.js", "*.map"]
DEFAULT_POLICY = {"exclude": DEFAULT_EXCLUDES, "semgrep_configs": ["p/ci"], "max_file_bytes": 1_000_000, "timeout_seconds": 300}


def git(repo: Path, *args: str) -> bytes:
    try:
        proc = subprocess.run(["git", "-C", str(repo), *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise GateError("Git is unavailable or timed out") from exc
    if proc.returncode:
        raise GateError("Git could not read the repository or revision")
    return proc.stdout


def resolve_revision(repo: Path, revision: str) -> str:
    return git(repo, "rev-parse", "--verify", "--end-of-options", f"{revision}^{{commit}}").decode().strip()


def load_policy(repo: Path, config_path: Path | None = None) -> dict:
    path = config_path if config_path is not None else repo / ".security-gate.json"
    if not path.exists():
        if config_path is not None:
            raise GateError("Explicit policy file does not exist")
        return {**DEFAULT_POLICY}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError("Policy file is not valid UTF-8 JSON") from exc
    if not isinstance(data, dict) or set(data) - set(DEFAULT_POLICY):
        raise GateError("Unknown policy keys; migrate prototype rules/custom_rules to Semgrep configuration")
    result = {**DEFAULT_POLICY, **data}
    for key in ("exclude", "semgrep_configs"):
        if not isinstance(result[key], list) or not all(isinstance(x, str) and x for x in result[key]):
            raise GateError(f"{key} must be a list of nonempty strings")
    if not result["semgrep_configs"]:
        raise GateError("At least one Semgrep configuration is required")
    for key in ("max_file_bytes", "timeout_seconds"):
        if type(result[key]) is not int or result[key] < 1:
            raise GateError(f"{key} must be a positive integer")
    return result


def materialize(repo: Path, sha: str, target: Path) -> None:
    """Export regular Git blobs without following symlinks or unpacking archives."""
    for entry in git(repo, "ls-tree", "-rz", "--full-tree", sha).split(b"\0"):
        if not entry:
            continue
        metadata, raw = entry.split(b"\t", 1)
        mode, kind, oid = metadata.split()
        if kind == b"commit":
            raise GateError("Submodules require a separate gate run; cannot claim a complete scan")
        if kind != b"blob" or mode == b"120000":
            continue
        path = raw.decode("utf-8", "strict")
        parts = PurePosixPath(path).parts
        if not parts or any(p in {".", ".."} or p.lower() == ".git" or ":" in p or "\\" in p for p in parts):
            raise GateError("Unsupported Git path in committed tree")
        dest = target.joinpath(*parts)
        if not dest.resolve().is_relative_to(target.resolve()):
            raise GateError("Git path escapes the scan directory")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(git(repo, "cat-file", "blob", oid.decode()))


def scan_revision(repo: Path, revision: str, config_path: Path | None = None,
                  gitleaks: str = "gitleaks", semgrep: str = "semgrep",
                  extra_checkers: Iterable[Checker] = (), trivy: str = "trivy",
                  progress: Callable[[str, str], None] | None = None) -> ScanResult:
    from .scanners import scan_gitleaks, scan_semgrep
    from .reporting import attach_context
    from .dependencies import scan_dependencies

    def emit(stage, status):
        if progress is not None:
            try:
                progress(stage, status)
            except Exception:
                pass  # A display failure must never bypass or cancel security checks.

    emit("prepare", "running")
    try:
        sha = resolve_revision(repo, revision)
    except GateError:
        emit("prepare", "error")
        raise
    result = ScanResult(sha)
    if git(repo, "rev-parse", "--is-shallow-repository").strip() == b"true":
        result.errors.append("History is shallow; fetch complete history before scanning")
        emit("prepare", "error")
        return result
    with tempfile.TemporaryDirectory(prefix="security-gate-") as temp:
        root = Path(temp)
        snapshot = root / "snapshot"
        snapshot.mkdir()
        try:
            materialize(repo, sha, snapshot)
            policy = load_policy(snapshot, config_path)
            for path in snapshot.rglob("*"):
                if path.is_file() and not any(fnmatch.fnmatch(path.relative_to(snapshot).as_posix(), p) for p in policy["exclude"]):
                    if path.stat().st_size > policy["max_file_bytes"]:
                        result.errors.append(f"File exceeds max_file_bytes: {path.relative_to(snapshot).as_posix()}")
        except (GateError, OSError, UnicodeError) as exc:
            result.errors.append(str(exc) if isinstance(exc, GateError) else "Could not export the committed snapshot")
            emit("prepare", "error")
            return result
        emit("prepare", "error" if result.errors else "done")
        workdirs = {name: root / name for name in ("gitleaks", "semgrep", "trivy")}
        for directory in workdirs.values():
            directory.mkdir()
        # Workers only read the committed snapshot and have separate report/config
        # directories. Only this thread modifies the combined result.
        with ThreadPoolExecutor(max_workers=3, thread_name_prefix="security-gate") as pool:
            for name in workdirs:
                emit(name, "running")
            futures = {
                "gitleaks": pool.submit(scan_gitleaks, repo, sha, snapshot, workdirs["gitleaks"], policy, gitleaks),
                "semgrep": pool.submit(scan_semgrep, snapshot, workdirs["semgrep"], policy, semgrep),
                "trivy": pool.submit(scan_dependencies, snapshot, workdirs["trivy"], policy, trivy),
            }
            if progress is not None:
                pending = set(futures.values())
                while pending:
                    completed, pending = wait(pending, timeout=0.1, return_when=FIRST_COMPLETED)
                    for name, future in futures.items():
                        if future in completed:
                            emit(name, "error" if future.exception() is not None else "done")
                    emit("scan", "tick")
            # Every scanner is submitted before waiting. Aggregate in a fixed order
            # so thread scheduling cannot reorder errors or change report output.
            for name, future in futures.items():
                try:
                    findings, details = future.result()
                    result.findings.extend(findings)
                    if name == "trivy":
                        result.dependencies = details
                    else:
                        result.skipped.extend(f"{name}: {s}" for s in details)
                except Exception as exc:
                    detail = str(exc) if isinstance(exc, GateError) else "Scanner failed unexpectedly"
                    result.errors.append(f"{name}: {detail}")
                    if name == "trivy":
                        result.dependencies = {"status": "error", "packages_scanned": 0, "manifests": [], "packages": [], "warnings": [], "severity_counts": {}}
        # The executor joins all workers before extensions, redaction, and cleanup.
        emit("report", "running")
        for checker in extra_checkers:
            try:
                result.findings.extend(checker(snapshot, policy))
            except Exception:
                result.errors.append("Extension checker failed")
        result.findings = attach_context(result.findings, snapshot, sha,
                                         allow_context=not any(e.startswith("gitleaks:") for e in result.errors), repo=repo)
    result.findings.sort(key=lambda f: (f.path, f.line, f.scanner, f.rule_id, f.commit))
    emit("report", "done")
    return result
