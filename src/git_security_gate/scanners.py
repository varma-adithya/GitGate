"""External scanner adapters. Raw source and secret fields never leave this module."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path, PureWindowsPath

from .core import Finding, GateError

GITLEAKS_VERSION = "8.30.1"
SEMGREP_VERSION = "1.188.0"
_IS_WINDOWS = os.name == "nt"


def _run_bounded(command: list[str], **kwargs) -> subprocess.CompletedProcess:
    if not _IS_WINDOWS:
        return subprocess.run(command, **kwargs)
    timeout = kwargs.pop("timeout")
    # Windows launcher executables can leave children holding the output pipes.
    # Kill the exact process tree before draining pipes after a timeout.
    process = subprocess.Popen(command, **kwargs)
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            taskkill = PureWindowsPath(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
            subprocess.run([str(taskkill),
                            "/PID", str(process.pid), "/T", "/F"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL, timeout=5)
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            process.kill()
            try:
                process.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                # Windows communicate uses reader threads; closing their streams
                # can itself block while a surviving child owns a pipe handle.
                pass
        raise
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)


def run(command: list[str], cwd: Path, timeout: int) -> subprocess.CompletedProcess:
    executable = shutil.which(command[0])
    if executable is None:
        raise GateError("Scanner executable not found; install the pinned scanner version")
    executable = str(Path(executable).resolve())
    env = {k: v for k, v in os.environ.items() if not k.startswith(("GITLEAKS_", "SEMGREP_", "TRIVY_"))}
    with tempfile.TemporaryDirectory(prefix="security-gate-runtime-") as runtime:
        env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                    "SEMGREP_LOG_FILE": str(Path(runtime) / "semgrep.log"),
                    "SEMGREP_SETTINGS_FILE": str(Path(runtime) / "settings.yml"),
                    "SEMGREP_VERSION_CACHE_PATH": str(Path(runtime) / "version")})
        try:
            return _run_bounded([executable, *command[1:]], cwd=cwd, env=env, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            raise GateError("Scanner timed out") from exc
        except OSError as exc:
            raise GateError("Scanner could not be started") from exc


def check_version(executable: str, name: str, expected: str, cwd: Path) -> None:
    proc = run([executable, "version" if name == "gitleaks" else "--version"], cwd, 30)
    if proc.returncode or not re.search(rf"(?<![\d.])v?{re.escape(expected)}(?![\d.])", proc.stdout.decode("utf-8", "replace")):
        raise GateError(f"Install supported {name} version {expected}")


def _safe_rule(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,250}", value):
        raise GateError("Scanner returned an invalid rule ID")
    return value


def _path(value: object, snapshot: Path | None = None) -> str:
    if not isinstance(value, str) or any(ord(c) < 32 for c in value):
        raise GateError("Scanner returned an invalid path")
    path = Path(value)
    if snapshot and path.is_absolute():
        try:
            return path.relative_to(snapshot).as_posix()
        except ValueError as exc:
            raise GateError("Scanner reported a path outside the snapshot") from exc
    return value.replace("\\", "/").removeprefix("./")


def scan_gitleaks(repo: Path, sha: str, snapshot: Path, temp: Path, policy: dict, executable: str) -> tuple[list[Finding], list[str]]:
    check_version(executable, "gitleaks", GITLEAKS_VERSION, temp)
    config = snapshot / ".gitleaks.toml"
    if not config.exists():
        config = temp / "default-gitleaks.toml"
        config.write_text('[extend]\nuseDefault = true\n', encoding="utf-8")
    report = temp / "gitleaks.json"
    proc = run([executable, "git", str(repo), "--log-opts", sha, "--config", str(config),
                "--gitleaks-ignore-path", str(snapshot / ".gitleaksignore"), "--ignore-gitleaks-allow",
                "--redact=100", "--no-banner", "--no-color", "--report-format", "json", "--report-path", str(report),
                "--exit-code", "1", "--timeout", str(policy["timeout_seconds"])], temp, policy["timeout_seconds"] + 5)
    if proc.returncode not in (0, 1):
        raise GateError("Scan failed; check Gitleaks configuration and repository access")
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError()
        findings = [Finding("gitleaks", _safe_rule(item["RuleID"]), "error", _path(item["File"]),
                            int(item["StartLine"]), "Potential secret detected; remove and rotate any real credential",
                            item.get("Commit", ""), end_line=int(item.get("EndLine", item["StartLine"])),
                            column=int(item.get("StartColumn", 0)), end_column=int(item.get("EndColumn", 0))) for item in data]
        if (proc.returncode == 1) != bool(findings):
            raise ValueError()
    except (OSError, ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise GateError("Scanner returned an invalid or incomplete report") from exc
    return findings, []


def scan_semgrep(snapshot: Path, temp: Path, policy: dict, executable: str) -> tuple[list[Finding], list[str]]:
    check_version(executable, "semgrep", SEMGREP_VERSION, temp)
    command = [executable, "scan", "--json", "--error", "--strict", "--metrics=off", "--disable-version-check",
               "--no-git-ignore", "--disable-nosem", "--no-rewrite-rule-ids", "--project-root", str(snapshot),
               "--max-target-bytes", str(policy["max_file_bytes"])]
    for config in policy["semgrep_configs"]:
        local = snapshot / config
        command.extend(["--config", str(local) if local.exists() else config])
    for exclude in policy["exclude"]:
        command.extend(["--exclude", exclude])
    command.append(".")
    try:
        proc = run(command, snapshot, policy["timeout_seconds"])
    except GateError as exc:
        if not isinstance(exc.__cause__, subprocess.TimeoutExpired):
            raise
        remote = any(not (snapshot / config).exists() for config in policy["semgrep_configs"])
        advice = ("Remote rules may be waiting on registry/network access; check connectivity or "
                  "configure reviewed local rules in semgrep_configs" if remote else
                  "Check local rule performance and target size before adjusting timeout_seconds")
        raise GateError(f"Semgrep exceeded timeout_seconds ({policy['timeout_seconds']}s). {advice}; "
                        "scan incomplete and push remains blocked") from exc
    if proc.returncode not in (0, 1):
        raise GateError("Scan failed; check Semgrep rules, network access, and syntax")
    try:
        data = json.loads(proc.stdout)
        if not isinstance(data, dict) or not isinstance(data.get("results"), list) or data.get("errors"):
            raise ValueError()
        findings = [Finding("semgrep", _safe_rule(item["check_id"]), "error", _path(item["path"], snapshot),
                            int(item["start"]["line"]), "Code matches a configured security rule; review the flagged location",
                            end_line=int(item.get("end", {}).get("line", item["start"]["line"])),
                            column=int(item["start"].get("col", 0)), end_column=int(item.get("end", {}).get("col", 0)))
                    for item in data["results"]]
        if (proc.returncode == 1) != bool(findings):
            raise ValueError()
    except (ValueError, TypeError, KeyError, AttributeError, OverflowError) as exc:
        raise GateError("Scanner returned errors or an invalid report") from exc
    return findings, []
