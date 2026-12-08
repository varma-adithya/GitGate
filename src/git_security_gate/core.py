"""Git tree loading, policy configuration, and independent checkers."""

from __future__ import annotations

import ast
import fnmatch
import json
import re
import subprocess
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable, Protocol


class GateError(Exception):
    """A configuration or Git error that should stop the gate."""


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    path: str
    line: int
    message: str

    def as_dict(self) -> dict:
        return asdict(self)


class Checker(Protocol):
    """Extension point for later analysis, including optional AI checks."""

    def __call__(self, path: str, content: str, policy: dict) -> Iterable[Finding]: ...


DEFAULT_EXCLUDES = [
    ".git/**", ".venv/**", "venv/**", "node_modules/**",
    "dist/**", "build/**", "coverage/**", "*.min.js", "*.map",
]

BUILTIN_RULES = {
    "SEC001": "Private key material",
    "SEC002": "Known access token format",
    "SEC003": "Hardcoded credential",
    "SEC004": "Dynamic Python code execution",
    "SEC005": "Python subprocess with shell=True",
    "SEC006": "Python TLS verification disabled",
    "SEC007": "Unsafe Python YAML load",
}

TOKEN_RE = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b|\bgh(?:p|o|u|s|r)_[A-Za-z0-9]{36,}\b|"
    r"\bgithub_pat_[A-Za-z0-9_]{22,}\b|\bglpat-[A-Za-z0-9_-]{20,}\b"
)
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")
CREDENTIAL_RE = re.compile(
    r"(?i)\b(?:password|passwd|api[_-]?key|secret|access[_-]?token)\b\s*[:=]\s*"
    r"[\"']([^\"']{8,})[\"']"
)
PLACEHOLDER_RE = re.compile(r"(?i)^(?:example|sample|placeholder|changeme|your[_ -]|<|\$\{|\{\{|x{8,}|\*{8,})")


def git(repo: Path, *args: str, input_bytes: bytes | None = None) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args], input=input_bytes,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if proc.returncode:
        raise GateError(proc.stderr.decode("utf-8", "replace").strip() or "Git command failed")
    return proc.stdout


def load_policy(repo: Path, config_path: Path | None = None) -> dict:
    path = config_path or repo / ".security-gate.json"
    if not path.exists():
        return {"exclude": DEFAULT_EXCLUDES, "rules": {}, "custom_rules": [], "max_file_bytes": 1_000_000}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateError(f"Invalid policy file {path}: {exc}") from exc
    if not isinstance(data, dict):
        raise GateError("Policy must be a JSON object")
    excludes = data.get("exclude", DEFAULT_EXCLUDES)
    rules = data.get("rules", {})
    customs = data.get("custom_rules", [])
    max_bytes = data.get("max_file_bytes", 1_000_000)
    if not isinstance(excludes, list) or not all(isinstance(x, str) for x in excludes):
        raise GateError("exclude must be a list of path globs")
    if not isinstance(rules, dict) or any(k not in BUILTIN_RULES or not isinstance(v, bool) for k, v in rules.items()):
        raise GateError("rules must map known rule IDs to booleans")
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 1:
        raise GateError("max_file_bytes must be a positive integer")
    if not isinstance(customs, list):
        raise GateError("custom_rules must be a list")
    seen = set(BUILTIN_RULES)
    for item in customs:
        if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in ("id", "message", "pattern")):
            raise GateError("Each custom rule needs string id, message, and pattern")
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,31}", item["id"]) or item["id"] in seen:
            raise GateError(f"Invalid or duplicate custom rule ID: {item['id']}")
        seen.add(item["id"])
        try:
            re.compile(item["pattern"])
        except re.error as exc:
            raise GateError(f"Invalid pattern for {item['id']}: {exc}") from exc
        if "paths" in item and (not isinstance(item["paths"], list) or not all(isinstance(p, str) for p in item["paths"])):
            raise GateError(f"paths for {item['id']} must be a list of globs")
    return {"exclude": excludes, "rules": rules, "custom_rules": customs, "max_file_bytes": max_bytes}


def _name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _name(node.value)
        return f"{parent}.{node.attr}" if parent else node.attr
    return ""


def _python_findings(path: str, content: str, enabled: dict[str, bool]) -> Iterable[Finding]:
    try:
        tree = ast.parse(content, filename=path)
    except SyntaxError:
        return
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _name(node.func)
        line = node.lineno
        if name in {"eval", "exec"} and enabled.get("SEC004", True):
            yield Finding("SEC004", "error", path, line, f"Dynamic execution with {name}()")
        if name in {"subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_call", "subprocess.check_output"}:
            if enabled.get("SEC005", True) and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
                yield Finding("SEC005", "error", path, line, "Subprocess uses shell=True")
        if name.startswith(("requests.", "httpx.")) or name in {"urlopen", "urllib.request.urlopen"}:
            if enabled.get("SEC006", True) and any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
                yield Finding("SEC006", "error", path, line, "TLS certificate verification is disabled")
        if name == "yaml.load" and enabled.get("SEC007", True):
            if not any(k.arg == "Loader" for k in node.keywords) and len(node.args) < 2:
                yield Finding("SEC007", "error", path, line, "yaml.load() has no explicit safe loader")


def scan_text(path: str, content: str, policy: dict) -> list[Finding]:
    findings: list[Finding] = []
    enabled = policy["rules"]
    for line_no, line in enumerate(content.splitlines(), 1):
        if enabled.get("SEC001", True) and PRIVATE_KEY_RE.search(line):
            findings.append(Finding("SEC001", "error", path, line_no, "Private key header found"))
        if enabled.get("SEC002", True) and TOKEN_RE.search(line):
            findings.append(Finding("SEC002", "error", path, line_no, "Known access token format found"))
        credential = CREDENTIAL_RE.search(line)
        if enabled.get("SEC003", True) and credential and not PLACEHOLDER_RE.search(credential.group(1)):
            findings.append(Finding("SEC003", "error", path, line_no, "Hardcoded credential found"))
        for rule in policy["custom_rules"]:
            if "paths" in rule and not any(fnmatch.fnmatch(path, glob) for glob in rule["paths"]):
                continue
            if re.search(rule["pattern"], line):
                findings.append(Finding(rule["id"], "error", path, line_no, rule["message"]))
    if path.endswith(".py"):
        findings.extend(_python_findings(path, content, enabled))
    return findings


def scan_revision(repo: Path, revision: str, policy: dict, extra_checkers: Iterable[Checker] = ()) -> tuple[list[Finding], list[str]]:
    """Scan the complete committed tree, never uncommitted working files."""
    extra_checkers = tuple(extra_checkers)
    git(repo, "rev-parse", "--verify", f"{revision}^{{commit}}")
    entries = git(repo, "ls-tree", "-rz", "--full-tree", revision).split(b"\0")
    findings: list[Finding] = []
    skipped: list[str] = []
    for entry in entries:
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        mode, kind, object_id = metadata.split(b" ")
        if kind != b"blob" or mode == b"120000":
            continue
        path = raw_path.decode("utf-8", "surrogateescape")
        if any(fnmatch.fnmatch(path, glob) for glob in policy["exclude"]):
            continue
        size = int(git(repo, "cat-file", "-s", object_id.decode()).strip())
        if size > policy["max_file_bytes"]:
            skipped.append(f"{path}: exceeds max_file_bytes")
            continue
        data = git(repo, "cat-file", "blob", object_id.decode())
        if b"\0" in data:
            skipped.append(f"{path}: binary file")
            continue
        try:
            content = data.decode("utf-8")
        except UnicodeDecodeError:
            skipped.append(f"{path}: not UTF-8")
            continue
        findings.extend(scan_text(path, content, policy))
        for checker in extra_checkers:
            findings.extend(checker(path, content, policy))
    return sorted(findings, key=lambda f: (f.path, f.line, f.rule_id)), skipped
