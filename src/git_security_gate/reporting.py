"""Human explanations and redacted previews of committed source declarations."""
from __future__ import annotations

from dataclasses import replace
import ast
import io
from pathlib import Path
from pathlib import PurePosixPath
import re
import token
import tokenize

from .core import Finding, GateError, git


def describe(rule_id: str, scanner: str) -> tuple[str, str, str]:
    if scanner == "gitleaks":
        return ("Potential exposed credential", "A secret pattern was found in Git history at the commit shown.",
                "Remove the credential from code, rotate it if real, and use environment variables or a secret store. Deleting it from the latest file does not remove its history.")
    rule = rule_id.lower()
    descriptions = [
        (("subprocess", "shell-injection"), "Unsafe shell execution", "A shell command may interpret untrusted input as executable commands.", "Pass an argument list with shell=False; validate input and avoid constructing shell command strings."),
        (("eval", "exec-detected"), "Dynamic code execution", "Evaluating request text or other untrusted input can execute arbitrary code.", "Replace eval/exec with explicit allowed operations. For a calculator, parse and allowlist arithmetic operations."),
        (("render-template-string", "template-injection"), "Potential server template injection", "Using user input as template source can evaluate attacker-controlled template expressions.", "Use a fixed template and pass user input as template data; do not compile user input as a template."),
        (("disabled-cert", "verify-false"), "TLS verification disabled", "Disabling certificate validation allows an untrusted server to impersonate the intended destination.", "Enable certificate verification and configure a trusted CA bundle when needed."),
        (("pyyaml", "yaml-load"), "Unsafe YAML deserialization", "An unsafe YAML loader can construct Python objects from untrusted data.", "Use yaml.safe_load() for untrusted documents and validate the resulting data."),
        (("debug-enabled",), "Debug mode enabled", "A development debugger can expose application internals and privileged debugging features.", "Disable debug mode in deployed environments and use a production application server."),
        (("sql-injection", "sqli"), "Potential SQL injection", "Building SQL with untrusted text can change the meaning of a database query.", "Use parameterized queries and bind values separately from SQL text."),
        (("md5", "insecure-hash"), "Weak cryptographic hash", "A weak hash may be unsuitable for security-sensitive use.", "Use a suitable modern hash; use a password hashing function such as Argon2 for passwords."),
    ]
    for fragments, title, explanation, recommendation in descriptions:
        if any(fragment in rule for fragment in fragments):
            return title, explanation, recommendation
    return ("Security rule matched", "The configured scanner flagged this location for security review.",
            "Review the named rule and its guidance, assess the surrounding data flow, and correct the unsafe behavior or document a reviewed exception.")


def _sanitized_lines(content: str) -> list[str]:
    """Mask literals/comments before taking excerpts. Never fall back to raw text."""
    ast.parse(content)  # Invalid syntax must never fall back to an unmasked preview.
    lines = content.splitlines(keepends=True)
    offsets = []
    offset = 0
    for line in lines:
        offsets.append(offset)
        offset += len(line)
    masked = list(content)
    for item in tokenize.generate_tokens(io.StringIO(content).readline):
        kind = token.tok_name.get(item.type, "")
        sensitive = item.type in (token.STRING, token.COMMENT) or kind.startswith("FSTRING")
        sensitive |= item.type in (token.NAME, token.NUMBER) and len(item.string) >= 24
        if sensitive:
            start = offsets[item.start[0] - 1] + item.start[1]
            end = offsets[item.end[0] - 1] + item.end[1]
            for index in range(start, end):
                if masked[index] not in "\r\n":
                    masked[index] = "*"
    return "".join(masked).splitlines()


def _clean(line: str) -> str:
    return "".join(c if ord(c) >= 32 or c == "\t" else "?" for c in line)


def _generic_lines(content: str) -> list[str]:
    """Mask quoted values (including multiline), comments, URLs and long tokens."""
    masked = list(content)
    index = 0
    while index < len(content):
        start = index
        if content.startswith("<!--", index):
            end = content.find("-->", index + 4)
            index = len(content) if end < 0 else end + 3
        elif content.startswith("/*", index):
            end = content.find("*/", index + 2)
            index = len(content) if end < 0 else end + 2
        elif content.startswith("//", index) or content[index] == "#":
            end = content.find("\n", index)
            index = len(content) if end < 0 else end
        elif content[index] in "\"'`":
            quote = content[index]
            index += 1
            while index < len(content):
                if content[index] == "\\":
                    index += 2
                elif content[index] == quote:
                    index += 1
                    break
                else:
                    index += 1
        else:
            index += 1
            continue
        for position in range(start, min(index, len(masked))):
            if masked[position] not in "\r\n":
                masked[position] = "*"
    text = "".join(masked)
    text = re.sub(r"[A-Za-z0-9_./+=:@-]{24,}", lambda match: "*" * len(match[0]), text)
    text = re.sub(r"(?im)(\b(?:password|passwd|token|secret|api_key|authorization)\b\s*[:=]\s*)([^\r\n]+)",
                  lambda match: match[1] + "*" * len(match[2]), text)
    return [_clean(line) for line in text.splitlines()]


def _secret_line(line: str) -> str:
    if not line.strip():
        return ""
    match = re.match(r"^(\s*)[\"']?([A-Za-z_][A-Za-z0-9_]{0,31})[\"']?\s*([=:])", line)
    if match and set(match[2].lower().split("_")) & {"secret", "key", "password", "passwd", "token", "credential", "authorization", "apikey"}:
        return f'{match[1]}{match[2]} {match[3]} "[REDACTED SECRET]"'
    return "[REDACTED SECRET]"


def _source(snapshot: Path, revision: str, commit: str, path: str, repo: Path | None) -> str:
    parts = PurePosixPath(path).parts
    if not parts or PurePosixPath(path).is_absolute() or any(p in {".", "..", ".git"} or ":" in p or "\\" in p for p in parts) or any(ord(c) < 32 for c in path):
        raise ValueError("Unsafe source path")
    if commit == revision:
        candidate = snapshot.joinpath(*parts)
        for depth in range(1, len(parts) + 1):
            if snapshot.joinpath(*parts[:depth]).is_symlink():
                raise ValueError("Symlink source")
        if not candidate.resolve().is_relative_to(snapshot.resolve()) or not candidate.is_file() or candidate.stat().st_size > 1_000_000:
            raise ValueError("Source unavailable")
        data = candidate.read_bytes()
    else:
        if repo is None or not re.fullmatch(r"[a-fA-F0-9]{40}|[a-fA-F0-9]{64}", commit):
            raise ValueError("Historical source unavailable")
        entry = git(repo, "ls-tree", "-z", commit, "--", path)
        if not entry or entry.split(b" ", 1)[0] not in {b"100644", b"100755"}:
            raise ValueError("Historical regular file unavailable")
        spec = f"{commit}:{path}"
        if int(git(repo, "cat-file", "-s", spec)) > 1_000_000:
            raise ValueError("Historical source too large")
        data = git(repo, "cat-file", "blob", spec)
    if b"\0" in data:
        raise ValueError("Binary source")
    return data.decode("utf-8")


def attach_context(findings: list[Finding], snapshot: Path, revision: str, allow_context: bool = True,
                   repo: Path | None = None) -> list[Finding]:
    cache: dict[tuple[str, str], str] = {}
    enriched = []
    for finding in findings:
        title, explanation, recommendation = ((finding.title, finding.message, finding.recommendation)
                                             if finding.scanner == "trivy" else describe(finding.rule_id, finding.scanner))
        context = []
        commit = finding.commit or revision
        note = ""
        if finding.scanner == "trivy":
            pass  # Keep manifest locations and package metadata, without excerpts.
        elif not allow_context:
            note = "Source preview disabled because secret redaction coverage is unavailable."
        elif finding.line < 1:
            note = "Exact declaration/source location is unavailable or ambiguous; no line has been guessed."
        else:
            try:
                key = (commit, finding.path)
                if key not in cache:
                    cache[key] = _source(snapshot, revision, commit, finding.path, repo)
                content = cache[key]
                if finding.scanner == "gitleaks":
                    lines = [_secret_line(line) for line in content.splitlines()]
                    note = "Secret source and surrounding values are redacted; line numbers refer to the commit shown."
                else:
                    lines = _sanitized_lines(content) if finding.path.endswith(".py") else _generic_lines(content)
                    note = "Literals, comments and potentially sensitive tokens are masked."
                # Also redact any secret locations overlapping other findings at
                # the same revision, even when they use a different scanner.
                for secret in findings:
                    if secret.scanner == "gitleaks" and secret.path == finding.path and (secret.commit or revision) == commit:
                        for number in range(max(1, secret.line), min(len(lines), max(secret.line, secret.end_line)) + 1):
                            lines[number - 1] = _secret_line(content.splitlines()[number - 1])
                if not 1 <= finding.line <= len(lines):
                    raise ValueError("Line unavailable")
                end = min(max(finding.line, finding.end_line), finding.line + 4)
                for number in range(max(1, finding.line - 2), min(len(lines), end + 2) + 1):
                    context.append({"line": number, "code": _clean(lines[number - 1])[:240],
                                    "highlight": finding.line <= number <= end})
            except (GateError, OSError, UnicodeError, ValueError, IndexError, SyntaxError, tokenize.TokenError):
                context = []
                note = "Committed source is unavailable, unsafe to preview, binary, too large, or cannot be parsed; no excerpt shown."
        enriched.append(replace(finding, title=title, message=explanation, recommendation=recommendation,
                                commit=commit, context=context, context_note=note))
    return enriched
