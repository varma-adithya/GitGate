"""Conservative source locations for resolved dependency declarations.

Unknown, oversized, malformed, or ambiguous manifests intentionally have no
location. JSON positions belong to parsed fields, never a global text match.
"""
from __future__ import annotations

from dataclasses import dataclass
import fnmatch
import json
from pathlib import Path
import re


MAX_BYTES = 2 * 1024 * 1024
MAX_DEPTH = 64
_PIN = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;\\]+)(?:\s*(?:;|--hash=).*)?$")


def _canonical(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@dataclass
class _Node:
    value: object
    start: int
    end: int
    fields: dict[str, "_Node"] | None = None


class _JSONPositions:
    def __init__(self, text: str):
        self.text = text
        self.decoder = json.JSONDecoder()

    def whitespace(self, position: int) -> int:
        while position < len(self.text) and self.text[position] in " \t\r\n":
            position += 1
        return position

    def parse(self, position: int = 0, depth: int = 0) -> _Node:
        if depth > MAX_DEPTH:
            raise ValueError("Manifest nesting exceeds location limit")
        position = self.whitespace(position)
        start = position
        if self.text[position:position + 1] == "{":
            fields = {}
            position = self.whitespace(position + 1)
            if self.text[position:position + 1] != "}":
                while True:
                    key, end = self.decoder.raw_decode(self.text, position)
                    if not isinstance(key, str) or key in fields:
                        raise ValueError("Invalid or duplicate JSON key")
                    position = self.whitespace(end)
                    if self.text[position:position + 1] != ":":
                        raise ValueError("Missing JSON colon")
                    child = self.parse(position + 1, depth + 1)
                    fields[key] = child
                    position = self.whitespace(child.end)
                    if self.text[position:position + 1] == "}":
                        break
                    if self.text[position:position + 1] != ",":
                        raise ValueError("Missing JSON comma")
                    position = self.whitespace(position + 1)
            return _Node({key: node.value for key, node in fields.items()}, start, position + 1, fields)
        if self.text[position:position + 1] == "[":
            values = []
            position = self.whitespace(position + 1)
            if self.text[position:position + 1] != "]":
                while True:
                    child = self.parse(position, depth + 1)
                    values.append(child.value)
                    position = self.whitespace(child.end)
                    if self.text[position:position + 1] == "]":
                        break
                    if self.text[position:position + 1] != ",":
                        raise ValueError("Missing JSON comma")
                    position = self.whitespace(position + 1)
            return _Node(values, start, position + 1)
        value, end = self.decoder.raw_decode(self.text, position)
        return _Node(value, start, end)


def _npm(text: str, name: str, version: str) -> list[tuple[int, int]]:
    parser = _JSONPositions(text)
    root = parser.parse()
    if parser.whitespace(root.end) != len(text) or root.fields is None:
        return []
    lock_version = root.value.get("lockfileVersion")
    matches = []

    def match(node: _Node) -> None:
        if len(matches) > 1:
            return
        field = (node.fields or {}).get("version")
        if field is not None and field.value == version:
            matches.append((text.count("\n", 0, field.start) + 1,
                            text.count("\n", 0, field.end) + 1))

    if type(lock_version) is not int:
        return []
    if lock_version in (2, 3):
        packages = (root.fields or {}).get("packages")
        for path, node in (packages.fields or {}).items() if packages else []:
            if path == "node_modules/" + name or path.endswith("/node_modules/" + name):
                match(node)
    elif lock_version == 1:
        def walk(node: _Node) -> None:
            for package, entry in (node.fields or {}).items():
                if package == name:
                    match(entry)
                dependencies = (entry.fields or {}).get("dependencies")
                if dependencies is not None:
                    walk(dependencies)
        dependencies = root.fields.get("dependencies")
        if dependencies is not None:
            walk(dependencies)
    return matches


def _toml_packages(text: str, name: str, version: str) -> list[tuple[int, int]]:
    # These lockfiles use simple quoted name/version fields in [[package]].
    # Parse the entire document when tomllib is available; on Python 3.10 the
    # unsupported format gets no guessed location.
    try:
        import tomllib
    except ImportError:
        return []
    data = tomllib.loads(text)
    packages = data.get("package", [])
    if not isinstance(packages, list):
        return []
    headers = list(re.finditer(r"(?m)^\[\[package\]\]\s*(?:#.*)?$", text))
    if len(headers) != len(packages):
        return []
    matches = []
    for index, package in enumerate(packages):
        if not isinstance(package, dict) or _canonical(str(package.get("name", ""))) != _canonical(name) or package.get("version") != version:
            continue
        end = headers[index + 1].start() if index + 1 < len(headers) else len(text)
        block = text[headers[index].end():end]
        if '\"\"\"' in block or "'''" in block:
            continue
        # A subtable ends the package's direct scalar declarations.
        block = re.split(r"(?m)^\s*\[", block, maxsplit=1)[0]
        fields = list(re.finditer(r'(?m)^[ \t]*version\s*=\s*("(?:[^"\\\r\n]|\\.)*"|\'[^\'\r\n]*\')[ \t]*(?:#.*)?$', block))
        if len(fields) == 1:
            field = fields[0]
            if tomllib.loads(field[0]).get("version") == version:
                line = text.count("\n", 0, headers[index].end() + field.start()) + 1
                matches.append((line, line))
    return matches


def dependency_location(snapshot: Path, target: str, name: str, version: str,
                        ecosystem: str) -> tuple[int, int]:
    """Return a uniquely verified declaration span, or ``(0, 0)``."""
    try:
        path = (snapshot / target).resolve()
        if not path.is_relative_to(snapshot.resolve()) or path.stat().st_size > MAX_BYTES:
            return (0, 0)
        text = path.read_text(encoding="utf-8")
        if fnmatch.fnmatch(path.name, "requirements*.txt"):
            matches = []
            for line, source in enumerate(text.splitlines(), 1):
                pin = _PIN.fullmatch(source.split(" #", 1)[0].strip())
                if pin and "*" not in pin[2] and _canonical(pin[1]) == _canonical(name) and pin[2] == version:
                    matches.append((line, line))
        elif path.name == "package-lock.json":
            matches = _npm(text, name, version)
        elif path.name in {"poetry.lock", "uv.lock"}:
            matches = _toml_packages(text, name, version)
        else:
            return (0, 0)
        return matches[0] if len(matches) == 1 else (0, 0)
    except (OSError, UnicodeError, ValueError, TypeError, RecursionError):
        return (0, 0)
