"""Known-vulnerability checks for committed dependency manifests using Trivy."""
from __future__ import annotations

import fnmatch
import json
import math
from pathlib import Path
import re
from urllib.parse import urlsplit

from .core import Finding, GateError
from .declarations import dependency_location
from .scanners import check_version, run

TRIVY_VERSION = "0.77.0"
SEVERITIES = ("critical", "high", "medium", "low", "unknown")
MANIFESTS = {"Pipfile.lock", "poetry.lock", "uv.lock", "pylock.toml", "package-lock.json", "yarn.lock", "pnpm-lock.yaml",
             "go.mod", "go.sum", "Cargo.lock", "Gemfile.lock", "composer.lock", "packages.lock.json", "pom.xml", "gradle.lockfile"}
DECLARATIONS = {"package.json", "pyproject.toml", "Pipfile", "Gemfile", "Cargo.toml", "composer.json", "setup.py", "setup.cfg"}
PIN = re.compile(r"^\s*([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*==\s*([^\s;\\]+)(?:\s*(?:;|--hash=).*)?$")


def _text(value: object, label: str, empty: bool = False) -> str:
    if not isinstance(value, str) or (not value and not empty) or len(value) > 1000 or any(ord(c) < 32 for c in value):
        raise GateError(f"Invalid dependency {label} in scanner report")
    return value


def _target(value: object, snapshot: Path) -> str:
    value = _text(value, "path").replace("\\", "/")
    path = Path(value)
    resolved = path.resolve() if path.is_absolute() else (snapshot / path).resolve()
    if not resolved.is_relative_to(snapshot.resolve()):
        raise GateError("Dependency scanner reported a path outside the snapshot")
    return resolved.relative_to(snapshot.resolve()).as_posix()


def _canonical(value: str) -> str:
    return re.sub(r"[-_.]+", "-", value).lower()


def _pyproject_scope(path: Path) -> tuple[bool, bool] | None:
    """Recognize explicit static projects; unknown declarations retain a gap."""
    try:
        import tomllib
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        project = data.get("project")
        if not isinstance(project, dict):
            return None
        for key in ("dependencies", "dynamic"):
            value = project.get(key, [])
            if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
                return None
        optional = project.get("optional-dependencies", {})
        if not isinstance(optional, dict) or any(
                not isinstance(value, list) or not all(isinstance(item, str) for item in value)
                for value in optional.values()):
            return None
        build_requirements = data.get("build-system", {}).get("requires", [])
        if not isinstance(build_requirements, list) or not all(isinstance(item, str) for item in build_requirements):
            return None
        if any(key in project.get("dynamic", []) for key in ("dependencies", "optional-dependencies")):
            return None
        # Alternate dependency declarations need their own resolution support.
        if data.get("dependency-groups") or any(key in data.get("tool", {}) for key in ("poetry", "pdm")):
            return None
        runtime = bool(project.get("dependencies") or project.get("optional-dependencies"))
        build = bool(build_requirements)
        return runtime, build
    except (ImportError, OSError, UnicodeError, ValueError, TypeError, AttributeError):
        return None


def _requirements(path: Path) -> tuple[list[tuple[int, str, str]], bool]:
    pins = []
    partial = False
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        text = line.split(" #", 1)[0].strip()
        if not text or text.startswith("#"):
            continue
        match = PIN.fullmatch(text)
        if match and "*" not in match[2]:
            pins.append((number, match[1], match[2]))
        elif not text.startswith("--hash="):
            partial = True
    return pins, partial


def _score(item: dict) -> tuple[float | None, str]:
    scores = []
    data = item.get("CVSS") or {}
    if not isinstance(data, dict):
        raise GateError("Invalid CVSS metadata")
    for source, values in data.items():
        _text(source, "CVSS source")
        if not isinstance(values, dict):
            raise GateError("Invalid CVSS metadata")
        for key in ("V4Score", "V3Score", "V2Score"):
            if key in values:
                value = values[key]
                if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value <= 10:
                    raise GateError("Invalid CVSS score")
                scores.append((float(value), source))
                break
    preferred = [s for s in scores if s[1] == item.get("SeveritySource")]
    return max(preferred or scores, default=(None, ""))


def scan_dependencies(snapshot: Path, temp: Path, policy: dict, executable: str) -> tuple[list[Finding], dict]:
    manifests = []
    declarations = []
    requirements: dict[str, list[tuple[int, str, str]]] = {}
    warnings = []
    notes = []
    build_only = set()
    for path in sorted(snapshot.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(snapshot).as_posix()
        if any(fnmatch.fnmatch(relative, pattern) for pattern in policy.get("exclude", [])):
            continue
        if path.name in MANIFESTS or fnmatch.fnmatch(path.name, "requirements*.txt"):
            manifests.append(relative)
            if fnmatch.fnmatch(path.name, "requirements*.txt"):
                try:
                    pins, partial = _requirements(path)
                except (OSError, UnicodeError) as exc:
                    raise GateError("Cannot read dependency manifest") from exc
                requirements[relative] = pins
                if partial:
                    warnings.append(f"{relative}: some requirements are not exact version pins")
                warnings.append(f"{relative}: indirect dependencies are checked only if explicitly recorded; use a resolved lockfile or frozen environment")
        elif path.name in DECLARATIONS:
            scope = _pyproject_scope(path) if path.name == "pyproject.toml" else None
            if scope is not None and not scope[0]:
                notes.append(f"{relative}: no runtime or optional dependencies declared")
                if not scope[1]:
                    continue
                build_only.add(relative)
            declarations.append(relative)
    coverage = {"status": "not-applicable", "manifests": manifests, "packages_scanned": 0,
                "severity_counts": {s: 0 for s in SEVERITIES}, "packages": [], "warnings": [], "notes": notes}
    if not manifests and not declarations:
        return [], coverage
    check_version(executable, "trivy", TRIVY_VERSION, temp)
    report = temp / "trivy.json"
    config = temp / "trivy-config.yaml"
    config.write_text("{}\n", encoding="utf-8")
    ignore = temp / "trivy-ignore"
    ignore.write_text("", encoding="utf-8")
    command = [executable, "fs", "--scanners", "vuln", "--format", "json", "--output", str(report),
               "--exit-code", "0", "--config", str(config), "--ignorefile", str(ignore),
               "--ignore-unfixed=false", "--list-all-pkgs", "--include-dev-deps", "--disable-telemetry",
               "--skip-version-check", "--no-progress", "--timeout", f"{policy['timeout_seconds']}s"]
    for pattern in policy.get("exclude", []):
        command.extend(["--skip-files", pattern])
        if pattern.endswith("/**"):
            command.extend(["--skip-dirs", pattern[:-3]])
    command.append(str(snapshot))
    proc = run(command, temp, policy["timeout_seconds"] + 5)
    if proc.returncode != 0:
        raise GateError("Dependency scan failed; check Trivy configuration, vulnerability database access, and network availability")
    try:
        data = json.loads(report.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or data.get("SchemaVersion") != 2 or not isinstance(data.get("Results", []), list):
            raise ValueError()
        findings = []
        inventory = {}
        locations = {}
        scanned = set()
        for result in data.get("Results", []):
            if not isinstance(result, dict):
                raise ValueError()
            if result.get("Class") != "lang-pkgs":
                continue
            target = _target(result["Target"], snapshot)
            ecosystem = _text(result.get("Type", "unknown"), "ecosystem")
            packages = result.get("Packages")
            vulnerabilities = result.get("Vulnerabilities")
            packages = [] if packages is None else packages
            vulnerabilities = [] if vulnerabilities is None else vulnerabilities
            if not isinstance(packages, list) or not isinstance(vulnerabilities, list):
                raise ValueError()
            if not packages and not vulnerabilities:
                warnings.append(f"{target}: scanner returned no package versions to assess")
            scanned.add(target)
            for package in packages:
                name = _text(package["Name"], "name")
                version = _text(package["Version"], "version")
                inventory[(target, name, version)] = {"path": target, "name": name, "version": version, "ecosystem": ecosystem,
                                                     "vulnerability_count": 0, "highest_severity": "none_reported"}
            for vulnerability in vulnerabilities:
                identifier = _text(vulnerability["VulnerabilityID"], "advisory ID")
                if not re.fullmatch(r"[A-Za-z0-9_.:-]+", identifier):
                    raise ValueError()
                name = _text(vulnerability["PkgName"], "name")
                version = _text(vulnerability["InstalledVersion"], "version")
                fixed = _text(vulnerability.get("FixedVersion", ""), "fixed version", empty=True)
                severity = _text(vulnerability.get("Severity", "UNKNOWN"), "severity").lower()
                if severity not in SEVERITIES:
                    raise ValueError()
                reference = _text(vulnerability.get("PrimaryURL", ""), "reference", empty=True)
                if reference and (urlsplit(reference).scheme not in {"https", "http"} or urlsplit(reference).username or not urlsplit(reference).netloc):
                    raise ValueError()
                cvss, cvss_source = _score(vulnerability)
                location_key = (target, name, version, ecosystem)
                if location_key not in locations:
                    locations[location_key] = dependency_location(snapshot, target, name, version, ecosystem)
                line, end_line = locations[location_key]
                recommendation = (f"Upgrade {name} to an appropriate fixed version: {fixed}. Regenerate the dependency lockfile and rerun the scan."
                                  if fixed else f"No fixed version is reported for {name}. Review the advisory for mitigations, removal, or replacement.")
                findings.append(Finding("trivy", identifier, severity, target, line,
                                        f"{identifier} is a known vulnerability affecting {name} {version}.",
                                        title=f"Vulnerable dependency: {name} {version}", recommendation=recommendation,
                                        end_line=end_line, package=name, installed_version=version, fixed_version=fixed, ecosystem=ecosystem,
                                        cvss_score=cvss, cvss_source=cvss_source, reference=reference))
                record = inventory.setdefault((target, name, version), {"path": target, "name": name, "version": version,
                    "ecosystem": ecosystem, "vulnerability_count": 0, "highest_severity": "none_reported"})
                record["vulnerability_count"] += 1
                if record["highest_severity"] == "none_reported" or SEVERITIES.index(severity) < SEVERITIES.index(record["highest_severity"]):
                    record["highest_severity"] = severity
        for manifest in manifests:
            if manifest not in scanned:
                warnings.append(f"{manifest}: scanner did not return an analyzed package result")
        for declaration in declarations:
            if declaration in build_only:
                warnings.append(f"{declaration}: build-system requirements are declared but their resolved package versions are not assessed")
                continue
            if not any(Path(path).parent == Path(declaration).parent for path in scanned):
                warnings.append(f"{declaration}: add a supported resolved lockfile for package version coverage")
        coverage.update(status="partial" if warnings else "complete", packages_scanned=len(inventory),
                        packages=list(inventory.values()), warnings=list(dict.fromkeys(warnings)),
                        severity_counts={s: sum(f.severity == s for f in findings) for s in SEVERITIES})
        return findings, coverage
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError) as exc:
        raise GateError("Dependency scanner returned an invalid or incomplete report") from exc
