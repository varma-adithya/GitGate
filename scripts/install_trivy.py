"""Install the pinned Trivy executable after verifying its release checksum."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
from pathlib import Path
import platform
import tarfile
import tempfile
import urllib.request
import zipfile


VERSION = "0.77.0"
CHECKSUMS = Path(__file__).resolve().with_name("trivy-checksums.txt")


def archive_name(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    systems = {"linux": "Linux", "darwin": "macOS", "windows": "windows"}
    architectures = {"amd64": "64bit", "x86_64": "64bit", "arm64": "ARM64", "aarch64": "ARM64"}
    if system not in systems or machine not in architectures or (system == "windows" and architectures[machine] != "64bit"):
        raise ValueError(f"Unsupported platform: {system}/{machine}")
    extension = "zip" if system == "windows" else "tar.gz"
    return f"trivy_{VERSION}_{systems[system]}-{architectures[machine]}.{extension}"


def install(destination: Path) -> Path:
    name = archive_name()
    checksums = {}
    for line in CHECKSUMS.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, filename = line.split()
            checksums[filename.lstrip("*")] = digest
    expected = checksums.get(name)
    if expected is None or len(expected) != 64:
        raise ValueError(f"Missing pinned checksum for {name}")
    url = f"https://github.com/aquasecurity/trivy/releases/download/v{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=120) as response:
        archive = response.read()
    if hashlib.sha256(archive).hexdigest() != expected:
        raise ValueError(f"Checksum mismatch for {name}")

    executable = "trivy.exe" if name.endswith(".zip") else "trivy"
    # Extract only the verified executable, never archive paths or symlinks.
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            member = bundle.getinfo(executable)
            if member.is_dir() or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Trivy archive executable is not a regular file")
            payload = bundle.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            member = bundle.getmember(executable)
            if not member.isfile():
                raise ValueError("Trivy archive executable is not a regular file")
            with bundle.extractfile(member) as source:
                payload = source.read()
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / executable
    with tempfile.NamedTemporaryFile(dir=destination, delete=False) as temporary:
        temporary_path = Path(temporary.name)
        temporary.write(payload)
    try:
        temporary_path.chmod(0o755)
        os.replace(temporary_path, target)
    finally:
        temporary_path.unlink(missing_ok=True)
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    try:
        print(install(args.destination.resolve()))
    except (OSError, ValueError, KeyError, tarfile.TarError, zipfile.BadZipFile) as exc:
        parser.exit(2, f"Trivy installation failed: {exc}\n")


if __name__ == "__main__":
    main()
