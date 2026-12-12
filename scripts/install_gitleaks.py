"""Install the pinned Gitleaks executable after verifying its release checksum."""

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


VERSION = "8.30.1"
CHECKSUMS = Path(__file__).resolve().with_name("gitleaks-checksums.txt")


def archive_name(system: str | None = None, machine: str | None = None) -> str:
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    systems = {"linux": "linux", "darwin": "darwin", "windows": "windows"}
    architectures = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}
    if system not in systems or machine not in architectures:
        raise ValueError(f"Unsupported platform: {system}/{machine}")
    extension = "zip" if system == "windows" else "tar.gz"
    return f"gitleaks_{VERSION}_{systems[system]}_{architectures[machine]}.{extension}"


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
    url = f"https://github.com/gitleaks/gitleaks/releases/download/v{VERSION}/{name}"
    with urllib.request.urlopen(url, timeout=120) as response:
        archive = response.read()
    if hashlib.sha256(archive).hexdigest() != expected:
        raise ValueError(f"Checksum mismatch for {name}")

    executable = "gitleaks.exe" if name.endswith(".zip") else "gitleaks"
    # Never extract archive paths, symlinks, metadata, or auxiliary files.
    if name.endswith(".zip"):
        with zipfile.ZipFile(io.BytesIO(archive)) as bundle:
            member = bundle.getinfo(executable)
            if member.is_dir() or (member.external_attr >> 16) & 0o170000 == 0o120000:
                raise ValueError("Gitleaks archive executable is not a regular file")
            payload = bundle.read(member)
    else:
        with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as bundle:
            member = bundle.getmember(executable)
            if not member.isfile():
                raise ValueError("Gitleaks archive executable is not a regular file")
            with bundle.extractfile(member) as source:
                payload = source.read()
    destination.mkdir(parents=True, exist_ok=True)
    target = destination / executable
    # Replace atomically only once the full, verified executable is on disk.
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
        parser.exit(2, f"Gitleaks installation failed: {exc}\n")


if __name__ == "__main__":
    main()
