"""Create an isolated local repository with clean and vulnerable demo branches."""
from __future__ import annotations

import argparse
import json
import secrets
import string
import subprocess
from pathlib import Path


def git(destination: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(destination), "-c", "user.name=Security Gate Demo",
         "-c", "user.email=demo@example.invalid", "-c", "commit.gpgsign=false", *args],
        check=True, stdout=subprocess.DEVNULL,
    )


def create_demo(destination: Path) -> None:
    # Refuse even an empty existing directory to avoid modifying anyone's files.
    destination.mkdir(parents=True, exist_ok=False)
    git(destination, "init", "--initial-branch=clean")
    policy = {"semgrep_configs": ["semgrep.yml"], "max_file_bytes": 1000000,
              "timeout_seconds": 300}
    (destination / ".security-gate.json").write_text(json.dumps(policy, indent=2) + "\n", encoding="utf-8")
    (destination / "semgrep.yml").write_text(
        "rules:\n  - id: demo-python-eval\n    languages: [python]\n"
        "    severity: ERROR\n    message: Review dynamic evaluation of Python code.\n"
        "    pattern: eval(...)\n", encoding="utf-8")
    (destination / "app.py").write_text('print("Clean demonstration")\n', encoding="utf-8")
    git(destination, "add", ".")
    git(destination, "commit", "-m", "Clean demo with local Semgrep policy")
    git(destination, "checkout", "-b", "vulnerable")
    # Build a synthetic token at runtime; no complete token is stored in this source.
    token = "".join(("gh", "p", "_")) + "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(36)
    )
    (destination / "app.py").write_text(
        '# Synthetic demonstration data; never a working credential.\n'
        + f'example_token = "{token}"\n'
        + 'expression = input("Expression: ")\nprint(eval(expression))\n', encoding="utf-8")
    git(destination, "add", "app.py")
    git(destination, "commit", "-m", "Add synthetic secret and unsafe evaluation demo")
    git(destination, "checkout", "clean")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True, type=Path,
                        help="New directory for a separate demo Git repository")
    args = parser.parse_args()
    destination = args.destination.expanduser().resolve()
    if destination.exists():
        parser.error("Destination already exists; choose a new directory")
    try:
        create_demo(destination)
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.exit(2, f"Demo creation failed ({type(exc).__name__}); inspect the destination before retrying.\n")
    print(f"Created local demo: {destination}")
    print("Branches: clean (expected pass), vulnerable (expected findings). Current branch: clean.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
