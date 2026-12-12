"""A terminal progress indicator driven by completed scan steps."""
from __future__ import annotations

import os
import shutil
import sys
import time

from .terminal import TerminalColors

STAGES = ("prepare", "gitleaks", "semgrep", "trivy", "report")


class ScanProgress:
    def __init__(self, stream=None, mode="auto", color="auto", enabled=True):
        if mode not in {"auto", "always", "never"}:
            raise ValueError("Unknown progress mode")
        self.stream = sys.stderr if stream is None else stream
        terminal = bool(getattr(self.stream, "isatty", lambda: False)()) and os.environ.get("TERM") != "dumb"
        self.active = enabled and mode != "never" and (mode == "always" or terminal)
        self.colors = TerminalColors(self.stream, color) if self.active else None
        self.states = {stage: "waiting" for stage in STAGES}
        self.started = 0.0
        self.last_width = 0
        self.closed = False

    def __enter__(self):
        self.started = time.monotonic()
        if self.active:
            width = max(1, shutil.get_terminal_size(fallback=(100, 24)).columns - 1)
            header = "Scanning Gitleaks / Semgrep / Trivy (completed steps, not time remaining)"
            self.stream.write(header[:width] + "\n")
            self._draw()
        return self

    def update(self, stage, status):
        if not self.active or self.closed:
            return
        if stage in self.states and status in {"running", "done", "error"}:
            self.states[stage] = status
        self._draw()

    def _frame(self):
        completed = sum(value in {"done", "error"} for value in self.states.values())
        percent = completed * 100 // len(STAGES)
        filled = percent // 10
        elapsed = max(0, time.monotonic() - self.started)
        spinner = "|/-\\"[int(elapsed * 8) % 4]
        short = {"waiting": "wait", "running": "run", "done": "done", "error": "ERROR"}
        names = ("gitleaks", "semgrep", "trivy")
        status = " ".join(f"{name.title()}:{short[self.states[name]]}" for name in names)
        phase = "prepare" if self.states["prepare"] == "running" else "report" if self.states["report"] == "running" else spinner
        frame = f"[{('#' * filled).ljust(10, '-')}] {percent:3}% steps | {status} | {phase} {elapsed:.1f}s"
        width = max(1, shutil.get_terminal_size(fallback=(100, 24)).columns - 1)
        if len(frame) > width:
            status = " ".join(f"{name[0].upper()}:{short[self.states[name]]}" for name in names)
            frame = f"[{('#' * filled).ljust(10, '-')}] {percent}% steps | {status} | {phase} {elapsed:.1f}s"
        return frame[:width]

    def _draw(self):
        frame = self._frame()
        painted = self.colors.paint(frame, "warning" if "error" in self.states.values() else "location")
        self.stream.write("\r" + painted + " " * max(0, self.last_width - len(frame)))
        self.stream.flush()
        self.last_width = len(frame)

    def __exit__(self, exc_type, exc, traceback):
        if self.active and not self.closed:
            elapsed = max(0, time.monotonic() - self.started)
            if exc_type is None and self.states["report"] == "done":
                message = f"[##########] 100% steps | Scan complete | {elapsed:.1f}s"
            else:
                message = f"Scan interrupted before completion | {elapsed:.1f}s"
            width = max(1, shutil.get_terminal_size(fallback=(100, 24)).columns - 1)
            message = message[:width]
            self.stream.write("\r" + self.colors.paint(message, "label") + " " * max(0, self.last_width - len(message)) + "\n")
            self.stream.flush()
        self.closed = True
        return False
