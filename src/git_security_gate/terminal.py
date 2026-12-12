"""Terminal colors with plain text fallbacks and no extra dependencies."""
from __future__ import annotations

import os


STYLES = {
    "location": "1;36",  # cyan
    "error": "1;31",     # red
    "warning": "1;33",   # yellow
    "fix": "32",         # green
    "success": "1;32",
    "muted": "90",
    "label": "1",
    "highlight": "1;97;41",  # white text on red; retains the > marker
}


def _enable_windows_vt(stream) -> bool:
    """Enable Windows console ANSI support when writing to a real console."""
    if os.name != "nt":
        return True
    try:
        import ctypes
        from ctypes import wintypes
        import msvcrt

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetConsoleMode.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
        kernel.GetConsoleMode.restype = wintypes.BOOL
        kernel.SetConsoleMode.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        kernel.SetConsoleMode.restype = wintypes.BOOL
        handle = msvcrt.get_osfhandle(stream.fileno())
        mode = wintypes.DWORD()
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and
                    kernel.SetConsoleMode(handle, mode.value | 0x0004))
    except (OSError, ValueError, AttributeError):
        return False


class TerminalColors:
    def __init__(self, stream, mode: str = "auto"):
        if mode not in {"auto", "always", "never"}:
            raise ValueError("Unknown color mode")
        force = bool(os.environ.get("FORCE_COLOR")) and os.environ["FORCE_COLOR"] != "0"
        if mode == "never":
            self.enabled = False
        elif mode == "always":
            _enable_windows_vt(stream)
            self.enabled = True
        elif "NO_COLOR" in os.environ or os.environ.get("TERM") == "dumb":
            self.enabled = False
        elif force:
            _enable_windows_vt(stream)
            self.enabled = True
        else:
            self.enabled = bool(getattr(stream, "isatty", lambda: False)()) and _enable_windows_vt(stream)

    def paint(self, text: str, style: str) -> str:
        return f"\x1b[{STYLES[style]}m{text}\x1b[0m" if self.enabled else text
