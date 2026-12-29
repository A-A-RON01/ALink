"""Human-facing presence on the controlled device: toast notifications and screen lock.

``notify`` lets an AI agent or a remote operator ask a person sitting at the
controlled machine for attention ("build finished", "approval needed") without
opening a chat channel. ``lock_screen`` secures the workstation when a remote
session ends.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
from typing import Any

from ..core.errors import error_result

_SYSTEM = platform.system()
MAX_TITLE = 120
MAX_MESSAGE = 1000
MAX_TIMEOUT_SEC = 60


def notify(title: str = "OmniLink", message: str = "", timeout_sec: int = 6) -> dict[str, Any]:
    title = str(title or "OmniLink")[:MAX_TITLE]
    message = str(message or "")[:MAX_MESSAGE]
    timeout_sec = max(1, min(int(timeout_sec), MAX_TIMEOUT_SEC))
    if not message:
        return error_result("invalid_arguments", "message must not be empty")
    try:
        if _SYSTEM == "Windows":
            return _notify_windows(title, message, timeout_sec)
        if _SYSTEM == "Darwin":
            return _notify_macos(title, message)
        return _notify_linux(title, message, timeout_sec)
    except (OSError, subprocess.SubprocessError) as exc:
        return error_result("notify_failed", str(exc))


def _notify_windows(title: str, message: str, timeout_sec: int) -> dict[str, Any]:
    """Native message box with an auto-dismiss timeout; no Tk thread is spun up in agent processes."""
    import ctypes
    user32 = ctypes.windll.user32
    MB_INFORMATION, MB_SETFOREGROUND, MB_TOPMOST = 0x40, 0x10000, 0x40000
    try:
        # MessageBoxTimeoutW is undocumented but present on every desktop Windows since Vista.
        user32.MessageBoxTimeoutW(None, message, title, MB_INFORMATION | MB_SETFOREGROUND | MB_TOPMOST,
                                 0, timeout_sec * 1000)
    except AttributeError:
        user32.MessageBoxW(None, message, title, MB_INFORMATION | MB_SETFOREGROUND | MB_TOPMOST)
    return {"ok": True, "action": "notify", "title": title, "length": len(message), "backend": "win32"}


def _notify_macos(title: str, message: str) -> dict[str, Any]:
    script = 'display notification %s with title %s' % (_osa_quote(message), _osa_quote(title))
    out = subprocess.run(["osascript", "-e", script], capture_output=True, timeout=10)
    return {"ok": out.returncode == 0, "action": "notify", "title": title, "backend": "osascript",
            "error": None if out.returncode == 0 else {"code": "notify_failed", "message": out.stderr.decode("utf-8", "replace")[:200]}}


def _osa_quote(text: str) -> str:
    return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _notify_linux(title: str, message: str, timeout_sec: int) -> dict[str, Any]:
    exe = shutil.which("notify-send")
    if not exe:
        return error_result("missing_tool", "install libnotify (notify-send) for desktop notifications")
    out = subprocess.run([exe, "-t", str(timeout_sec * 1000), title, message],
                        capture_output=True, timeout=10)
    return {"ok": out.returncode == 0, "action": "notify", "title": title, "backend": "notify-send"}


def lock_screen() -> dict[str, Any]:
    """Lock the interactive session of the controlled host (does not log out or sleep)."""
    try:
        if _SYSTEM == "Windows":
            code = subprocess.run(["rundll32.exe", "user32.dll,LockWorkStation"], capture_output=True, timeout=10).returncode
            return {"ok": code == 0, "action": "lock_screen", "backend": "LockWorkStation"}
        if _SYSTEM == "Darwin":
            path = "/System/Library/CoreServices/Menu Extras/User.menu/Contents/Resources/CGSession"
            if os.path.exists(path):
                code = subprocess.run([path, "-suspend"], capture_output=True, timeout=10).returncode
                return {"ok": code == 0, "action": "lock_screen", "backend": "CGSession"}
            return error_result("missing_tool", "CGSession not found on this macOS version")
        for candidate in (["loginctl", "lock-session"], ["xdg-screensaver", "lock"], ["gnome-screensaver-command", "-l"]):
            exe = shutil.which(candidate[0])
            if exe:
                code = subprocess.run([exe, *candidate[1:]], capture_output=True, timeout=10).returncode
                return {"ok": code == 0, "action": "lock_screen", "backend": candidate[0]}
        return error_result("missing_tool", "no supported lock tool found (loginctl, xdg-screensaver, gnome-screensaver-command)")
    except (OSError, subprocess.SubprocessError) as exc:
        return error_result("lock_failed", str(exc))


__all__ = ["notify", "lock_screen"]
