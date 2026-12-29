"""Environment diagnosis ("doctor") for first-run troubleshooting.

Answers the questions users hit most often: is Tk present, which optional engines
are installed, is ~/.omnilink writable, is a desktop proxy going to interfere, and
which language/level are active. Pure reads, no fixes applied.
"""

from __future__ import annotations

import importlib
import os
import platform
import shutil
import sys
import urllib.request
from pathlib import Path
from typing import Any


def _check(name: str, status: str, detail: str, hint_key: str | None = None) -> dict[str, Any]:
    out = {"name": name, "status": status, "detail": detail}
    if hint_key and status != "ok":
        from .i18n import t
        hint = t(hint_key)
        if hint != hint_key:
            out["hint"] = hint
    return out


def _which_check(name: str, exe: str, hint_key: str, required: bool = False) -> dict[str, Any]:
    path = shutil.which(exe)
    if path:
        return _check(name, "ok", path)
    return _check(name, "error" if required else "missing", f"{exe} not found in PATH", hint_key)


def _import_check(name: str, module: str, hint_key: str) -> dict[str, Any]:
    try:
        importlib.import_module(module)
        return _check(name, "ok", f"{module} importable")
    except ImportError as exc:
        return _check(name, "missing", str(exc), hint_key)


def _proxy_check() -> dict[str, Any]:
    proxies = {k: v for k, v in urllib.request.getproxies().items() if k != "no"}
    if not proxies:
        return _check("proxy", "ok", "no system/environment proxy detected")
    # Agent RPC and Wake Relay calls bypass proxies on purpose; only HTTPS to public hosts
    # (e.g. a remote relay on the internet) would still traverse it.
    return _check("proxy", "warn",
                  f"system proxy detected: {', '.join(sorted(proxies))}; OmniLink LAN/relay calls connect directly",
                  "doctor.hint.proxy")


def _config_dir_check() -> dict[str, Any]:
    folder = Path.home() / ".omnilink"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        probe = folder / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink(missing_ok=True)
    except OSError as exc:
        return _check("config_dir", "error", f"{folder} is not writable: {exc}", "doctor.hint.config_dir")
    parts = []
    for label, filename in (("identity", "identity.pem"), ("approval token", "approval_token"),
                            ("device registry", "devices.json"), ("agent pairing", "agent_pairing.json")):
        parts.append(f"{label}: {'present' if (folder / filename).exists() else 'not created yet'}")
    return _check("config_dir", "ok", f"{folder} writable; " + "; ".join(parts))


def run_doctor() -> dict[str, Any]:
    system = platform.system()
    checks: list[dict[str, Any]] = [
        _check("python", "ok", f"{sys.version.split()[0]} ({platform.architecture()[0]})"),
        _check("platform", "ok", f"{system} {platform.release()} - {platform.node()}"),
        _config_dir_check(),
        _proxy_check(),
    ]
    try:
        importlib.import_module("tkinter")
        checks.append(_check("tkinter", "ok", "tkinter importable (GUI and Tk-based dialogs available)"))
    except ImportError as exc:
        checks.append(_check("tkinter", "missing", str(exc), "doctor.hint.tkinter"))

    checks.append(_import_check("ocr", "rapidocr_onnxruntime", "doctor.hint.ocr"))
    checks.append(_import_check("mcp", "mcp", "doctor.hint.mcp"))
    if system == "Linux":
        checks.append(_import_check("mss", "mss", "doctor.hint.mss"))
        checks.append(_which_check("clipboard", "xclip", "doctor.hint.xclip"))
        checks.append(_which_check("notify", "notify-send", "doctor.hint.notify"))
    if system == "Darwin":
        checks.append(_which_check("clipboard", "pngpaste", "doctor.hint.pngpaste"))
    if system == "Windows":
        checks.append(_which_check("input", "powershell", "doctor.hint.powershell", required=True))

    checks.append(_which_check("android", "adb", "doctor.hint.adb"))
    checks.append(_which_check("android", "scrcpy", "doctor.hint.scrcpy"))
    if system in ("Darwin", "Linux"):
        checks.append(_which_check("ios", "idevice_id", "doctor.hint.idevice"))
    checks.append(_which_check("record", "ffmpeg", "doctor.hint.ffmpeg"))
    checks.append(_which_check("engine", "rustdesk", "doctor.hint.rustdesk"))

    flags = {k: v for k, v in os.environ.items() if k.startswith("OMNILINK_") and "TOKEN" not in k}
    checks.append(_check("env", "ok", f"OMNILINK_* flags: {', '.join(f'{k}={v}' for k, v in sorted(flags.items())) or 'none'}"))

    from .i18n import get_language
    from . import __version__
    errors = [c["name"] for c in checks if c["status"] == "error"]
    warnings = [c["name"] for c in checks if c["status"] == "warn"]
    return {
        "ok": not errors, "action": "doctor", "version": __version__, "language": get_language(),
        "checks": checks, "errors": errors, "warnings": warnings,
        "missing": [c["name"] for c in checks if c["status"] == "missing"],
    }


__all__ = ["run_doctor"]
