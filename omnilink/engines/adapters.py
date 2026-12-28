"""Engine adapters: RustDesk, scrcpy, MirrOS, Sunshine, Wake Relay.

Each adapter detects local installation and produces the exact command to launch
or connect, so OmniLink orchestrates existing engines instead of reimplementing
screen capture / codec / NAT traversal.
"""

from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from typing import Any


@dataclass
class EngineInfo:
    name: str
    purpose: str
    license: str
    installed: bool
    binary: str | None
    platforms: list[str]
    launch: list[str] | None = None
    notes: str = ""


def _which(*candidates: str) -> str | None:
    for c in candidates:
        found = shutil.which(c)
        if found:
            return found
    return None


def rustdesk() -> EngineInfo:
    exe = _which("rustdesk", "rustdesk.exe")
    return EngineInfo(
        name="rustdesk",
        purpose="Desktop + Android remote control, self-hosted hbbs/hbbr signaling & relay, LAN discovery, WoL",
        license="AGPL-3.0",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "macos", "linux", "android"],
        launch=[exe, "--password", "<one-time-password>"] if exe else None,
        notes="iOS client is controller-only; run hbbs/hbbr on your own VPS/NAS. Set enable-lan-discovery=Y.",
    )


def scrcpy(serial: str | None = None, tcpip: str | None = None, otg: bool = False) -> EngineInfo:
    exe = _which("scrcpy", "scrcpy.exe")
    args = [exe] if exe else None
    if args:
        if serial:
            args += ["-s", serial]
        if tcpip:
            args += ["--tcpip=" + tcpip]
        if otg:
            args += ["--otg"]
        args += ["--video-codec=h265", "--audio-forward=all"]
    return EngineInfo(
        name="scrcpy",
        purpose="Android USB / TCP screen mirroring and HID control; no root, no agent app",
        license="Apache-2.0",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "macos", "linux"],
        launch=args,
        notes="USB shows adb devices; enable USB debugging (+ USB debugging security settings on some vendors).",
    )


def mirros(udid: str | None = None) -> EngineInfo:
    exe = _which("mirros", "ios-scrcpy")
    args = [exe] if exe else None
    if args and udid:
        args += ["--udid", udid]
    return EngineInfo(
        name="mirros",
        purpose="iOS 17.4+ USB / local Wi-Fi screen mirroring, HID touch/keyboard, audio, clipboard via CoreDevice",
        license="MIT",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "linux", "android"],
        launch=args,
        notes="Requires unlocked iPhone, Trust This Computer, Developer Mode; needs usbmuxd on Linux or Apple Mobile Device Service on Windows.",
    )


def sunshine() -> EngineInfo:
    exe = _which("sunshine", "sunshine.exe")
    return EngineInfo(
        name="sunshine",
        purpose="Optional low-latency 4K120 game/desktop streaming host for Moonlight clients",
        license="GPL-3.0",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "macos", "linux"],
        launch=[exe] if exe else None,
        notes="macOS host is experimental; hardware encoders NVENC/AMF/QuickSync/VideoToolbox.",
    )


def adb() -> EngineInfo:
    exe = _which("adb", "adb.exe")
    return EngineInfo(
        name="adb",
        purpose="Android USB/TCP command bridge; scrcpy transport and OmniLink Android adapter",
        license="Apache-2.0",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "macos", "linux"],
        launch=[exe, "devices"] if exe else None,
        notes="Enable USB debugging (+ USB debugging security settings on some vendors).",
    )


def libimobiledevice() -> EngineInfo:
    exe = _which("ideviceinfo", "idevicescreenshot")
    py = _which("pymobiledevice3")
    return EngineInfo(
        name="coredevice",
        purpose="iOS 17.4+ CoreDevice USB/LAN bridge (libimobiledevice / pymobiledevice3)",
        license="LGPL-2.1 / MIT",
        installed=bool(exe or py),
        binary=exe or py,
        platforms=["windows", "macos", "linux"],
        notes="Requires unlocked iPhone, Trust This Computer, Developer Mode; usbmuxd on Linux.",
    )


def rustdesk_server() -> EngineInfo:
    exe = _which("hbbs", "hbbr")
    return EngineInfo(
        name="rustdesk-server",
        purpose="Self-hosted signaling (hbbs 21116) and relay (hbbr 21117) for remote P2P",
        license="AGPL-3.0",
        installed=bool(exe),
        binary=exe,
        platforms=["windows", "macos", "linux"],
        notes="Run on VPS/NAS with key authentication; open 21114-21119 (21116 TCP+UDP).",
    )


def wake_relay() -> EngineInfo:
    return EngineInfo(
        name="wake-relay",
        purpose="Always-on Layer-2 Wake-on-LAN relay with heartbeat verification",
        license="MIT (OmniLink built-in)",
        installed=True,
        binary="python apps/wake_relay/server.py",
        platforms=["windows", "macos", "linux"],
        notes="Deploy on Raspberry Pi / NAS / router in each target LAN; reach it over Tailscale/WireGuard.",
    )


def detect_all() -> list[EngineInfo]:
    return [rustdesk(), rustdesk_server(), scrcpy(), adb(), mirros(), libimobiledevice(), sunshine(), wake_relay()]


def launch(engine: EngineInfo, extra_args: list[str] | None = None, background: bool = False) -> dict[str, Any]:
    if not engine.launch:
        return {"ok": False, "error": {"code": "engine_not_installed", "message": f"{engine.name} not found in PATH"}}
    cmd = engine.launch + (extra_args or [])
    if background:
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as exc:
            return {"ok": False, "error": {"code": "launch_failed", "message": str(exc)}}
        return {"ok": True, "engine": engine.name, "pid": proc.pid, "command": cmd}
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": {"code": "launch_failed", "message": str(exc)}}
    return {"ok": out.returncode == 0, "engine": engine.name, "exit_code": out.returncode,
            "stdout": out.stdout[:4000], "stderr": out.stderr[:4000]}
