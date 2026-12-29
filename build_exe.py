"""Build standalone executables for OmniLink (Windows / macOS / Linux).

Run on the TARGET OS (PyInstaller cannot cross-compile across operating systems):

    python build_exe.py               # build all five
    python build_exe.py --only gui    # build one entry

Outputs:
- Windows: dist/*.exe
- Linux:   dist/<name> (ELF executables)
- macOS:   dist/<name> (and .app bundle for the GUI)

A one-shot convenience wrapper for Unix is provided in build_unix.sh.
"""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
BUILD = ROOT / "build"
SPEC = ROOT / "build" / "spec"
IS_WIN = sys.platform == "win32"
IS_MAC = sys.platform == "darwin"


def base_args() -> list[str]:
    args = [
        "--noconfirm", "--clean", "--onefile",
        "--distpath", str(DIST),
        "--workpath", str(BUILD),
        "--specpath", str(SPEC),
        "--paths", str(ROOT),
        # PyInstaller uses ';' on Windows and ':' on Unix in --add-data.
        "--add-data", f"{ROOT / 'config'}{os.pathsep}config",
        "--collect-submodules", "omnilink",
        "--hidden-import", "mcp.server.mcpserver",
        "--hidden-import", "mcp.server.fastmcp",
        "--hidden-import", "mcp.server.streamable_http",
        "--hidden-import", "mcp.types",
        "--collect-submodules", "rapidocr_onnxruntime",
        "--collect-data", "rapidocr_onnxruntime",
        "--collect-data", "onnxruntime",
        "--hidden-import", "apps.wake_relay.server",
        "--hidden-import", "PIL.ImageTk",
        "--hidden-import", "yaml",
        "--hidden-import", "cryptography",
        "--hidden-import", "psutil",
        "--exclude-module", "pytest",
    ]
    if IS_WIN:
        for mod in ("win32api", "win32con", "win32gui"):
            args += ["--hidden-import", mod]
    return args


ENTRIES = {
    "gui": ("OmniLinkGUI", "run_gui_exe.py", True),
    "cli": ("omnilink-cli", "run_cli_exe.py", False),
    "mcp": ("omnilink-mcp", "run_mcp_exe.py", False),
    "agent": ("omnilink-agent", "run_agent_exe.py", False),
    "relay": ("omnilink-wake-relay", "run_relay_exe.py", False),
}


def output_label(name: str) -> str:
    if IS_WIN:
        return f"dist/{name}.exe"
    if IS_MAC and name == "OmniLinkGUI":
        return f"dist/{name}.app (macOS app bundle)"
    return f"dist/{name}"


def build(key: str, console_gui: bool = False) -> None:
    name, script, no_console = ENTRIES[key]
    cmd = [sys.executable, "-m", "PyInstaller", *base_args()]
    # --noconsole is only meaningful on Windows/macOS.
    if no_console and not console_gui and (IS_WIN or IS_MAC):
        cmd.append("--noconsole")
    if console_gui:
        name = "OmniLinkGUIDebug"
    cmd += ["--name", name, str(ROOT / script)]
    print(f"[build] {key} -> {output_label(name)}", flush=True)
    # Antivirus / file-handle contention can make PyInstaller fail transiently
    # when several onefile builds run back-to-back; retry once before giving up.
    for attempt in range(2):
        result = subprocess.run(cmd, cwd=str(ROOT))
        if result.returncode == 0:
            return
        if attempt == 1:
            raise SystemExit(f"PyInstaller failed for '{key}' (exit {result.returncode})")
        print(f"[build] '{key}' failed (exit {result.returncode}), retrying once…", flush=True)
        import time
        time.sleep(1)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--only", choices=sorted(ENTRIES))
    parser.add_argument("--gui-only", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--console-gui", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    DIST.mkdir(parents=True, exist_ok=True)
    SPEC.mkdir(parents=True, exist_ok=True)
    if args.console_gui:
        build("gui", console_gui=True)
    elif args.only:
        build(args.only)
    elif args.gui_only:
        build("gui")
    else:
        for key in ENTRIES:
            build(key)


if __name__ == "__main__":
    main()
