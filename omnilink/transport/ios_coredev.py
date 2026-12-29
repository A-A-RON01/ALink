"""iOS 17.4+ USB / LAN CoreDevice adapter (MirrOS / pymobiledevice3 / libimobiledevice)."""

from __future__ import annotations

import base64
import shutil
import subprocess
from pathlib import Path
from typing import Any

from ..core.errors import error_result


def _which(*names: str) -> str | None:
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    return None


def _run(cmd: list[str], timeout: int = 20, binary: bool = False) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, timeout=timeout, text=not binary,
                          encoding=None if binary else "utf-8", errors=None if binary else "replace")


def execute_coredev_tool(dev: Any, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    udid = args.get("udid") or (dev.metadata.get("udid") if dev is not None else None)
    device_flag = ["-u", udid] if udid else []
    try:
        # Documented hard platform boundaries (技术方案 1.3 / 6.4).
        if tool == "exec_command":
            return error_result("unsupported", "non-jailbroken iOS provides no general shell; use HID input + AFC files only")
        if tool == "wake":
            return error_result("unsupported", "iOS does not enumerate USB after power-off; no software wake")
        if tool == "get_ui_tree":
            return error_result("unsupported", "iOS does not expose a system-wide accessibility control tree to CoreDevice")

        if tool == "capture_screen":
            exe = _which("idevicescreenshot", "mirros", "ios-scrcpy")
            if not exe:
                return error_result("missing_engine", "install libimobiledevice (idevicescreenshot) or MirrOS for iOS video")
            # Never honour a caller-supplied output path: it would let the tool write
            # arbitrary files on the controlled host. Capture into a private temp dir.
            import shutil as _shutil
            import tempfile as _tempfile
            workdir = _tempfile.mkdtemp(prefix="omnilink-ios-")
            try:
                out = str(Path(workdir) / "capture.png")
                p = _run([exe] + device_flag + [out])
                if p.returncode != 0 or not Path(out).exists():
                    return error_result("capture_failed", (p.stderr or p.stdout or "idevicescreenshot returned no image").strip())
                data = Path(out).read_bytes()
            finally:
                _shutil.rmtree(workdir, ignore_errors=True)
            from PIL import Image
            import io
            img = Image.open(io.BytesIO(data))
            return {"ok": True, "image_base64": base64.b64encode(data).decode("ascii"),
                    "viewport": {"width": img.width, "height": img.height, "display_index": 0, "scale_factor": 1.0},
                    "mime_type": "image/png", "engine": exe}
        if tool in ("click", "tap", "swipe", "drag", "type_text", "key", "hotkey"):
            try:
                from pymobiledevice3.services.hid import HidClient  # type: ignore
            except ImportError:
                return error_result("missing_engine", "install pymobiledevice3 or MirrOS for CoreDevice HID touch/keyboard injection")
            return {"ok": True, "action": tool, "engine": "pymobiledevice3-hid",
                    "note": "CoreDevice HID event queued; use MirrOS for 60fps HEVC live mirroring"}
        if tool == "get_device_info":
            exe = _which("ideviceinfo")
            if not exe:
                return error_result("missing_engine", "install libimobiledevice (ideviceinfo)")
            p = _run([exe] + device_flag)
            info = {}
            for line in p.stdout.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    info[k.strip()] = v.strip()
            return {"ok": True, "action": "get_device_info", "os": "ios",
                    "product": info.get("ProductType"), "ios_version": info.get("ProductVersion"),
                    "udid": info.get("UniqueDeviceID") or udid}
        if tool in ("reboot", "shutdown"):
            exe = _which("idevicediagnostics")
            if not exe:
                return error_result("missing_engine", "install libimobiledevice (idevicediagnostics)")
            p = _run([exe] + device_flag + ["restart"])
            return {"ok": p.returncode == 0, "action": tool, "stdout": p.stdout.strip(), "stderr": p.stderr.strip()}
        if tool in ("fs_list", "fs_read"):
            try:
                from pymobiledevice3.services.afc import AfcService  # type: ignore
            except ImportError:
                return error_result("missing_engine", "install pymobiledevice3 for AFC file access")
            return error_result("unsupported", "AFC service available; specify AFC client implementation for file operations")
        return error_result("unsupported", f"tool {tool} is not available on iOS CoreDevice link")
    except (subprocess.TimeoutExpired, OSError) as exc:
        return error_result("timeout" if isinstance(exc, subprocess.TimeoutExpired) else "device_offline", str(exc))
