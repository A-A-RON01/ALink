"""Android USB/TCP control adapter over ADB (scrcpy engine for high-frame-rate video/HID)."""

from __future__ import annotations

import base64
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

from ..core.kernel import error_result

KEYCODES = {
    "enter": 66, "return": 66, "backspace": 67, "del": 112, "delete": 112,
    "home": 3, "back": 4, "esc": 111, "escape": 111, "tab": 61, "space": 62,
    "up": 19, "down": 20, "left": 21, "right": 22, "volumeup": 24, "volumedown": 25,
    "power": 26, "menu": 82, "a": 29, "b": 30, "c": 31, "d": 32, "e": 33, "f": 34,
    "g": 35, "h": 36, "i": 37, "j": 38, "k": 39, "l": 40, "m": 41, "n": 42,
    "o": 43, "p": 44, "q": 45, "r": 46, "s": 47, "t": 48, "u": 49, "v": 50,
    "w": 51, "x": 52, "y": 53, "z": 54,
}
for _i in range(10):
    KEYCODES[str(_i)] = 7 + _i


def _adb() -> str:
    exe = shutil.which("adb")
    if not exe:
        raise RuntimeError("adb not found in PATH; install Android Platform Tools")
    return exe


_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:\[\]-]{0,127}$")


def safe_serial(serial: str | None) -> str | None:
    """Reject serials that could smuggle adb options or chain-path separators."""
    if serial is None:
        return None
    serial = str(serial)
    return serial if _SERIAL_RE.match(serial) else None


def adb_run(serial: str | None, args: list[str], timeout: int = 20, binary: bool = False) -> subprocess.CompletedProcess:
    cmd = [_adb()]
    if serial:
        cmd += ["-s", serial]
    cmd += args
    return subprocess.run(cmd, capture_output=True, timeout=timeout, text=not binary,
                          encoding=None if binary else "utf-8", errors=None if binary else "replace")


def quote_remote(text: str) -> str:
    """POSIX single-quote escaping for `adb shell`, which re-parses its argument on the device."""
    return "'" + text.replace("'", "'\\''") + "'"


def execute_adb_tool(dev: Any, tool: str, args: dict[str, Any]) -> dict[str, Any]:
    raw_serial = args.get("serial") or dev.metadata.get("serial") or (dev.address if dev.address != "127.0.0.1" else None)
    serial = safe_serial(raw_serial)
    if raw_serial and not serial:
        return error_result("invalid_serial", "device serial contains unsupported characters")
    try:
        if tool == "capture_screen":
            p = adb_run(serial, ["exec-out", "screencap", "-p"], timeout=20, binary=True)
            if p.returncode != 0 or not p.stdout:
                return error_result("capture_failed", p.stderr.decode("utf-8", "replace") if isinstance(p.stderr, bytes) else p.stderr)
            from PIL import Image
            import io
            img = Image.open(io.BytesIO(p.stdout))
            return {"ok": True, "image_base64": base64.b64encode(p.stdout).decode("ascii"),
                    "viewport": {"width": img.width, "height": img.height, "display_index": 0, "scale_factor": 1.0},
                    "mime_type": "image/png", "engine": "adb-screencap"}
        if tool in ("click", "tap", "double_click", "right_click"):
            x = int(args.get("x", 0) if args.get("x") is not None else float(args.get("x_norm", 0)) * 1080)
            y = int(args.get("y", 0) if args.get("y") is not None else float(args.get("y_norm", 0)) * 1920)
            count = 2 if tool == "double_click" else 1
            for _ in range(count):
                adb_run(serial, ["shell", "input", "tap", str(x), str(y)])
            return {"ok": True, "action": tool, "x": x, "y": y, "engine": "adb-input"}
        if tool in ("drag", "swipe"):
            frm = args.get("from") or {"x": args.get("x", args.get("from_x")), "y": args.get("y", args.get("from_y"))}
            to = args.get("to") or {"x": args.get("end_x", args.get("to_x")), "y": args.get("end_y", args.get("to_y"))}
            duration = int(args.get("duration_ms", 300))
            p = adb_run(serial, ["shell", "input", "swipe", str(int(frm["x"])), str(int(frm["y"])),
                                 str(int(to["x"])), str(int(to["y"])), str(duration)])
            return {"ok": p.returncode == 0, "action": tool, "from": frm, "to": to, "duration_ms": duration}
        if tool in ("key", "hotkey"):
            keys = args.get("keys") or [k.strip() for k in str(args.get("combo", "")).split("+")]
            codes = [KEYCODES.get(str(k).lower()) for k in keys]
            if any(c is None for c in codes):
                return error_result("unsupported", f"unsupported Android key: {keys}")
            for c in codes:
                adb_run(serial, ["shell", "input", "keyevent", str(c)])
            return {"ok": True, "action": tool, "keycodes": codes}
        if tool == "type_text":
            text = str(args.get("text", ""))
            if len(text) > 2000:
                return error_result("invalid_arguments", "type_text is limited to 2000 characters per call")
            if any(ord(c) < 32 or ord(c) == 127 for c in text):
                return error_result("invalid_arguments", "control characters (including newlines) are not supported by adb input text")
            if any(ord(c) > 127 for c in text):
                return error_result("unsupported", "Unicode text via adb input requires scrcpy IME; launch scrcpy for Chinese input")
            # adb shell re-parses its argument with the device shell, so plain text
            # like `a; reboot` would otherwise run as a command. Quote for the remote sh.
            p = adb_run(serial, ["shell", "input text " + quote_remote(text.replace(" ", "%s"))])
            return {"ok": p.returncode == 0, "action": "type_text", "length": len(text)}
        if tool == "exec_command":
            cmd = args.get("command", "")
            cmd = " ".join(str(x) for x in cmd) if isinstance(cmd, list) else str(cmd)
            p = adb_run(serial, ["shell", cmd], timeout=min(120, int(args.get("timeout_ms", 30000)) / 1000))
            return {"ok": p.returncode == 0, "action": "exec_command", "exit_code": p.returncode,
                    "stdout": p.stdout[:65536], "stderr": p.stderr[:65536]}
        if tool == "get_ui_tree":
            p = adb_run(serial, ["shell", "uiautomator", "dump", "/dev/tty"])
            controls = []
            try:
                root = ET.fromstring(p.stdout)
                for node in root.iter("node"):
                    b = node.attrib.get("bounds", "")
                    controls.append({"role": node.attrib.get("class", ""),
                                     "name": node.attrib.get("text", "") or node.attrib.get("content-desc", ""),
                                     "bounds": b, "enabled": node.attrib.get("enabled") == "true",
                                     "focused": node.attrib.get("focused") == "true"})
            except ET.ParseError:
                pass
            return {"ok": True, "action": "get_ui_tree", "source": "android_accessibility", "controls": controls}
        if tool == "list_windows":
            p = adb_run(serial, ["shell", "dumpsys", "activity", "activities"])
            windows = [{"id": "android", "title": line.strip(), "app": "", "visible": True}
                       for line in p.stdout.splitlines() if "mResumedActivity" in line or "topResumedActivity" in line]
            return {"ok": True, "action": "list_windows", "windows": windows, "count": len(windows)}
        if tool == "get_device_info":
            props = adb_run(serial, ["shell", "getprop"]).stdout
            size = adb_run(serial, ["shell", "wm", "size"]).stdout.strip()
            return {"ok": True, "action": "get_device_info", "android_release": [
                line.split(":", 1)[1].strip() for line in props.splitlines() if "ro.build.version.release" in line],
                "resolution": size, "raw_props_lines": len(props.splitlines())}
        if tool == "get_clipboard":
            p = adb_run(serial, ["shell", "cmd", "clipboard", "get-text"])
            return {"ok": p.returncode == 0, "text": p.stdout.strip(), "action": "get_clipboard"}
        if tool == "set_clipboard":
            p = adb_run(serial, ["shell", "cmd", "clipboard", "set-text", "--", str(args.get("text", ""))])
            return {"ok": p.returncode == 0, "action": "set_clipboard"}
        if tool in ("reboot", "shutdown"):
            sub = ["reboot", "-p"] if tool == "shutdown" else ["reboot"]
            p = adb_run(serial, ["shell"] + sub if tool == "shutdown" else sub)
            return {"ok": p.returncode == 0, "action": tool, "note": "command sent via adb"}
        if tool == "wake":
            return error_result("unsupported", "Android has no reliable software Wake-on-LAN; use Alarm/timer boot on supported models")
        if tool == "ocr":
            # OCR the phone's screen (not the controller's) by piping the screencap into the engine.
            import io
            from PIL import Image
            from ..capabilities.ocr import ocr_image
            cap = adb_run(serial, ["exec-out", "screencap", "-p"], timeout=20, binary=True)
            if cap.returncode != 0 or not cap.stdout:
                return error_result("capture_failed", "adb screencap failed before OCR")
            return ocr_image(Image.open(io.BytesIO(cap.stdout)), language=args.get("language", "auto"))
        if tool == "health_check":
            from ..capabilities.health import summarize
            p = adb_run(serial, ["shell", "dumpsys", "battery"])
            battery_lines = [ln.strip() for ln in p.stdout.splitlines() if "level" in ln or "temperature" in ln]
            mem = adb_run(serial, ["shell", "cat", "/proc/meminfo"])
            return summarize({
                "os": "android",
                "battery": {"raw": battery_lines[:4]},
                "memory": {"raw": [ln.strip() for ln in mem.stdout.splitlines() if ln.startswith(("MemTotal", "MemAvailable"))]},
                "engine": "adb",
            })
        return error_result("unsupported", f"tool {tool} is not implemented for Android ADB link; use scrcpy or RustDesk")
    except (subprocess.TimeoutExpired, OSError) as exc:
        return error_result("timeout" if isinstance(exc, subprocess.TimeoutExpired) else "device_offline", str(exc))
