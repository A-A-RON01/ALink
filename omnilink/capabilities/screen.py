"""Screen capture: region, window, multi-display, scale, format, audit-id diff and viewport."""

from __future__ import annotations

import base64
import hashlib
import io
import platform
import sys
from collections import OrderedDict
from typing import Any

from PIL import Image, ImageChops, ImageGrab

_SYSTEM = platform.system()
_LAST_IMAGE: Image.Image | None = None
_SNAPSHOTS: OrderedDict[str, Image.Image] = OrderedDict()
_MAX_SNAPSHOTS = 20
_MAX_SNAPSHOT_BYTES = 192 * 1024 * 1024


def _snapshot_bytes() -> int:
    return sum(img.width * img.height * 3 for img in _SNAPSHOTS.values())


def screen_size(display_index: int = 0) -> tuple[int, int]:
    if _SYSTEM == "Windows":
        import ctypes
        u = ctypes.windll.user32
        try:
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except Exception:
            pass
        return u.GetSystemMetrics(0), u.GetSystemMetrics(1)
    if _SYSTEM == "Linux":
        try:
            import mss
            with mss.mss() as sct:
                mon = sct.monitors[min(display_index + 1, len(sct.monitors) - 1)]
                return int(mon["width"]), int(mon["height"])
        except ImportError:
            pass
    return ImageGrab.grab().size


def scale_factor() -> float:
    """OS logical-to-physical DPI scale factor."""
    if _SYSTEM == "Windows":
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
            dpi = ctypes.c_uint(0)
            ctypes.windll.shcore.GetDpiForSystem(ctypes.byref(dpi))
            return round(dpi.value / 96.0, 3)
        except Exception:
            try:
                return round(ctypes.windll.user32.GetDpiForSystem() / 96.0, 3)
            except Exception:
                return 1.0
    if _SYSTEM == "Darwin":
        try:
            import Quartz
            return float(Quartz.NSScreen.mainScreen().backingScaleFactor())
        except Exception:
            return 1.0
    if _SYSTEM == "Linux":
        try:
            import subprocess
            out = subprocess.run(["xdpyinfo"], capture_output=True, text=True, timeout=2)
            for line in out.stdout.splitlines():
                if "resolution" in line:
                    xdpi = float(line.split("x")[1].split()[0])
                    return round(xdpi / 96.0, 3)
        except Exception:
            pass
    return 1.0


def display_bounds(display_index: int = 0) -> tuple[int, int, int, int]:
    """Return (left, top, width, height) for the requested display."""
    if _SYSTEM == "Windows" and display_index > 0:
        import ctypes
        from ctypes import wintypes

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", wintypes.DWORD), ("rcMonitor", wintypes.RECT),
                        ("rcWork", wintypes.RECT), ("dwFlags", wintypes.DWORD)]

        monitors: list[tuple[int, int, int, int]] = []
        EnumProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HMODULE, wintypes.HDC,
                                      ctypes.POINTER(wintypes.RECT), wintypes.LPARAM)

        def _cb(_hmon, _hdc, rect, _lparam):
            r = rect.contents
            monitors.append((r.left, r.top, r.right - r.left, r.bottom - r.top))
            return True

        ctypes.windll.user32.EnumDisplayMonitors(None, None, EnumProc(_cb), 0)
        if 0 <= display_index < len(monitors):
            return monitors[display_index]
    if _SYSTEM == "Linux":
        try:
            import mss
            with mss.mss() as sct:
                mon = sct.monitors[min(display_index + 1, len(sct.monitors) - 1)]
                return int(mon["left"]), int(mon["top"]), int(mon["width"]), int(mon["height"])
        except ImportError:
            pass
    return 0, 0, *screen_size(display_index)


def _grab(display_index: int = 0) -> Image.Image:
    left, top, width, height = display_bounds(display_index)
    if _SYSTEM in ("Windows", "Darwin"):
        bbox = (left, top, left + width, top + height) if display_index > 0 else None
        return ImageGrab.grab(all_screens=False, bbox=bbox)
    if _SYSTEM == "Linux":
        try:
            import mss
            with mss.mss() as sct:
                mon = sct.monitors[min(display_index + 1, len(sct.monitors) - 1)]
                raw = sct.grab(mon)
                return Image.frombytes("RGB", raw.size, raw.bgra, "raw", "BGRX")
        except ImportError as exc:
            raise RuntimeError("Linux screenshot requires 'pip install mss' or an X11/Wayland portal") from exc
    raise RuntimeError(f"unsupported platform for screen capture: {_SYSTEM}")


def _window_bounds(window_id: str) -> dict[str, int]:
    from .ui_tree import list_windows
    for win in list_windows().get("windows", []):
        if str(win.get("id")) == str(window_id):
            return win.get("bounds") or {}
    raise ValueError(f"window not found: {window_id}")


def capture_screen(
    region: dict[str, int] | None = None,
    window_id: str | None = None,
    scope: str = "screen",
    scale: float = 1.0,
    image_format: str = "jpeg",
    quality: int = 75,
    diff_from: str | None = None,
    include_image: bool = True,
    display_index: int = 0,
    audit_id: str | None = None,
) -> dict[str, Any]:
    global _LAST_IMAGE
    if not (0.05 <= scale <= 2.0):
        raise ValueError("scale must be between 0.05 and 2.0")
    fmt = (image_format or "jpeg").lower()
    if fmt not in ("png", "jpeg", "jpg"):
        raise ValueError("format must be png or jpeg")

    full = _grab(display_index).convert("RGB")
    full_size = full.size
    offset_x = offset_y = 0
    if window_id:
        wb = _window_bounds(window_id)
        region = {"x": int(wb.get("x", 0)), "y": int(wb.get("y", 0)),
                  "width": int(wb.get("width", full_size[0])), "height": int(wb.get("height", full_size[1]))}
    elif scope == "window":
        raise ValueError("scope='window' requires window_id")
    if region:
        x = max(0, int(region.get("x", 0)))
        y = max(0, int(region.get("y", 0)))
        w = max(1, int(region.get("width", full_size[0] - x)))
        h = max(1, int(region.get("height", full_size[1] - y)))
        offset_x, offset_y = x, y
        img = full.crop((x, y, min(full_size[0], x + w), min(full_size[1], y + h)))
    else:
        img = full

    changed = True
    diff_reason = None
    prev = _SNAPSHOTS.get(diff_from) if diff_from else None
    if prev is None and diff_from:
        prev = _LAST_IMAGE
    if diff_from and prev is not None:
        if prev.size == img.size:
            bbox = ImageChops.difference(prev, img).getbbox()
            if bbox is None:
                return {
                    "ok": True, "changed": False, "action": "capture_screen",
                    "viewport": {"width": full_size[0], "height": full_size[1],
                                 "display_index": display_index, "scale_factor": scale_factor()},
                }
            pad = 24
            x0, y0, x1, y1 = bbox
            crop = (max(0, x0 - pad), max(0, y0 - pad), min(img.width, x1 + pad), min(img.height, y1 + pad))
            offset_x += crop[0]
            offset_y += crop[1]
            img = img.crop(crop)
        else:
            diff_reason = "viewport_changed"

    _LAST_IMAGE = full.copy()
    if audit_id:
        _SNAPSHOTS[audit_id] = full.copy()
        # Bound the memory held for dirty-rect diffs (8K frames are ~100 MB each).
        while len(_SNAPSHOTS) > _MAX_SNAPSHOTS or _snapshot_bytes() > _MAX_SNAPSHOT_BYTES:
            _SNAPSHOTS.popitem(last=False)

    if scale != 1.0:
        img = img.resize((max(1, int(img.width * scale)), max(1, int(img.height * scale))), Image.Resampling.LANCZOS)

    buf = io.BytesIO()
    if fmt == "png":
        img.save(buf, format="PNG")
        mime = "image/png"
    else:
        img.save(buf, format="JPEG", quality=max(10, min(95, quality)))
        mime = "image/jpeg"
    data = buf.getvalue()
    result: dict[str, Any] = {
        "ok": True,
        "changed": changed,
        "viewport": {
            "width": full_size[0], "height": full_size[1],
            "display_index": display_index, "scale_factor": scale_factor(),
            "captured_width": img.width, "captured_height": img.height,
            "offset_x": offset_x, "offset_y": offset_y,
            "window_id": window_id,
        },
        "sha256": hashlib.sha256(data).hexdigest(),
        "mime_type": mime,
        "bytes": len(data),
    }
    if diff_reason:
        result["diff_reason"] = diff_reason
    if include_image:
        result["image_base64"] = base64.b64encode(data).decode("ascii")
    return result
