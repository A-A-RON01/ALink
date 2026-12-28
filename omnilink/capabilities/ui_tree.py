"""Window enumeration and accessibility tree probes (Win UIA / macOS AX / Linux AT-SPI / Android uiautomator)."""

from __future__ import annotations

import platform
import subprocess
import xml.etree.ElementTree as ET
from typing import Any

_SYSTEM = platform.system()


def _win_windows(include_invisible: bool = False) -> list[dict[str, Any]]:
    import ctypes
    from ctypes import wintypes

    user32 = ctypes.WinDLL("user32", use_last_error=True)
    EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = (EnumWindowsProc, wintypes.LPARAM)
    user32.GetWindowTextW.argtypes = (wintypes.HWND, wintypes.LPWSTR, ctypes.c_int)
    user32.GetWindowTextLengthW.argtypes = (wintypes.HWND,)
    user32.IsWindowVisible.argtypes = (wintypes.HWND,)
    user32.GetWindowRect.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.RECT))
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.GetForegroundWindow.restype = wintypes.HWND

    foreground = user32.GetForegroundWindow()
    items: list[dict[str, Any]] = []

    def _cb(hwnd: int, _lparam: int) -> bool:
        visible = bool(user32.IsWindowVisible(hwnd))
        if not include_invisible and not visible:
            return True
        length = user32.GetWindowTextLengthW(hwnd)
        if length <= 0:
            return True
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        title = buf.value.strip()
        if not title:
            return True
        rect = wintypes.RECT()
        user32.GetWindowRect(hwnd, ctypes.byref(rect))
        pid = wintypes.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
        app = ""
        try:
            import psutil
            app = psutil.Process(pid.value).name()
        except Exception:
            pass
        items.append({
            "id": f"win_{hwnd}", "title": title, "app": app,
            "bounds": {"x": rect.left, "y": rect.top, "width": rect.right - rect.left, "height": rect.bottom - rect.top},
            "visible": visible, "focused": hwnd == foreground,
        })
        return True

    user32.EnumWindows(EnumWindowsProc(_cb), 0)
    return items


def get_active_window_title() -> str | None:
    if _SYSTEM == "Windows":
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        hwnd = user32.GetForegroundWindow()
        length = user32.GetWindowTextLengthW(hwnd)
        buf = ctypes.create_unicode_buffer(length + 1)
        user32.GetWindowTextW(hwnd, buf, length + 1)
        return buf.value or None
    if _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        info = Quartz.CGWindowListCopyWindowInfo(Quartz.kCGWindowListOptionOnScreenOnly, Quartz.kCGNullWindowID)
        for w in info:
            if w.get("kCGWindowLayer", 0) == 0:
                return w.get("kCGWindowName")
        return None
    if _SYSTEM == "Linux":
        out = subprocess.run(["xdotool", "getactivewindow", "getwindowname"], capture_output=True, text=True)
        return out.stdout.strip() or None if out.returncode == 0 else None
    return None


def list_windows(include_invisible: bool = False) -> dict[str, Any]:
    if _SYSTEM == "Windows":
        windows = _win_windows(include_invisible)
    elif _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        opts = Quartz.kCGWindowListOptionOnScreenOnly | Quartz.kCGWindowListExcludeDesktopElements
        if include_invisible:
            opts = Quartz.kCGWindowListOptionAll | Quartz.kCGWindowListExcludeDesktopElements
        info = Quartz.CGWindowListCopyWindowInfo(opts, Quartz.kCGNullWindowID)
        windows = [
            {
                "id": f"win_{w.get('kCGWindowNumber')}",
                "title": w.get("kCGWindowName") or "",
                "app": w.get("kCGWindowOwnerName") or "",
                "bounds": w.get("kCGWindowBounds") or {},
                "visible": bool(w.get("kCGWindowIsOnscreen", True)),
                "focused": False,
            }
            for w in info if w.get("kCGWindowName")
        ]
    elif _SYSTEM == "Linux":
        out = subprocess.run(["wmctrl", "-l", "-G"], capture_output=True, text=True)
        windows = []
        if out.returncode == 0:
            for line in out.stdout.splitlines():
                parts = line.split(None, 8)
                if len(parts) >= 8:
                    wid = parts[0]
                    app = ""
                    try:
                        pid_out = subprocess.run(["xprop", "-id", wid, "_NET_WM_PID"], capture_output=True, text=True, timeout=1)
                        pid = int(pid_out.stdout.split("=")[-1].strip())
                        import psutil
                        app = psutil.Process(pid).name()
                    except Exception:
                        pass
                    windows.append({
                        "id": wid, "title": parts[8], "app": app,
                        "bounds": {"x": int(parts[3]), "y": int(parts[4]), "width": int(parts[5]), "height": int(parts[6])},
                        "visible": True, "focused": False,
                    })
        else:
            raise RuntimeError("Linux window listing requires wmctrl")
    else:
        raise RuntimeError(f"unsupported platform: {_SYSTEM}")
    if not include_invisible:
        windows = [w for w in windows if w.get("title")]
    return {"ok": True, "action": "list_windows", "count": len(windows), "windows": windows}


def _matches_selector(control: dict[str, Any], selector: str | None) -> bool:
    if not selector:
        return True
    if ":" in selector:
        role, name = selector.split(":", 1)
        return role.lower() in control.get("role", "").lower() and name.lower() in control.get("name", "").lower()
    needle = selector.lower()
    return needle in control.get("name", "").lower() or needle in control.get("role", "").lower()


def _filter_window(controls: list[dict[str, Any]], window_id: str | None) -> list[dict[str, Any]]:
    if not window_id:
        return controls
    target = window_id.lower()
    return [c for c in controls if target in str(c.get("window_id", "")).lower()
            or target in str(c.get("name", "")).lower()]


def _windows_uia_tree(max_depth: int, selector: str | None, window_id: str | None) -> dict[str, Any] | None:
    try:
        import uiautomation as auto  # type: ignore
    except ImportError:
        return None
    try:
        root = auto.GetRootControl()
        controls: list[dict[str, Any]] = []
        for ctrl, _depth in auto.WalkControl(root, max_depth=max_depth, include_top=False):
            name = (ctrl.Name or "").strip()
            role = ctrl.ControlTypeName
            if not name and not _matches_selector({"role": role, "name": name}, selector):
                continue
            rect = ctrl.BoundingRectangle
            value = None
            try:
                vp = getattr(ctrl, "ValuePattern", None)
                if vp is not None:
                    value = vp.CurrentValue
            except Exception:
                pass
            item = {
                "role": role, "name": name[:200], "value": value,
                "bounds": {"x": rect.x, "y": rect.y, "width": rect.width, "height": rect.height},
                "enabled": bool(ctrl.IsEnabled),
                "focused": bool(ctrl.HasKeyboardFocus()),
                "window_id": f"win_{ctrl.NativeWindowHandle}" if getattr(ctrl, "NativeWindowHandle", 0) else "",
            }
            if _matches_selector(item, selector):
                controls.append(item)
            if len(controls) >= 300:
                break
        controls = _filter_window(controls, window_id)
        return {"ok": True, "source": "uiautomation", "controls": controls, "truncated": len(controls) >= 300}
    except Exception as exc:
        return {"ok": True, "source": "window_level", "degraded": True, "reason": str(exc), **list_windows()}


def _macos_ax_tree(max_depth: int, selector: str | None) -> dict[str, Any] | None:
    try:
        import ApplicationServices as AS  # type: ignore
    except ImportError:
        return None
    try:
        controls: list[dict[str, Any]] = []

        def _walk(element: Any, depth: int) -> None:
            if depth > max_depth or len(controls) >= 300:
                return
            err, role = AS.AXUIElementCopyAttributeValue(element, "AXRole", None)
            if err != 0:
                return
            _, name = AS.AXUIElementCopyAttributeValue(element, "AXTitle", None)
            if not name:
                _, name = AS.AXUIElementCopyAttributeValue(element, "AXDescription", None)
            _, value = AS.AXUIElementCopyAttributeValue(element, "AXValue", None)
            _, pos = AS.AXUIElementCopyAttributeValue(element, "AXPosition", None)
            _, size = AS.AXUIElementCopyAttributeValue(element, "AXSize", None)
            bounds = {}
            if pos and size:
                bounds = {"x": float(pos.value.X), "y": float(pos.value.Y),
                          "width": float(size.value.Width), "height": float(size.value.Height)}
            item = {"role": str(role), "name": str(name or "")[:200],
                    "value": str(value) if value is not None else None, "bounds": bounds,
                    "enabled": True, "focused": False}
            if _matches_selector(item, selector):
                controls.append(item)
            err, children = AS.AXUIElementCopyAttributeValue(element, "AXChildren", None)
            if err == 0 and children:
                for child in children:
                    _walk(child, depth + 1)

        for app in AS.NSWorkspace.sharedWorkspace().runningApplications():
            if app.isActive():
                el = AS.AXUIElementCreateApplication(app.processIdentifier())
                _walk(el, 0)
        return {"ok": True, "source": "axuielement", "controls": controls, "truncated": len(controls) >= 300}
    except Exception as exc:
        return {"ok": True, "source": "window_level", "degraded": True, "reason": str(exc), **list_windows()}


def _android_uiautomator_tree(selector: str | None) -> dict[str, Any] | None:
    try:
        out = subprocess.run(["uiautomator", "dump", "/dev/tty", "/sdcard/window.xml"],
                             capture_output=True, text=True, timeout=10)
        if out.returncode != 0:
            return None
        xml = subprocess.run(["cat", "/sdcard/window.xml"], capture_output=True, text=True, timeout=5).stdout
        root = ET.fromstring(xml)
        controls = []
        for node in root.iter("node"):
            bounds_str = node.attrib.get("bounds", "[0,0][0,0]")
            try:
                left, top = (int(v) for v in bounds_str.split("][")[0].strip("[]").split(","))
                right, bottom = (int(v) for v in bounds_str.split("][")[1].strip("[]").split(","))
            except (ValueError, IndexError):
                left = top = right = bottom = 0
            item = {"role": node.attrib.get("class", ""), "name": node.attrib.get("text", "") or node.attrib.get("content-desc", ""),
                    "value": node.attrib.get("text", ""),
                    "bounds": {"x": left, "y": top, "width": right - left, "height": bottom - top},
                    "enabled": node.attrib.get("enabled", "true") == "true",
                    "focused": node.attrib.get("focused", "false") == "true"}
            if _matches_selector(item, selector):
                controls.append(item)
        return {"ok": True, "source": "android_accessibility", "controls": controls, "truncated": False}
    except Exception:
        return None


def get_ui_tree(window_id: str | None = None, max_depth: int = 6, selector: str | None = None) -> dict[str, Any]:
    """Return structured accessibility controls, or explicit window-level degradation."""
    if _SYSTEM == "Windows":
        res = _windows_uia_tree(max_depth, selector, window_id)
        if res:
            return res
    elif _SYSTEM == "Darwin":
        res = _macos_ax_tree(max_depth, selector)
        if res:
            return res
    elif _SYSTEM == "Linux":
        try:
            import pyatspi  # type: ignore
            controls: list[dict[str, Any]] = []
            desktop = pyatspi.Registry.getDesktop(0)
            for app in desktop:
                def _walk(node: Any, depth: int) -> None:
                    if depth > max_depth or len(controls) >= 300:
                        return
                    try:
                        name = node.name or ""
                        role = node.getRoleName()
                        ext = node.queryComponent().getExtents(pyatspi.DESKTOP_COORDS)
                        item = {"role": role, "name": name[:200], "value": None,
                                "bounds": {"x": ext.x, "y": ext.y, "width": ext.width, "height": ext.height},
                                "enabled": True, "focused": False}
                        if _matches_selector(item, selector):
                            controls.append(item)
                        for child in node:
                            _walk(child, depth + 1)
                    except Exception:
                        return
                _walk(app, 0)
            return {"ok": True, "source": "atspi", "controls": controls, "truncated": len(controls) >= 300}
        except ImportError:
            pass
    android = _android_uiautomator_tree(selector)
    if android:
        return android
    windows = list_windows()
    return {"ok": True, "source": "window_level", "degraded": True,
            "reason": "accessibility provider not installed (pip install uiautomation / pyatspi / pyobjc)",
            "controls": [{"role": "Window", "name": w.get("title", ""), "value": None,
                          "bounds": w.get("bounds", {}), "enabled": True, "focused": w.get("focused", False),
                          "window_id": w.get("id", "")} for w in windows.get("windows", [])],
            "windows": windows.get("windows", []), "count": windows.get("count", 0)}
