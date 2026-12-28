"""OS-level input injection: real mouse/keyboard events via SendInput / CGEvent / XTest / uinput."""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import time
from typing import Any

_SYSTEM = platform.system()

# ---------------------------------------------------------------------------
# Windows SendInput bindings
# ---------------------------------------------------------------------------
if _SYSTEM == "Windows":
    import ctypes
    from ctypes import wintypes

    _ULONG_PTR = ctypes.c_ulonglong if ctypes.sizeof(ctypes.c_void_p) == 8 else ctypes.c_ulong

    class _MOUSEINPUT(ctypes.Structure):
        _fields_ = [
            ("dx", wintypes.LONG), ("dy", wintypes.LONG),
            ("mouseData", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
            ("time", wintypes.DWORD), ("dwExtraInfo", _ULONG_PTR),
        ]

    class _KEYBDINPUT(ctypes.Structure):
        _fields_ = [
            ("wVk", wintypes.WORD), ("wScan", wintypes.WORD),
            ("dwFlags", wintypes.DWORD), ("time", wintypes.DWORD),
            ("dwExtraInfo", _ULONG_PTR),
        ]

    class _HARDWAREINPUT(ctypes.Structure):
        _fields_ = [("uMsg", wintypes.DWORD), ("wParamL", wintypes.WORD), ("wParamH", wintypes.WORD)]

    class _INPUT_UNION(ctypes.Union):
        _fields_ = [("mi", _MOUSEINPUT), ("ki", _KEYBDINPUT), ("hi", _HARDWAREINPUT)]

    class _INPUT(ctypes.Structure):
        _fields_ = [("type", wintypes.DWORD), ("union", _INPUT_UNION)]

    _user32 = ctypes.WinDLL("user32", use_last_error=True)
    _user32.SendInput.argtypes = (wintypes.UINT, ctypes.POINTER(_INPUT), ctypes.c_int)
    _user32.SendInput.restype = wintypes.UINT
    _user32.GetSystemMetrics.argtypes = (ctypes.c_int,)
    _user32.GetSystemMetrics.restype = ctypes.c_int
    _user32.SetCursorPos.argtypes = (ctypes.c_int, ctypes.c_int)
    _user32.SetCursorPos.restype = wintypes.BOOL

    _MOUSEEVENTF_MOVE = 0x0001
    _MOUSEEVENTF_LEFTDOWN = 0x0002
    _MOUSEEVENTF_LEFTUP = 0x0004
    _MOUSEEVENTF_RIGHTDOWN = 0x0008
    _MOUSEEVENTF_RIGHTUP = 0x0010
    _MOUSEEVENTF_MIDDLEDOWN = 0x0020
    _MOUSEEVENTF_MIDDLEUP = 0x0040
    _MOUSEEVENTF_WHEEL = 0x0800
    _MOUSEEVENTF_HWHEEL = 0x1000
    _KEYEVENTF_KEYUP = 0x0002
    _KEYEVENTF_UNICODE = 0x0004
    _INPUT_MOUSE = 0
    _INPUT_KEYBOARD = 1

    _VK: dict[str, int] = {
        "ctrl": 0x11, "control": 0x11, "shift": 0x10, "alt": 0x12, "win": 0x5B, "meta": 0x5B,
        "enter": 0x0D, "return": 0x0D, "tab": 0x09, "esc": 0x1B, "escape": 0x1B,
        "backspace": 0x08, "space": 0x20, "delete": 0x2E, "del": 0x2E,
        "home": 0x24, "end": 0x23, "pageup": 0x21, "pagedown": 0x22,
        "up": 0x26, "down": 0x28, "left": 0x25, "right": 0x27,
        "f1": 0x70, "f2": 0x71, "f3": 0x72, "f4": 0x73, "f5": 0x74, "f6": 0x75,
        "f7": 0x76, "f8": 0x77, "f9": 0x78, "f10": 0x79, "f11": 0x7A, "f12": 0x7B,
    }
    for _i in range(26):
        _VK[chr(ord("a") + _i)] = 0x41 + _i
    for _i in range(10):
        _VK[str(_i)] = 0x30 + _i

    def _send(*events: _INPUT) -> None:
        arr = (_INPUT * len(events))(*events)
        sent = _user32.SendInput(len(events), arr, ctypes.sizeof(_INPUT))
        if sent != len(events):
            err = ctypes.get_last_error()
            raise PermissionError(f"uip_blocked: SendInput sent {sent}/{len(events)}, error={err} (UIPI/UAC/session isolation)")

    def _mouse_event(flags: int, dx: int = 0, dy: int = 0, data: int = 0) -> None:
        _send(_INPUT(type=_INPUT_MOUSE, union=_INPUT_UNION(mi=_MOUSEINPUT(dx, dy, data, flags, 0, 0))))

    def _key_vk(vk: int, up: bool = False) -> None:
        _send(_INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(
            ki=_KEYBDINPUT(vk, 0, _KEYEVENTF_KEYUP if up else 0, 0, 0))))

    def _key_unicode(ch: str, up: bool = False) -> None:
        code = ord(ch)
        if code > 0xFFFF:  # UTF-16 surrogate pair
            code -= 0x10000
            hi = 0xD800 + (code >> 10)
            lo = 0xDC00 + (code & 0x3FF)
            for unit in (hi, lo):
                _send(_INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(
                    ki=_KEYBDINPUT(0, unit, _KEYEVENTF_UNICODE | (_KEYEVENTF_KEYUP if up else 0), 0, 0))))
            return
        _send(_INPUT(type=_INPUT_KEYBOARD, union=_INPUT_UNION(
            ki=_KEYBDINPUT(0, code, _KEYEVENTF_UNICODE | (_KEYEVENTF_KEYUP if up else 0), 0, 0))))

    def _screen_size() -> tuple[int, int]:
        return _user32.GetSystemMetrics(0), _user32.GetSystemMetrics(1)

    def _win_move(x: int, y: int, absolute: bool = True) -> None:
        if absolute:
            w, h = _screen_size()
            dx = round(x * 65535 / max(1, w - 1))
            dy = round(y * 65535 / max(1, h - 1))
            _mouse_event(_MOUSEEVENTF_MOVE | 0x8000, dx, dy)
        else:
            _mouse_event(_MOUSEEVENTF_MOVE, x, y)


def _check_wayland() -> None:
    """Wayland forbids X11 injection; require a uinput virtual device."""
    if _SYSTEM != "Linux" or not os.environ.get("WAYLAND_DISPLAY") or os.environ.get("DISPLAY"):
        return
    try:
        import uinput  # type: ignore  # noqa: F401
        return
    except ImportError:
        raise PermissionError("uip_blocked: Wayland input injection requires uinput (pip install python-uinput, user in 'input' group)")


def _display_offset(display_index: int) -> tuple[int, int]:
    if not display_index:
        return 0, 0
    from .screen import display_bounds
    left, top, _, _ = display_bounds(display_index)
    return left, top


def _window_origin(window_id: str | None, scope: str, display_index: int) -> tuple[int, int, int, int]:
    dx, dy = _display_offset(display_index)
    if not window_id:
        from .screen import screen_size
        w, h = screen_size(display_index)
        return dx, dy, w, h
    from .ui_tree import list_windows
    for win in list_windows().get("windows", []):
        if str(win.get("id")) == str(window_id):
            b = win.get("bounds") or {}
            if scope == "window":
                return int(b.get("x", 0)), int(b.get("y", 0)), int(b.get("width", 0)), int(b.get("height", 0))
            return dx, dy, int(b.get("width", 0)), int(b.get("height", 0))
    raise ValueError(f"window not found: {window_id}")


def _resolve_coords(
    x: float | None, y: float | None, x_norm: float | None, y_norm: float | None,
    window_id: str | None = None, scope: str = "screen", display_index: int = 0,
) -> tuple[int, int]:
    ox, oy, width, height = _window_origin(window_id, scope, display_index)
    if x_norm is not None and y_norm is not None:
        return ox + int(round(x_norm * width)), oy + int(round(y_norm * height))
    if x is None or y is None:
        raise ValueError("provide x/y or x_norm/y_norm")
    if scope == "window":
        return ox + int(round(x)), oy + int(round(y))
    return int(round(x)) + ox, int(round(y)) + oy


def _activate_window(window_id: str) -> None:
    if not window_id:
        return
    if _SYSTEM == "Windows":
        import ctypes
        hwnd = int(str(window_id).split("_")[-1])
        ctypes.windll.user32.ShowWindow(hwnd, 9)
        ctypes.windll.user32.SetForegroundWindow(hwnd)
    elif _SYSTEM == "Linux":
        subprocess.run(["wmctrl", "-i", "-a", str(window_id)], check=False)
    elif _SYSTEM == "Darwin":
        subprocess.run(["osascript", "-e", f'tell application "System Events" to set frontmost of first process whose unix id is {window_id} to true'], check=False)


def _evidence(before: str | None, include_evidence: bool = False) -> dict[str, Any]:
    try:
        from .ui_tree import get_active_window_title
        after = get_active_window_title()
    except Exception:
        after = None
    changed = before != after
    out: dict[str, Any] = {
        "active_window_before": before, "active_window_after": after,
        "focus_changed": changed,
        "ui_tree_diff": f"active window changed: {before!r} -> {after!r}" if changed else "no focus change",
    }
    if include_evidence:
        try:
            from .screen import capture_screen
            out["screenshot"] = capture_screen(scale=0.3, include_image=True)
        except Exception as exc:
            out["screenshot_error"] = str(exc)
    return out


def _active_before() -> str | None:
    try:
        from .ui_tree import get_active_window_title
        return get_active_window_title()
    except Exception:
        return None


def click(
    x: float | None = None, y: float | None = None, x_norm: float | None = None,
    y_norm: float | None = None, button: str = "left", click_count: int = 1,
    display_index: int = 0, window_id: str | None = None, scope: str = "screen",
    activate_window: bool = False, include_evidence: bool = False,
) -> dict[str, Any]:
    _check_wayland()
    if activate_window and window_id:
        _activate_window(window_id)
    px, py = _resolve_coords(x, y, x_norm, y_norm, window_id, scope, display_index)
    before = _active_before()
    if _SYSTEM == "Windows":
        _win_move(px, py)
        down, up = {
            "left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
            "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
            "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP),
        }.get(button.lower(), (None, None))
        if down is None:
            raise ValueError(f"unknown mouse button: {button}")
        for _ in range(max(1, min(click_count, 5))):
            _mouse_event(down)
            time.sleep(0.03)
            _mouse_event(up)
            time.sleep(0.04)
    elif _SYSTEM == "Darwin":
        try:
            import Quartz  # type: ignore
        except ImportError as exc:
            raise RuntimeError("macOS input injection requires pyobjc-framework-Quartz") from exc
        down, up = {"left": 0, "right": 1, "middle": 2}.get(button.lower(), 0)
        src = Quartz.CGEventSourceCreate(Quartz.kCGEventSourceStateHIDSystemState)
        for _ in range(max(1, min(click_count, 5))):
            for pressed, etype in ((True, down), (False, up)):
                et = 1 if pressed else 2
                ev = Quartz.CGEventCreateMouseEvent(src, et, (px, py), etype)
                Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)
                time.sleep(0.03)
    elif _SYSTEM == "Linux":
        if shutil.which("xdotool"):
            btn = {"left": "1", "middle": "2", "right": "3"}.get(button.lower(), "1")
            subprocess.run(["xdotool", "mousemove", str(px), str(py), "click", "--repeat", str(max(1, click_count)), btn], check=True)
        else:
            raise RuntimeError("Linux input injection requires xdotool or python-uinput (XTest)")
    else:
        raise RuntimeError(f"unsupported platform: {_SYSTEM}")
    return {"ok": True, "action": "click", "x": px, "y": py, "button": button,
            "click_count": click_count, "evidence": _evidence(before, include_evidence)}


def move(x: float | None = None, y: float | None = None, x_norm: float | None = None,
         y_norm: float | None = None, absolute: bool = True, display_index: int = 0) -> dict[str, Any]:
    _check_wayland()
    px, py = _resolve_coords(x, y, x_norm, y_norm, None, "screen", display_index)
    if _SYSTEM == "Windows":
        _win_move(px, py, absolute=absolute)
    elif _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        ev = Quartz.CGEventCreateMouseEvent(None, Quartz.kCGEventMouseMoved, (px, py), Quartz.kCGMouseButtonLeft)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)
    elif _SYSTEM == "Linux":
        args = ["xdotool", "mousemove", str(px), str(py)] if absolute else ["xdotool", "mousemove_relative", str(px), str(py)]
        subprocess.run(args, check=True)
    return {"ok": True, "action": "move", "x": px, "y": py, "absolute": absolute}


def drag(
    from_x: float, from_y: float, to_x: float, to_y: float,
    duration_ms: int = 300, button: str = "left",
) -> dict[str, Any]:
    _check_wayland()
    before = _active_before()
    move(x=from_x, y=from_y)
    if _SYSTEM == "Windows":
        down, up = {"left": (_MOUSEEVENTF_LEFTDOWN, _MOUSEEVENTF_LEFTUP),
                    "right": (_MOUSEEVENTF_RIGHTDOWN, _MOUSEEVENTF_RIGHTUP),
                    "middle": (_MOUSEEVENTF_MIDDLEDOWN, _MOUSEEVENTF_MIDDLEUP)}[button.lower()]
        _mouse_event(down)
        steps = 10
        for i in range(1, steps + 1):
            _win_move(round(from_x + (to_x - from_x) * i / steps), round(from_y + (to_y - from_y) * i / steps))
            time.sleep(max(0.005, duration_ms / 1000 / steps))
        _mouse_event(up)
    elif _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        b = {"left": 0, "right": 1, "middle": 2}.get(button.lower(), 0)
        src = Quartz.CGEventSourceCreate(Quartz.kCGEventSourceStateHIDSystemState)
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, Quartz.CGEventCreateMouseEvent(src, 1, (from_x, from_y), b))
        for i in range(1, 11):
            x = from_x + (to_x - from_x) * i / 10
            y = from_y + (to_y - from_y) * i / 10
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, Quartz.CGEventCreateMouseEvent(src, 5, (x, y), b))
            time.sleep(max(0.005, duration_ms / 1000 / 10))
        Quartz.CGEventPost(Quartz.kCGHIDEventTap, Quartz.CGEventCreateMouseEvent(src, 2, (to_x, to_y), b))
    elif _SYSTEM == "Linux":
        btn = {"left": "1", "middle": "2", "right": "3"}.get(button.lower(), "1")
        subprocess.run(["xdotool", "mousedown", btn, "mousemove", str(to_x), str(to_y), "mouseup", btn], check=True)
    return {"ok": True, "action": "drag", "from": [from_x, from_y], "to": [to_x, to_y],
            "duration_ms": duration_ms, "evidence": _evidence(before)}


def scroll(x: float | None = None, y: float | None = None, delta_x: int = 0, delta_y: int = 0, steps: int = 1) -> dict[str, Any]:
    _check_wayland()
    if x is not None and y is not None:
        move(x=x, y=y)
    if _SYSTEM == "Windows":
        for _ in range(max(1, min(steps, 20))):
            _mouse_event(_MOUSEEVENTF_WHEEL, data=int(delta_y) * 120)
            if delta_x:
                _mouse_event(_MOUSEEVENTF_HWHEEL, data=int(delta_x) * 120)
    elif _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        for _ in range(max(1, min(steps, 20))):
            ev = Quartz.CGEventCreateScrollWheelEvent(None, Quartz.kCGScrollEventUnitLine, 2, -int(delta_y), int(delta_x))
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)
    elif _SYSTEM == "Linux":
        if delta_y:
            btn = "4" if delta_y > 0 else "5"
            subprocess.run(["xdotool", "click", "--repeat", str(abs(delta_y) or 1), btn], check=True)
        if delta_x:
            btn = "7" if delta_x > 0 else "6"
            subprocess.run(["xdotool", "click", "--repeat", str(abs(delta_x)), btn], check=True)
    return {"ok": True, "action": "scroll", "delta_x": delta_x, "delta_y": delta_y, "steps": steps}


def _paste_text(text: str) -> None:
    from .clipboard import set_clipboard
    res = set_clipboard(text)
    if not res.get("ok"):
        raise RuntimeError(f"clipboard paste unavailable: {res.get('error')}")
    hotkey("Cmd+V" if _SYSTEM == "Darwin" else "Ctrl+V")


def type_text(text: str, mode: str = "unicode", delay_ms: int = 0) -> dict[str, Any]:
    _check_wayland()
    before = _active_before()
    if mode == "paste" or (_SYSTEM == "Linux" and any(ord(c) > 127 for c in text)):
        _paste_text(text)
    elif _SYSTEM == "Windows":
        for ch in text:
            _key_unicode(ch, False)
            _key_unicode(ch, True)
            if delay_ms:
                time.sleep(delay_ms / 1000)
    elif _SYSTEM == "Darwin":
        try:
            import Quartz  # type: ignore
        except ImportError as exc:
            raise RuntimeError("macOS input injection requires pyobjc-framework-Quartz") from exc
        src = Quartz.CGEventSourceCreate(Quartz.kCGEventSourceStateHIDSystemState)
        for ch in text:
            ev = Quartz.CGEventCreateKeyboardEvent(src, 0, True)
            Quartz.CGEventKeyboardSetUnicodeString(ev, len(ch), ch)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, ev)
            up = Quartz.CGEventCreateKeyboardEvent(src, 0, False)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, up)
            if delay_ms:
                time.sleep(delay_ms / 1000)
    elif _SYSTEM == "Linux":
        subprocess.run(["xdotool", "type", "--clearmodifiers", "--delay", str(delay_ms), "--", text], check=True)
    return {"ok": True, "action": "type_text", "length": len(text), "mode": mode, "evidence": _evidence(before)}


def _vk_for(key: str) -> int:
    k = key.lower().strip()
    if k in _VK:
        return _VK[k]
    if len(k) == 1 and k.isalpha():
        return ord(k.upper())
    if len(k) == 1 and k.isdigit():
        return ord(k)
    raise ValueError(f"unsupported key name: {key}")


def key(keys: list[str], hold_ms: int = 0) -> dict[str, Any]:
    _check_wayland()
    before = _active_before()
    if _SYSTEM == "Windows":
        vks = [_vk_for(k) for k in keys]
        for vk in vks:
            _key_vk(vk)
        if hold_ms:
            time.sleep(hold_ms / 1000)
        for vk in reversed(vks):
            _key_vk(vk, up=True)
    elif _SYSTEM == "Darwin":
        import Quartz  # type: ignore
        mapping = {"ctrl": 0x3B, "shift": 0x3C, "alt": 0x3A, "cmd": 0x37, "meta": 0x37, "win": 0x37}
        for k in keys:
            code = mapping.get(k.lower(), ord(k.upper()) if len(k) == 1 else 0)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, Quartz.CGEventCreateKeyboardEvent(None, code, True))
        for k in reversed(keys):
            code = mapping.get(k.lower(), ord(k.upper()) if len(k) == 1 else 0)
            Quartz.CGEventPost(Quartz.kCGHIDEventTap, Quartz.CGEventCreateKeyboardEvent(None, code, False))
    elif _SYSTEM == "Linux":
        combo = "+".join(keys)
        subprocess.run(["xdotool", "key", "--clearmodifiers", combo], check=True)
    return {"ok": True, "action": "key", "keys": keys, "evidence": _evidence(before)}


def hotkey(combo: str, hold_ms: int = 0) -> dict[str, Any]:
    return key([part.strip() for part in combo.split("+") if part.strip()], hold_ms=hold_ms)


def tap(x: float | None = None, y: float | None = None,
        x_norm: float | None = None, y_norm: float | None = None) -> dict[str, Any]:
    """Mobile tap; maps to OS-level click on desktop targets."""
    res = click(x, y, x_norm, y_norm)
    res["action"] = "tap"
    return res


def swipe(x: float, y: float, end_x: float, end_y: float, duration_ms: int = 300) -> dict[str, Any]:
    """Mobile swipe; maps to OS-level drag on desktop targets."""
    res = drag(x, y, end_x, end_y, duration_ms)
    res["action"] = "swipe"
    return res
