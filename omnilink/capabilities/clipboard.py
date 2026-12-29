"""Clipboard read/write for text and images across Windows, macOS and Linux."""

from __future__ import annotations

import base64
import io
import platform
import shutil
import subprocess

_SYSTEM = platform.system()


def _configure_win32(user32: Any, kernel32: Any) -> None:
    """Set 64-bit-safe HANDLE signatures (default ctypes c_int truncates HGLOBAL)."""
    import ctypes
    from ctypes import wintypes
    kernel32.GlobalAlloc.argtypes = (wintypes.UINT, ctypes.c_size_t)
    kernel32.GlobalAlloc.restype = wintypes.HGLOBAL
    kernel32.GlobalLock.argtypes = (wintypes.HGLOBAL,)
    kernel32.GlobalLock.restype = ctypes.c_void_p
    kernel32.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
    user32.OpenClipboard.argtypes = (wintypes.HWND,)
    user32.OpenClipboard.restype = wintypes.BOOL
    user32.CloseClipboard.restype = wintypes.BOOL
    user32.EmptyClipboard.restype = wintypes.BOOL
    user32.GetClipboardData.argtypes = (wintypes.UINT,)
    user32.GetClipboardData.restype = wintypes.HANDLE
    user32.SetClipboardData.argtypes = (wintypes.UINT, wintypes.HANDLE)
    user32.SetClipboardData.restype = wintypes.HANDLE
    user32.IsClipboardFormatAvailable.argtypes = (wintypes.UINT,)
    user32.IsClipboardFormatAvailable.restype = wintypes.BOOL


def get_clipboard() -> dict:
    image_summary = None
    if _SYSTEM == "Windows":
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        CF_UNICODETEXT = 13
        _configure_win32(user32, kernel32)
        if not user32.OpenClipboard(None):
            return {"ok": False, "error": {"code": "clipboard_busy", "retryable": True, "message": "OpenClipboard failed"}}
        try:
            has_image = bool(user32.IsClipboardFormatAvailable(2))  # CF_BITMAP
            handle = user32.GetClipboardData(CF_UNICODETEXT)
            if not handle:
                return {"ok": True, "text": "", "empty": not has_image,
                        "image_summary": {"available": True, "format": "bitmap"} if has_image else None}
            kernel32.GlobalLock.argtypes = (wintypes.HGLOBAL,)
            kernel32.GlobalLock.restype = ctypes.c_void_p
            kernel32.GlobalUnlock.argtypes = (wintypes.HGLOBAL,)
            ptr = kernel32.GlobalLock(handle)
            text = ctypes.wstring_at(ptr) if ptr else ""
            if ptr:
                kernel32.GlobalUnlock(handle)
            return {"ok": True, "text": text, "empty": False,
                    "image_summary": {"available": True, "format": "bitmap"} if has_image else None}
        finally:
            user32.CloseClipboard()
    if _SYSTEM == "Darwin":
        out = subprocess.run(["pbpaste"], capture_output=True, text=True)
        has_img = shutil.which("pngpaste") is not None and subprocess.run(["pngpaste", "-n"], capture_output=True).returncode == 0
        return {"ok": out.returncode == 0, "text": out.stdout,
                "image_summary": {"available": True, "format": "png"} if has_img else None}
    if _SYSTEM == "Linux":
        tool = "xclip" if shutil.which("xclip") else ("xsel" if shutil.which("xsel") else None)
        if not tool:
            return {"ok": False, "error": {"code": "missing_tool", "message": "install xclip or xsel"}}
        args = [tool, "-o", "-selection", "clipboard"] if tool == "xclip" else [tool, "-ob"]
        out = subprocess.run(args, capture_output=True, text=True)
        targets = ""
        if tool == "xclip":
            t = subprocess.run(["xclip", "-o", "-selection", "clipboard", "-t", "TARGETS"], capture_output=True, text=True)
            targets = t.stdout.lower()
        return {"ok": out.returncode == 0, "text": out.stdout,
                "image_summary": {"available": "image/png" in targets or "image/bmp" in targets, "targets": targets.split()}}
    return {"ok": False, "error": {"code": "unsupported_os", "message": _SYSTEM}}


def _alloc_movable(kernel32: Any, data: bytes) -> tuple[int, int]:
    """Allocate a GMEM_MOVEABLE block and copy `data` into it (64-bit safe)."""
    import ctypes
    handle = kernel32.GlobalAlloc(0x0002, len(data))
    if not handle:
        return 0, 0
    ptr = kernel32.GlobalLock(handle)
    if not ptr:
        kernel32.GlobalFree(handle)
        return 0, 0
    ctypes.memmove(ptr, data, len(data))
    kernel32.GlobalUnlock(handle)
    return handle, ptr


def set_clipboard(text: str) -> dict:
    if _SYSTEM == "Windows":
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        CF_UNICODETEXT = 13
        _configure_win32(user32, kernel32)
        data = (text + "\0").encode("utf-16-le")
        if not user32.OpenClipboard(None):
            return {"ok": False, "error": {"code": "clipboard_busy", "retryable": True, "message": "OpenClipboard failed"}}
        try:
            handle, ptr = _alloc_movable(kernel32, data)
            if not handle:
                return {"ok": False, "error": {"code": "allocation_failed", "message": "GlobalAlloc failed for clipboard data"}}
            user32.EmptyClipboard()
            if not user32.SetClipboardData(CF_UNICODETEXT, handle):
                kernel32.GlobalFree(handle)
                return {"ok": False, "error": {"code": "clipboard_busy", "retryable": True, "message": "SetClipboardData failed"}}
            # Ownership passes to the system on success; the handle must not be freed here.
            return {"ok": True, "length": len(text)}
        finally:
            user32.CloseClipboard()
    if _SYSTEM == "Darwin":
        out = subprocess.run(["pbcopy"], input=text, text=True)
        return {"ok": out.returncode == 0, "length": len(text)}
    if _SYSTEM == "Linux":
        tool = "xclip" if shutil.which("xclip") else ("xsel" if shutil.which("xsel") else None)
        if not tool:
            return {"ok": False, "error": {"code": "missing_tool", "message": "install xclip or xsel"}}
        args = [tool, "-i", "-selection", "clipboard"] if tool == "xclip" else [tool, "-ib"]
        out = subprocess.run(args, input=text, text=True)
        return {"ok": out.returncode == 0, "length": len(text)}
    return {"ok": False, "error": {"code": "unsupported_os", "message": _SYSTEM}}


def set_clipboard_image(image_b64: str) -> dict:
    """Write a base64-encoded PNG image to the clipboard."""
    from PIL import Image
    try:
        raw = base64.b64decode(image_b64, validate=True)
        img = Image.open(io.BytesIO(raw))
        img.load()
    except (ValueError, TypeError, OSError) as exc:
        return {"ok": False, "error": {"code": "invalid_image", "message": f"expected a base64-encoded image: {exc}"}}
    if _SYSTEM == "Windows":
        import ctypes
        from ctypes import wintypes
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        CF_DIB = 8
        _configure_win32(user32, kernel32)
        buf = io.BytesIO()
        img.convert("RGB").save(buf, format="BMP")
        dib = buf.getvalue()[14:]  # strip BITMAPFILEHEADER
        data = dib + b"\x00" * ((-len(dib)) % 2)
        if not user32.OpenClipboard(None):
            return {"ok": False, "error": {"code": "clipboard_busy", "retryable": True, "message": "OpenClipboard failed"}}
        try:
            handle, ptr = _alloc_movable(kernel32, data)
            if not handle:
                return {"ok": False, "error": {"code": "allocation_failed", "message": "GlobalAlloc failed for clipboard image"}}
            user32.EmptyClipboard()
            if not user32.SetClipboardData(CF_DIB, handle):
                kernel32.GlobalFree(handle)
                return {"ok": False, "error": {"code": "clipboard_busy", "retryable": True, "message": "SetClipboardData failed"}}
            return {"ok": True, "bytes": len(data), "format": "dib"}
        finally:
            user32.CloseClipboard()
    if _SYSTEM == "Darwin":
        out = subprocess.run(["pbcopy", "-Prefer", "png"], input=raw)
        return {"ok": out.returncode == 0, "bytes": len(raw), "format": "png"}
    if _SYSTEM == "Linux" and shutil.which("xclip"):
        out = subprocess.run(["xclip", "-i", "-selection", "clipboard", "-t", "image/png"], input=raw)
        return {"ok": out.returncode == 0, "bytes": len(raw), "format": "png"}
    return {"ok": False, "error": {"code": "unsupported", "message": "clipboard image write unavailable"}}
