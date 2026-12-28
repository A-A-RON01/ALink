"""File operations with path sandbox (enforced by PolicyEngine) and backups."""

from __future__ import annotations

import base64
import shutil
from pathlib import Path
from typing import Any

from ..core.audit import redact


def fs_list(path: str, recursive: bool = False, max_entries: int = 200) -> dict[str, Any]:
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return {"ok": False, "error": {"code": "not_found", "message": str(root)}}
    items = []
    it = root.rglob("*") if recursive else root.glob("*")
    for entry in it:
        if len(items) >= max_entries:
            break
        try:
            st = entry.stat()
            items.append({
                "path": str(entry),
                "type": "dir" if entry.is_dir() else "file",
                "size": st.st_size,
                "mtime": st.st_mtime,
            })
        except OSError:
            continue
    return {"ok": True, "path": str(root), "count": len(items), "truncated": len(items) >= max_entries, "entries": items}


def fs_read(path: str, max_bytes: int = 65536, encoding: str = "utf-8") -> dict[str, Any]:
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        return {"ok": False, "error": {"code": "not_found", "message": str(p)}}
    raw = p.read_bytes()[:max_bytes]
    try:
        text = redact(raw.decode(encoding))
        return {"ok": True, "path": str(p), "encoding": encoding, "text": text, "truncated": p.stat().st_size > max_bytes}
    except UnicodeDecodeError:
        return {"ok": True, "path": str(p), "encoding": "base64", "base64": base64.b64encode(raw).decode("ascii"), "truncated": p.stat().st_size > max_bytes}


def fs_write(path: str, content: str, encoding: str = "utf-8", create_backup: bool = True, append: bool = False) -> dict[str, Any]:
    p = Path(path).expanduser().resolve()
    p.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    if p.exists() and create_backup:
        backup = str(p) + ".bak"
        shutil.copy2(p, backup)
    mode = "a" if append else "w"
    with p.open(mode, encoding=encoding) as fp:
        fp.write(content)
    return {"ok": True, "path": str(p), "bytes": len(content.encode(encoding)), "backup": backup}


def fs_delete(path: str, recursive: bool = False) -> dict[str, Any]:
    """Only reachable when explicitly permitted by policy (disabled by default)."""
    p = Path(path).expanduser().resolve()
    home = Path.home()
    protected = [home, home / "Desktop", home / "Downloads", home / "Documents"]
    personal_dirs = protected[1:]
    if p in protected:
        return {"ok": False, "error": {"code": "permission_denied", "message": "refusing deletion of personal root directories"}}
    if recursive and any(p.is_relative_to(d) for d in personal_dirs):
        return {"ok": False, "error": {"code": "permission_denied", "message": "refusing recursive deletion inside personal directories"}}
    if not p.exists():
        return {"ok": False, "error": {"code": "not_found", "message": str(p)}}
    if p.is_dir() and recursive:
        shutil.rmtree(p)
    elif p.is_dir():
        p.rmdir()
    else:
        p.unlink()
    return {"ok": True, "deleted": str(p)}
