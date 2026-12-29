"""File operations with path sandbox (enforced by PolicyEngine) and backups."""

from __future__ import annotations

import base64
import codecs
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any

from ..core.audit import redact
from ..core.errors import error_result

MAX_READ_BYTES = 4 * 1024 * 1024
MAX_LIST_ENTRIES = 5000


def _checked_encoding(encoding: str | None) -> str | None:
    """Validate a caller-supplied codec name so a typo becomes a structured error."""
    name = str(encoding or "utf-8")
    try:
        codecs.lookup(name)
    except (LookupError, TypeError, ValueError):
        return None
    return name


def fs_list(path: str, recursive: bool = False, max_entries: int = 200) -> dict[str, Any]:
    max_entries = max(1, min(int(max_entries), MAX_LIST_ENTRIES))
    root = Path(path).expanduser().resolve()
    if not root.exists():
        return error_result("not_found", str(root))
    if not root.is_dir():
        return error_result("not_a_directory", str(root))
    items = []
    it = root.rglob("*") if recursive else root.glob("*")
    for entry in it:
        if len(items) >= max_entries:
            break
        try:
            st = entry.lstat()
            kind = "dir" if entry.is_dir() else ("symlink" if entry.is_symlink() else "file")
            items.append({
                "path": str(entry),
                "type": kind,
                "size": st.st_size,
                "mtime": st.st_mtime,
            })
        except OSError:
            continue
    return {"ok": True, "path": str(root), "count": len(items), "truncated": len(items) >= max_entries, "entries": items}


def fs_read(path: str, max_bytes: int = 65536, encoding: str = "utf-8") -> dict[str, Any]:
    max_bytes = max(1, min(int(max_bytes), MAX_READ_BYTES))
    codec = _checked_encoding(encoding)
    if codec is None:
        return error_result("invalid_encoding", f"unknown encoding: {encoding}")
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        return error_result("not_found", str(p))
    try:
        size = p.stat().st_size
        # Read at most max_bytes from the stream instead of loading whole file first.
        with p.open("rb") as fp:
            raw = fp.read(max_bytes)
    except OSError as exc:
        return error_result("io_error", str(exc))
    try:
        text = raw.decode(codec)
        return {"ok": True, "path": str(p), "encoding": codec, "text": redact(text), "truncated": size > max_bytes}
    except UnicodeDecodeError:
        return {"ok": True, "path": str(p), "encoding": "base64", "base64": base64.b64encode(raw).decode("ascii"),
                "truncated": size > max_bytes}


def fs_write(path: str, content: str, encoding: str = "utf-8", create_backup: bool = True, append: bool = False) -> dict[str, Any]:
    codec = _checked_encoding(encoding)
    if codec is None:
        return error_result("invalid_encoding", f"unknown encoding: {encoding}")
    p = Path(path).expanduser().resolve()
    if p.is_dir():
        return error_result("is_a_directory", str(p))
    try:
        data = str(content).encode(codec)
    except (UnicodeEncodeError, LookupError) as exc:
        return error_result("encoding_error", str(exc))
    p.parent.mkdir(parents=True, exist_ok=True)
    backup = None
    try:
        if p.exists() and create_backup:
            backup = str(p) + ".bak"
            shutil.copy2(p, backup)
        if append:
            # Appending must stream: rewriting the whole file would also clobber concurrent writers.
            with p.open("ab") as fp:
                fp.write(data)
        else:
            # Write to a sibling temp file and swap it in so a failed write never
            # leaves a half-written target behind.
            fd, tmp_name = tempfile.mkstemp(prefix=".omnilink-", dir=str(p.parent))
            try:
                with os.fdopen(fd, "wb") as fp:
                    fp.write(data)
                if backup and os.name != "nt":
                    shutil.copymode(p, tmp_name)
                os.replace(tmp_name, p)
            except BaseException:
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
    except OSError as exc:
        return error_result("io_error", str(exc))
    return {"ok": True, "path": str(p), "bytes": len(data), "backup": backup}


def fs_delete(path: str, recursive: bool = False) -> dict[str, Any]:
    """Only reachable when explicitly permitted by policy (disabled by default)."""
    p = Path(path).expanduser().resolve()
    home = Path.home()
    protected = [home, home / "Desktop", home / "Downloads", home / "Documents"]
    personal_dirs = protected[1:]
    if p in protected:
        return error_result("permission_denied", "refusing deletion of personal root directories")
    if recursive and any(p.is_relative_to(d) for d in personal_dirs):
        return error_result("permission_denied", "refusing recursive deletion inside personal directories")
    if not p.exists():
        return error_result("not_found", str(p))
    try:
        if p.is_dir() and recursive:
            shutil.rmtree(p)
        elif p.is_dir():
            try:
                p.rmdir()
            except OSError as exc:
                return error_result("directory_not_empty", str(exc))
        else:
            p.unlink()
    except OSError as exc:
        return error_result("io_error", str(exc))
    return {"ok": True, "deleted": str(p)}


def fs_put(path: str, data_base64: str, sha256: str | None = None, overwrite: bool = True) -> dict[str, Any]:
    """Write base64 bytes (remote upload). Size is bounded by the RPC body limit upstream."""
    import hashlib
    try:
        raw = base64.b64decode(data_base64, validate=True)
    except (ValueError, TypeError) as exc:
        return error_result("invalid_arguments", f"invalid base64 payload: {exc}")
    if sha256 and not hmac_safe_eq(hashlib.sha256(raw).hexdigest(), str(sha256).lower()):
        return error_result("checksum_mismatch", "payload sha256 does not match the declared value")
    p = Path(path).expanduser().resolve()
    if p.is_dir():
        return error_result("is_a_directory", str(p))
    if p.exists() and not overwrite:
        return error_result("already_exists", str(p))
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd, tmp_name = tempfile.mkstemp(prefix=".omnilink-", dir=str(p.parent))
        try:
            with os.fdopen(fd, "wb") as fp:
                fp.write(raw)
            os.replace(tmp_name, p)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise
    except OSError as exc:
        return error_result("io_error", str(exc))
    return {"ok": True, "path": str(p), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()}


def fs_fetch(path: str, max_bytes: int = 12 * 1024 * 1024) -> dict[str, Any]:
    """Read raw bytes as base64 with checksum (remote download). Bounded by max_bytes."""
    import hashlib
    p = Path(path).expanduser().resolve()
    if not p.is_file():
        return error_result("not_found", str(p))
    size = p.stat().st_size
    if size > max_bytes:
        return error_result("file_too_large", f"{size} bytes exceeds the {max_bytes}-byte transfer limit")
    try:
        with p.open("rb") as fp:
            raw = fp.read(max_bytes + 1)
    except OSError as exc:
        return error_result("io_error", str(exc))
    if len(raw) > max_bytes:
        return error_result("file_too_large", "file grew while reading; retry")
    return {"ok": True, "path": str(p), "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
            "data_base64": base64.b64encode(raw).decode("ascii")}


def hmac_safe_eq(a: str, b: str) -> bool:
    import hmac
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))
