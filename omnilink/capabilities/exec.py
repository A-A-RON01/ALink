"""Controlled command execution with argv mode, timeout, process-tree kill and redaction."""

from __future__ import annotations

import locale
import os
import platform
import subprocess
import time
from typing import Any

import psutil

from ..core.audit import redact
from ..core.policy import DEFAULT_ENV_ALLOWLIST

_SYSTEM = platform.system()


def _kill_tree(proc: subprocess.Popen) -> None:
    try:
        parent = psutil.Process(proc.pid)
        for child in parent.children(recursive=True):
            try:
                child.kill()
            except psutil.NoSuchProcess:
                continue
        parent.kill()
    except psutil.NoSuchProcess:
        pass


def _build_env(env: dict[str, str] | None) -> dict[str, str]:
    """Inherit only whitelisted variables; avoid leaking host secrets into child processes."""
    allowed = set(DEFAULT_ENV_ALLOWLIST) | set(env or {})
    child = {k: v for k, v in os.environ.items() if k in allowed}
    child.update(env or {})
    return child


def _decode_output(raw: bytes | None) -> str:
    """Decode child-process output without producing mojibake.

    cmd.exe / PowerShell on a cp936 Windows host emit GBK, while PowerShell 7 and
    most Unix tools emit UTF-8. Try UTF-8 first, then the host's ANSI code page,
    then fall back to a lossy UTF-8 read. OMNILINK_OUTPUT_ENCODING forces a codec.
    """
    if not raw:
        return ""
    forced = os.environ.get("OMNILINK_OUTPUT_ENCODING")
    candidates = [forced] if forced else ["utf-8", locale.getpreferredencoding(False) or "mbcs"]
    for codec in candidates:
        try:
            return raw.decode(codec)
        except (UnicodeDecodeError, LookupError):
            continue
    return raw.decode("utf-8", errors="replace")


def exec_command(
    command: str | list[str],
    shell: str | None = None,
    cwd: str | None = None,
    timeout_ms: int = 30000,
    env: dict[str, str] | None = None,
    max_output_bytes: int = 65536,
    capture_output: bool = True,
) -> dict[str, Any]:
    timeout_ms = max(100, min(timeout_ms, 120000))
    max_output_bytes = max(1024, min(int(max_output_bytes), 4 * 1024 * 1024))
    if isinstance(command, list):
        argv = [str(x) for x in command]
        use_shell = False
    else:
        cmd = str(command)
        use_shell = True
        if shell is None:
            shell = "powershell" if _SYSTEM == "Windows" else "bash"
        if shell == "powershell":
            argv = ["powershell", "-NoProfile", "-NonInteractive", "-Command", cmd]
        elif shell == "cmd":
            argv = ["cmd", "/C", cmd]
        elif shell in ("bash", "sh", "zsh"):
            argv = [shell, "-lc", cmd]
        else:
            raise ValueError(f"unsupported shell: {shell}")
    kwargs: dict[str, Any] = {
        "shell": use_shell, "cwd": cwd, "env": _build_env(env),
        "stdout": subprocess.PIPE if capture_output else subprocess.DEVNULL,
        "stderr": subprocess.PIPE if capture_output else subprocess.DEVNULL,
    }
    if _SYSTEM == "Windows":
        kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kwargs["start_new_session"] = True
    start = time.monotonic()
    timed_out = False
    try:
        proc = subprocess.Popen(argv, **kwargs)
        try:
            stdout, stderr = proc.communicate(timeout=timeout_ms / 1000)
        except subprocess.TimeoutExpired:
            timed_out = True
            _kill_tree(proc)
            stdout, stderr = proc.communicate(timeout=5)
        exit_code = proc.returncode
    except FileNotFoundError as exc:
        return {"ok": False, "error": {"code": "shell_not_found", "message": str(exc)}}
    duration_ms = int((time.monotonic() - start) * 1000)
    stdout = redact(_decode_output(stdout)[:max_output_bytes])
    stderr = redact(_decode_output(stderr)[:max_output_bytes])
    return {
        "ok": not timed_out,
        "action": "exec_command",
        "exit_code": exit_code,
        "stdout": stdout,
        "stderr": stderr,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "capture_output": capture_output,
        "truncated": len(stdout) >= max_output_bytes or len(stderr) >= max_output_bytes,
        "error": {"code": "timeout", "message": f"command timed out after {timeout_ms}ms",
                  "retryable": True} if timed_out else None,
    }
