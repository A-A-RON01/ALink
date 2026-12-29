"""Standard structured error envelope shared by every capability and transport.

Kept dependency-free so leaf modules (capabilities, transports) can build errors
without importing the kernel, which would be a circular import.
"""

from __future__ import annotations

import secrets
import hmac
from typing import Any


def constant_time_eq(candidate: Any, expected: str) -> bool:
    """ASCII-safe constant-time comparison.

    ``compare_digest`` raises TypeError for non-ASCII ``str``; comparing the
    UTF-8 bytes instead turns such input into a plain mismatch.
    """
    if not isinstance(candidate, str):
        return False
    return hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


from typing import Any

RETRYABLE_CODES = frozenset({
    "timeout", "approval_required", "device_offline", "clipboard_busy", "io_error",
})


def error_result(code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {
        "ok": False,
        "error": {
            "code": code,
            "message": message,
            "retryable": code in RETRYABLE_CODES,
            "requires_approval": code == "approval_required",
            **extra,
        },
    }


def error_text(result: Any) -> str:
    """Single-line human rendering of an error envelope, including its localized hint."""
    error = result.get("error") if isinstance(result, dict) else result
    if isinstance(error, dict):
        text = str(error.get("message") or error.get("code") or "failed")
        hint = error.get("hint")
        return f"{text}\n{hint}" if hint else text
    return str(error)
