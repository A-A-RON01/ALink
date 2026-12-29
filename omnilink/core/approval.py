"""HMAC-signed requestState for MCP MRTR (multi-round request) approvals.

Binds the signed state to tool, device, argument digest, audit_id and short TTL
so it cannot be tampered with or replayed across actions.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from typing import Any

from .errors import constant_time_eq


def _b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _sign(secret: str, payload: str) -> str:
    return _b64u(hmac.new(secret.encode("utf-8"), payload.encode("utf-8"), hashlib.sha256).digest())


def args_digest(arguments: dict[str, Any]) -> str:
    canonical = json.dumps(arguments, sort_keys=True, default=str, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalState:
    def __init__(self, secret: str | None = None, ttl_sec: int = 180) -> None:
        self.secret = secret or secrets.token_urlsafe(32)
        self.ttl_sec = ttl_sec
        self._used: set[str] = set()

    def create(self, tool: str, device_id: str, arguments: dict[str, Any], audit_id: str) -> str:
        body = {
            "tool": tool,
            "device": device_id,
            "args_sha256": args_digest(arguments),
            "audit_id": audit_id,
            "exp": int(time.time()) + self.ttl_sec,
            "nonce": secrets.token_urlsafe(12),
        }
        payload = _b64u(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        return payload + "." + _sign(self.secret, payload)

    def verify(self, state: str, tool: str, device_id: str, arguments: dict[str, Any]) -> dict[str, Any] | None:
        if not state or "." not in state or state in self._used:
            return None
        payload, sig = state.rsplit(".", 1)
        if not constant_time_eq(sig, _sign(self.secret, payload)):
            return None
        try:
            body = json.loads(_b64u_decode(payload).decode("utf-8"))
            expires = int(body.get("exp", 0))
        except (ValueError, TypeError, UnicodeDecodeError):
            return None
        if expires < int(time.time()):
            return None
        if body.get("tool") != tool or body.get("device") != device_id:
            return None
        if body.get("args_sha256") != args_digest(arguments):
            return None
        return body

    def consume(self, state: str | None) -> None:
        """Mark a requestState single-use after a verified human approval."""
        if state:
            self._used.add(state)
