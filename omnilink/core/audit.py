"""Audit logging, output redaction and retention cleanup."""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .models import AuditRecord

_SECRET_PATTERNS = [
    re.compile(r"([A-Za-z_]*?(?:api[_-]?key|token|secret|password|passwd|authorization)\s*[:=]\s*)([^\s,;\"']+)", re.I),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]+", re.I),
    re.compile(r"(-----BEGIN [A-Z ]*PRIVATE KEY-----)[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----)"),
    re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b"),
]


def redact(text: str) -> str:
    """Mask credentials before audit persistence or returning to a model."""
    if not text:
        return text
    out = text
    for pattern in _SECRET_PATTERNS:
        if pattern.groups >= 2:
            out = pattern.sub(lambda m: m.group(1) + "[REDACTED]", out)
        else:
            out = pattern.sub("[REDACTED]", out)
    return out


_SECRET_KEY_NAMES = frozenset({"pin", "pairing_pin", "approval_token", "http_token", "channel_token"})


def _is_secret_key(key: Any) -> bool:
    if not isinstance(key, str):
        return False
    lowered = key.lower()
    if lowered in _SECRET_KEY_NAMES or lowered.endswith("_pin") or lowered.endswith("_token"):
        return True
    return any(word in lowered for word in ("secret", "password", "passwd", "api_key", "apikey", "authorization"))


def redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: "[REDACTED]" if _is_secret_key(k) else redact_value(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    return value


class AuditLog:
    def __init__(self, path: str | Path | None = None, power_path: str | Path | None = None,
                 retention_days: int = 180, redact: bool = True) -> None:
        self.path = Path(path) if path else Path.home() / ".omnilink" / "audit.jsonl"
        self.power_path = Path(power_path) if power_path else self.path.with_name("power_audit.jsonl")
        self.retention_days = retention_days
        self.redact = redact
        self._last_prune = time.time()
        self.path.parent.mkdir(parents=True, exist_ok=True)

    def _append_to(self, path: Path, record: AuditRecord) -> str:
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = redact_value(record.as_dict()) if self.redact else record.as_dict()
        with path.open("a", encoding="utf-8") as fp:
            fp.write(json.dumps(payload, ensure_ascii=False) + "\n")
        # Retention policy is enforced opportunistically on writes (at most once/hour).
        if time.time() - self._last_prune >= 3600:
            self._last_prune = time.time()
            self.prune()
        return record.audit_id

    def append(self, record: AuditRecord, power: bool = False) -> str:
        # Power operations are independently audited (技术方案 §5.3).
        self._append_to(self.power_path if power else self.path, record)
        if power:
            self._append_to(self.path, record)
        return record.audit_id

    def recent(self, limit: int = 50, tool: str | None = None, power_only: bool = False) -> list[dict[str, Any]]:
        path = self.power_path if power_only else self.path
        if not path.exists():
            return []
        lines = path.read_text(encoding="utf-8").splitlines()
        out = []
        for line in reversed(lines):
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            if tool and item.get("tool") != tool:
                continue
            out.append(item)
            if len(out) >= limit:
                break
        return list(reversed(out))

    def prune(self, retention_days: int | None = None) -> int:
        """Remove records older than retention_days. Returns deleted count."""
        days = retention_days if retention_days is not None else self.retention_days
        cutoff = time.time() - days * 86400
        removed = 0
        for path in (self.path, self.power_path):
            if not path.exists():
                continue
            kept = []
            for line in path.read_text(encoding="utf-8").splitlines():
                try:
                    rec = json.loads(line)
                    ts = datetime.fromisoformat(rec.get("timestamp", "")).timestamp()
                    if ts < cutoff:
                        removed += 1
                        continue
                except (ValueError, TypeError):
                    pass
                kept.append(line)
            path.write_text("\n".join(kept) + ("\n" if kept else ""), encoding="utf-8")
        return removed


def new_audit_id() -> str:
    return "aud_" + uuid.uuid4().hex[:16]
