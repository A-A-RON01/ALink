"""Shared GUI <-> MCP control state: AI activity indicator, pause and emergency stop.

GUI displays 'AI 控制中' and can pause or terminate MCP execution at any time.
CapabilityKernel checks this state before every tool call (fail-closed).
"""

from __future__ import annotations

import json
import os
import threading
import time
from pathlib import Path
from typing import Any

from .models import utc_now

DEFAULT_PATH = Path.home() / ".omnilink" / "control_state.json"


class ControlState:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else DEFAULT_PATH
        self._lock = threading.Lock()

    def _read(self) -> dict[str, Any]:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return {"ai_active": False, "paused": False, "stopped": False, "last_activity": None, "session_id": None}

    def _write(self, data: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(data, ensure_ascii=False)
        tmp = self.path.with_name(f"{self.path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        tmp.write_text(payload, encoding="utf-8")
        # On Windows a concurrent GUI/MCP read or antivirus scan can briefly lock the
        # target file; atomic replace then fails with WinError 5. Retry briefly and
        # fall back to an in-place write rather than breaking the tool call.
        for attempt in range(10):
            try:
                os.replace(tmp, self.path)
                return
            except PermissionError:
                if attempt == 9:
                    break
                time.sleep(0.02)
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        for attempt in range(5):
            try:
                self.path.write_text(payload, encoding="utf-8")
                return
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.02)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            data = self._read()
            # Active indicator expires after 10 seconds of no MCP tool activity.
            last = data.get("last_activity")
            if data.get("ai_active") and last:
                try:
                    if time.time() - float(last) > 10:
                        data["ai_active"] = False
                except (TypeError, ValueError):
                    pass
            return data

    def touch(self, session_id: str | None = None) -> None:
        with self._lock:
            data = self._read()
            data.update({
                "ai_active": True,
                "last_activity": time.time(),
                "last_seen": utc_now(),
                "session_id": session_id or data.get("session_id"),
            })
            self._write(data)

    def check_allowed(self) -> tuple[bool, str]:
        data = self.snapshot()
        if data.get("stopped"):
            return False, "MCP control terminated by human via GUI emergency stop"
        if data.get("paused"):
            return False, "MCP control paused by human via GUI"
        return True, "ok"

    def pause(self) -> dict[str, Any]:
        with self._lock:
            data = self._read()
            data.update({"paused": True, "stopped": False, "updated_at": utc_now()})
            self._write(data)
            return data

    def resume(self) -> dict[str, Any]:
        with self._lock:
            data = self._read()
            data.update({"paused": False, "stopped": False, "updated_at": utc_now()})
            self._write(data)
            return data

    def stop(self) -> dict[str, Any]:
        with self._lock:
            data = self._read()
            data.update({"paused": True, "stopped": True, "ai_active": False, "updated_at": utc_now()})
            self._write(data)
            return data

    def reset(self) -> dict[str, Any]:
        with self._lock:
            data = {"ai_active": False, "paused": False, "stopped": False, "last_activity": None, "session_id": None, "updated_at": utc_now()}
            self._write(data)
            return data
