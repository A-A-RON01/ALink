"""End-to-end MCP stdio test: tool discovery, perception, fail-closed and human approval."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client

ROOT = Path(__file__).resolve().parents[1]
TOKEN_FILE = Path.home() / ".omnilink" / "approval_token"

REQUIRED_TOOLS = {
    "list_devices", "refresh_devices", "device_status", "connect", "disconnect", "pair_device",
    "detect_engines", "launch_engine", "capture_screen", "list_windows", "get_active_window",
    "get_ui_tree", "get_window_tree", "ocr", "get_clipboard", "get_device_info", "audit_recent",
    "get_control_state", "click", "double_click", "right_click", "move", "drag", "scroll",
    "type_text", "key", "hotkey", "tap", "swipe", "set_clipboard", "exec_command", "fs_list",
    "fs_read", "fs_write", "fs_transfer", "fs_delete", "wake", "shutdown", "reboot", "sleep",
    "wait_for", "assert_condition", "assert", "batch", "cancel_task", "approve_action", "set_policy",
}


async def _run(tmp_home: Path) -> None:
    env = dict(os.environ)
    env["OMNILINK_DEVICE_REGISTRY"] = str(tmp_home / "devices.json")
    params = StdioServerParameters(command=sys.executable, args=["-m", "omnilink.mcp_server", "--transport", "stdio"],
                                   cwd=str(ROOT), env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = await session.list_tools()
            names = {t.name for t in tools.tools}
            assert REQUIRED_TOOLS <= names, f"missing tools: {REQUIRED_TOOLS - names}"
            assert all(t.annotations is not None for t in tools.tools), "missing risk annotations"

            res = await session.call_tool("device_status", {})
            d = json.loads(res.content[0].text)
            assert d["ok"] is True and "capabilities" in d["device"] and "permissions" in d["device"]

            res = await session.call_tool("capture_screen", {"include_image": False, "scale": 0.25})
            cap = json.loads(res.content[0].text)
            assert cap["ok"] is True and cap["viewport"]["width"] > 0, cap.get("error")
            assert "display_index" in cap["viewport"] and "scale_factor" in cap["viewport"]

            # Legacy stdio connection without MRTR: fail-closed.
            r1 = await session.call_tool("exec_command", {"command": "echo omnilink", "shell": "cmd"})
            d1 = json.loads(r1.content[0].text)
            assert d1["error"]["code"] == "permission_denied"
            assert d1["error"]["requires_approval"] is True

            # Human approves out-of-band with the local token; AI retries.
            token = TOKEN_FILE.read_text(encoding="utf-8").strip()
            r2 = await session.call_tool("approve_action", {"approval_id": d1["error"]["approval_id"],
                                                            "decision": "approve", "approval_token": token})
            assert json.loads(r2.content[0].text)["ok"] is True

            r3 = await session.call_tool("exec_command", {"command": "echo omnilink", "shell": "cmd"})
            d3 = json.loads(r3.content[0].text)
            assert d3["ok"] is True and "omnilink" in d3["stdout"]
            assert d3["device_id"] and d3["audit_id"] and d3["duration_ms"] >= 0
            print(f"MCP e2e OK: {len(names)} tools, capture + fail-closed + approval-gated exec verified")


def test_mcp_stdio_e2e(tmp_path: Path) -> None:
    asyncio.run(_run(tmp_path))
