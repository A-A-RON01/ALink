"""OmniLink Headless MCP Server (MCP 2026-07-28: stdio + stateless Streamable HTTP + MRTR).

Exposes the full CapabilityKernel as standard MCP tools for AI agents.
Default policy is `supervised`: perception and input execute immediately;
destructive operations use MRTR elicitation/create (fail-closed) or human-token approval.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

try:
    from mcp.server.mcpserver import Context, MCPServer as FastMCP  # MCP 2.x (2026-07-28)
except ImportError:
    from mcp.server.fastmcp import Context, FastMCP  # MCP 1.x

from .core.approval import ApprovalState
from .core.audit import AuditLog
from .core.control_state import ControlState
from .core.kernel import CapabilityKernel, error_result
from .core.models import PolicyLevel, Risk
from .core.policy import PolicyConfig, PolicyEngine, TOOL_RISK
from .transport.discovery import start_responder

_TOKEN_FILE = Path.home() / ".omnilink" / "approval_token"
_MRTR_SCHEMA = {
    "type": "object",
    "properties": {"decision": {"type": "string", "enum": ["approve", "deny"]}},
    "required": ["decision"],
}


def _load_or_create_token() -> str:
    _TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    if _TOKEN_FILE.exists():
        token = _TOKEN_FILE.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(32)
    _TOKEN_FILE.write_text(token, encoding="utf-8")
    try:
        os.chmod(_TOKEN_FILE, 0o600)
    except OSError:
        pass
    return token


def _tokens_match(candidate: Any, expected: str) -> bool:
    """Constant-time token comparison that tolerates non-ASCII input (compare_digest raises)."""
    if not isinstance(candidate, str):
        return False
    return secrets.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))


def create_server(
    level: PolicyLevel = PolicyLevel.SUPERVISED,
    allowlist: list[str] | None = None,
    denylist: list[str] | None = None,
    fs_roots: list[str] | None = None,
    policy_file: str | Path | None = None,
    control_state: ControlState | None = None,
    default_device: str | None = None,
) -> tuple[FastMCP, CapabilityKernel]:
    cfg = PolicyConfig.from_yaml(policy_file) if policy_file else PolicyConfig()
    cfg.level = level if level != PolicyLevel.SUPERVISED or not policy_file else cfg.level
    if allowlist is not None:
        cfg.allowlist = allowlist
    if denylist is not None:
        cfg.denylist = denylist
    if fs_roots is not None:
        cfg.fs_roots = fs_roots
    token = _load_or_create_token()
    kernel = CapabilityKernel(
        policy=PolicyEngine(cfg, approval_token=token),
        audit=AuditLog(cfg.audit_log_file, cfg.power_audit_log_file, cfg.retention_days, redact=cfg.redact),
        control_state=control_state or ControlState(),
        approval_state=ApprovalState(secret=token, ttl_sec=cfg.approval_ttl_sec),
    )
    kernel.default_device = default_device
    mcp = FastMCP("omnilink", instructions=(
        "OmniLink universal device control. Use list_devices/device_status/connect first, "
        "then pass device_id to every tool. Perception (capture_screen, get_ui_tree, ocr, list_windows) "
        "and input (click, type_text, key, hotkey) are allowed by default. Destructive operations use "
        "MCP MRTR elicitation/create (result_type=input_required) or human-token approve_action. "
        "Chained devices behind an agent (e.g. a phone attached to a controlled PC) appear via "
        "refresh_devices/list_topology with hierarchical ids like '<agent_id>/<child_id>'; pass that "
        "full id as device_id and the call is routed through each hop with per-hop policy."
    ))

    def _supports_form_elicitation(ctx: Any) -> bool:
        # MRTR input_required is only valid on 2026-07-28+ connections (MCP §4).
        version = getattr(ctx, "protocol_version", None)
        if version != "2026-07-28":
            return False
        caps = getattr(ctx, "client_capabilities", None)
        elic = getattr(caps, "elicitation", None) if caps else None
        return getattr(elic, "form", None) is not None

    async def _invoke(tool: str, device_id: str | None, args: dict[str, Any], ctx: Any) -> Any:
        args = dict(args)
        args.pop("ctx", None)
        session_id = args.pop("session_id", None)
        res = kernel.call(tool, device_id, args, agent="mcp-client", session_id=session_id)
        if (res.get("error") or {}).get("code") != "approval_required":
            return _maybe_image_result(res, args.get("include_image", True))

        # ---- MCP MRTR (2026-07-28): elicitation/create + HMAC requestState ----
        err = res["error"]
        request_state = err.get("request_state")
        if not request_state:
            # A remote agent may require approval but only the controller can mint
            # a requestState bound to its own HMAC secret. Fail closed instead of
            # emitting an unverifiable elicitation round-trip.
            return error_result("permission_denied",
                                "remote approval requires a signed requestState; approve locally with approve_action",
                                requires_approval=True, approval_id=err.get("approval_id"))
        if not _supports_form_elicitation(ctx):
            err["code"] = "permission_denied"
            err["message"] = ("fail-closed: MRTR requires MCP 2026-07-28 + elicitation.form; "
                              "human must approve via approve_action with the local approval token")
            err["requires_approval"] = True
            return res

        responses = getattr(ctx, "input_responses", None)
        state = getattr(ctx, "request_state", None)
        if responses is None:
            try:
                from mcp.types import ElicitRequest, ElicitRequestFormParams, InputRequests, InputRequiredResult
                req = ElicitRequest(
                    method="elicitation/create",
                    params=ElicitRequestFormParams(message=err.get("summary", "Approve action?"),
                                                   requested_schema=_MRTR_SCHEMA),
                )
                return InputRequiredResult(
                    input_requests=InputRequests({"approval": req}),
                    request_state=request_state,
                    meta={"audit_id": err.get("audit_id"), "approval_id": err.get("approval_id")},
                )
            except ImportError:
                return err and res

        target = res.get("device_id") or device_id or "unknown"
        verified = kernel.approval_state.verify(state, tool, target, args)
        response = responses.get("approval") if isinstance(responses, dict) else None
        decision = getattr(response, "content", None) or {}
        if (verified and getattr(response, "action", None) == "accept"
                and str(decision.get("decision", "")).lower() == "approve"):
            kernel.approval_state.consume(state)
            kernel.policy.approve_signature(tool, target, args)
            approved = kernel.call(tool, device_id, args, agent="mcp-human-approved", session_id=session_id)
            return _maybe_image_result(approved, args.get("include_image", True))
        return error_result("permission_denied", "human declined or invalid HMAC requestState")

    def _maybe_image_result(res: dict[str, Any], include_image: bool) -> Any:
        image_field = "image_base64" if res.get("image_base64") else ("preview_base64" if res.get("preview_base64") else None)
        if include_image and image_field and res.get("changed") is not False:
            try:
                from mcp.types import CallToolResult, ImageContent, TextContent
                meta = {k: v for k, v in res.items() if k not in ("image_base64", "preview_base64")}
                return CallToolResult(
                    content=[TextContent(type="text", text=json.dumps(meta, ensure_ascii=False)),
                             ImageContent(type="image", data=res[image_field],
                                          mimeType=res.get("mime_type") or res.get("preview_mime_type") or "image/jpeg")],
                    structured_content=meta,
                )
            except ImportError:
                pass
        return res

    # ---- Discovery & connection ----
    @mcp.tool()
    async def list_devices(filter: str | None = None, include_offline: bool = True, ctx: Context = None) -> dict[str, Any]:
        """List known devices with OS, link type, online state and capabilities."""
        return await _invoke("list_devices", None, {"filter": filter, "include_offline": include_offline}, ctx)

    @mcp.tool()
    async def refresh_devices(timeout_ms: int = 1500, include_offline: bool = True,
                              include_chained: bool = True, max_depth: int = 3, ctx: Context = None) -> dict[str, Any]:
        """Broadcast discovery on LAN / TB4 / USB4 / RNDIS, detect USB phones and cascade discovery through paired agents."""
        return await _invoke("refresh_devices", None, {"timeout_ms": timeout_ms, "include_offline": include_offline,
                                                       "include_chained": include_chained, "max_depth": max_depth}, ctx)

    @mcp.tool()
    async def list_topology(ctx: Context = None) -> dict[str, Any]:
        """Show the chained device hierarchy: controller -> agents -> attached phones / downstream agents."""
        return await _invoke("list_topology", None, {}, ctx)

    @mcp.tool()
    async def device_status(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Return device link, latency, battery, CPU/memory, permissions and capability set."""
        return await _invoke("device_status", device_id, {}, ctx)

    @mcp.tool()
    async def connect(device_id: str, prefer_link: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Open a session to a device with link preference (lan/vpn/p2p/relay/usb_adb/usb_coredev)."""
        return await _invoke("connect", device_id, {"prefer_link": prefer_link}, ctx)

    @mcp.tool()
    async def disconnect(session_id: str, device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Close an active session."""
        return await _invoke("disconnect", device_id, {"session_id": session_id}, ctx)

    @mcp.tool()
    async def pair_device(peer_hint: str = "", device_id: str | None = None,
                          agent_url: str | None = None, pairing_token: str | None = None,
                          pin: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Pair by agent PIN (agent_url+pairing_token+pin), or issue a local PIN if omitted."""
        return await _invoke("pair_device", device_id, {"peer_hint": peer_hint, "agent_url": agent_url,
                                                       "pairing_token": pairing_token, "pin": pin}, ctx)

    @mcp.tool()
    async def detect_engines(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Detect installed open-source engines (RustDesk, scrcpy, ADB, MirrOS, Sunshine, Wake Relay)."""
        return await _invoke("detect_engines", device_id, {}, ctx)

    @mcp.tool()
    async def launch_engine(name: str, extra_args: list[str] | None = None,
                      background: bool = True, device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Launch an installed engine adapter."""
        return await _invoke("launch_engine", device_id, {"name": name, "extra_args": extra_args, "background": background}, ctx)

    # ---- Perception ----
    @mcp.tool()
    async def capture_screen(device_id: str | None = None, region: dict[str, int] | None = None,
                       window_id: str | None = None, scope: str = "screen", scale: float = 1.0,
                       format: str = "jpeg", quality: int = 75, diff_from: str | None = None,
                       include_image: bool = True, display_index: int = 0, ctx: Context = None) -> Any:
        """Capture screen/window/region with scale, JPEG/PNG, dirty-rect diff from audit_id and MCP ImageContent."""
        return await _invoke("capture_screen", device_id, {
            "region": region, "window_id": window_id, "scope": scope, "scale": scale,
            "format": format, "quality": quality, "diff_from": diff_from,
            "include_image": include_image, "display_index": display_index,
        }, ctx)

    @mcp.tool()
    async def list_windows(device_id: str | None = None, include_invisible: bool = False, ctx: Context = None) -> dict[str, Any]:
        """List windows with id/title/app/bounds/visible/focused."""
        return await _invoke("list_windows", device_id, {"include_invisible": include_invisible}, ctx)

    @mcp.tool()
    async def get_active_window(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Return the focused window title."""
        return await _invoke("get_active_window", device_id, {}, ctx)

    @mcp.tool()
    async def get_ui_tree(device_id: str | None = None, window_id: str | None = None,
                    max_depth: int = 6, selector: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Get accessibility control tree (UIA/AX/AT-SPI/Android) with optional selector filter."""
        return await _invoke("get_ui_tree", device_id, {"window_id": window_id, "max_depth": max_depth, "selector": selector}, ctx)

    @mcp.tool()
    async def get_window_tree(device_id: str | None = None, window_id: str | None = None,
                        max_depth: int = 6, selector: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Alias of get_ui_tree."""
        return await _invoke("get_window_tree", device_id, {"window_id": window_id, "max_depth": max_depth, "selector": selector}, ctx)

    @mcp.tool()
    async def ocr(device_id: str | None = None, region: dict[str, int] | None = None,
            language: str = "auto", ctx: Context = None) -> dict[str, Any]:
        """Offline OCR returning text blocks, confidence and bounding boxes."""
        return await _invoke("ocr", device_id, {"region": region, "language": language}, ctx)

    @mcp.tool()
    async def get_clipboard(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Read clipboard text and image availability summary."""
        return await _invoke("get_clipboard", device_id, {}, ctx)

    @mcp.tool()
    async def get_device_info(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Return OS version, resolution, DPI, network, battery and process count."""
        return await _invoke("get_device_info", device_id, {}, ctx)

    @mcp.tool()
    async def audit_recent(limit: int = 50, tool: str | None = None, power_only: bool = False,
                     device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Read recent redacted audit records."""
        return await _invoke("audit_recent", device_id, {"limit": limit, "tool": tool, "power_only": power_only}, ctx)

    @mcp.tool()
    async def get_control_state(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Read GUI/MCP shared control state (AI active, paused, stopped)."""
        return await _invoke("get_control_state", device_id, {}, ctx)

    @mcp.tool()
    async def health_check(device_id: str | None = None, top_processes: bool = True, ctx: Context = None) -> dict[str, Any]:
        """Inspect CPU, memory, swap, disks, battery, temperatures, uptime and top processes; returns warnings and a 0-100 health score."""
        return await _invoke("health_check", device_id, {"top_processes": top_processes}, ctx)

    @mcp.tool()
    async def screen_record(device_id: str | None = None, duration_sec: float = 5, fps: float = 2,
                     scale: float = 0.5, format: str = "gif", display_index: int = 0,
                     region: dict[str, int] | None = None, include_preview: bool = True,
                     output_path: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Record the screen for up to 60 s (max 5 fps, 150 frames) into an animated GIF or MP4 (ffmpeg); returns the saved path, changed-frame count and a JPEG preview."""
        return await _invoke("screen_record", device_id, {
            "duration_sec": duration_sec, "fps": fps, "scale": scale, "format": format,
            "display_index": display_index, "region": region, "include_preview": include_preview,
            "output_path": output_path,
        }, ctx)

    @mcp.tool()
    async def notify(device_id: str | None = None, message: str = "", title: str = "OmniLink",
                timeout_sec: int = 6, ctx: Context = None) -> dict[str, Any]:
        """Show a native desktop notification on the controlled device to get the human's attention (non-interactive, auto-dismisses)."""
        return await _invoke("notify", device_id, {"message": message, "title": title, "timeout_sec": timeout_sec}, ctx)

    @mcp.tool()
    async def lock_screen(device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Lock the controlled workstation (session stays logged in; unlock requires the OS password)."""
        return await _invoke("lock_screen", device_id, {}, ctx)

    @mcp.tool()
    async def clipboard_sync(device_id: str | None = None, src_device: str | None = None,
                       dst_device: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Copy clipboard text from src_device to dst_device in one call (both ends must grant clipboard permission)."""
        return await _invoke("clipboard_sync", device_id, {"src_device": src_device, "dst_device": dst_device}, ctx)

    # ---- Real OS-level input ----
    @mcp.tool()
    async def click(device_id: str | None = None, x: float | None = None, y: float | None = None,
              x_norm: float | None = None, y_norm: float | None = None, button: str = "left",
              click_count: int = 1, display_index: int = 0, window_id: str | None = None,
              scope: str = "screen", activate_window: bool = False,
              include_evidence: bool = False, ctx: Context = None) -> dict[str, Any]:
        """Inject a real OS mouse click at pixel or normalized (0..1) coordinates."""
        return await _invoke("click", device_id, {
            "x": x, "y": y, "x_norm": x_norm, "y_norm": y_norm, "button": button,
            "click_count": click_count, "display_index": display_index, "window_id": window_id,
            "scope": scope, "activate_window": activate_window, "include_evidence": include_evidence,
        }, ctx)

    @mcp.tool()
    async def double_click(device_id: str | None = None, x: float | None = None, y: float | None = None,
                     x_norm: float | None = None, y_norm: float | None = None, ctx: Context = None) -> dict[str, Any]:
        """Double-click at pixel or normalized coordinates."""
        return await _invoke("double_click", device_id, {"x": x, "y": y, "x_norm": x_norm, "y_norm": y_norm}, ctx)

    @mcp.tool()
    async def right_click(device_id: str | None = None, x: float | None = None, y: float | None = None,
                    x_norm: float | None = None, y_norm: float | None = None, ctx: Context = None) -> dict[str, Any]:
        """Right-click at pixel or normalized coordinates."""
        return await _invoke("right_click", device_id, {"x": x, "y": y, "x_norm": x_norm, "y_norm": y_norm}, ctx)

    @mcp.tool()
    async def move(device_id: str | None = None, x: float | None = None, y: float | None = None,
             x_norm: float | None = None, y_norm: float | None = None,
             absolute: bool = True, ctx: Context = None) -> dict[str, Any]:
        """Move the OS pointer."""
        return await _invoke("move", device_id, {"x": x, "y": y, "x_norm": x_norm, "y_norm": y_norm, "absolute": absolute}, ctx)

    @mcp.tool()
    async def drag(device_id: str | None = None, from_point: dict[str, float] | None = None,
             to_point: dict[str, float] | None = None, from_x: float | None = None,
             from_y: float | None = None, to_x: float | None = None, to_y: float | None = None,
             duration_ms: int = 300, button: str = "left", ctx: Context = None) -> dict[str, Any]:
        """Drag the mouse from `from` to `to` (dicts with x/y, or from_x/from_y/to_x/to_y)."""
        return await _invoke("drag", device_id, {
            "from": from_point, "to": to_point, "from_x": from_x, "from_y": from_y,
            "to_x": to_x, "to_y": to_y, "duration_ms": duration_ms, "button": button,
        }, ctx)

    @mcp.tool()
    async def scroll(device_id: str | None = None, x: float | None = None, y: float | None = None,
               delta_x: int = 0, delta_y: int = 0, steps: int = 1, ctx: Context = None) -> dict[str, Any]:
        """Scroll the mouse wheel (positive delta_y = up)."""
        return await _invoke("scroll", device_id, {"x": x, "y": y, "delta_x": delta_x, "delta_y": delta_y, "steps": steps}, ctx)

    @mcp.tool()
    async def type_text(device_id: str | None = None, text: str = "", mode: str = "unicode",
                  delay_ms: int = 0, ctx: Context = None) -> dict[str, Any]:
        """Type Unicode text (unicode events or clipboard paste) into the focused window."""
        return await _invoke("type_text", device_id, {"text": text, "mode": mode, "delay_ms": delay_ms}, ctx)

    @mcp.tool()
    async def key(device_id: str | None = None, keys: list[str] | None = None,
            hold_ms: int = 0, ctx: Context = None) -> dict[str, Any]:
        """Press a key or chord, e.g. ['Ctrl','C'] or ['Enter']."""
        return await _invoke("key", device_id, {"keys": keys or [], "hold_ms": hold_ms}, ctx)

    @mcp.tool()
    async def hotkey(device_id: str | None = None, combo: str = "", hold_ms: int = 0, ctx: Context = None) -> dict[str, Any]:
        """Press a hotkey combo string, e.g. 'Ctrl+Shift+P' or 'Alt+Tab'."""
        return await _invoke("hotkey", device_id, {"combo": combo, "hold_ms": hold_ms}, ctx)

    @mcp.tool()
    async def tap(device_id: str | None = None, x: float | None = None, y: float | None = None,
            x_norm: float | None = None, y_norm: float | None = None, ctx: Context = None) -> dict[str, Any]:
        """Mobile tap gesture; maps to OS click on desktop."""
        return await _invoke("tap", device_id, {"x": x, "y": y, "x_norm": x_norm, "y_norm": y_norm}, ctx)

    @mcp.tool()
    async def swipe(device_id: str | None = None, x: float = 0, y: float = 0,
              end_x: float = 0, end_y: float = 0, duration_ms: int = 300, ctx: Context = None) -> dict[str, Any]:
        """Mobile swipe gesture; maps to OS drag on desktop."""
        return await _invoke("swipe", device_id, {"x": x, "y": y, "end_x": end_x, "end_y": end_y,
                                            "duration_ms": duration_ms}, ctx)

    @mcp.tool()
    async def set_clipboard(device_id: str | None = None, text: str | None = None,
                      image: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Write text or base64 PNG image to the clipboard."""
        return await _invoke("set_clipboard", device_id, {"text": text or "", "image": image}, ctx)

    # ---- Controlled command & file ----
    @mcp.tool()
    async def exec_command(device_id: str | None = None, command: str | list[str] = "",
                     shell: str | None = None, cwd: str | None = None, timeout_ms: int = 30000,
                     env: dict[str, str] | None = None, capture_output: bool = True,
                     ctx: Context = None) -> Any:
        """Execute controlled argv/shell command with whitelist, timeout, tree kill, redaction and MRTR approval."""
        return await _invoke("exec_command", device_id, {
            "command": command, "shell": shell, "cwd": cwd, "timeout_ms": timeout_ms,
            "env": env, "capture_output": capture_output,
        }, ctx)

    @mcp.tool()
    async def fs_list(device_id: str | None = None, path: str = "", recursive: bool = False, ctx: Context = None) -> dict[str, Any]:
        """List files under a path (subject to sandbox roots)."""
        return await _invoke("fs_list", device_id, {"path": path, "recursive": recursive}, ctx)

    @mcp.tool()
    async def fs_read(device_id: str | None = None, path: str = "", max_bytes: int = 65536,
                encoding: str = "utf-8", ctx: Context = None) -> dict[str, Any]:
        """Read text or base64 file (sandbox + redaction)."""
        return await _invoke("fs_read", device_id, {"path": path, "max_bytes": max_bytes, "encoding": encoding}, ctx)

    @mcp.tool()
    async def fs_write(device_id: str | None = None, path: str = "", content: str = "",
                 encoding: str = "utf-8", create_backup: bool = True, append: bool = False,
                 ctx: Context = None) -> Any:
        """Write a file with automatic backup. Requires human approval under supervised policy."""
        return await _invoke("fs_write", device_id, {"path": path, "content": content, "encoding": encoding,
                                               "create_backup": create_backup, "append": append}, ctx)

    @mcp.tool()
    async def fs_transfer(src_device: str | None = None, dst_device: str | None = None,
                    src_path: str = "", dst_path: str = "", direction: str = "upload",
                    overwrite: bool = True, device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Copy a file with SHA-256 verification: locally, or upload/download between the controller and an agent (<= 12 MiB)."""
        return await _invoke("fs_transfer", device_id, {"src_device": src_device, "dst_device": dst_device,
                                                  "src_path": src_path, "dst_path": dst_path,
                                                  "direction": direction, "overwrite": overwrite}, ctx)

    @mcp.tool()
    async def fs_delete(device_id: str | None = None, path: str = "", recursive: bool = False, ctx: Context = None) -> Any:
        """Delete a file/dir. Denied by default; enable fs_delete_mode=approval for human-approved deletion."""
        return await _invoke("fs_delete", device_id, {"path": path, "recursive": recursive}, ctx)

    # ---- Power & orchestration ----
    @mcp.tool()
    async def wake(device_id: str | None = None, mac: str | None = None, broadcast: str = "255.255.255.255",
             port: int = 9, relay_url: str | None = None, relay_token: str | None = None,
             verify_timeout_ms: int = 10000, verify_host: str | None = None,
             verify_port: int | None = None, ctx: Context = None) -> dict[str, Any]:
        """Send Wake-on-LAN locally or via Wake Relay, then verify boot via heartbeat."""
        return await _invoke("wake", device_id, {"mac": mac, "broadcast": broadcast, "port": port,
                                           "relay_url": relay_url, "relay_token": relay_token,
                                           "verify_timeout_ms": verify_timeout_ms,
                                           "verify_host": verify_host, "verify_port": verify_port}, ctx)

    @mcp.tool()
    async def shutdown(device_id: str | None = None, delay_sec: int = 0,
                 reason: str = "OmniLink remote shutdown", cancel: bool = False, ctx: Context = None) -> Any:
        """Shut down the controlled host. Requires human approval."""
        return await _invoke("shutdown", device_id, {"delay_sec": delay_sec, "reason": reason, "cancel": cancel}, ctx)

    @mcp.tool()
    async def reboot(device_id: str | None = None, delay_sec: int = 0,
               reason: str = "OmniLink remote reboot", cancel: bool = False, ctx: Context = None) -> Any:
        """Reboot the controlled host. Requires human approval."""
        return await _invoke("reboot", device_id, {"delay_sec": delay_sec, "reason": reason, "cancel": cancel}, ctx)

    @mcp.tool()
    async def sleep(device_id: str | None = None, delay_sec: int = 0, ctx: Context = None) -> Any:
        """Suspend the controlled host. Requires human approval."""
        return await _invoke("sleep", device_id, {"delay_sec": delay_sec}, ctx)

    @mcp.tool()
    async def wait_for(device_id: str | None = None, condition: dict[str, Any] | None = None,
                 timeout_ms: int = 10000, interval_ms: int = 300, ctx: Context = None) -> dict[str, Any]:
        """Wait for window/ocr_text/process/pixel/ui_element condition."""
        return await _invoke("wait_for", device_id, {"condition": condition or {}, "timeout_ms": timeout_ms,
                                               "interval_ms": interval_ms}, ctx)

    @mcp.tool()
    async def assert_condition(device_id: str | None = None, condition: dict[str, Any] | None = None,
                         ctx: Context = None) -> dict[str, Any]:
        """Assert a condition immediately."""
        return await _invoke("assert_condition", device_id, {"condition": condition or {}}, ctx)

    @mcp.tool(name="assert")
    async def assert_condition_named(device_id: str | None = None, condition: dict[str, Any] | None = None,
                               ctx: Context = None) -> dict[str, Any]:
        """MCP tool name `assert`: immediate condition assertion."""
        return await _invoke("assert", device_id, {"condition": condition or {}}, ctx)

    @mcp.tool()
    async def batch(device_id: str | None = None, steps: list[dict[str, Any]] | None = None,
              stop_on_error: bool = True, ctx: Context = None) -> Any:
        """Execute a sequence of tools atomically with a cancellable task_id."""
        return await _invoke("batch", device_id, {"steps": steps or [], "stop_on_error": stop_on_error}, ctx)

    @mcp.tool()
    async def cancel_task(task_id: str, device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Cancel a running batch/wait/delayed-power task."""
        return await _invoke("cancel_task", device_id, {"task_id": task_id}, ctx)

    # ---- Human-in-the-loop controls ----
    @mcp.tool()
    async def approve_action(approval_id: str, decision: str, approval_token: str,
                       device_id: str | None = None, ctx: Context = None) -> dict[str, Any]:
        """Human-only: approve or deny a pending destructive action using the local approval token."""
        ok, msg = kernel.policy.resolve_approval(approval_id, decision, approval_token)
        return {"ok": ok, "action": "approve_action", "approval_id": approval_id, "decision": msg,
                "device_id": device_id}

    @mcp.tool()
    async def set_policy(level: str, approval_token: str, allowlist: list[str] | None = None,
                   denylist: list[str] | None = None, fs_roots: list[str] | None = None,
                   config_file: str | None = None, device_id: str | None = None,
                   ctx: Context = None) -> dict[str, Any]:
        """Human-only: switch policy level or load a YAML policy file."""
        if not _tokens_match(approval_token, kernel.policy.approval_token):
            return {"ok": False, "error": {"code": "invalid_approval_token", "message": "invalid token"}}
        return kernel.set_policy(level=None if config_file and level == "supervised" else level,
                                 allowlist=allowlist, denylist=denylist, fs_roots=fs_roots,
                                 config_file=config_file)

    # MCP tool risk annotations (MCP §1.1).
    try:
        from mcp.types import ToolAnnotations
        for t in mcp._tool_manager.list_tools():
            risk = Risk.DANGEROUS if t.name in ("set_policy", "approve_action") else TOOL_RISK.get(t.name, Risk.WRITE)
            t.annotations = ToolAnnotations(
                readOnlyHint=(risk == Risk.READ),
                destructiveHint=(risk == Risk.DANGEROUS),
                idempotentHint=(risk == Risk.READ),
                openWorldHint=False,
            )
    except Exception:
        pass
    return mcp, kernel


def main() -> None:
    parser = argparse.ArgumentParser(description="OmniLink headless MCP server")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--stdio", action="store_true", help="alias for --transport stdio")
    parser.add_argument("--device", default=None, help="default target device_id when tools omit device_id")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--level", choices=["readonly", "supervised", "autonomous"], default="supervised")
    parser.add_argument("--policy-file", default=None)
    parser.add_argument("--fs-root", action="append", default=[])
    parser.add_argument("--discoverable", action="store_true", help="Respond to LAN discovery pings")
    parser.add_argument("--mcp-token", default=None, help="Bearer token for HTTP transport (else OMNILINK_MCP_TOKEN or generated)")
    parser.add_argument("--show-token", action="store_true",
                        help="print the human approval token to stderr (default: only its file path, so AI clients cannot read it from logs)")
    parser.add_argument("--lang", default=None, help="interface language, e.g. zh-CN, en, ja (else OMNILINK_LANG / settings / system locale)")
    args = parser.parse_args()

    from .i18n import init_language, t
    init_language(args.lang)
    mcp, kernel = create_server(PolicyLevel(args.level), fs_roots=args.fs_root or None,
                                policy_file=args.policy_file, default_device=args.device)
    if args.stdio:
        args.transport = "stdio"
    if args.discoverable:
        start_responder()
    # stdio: stdout is reserved for JSON-RPC framing; all logs go to stderr.
    print(f"[omnilink] policy={kernel.policy.config.level.value} audit={kernel.audit.path}", file=sys.stderr)
    if args.show_token or os.environ.get("OMNILINK_SHOW_TOKEN", "") == "1":
        print(f"[omnilink] HUMAN approval token (do not share with AI): {kernel.policy.approval_token}", file=sys.stderr)
    print(f"[omnilink] {t('mcp.token_file', path=str(_TOKEN_FILE))}", file=sys.stderr)
    if args.transport == "streamable-http":
        from .mcp_http import run_http
        run_http(mcp, host=args.host, port=args.port, bearer_token=args.mcp_token)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
