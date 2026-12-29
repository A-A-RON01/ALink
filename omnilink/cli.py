"""OmniLink command-line frontend (技术方案 §6.2 `omnilink-cli`)."""

from __future__ import annotations

import argparse
import base64
import json
import sys
from pathlib import Path
from typing import Any

from .core.kernel import CapabilityKernel
from .core.models import PolicyLevel
from .core.policy import PolicyConfig, PolicyEngine


def _print(data: Any) -> None:
    if isinstance(data, (dict, list)):
        print(json.dumps(data, ensure_ascii=False, indent=2, default=str))
    else:
        print(data)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="omnilink-cli", description="OmniLink unified device control CLI")
    p.add_argument("--device", default=None, help="target device_id (omit for local host)")
    p.add_argument("--level", choices=["readonly", "supervised", "autonomous"], default=None)
    p.add_argument("--policy-file", default=None)
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("devices", help="list devices (including chained downstream devices on --refresh)")
    d.add_argument("--refresh", action="store_true")
    d.add_argument("--no-chain", action="store_true", help="do not cascade discovery through agents")
    d.add_argument("--max-depth", type=int, default=3, help="maximum agent hops for chained discovery")
    d.add_argument("--filter")
    d.add_argument("--include-offline", action="store_true", default=True)

    sub.add_parser("topology", help="show the controller -> agent -> downstream device tree")

    c = sub.add_parser("connect", help="open a session")
    c.add_argument("device_id")
    c.add_argument("--prefer-link")
    c.add_argument("--disconnect", metavar="SESSION_ID")

    pair = sub.add_parser("pair", help="complete PIN pairing with a remote agent")
    pair.add_argument("agent_url")
    pair.add_argument("pairing_token")
    pair.add_argument("pin")
    pair.add_argument("--name", default=None)

    sub.add_parser("status", help="device status")
    sub.add_parser("info", help="device system info")

    cap = sub.add_parser("capture", help="capture screen")
    cap.add_argument("--out", default=None)
    cap.add_argument("--scale", type=float, default=1.0)
    cap.add_argument("--format", choices=["jpeg", "png"], default="jpeg")
    cap.add_argument("--region", default=None, help="x,y,width,height")
    cap.add_argument("--window-id")
    cap.add_argument("--diff-from")
    cap.add_argument("--no-image", action="store_true")

    sub.add_parser("windows", help="list windows")
    ui = sub.add_parser("ui-tree", help="accessibility tree")
    ui.add_argument("--selector")
    ui.add_argument("--max-depth", type=int, default=6)
    ocr = sub.add_parser("ocr", help="offline OCR")
    ocr.add_argument("--language", default="auto")

    cl = sub.add_parser("click", help="real OS click")
    cl.add_argument("--x", type=float)
    cl.add_argument("--y", type=float)
    cl.add_argument("--x-norm", type=float)
    cl.add_argument("--y-norm", type=float)
    cl.add_argument("--button", default="left")
    cl.add_argument("--count", type=int, default=1)

    tp = sub.add_parser("type", help="type Unicode text")
    tp.add_argument("text")
    tp.add_argument("--mode", choices=["unicode", "paste"], default="unicode")

    hk = sub.add_parser("hotkey", help="press hotkey combo")
    hk.add_argument("combo")

    ex = sub.add_parser("exec", help="controlled command execution")
    ex.add_argument("command")
    ex.add_argument("--shell")
    ex.add_argument("--cwd")
    ex.add_argument("--timeout-ms", type=int, default=30000)
    ex.add_argument("--argv", action="store_true", help="treat command as literal argv (no shell)")

    fs = sub.add_parser("fs", help="file operations")
    fs.add_argument("action", choices=["list", "read", "write", "transfer", "delete"])
    fs.add_argument("path")
    fs.add_argument("--content")
    fs.add_argument("--dst")
    fs.add_argument("--recursive", action="store_true")

    wk = sub.add_parser("wake", help="Wake-on-LAN")
    wk.add_argument("--mac")
    wk.add_argument("--relay-url")
    wk.add_argument("--relay-token")
    wk.add_argument("--verify-host")
    wk.add_argument("--verify-timeout-ms", type=int, default=10000)

    pw = sub.add_parser("power", help="shutdown / reboot / sleep")
    pw.add_argument("action", choices=["shutdown", "reboot", "sleep"])
    pw.add_argument("--delay", type=int, default=0)
    pw.add_argument("--cancel", action="store_true")

    ap = sub.add_parser("approve", help="human approve/deny an action")
    ap.add_argument("approval_id")
    ap.add_argument("decision", choices=["approve", "deny"])
    ap.add_argument("--token", default=None)

    po = sub.add_parser("policy", help="show or set policy")
    po.add_argument("level", nargs="?", choices=["readonly", "supervised", "autonomous"])

    clp = sub.add_parser("clipboard", help="read/write clipboard")
    clp.add_argument("--set")

    eng = sub.add_parser("engine", help="detect/launch open-source engines")
    eng.add_argument("action", choices=["detect", "launch"])
    eng.add_argument("--name")

    sub.add_parser("audit", help="recent audit records")
    sub.add_parser("mcp", help="start MCP stdio server")
    sub.add_parser("agent", help="start controlled-device agent")
    sub.add_parser("relay", help="start wake relay")
    return p


def _forward_to_subcommand(argv: list[str] | None, cmd: str, handler: Any) -> None:
    """Strip 'omnilink-cli <cmd>' so the subcommand's own argparse sees its flags."""
    source = list(argv) if argv is not None else list(sys.argv[1:])
    try:
        idx = source.index(cmd)
        sys.argv = [sys.argv[0]] + source[idx + 1:]
    except ValueError:
        sys.argv = [sys.argv[0]]
    return handler()


def main(argv: list[str] | None = None) -> None:
    # Forward before argparse so the wrapper parser never rejects subcommand flags.
    raw = list(argv) if argv is not None else list(sys.argv[1:])
    if raw and raw[0] in ("mcp", "agent", "relay"):
        if raw[0] == "mcp":
            from .mcp_server import main as mcp_main
            return _forward_to_subcommand(argv, raw[0], mcp_main)
        if raw[0] == "agent":
            from .agent import main as agent_main
            return _forward_to_subcommand(argv, raw[0], agent_main)
        from apps.wake_relay.server import main as relay_main
        return _forward_to_subcommand(argv, raw[0], relay_main)

    args = build_parser().parse_args(argv)
    if args.cmd == "approve":
        from .mcp_server import _load_or_create_token
        token = args.token or _load_or_create_token()
        # Share the human approval token with MCP/GUI so cross-process approvals verify.
        kernel = CapabilityKernel(policy=PolicyEngine(approval_token=_load_or_create_token()))
        ok, msg = kernel.policy.resolve_approval(args.approval_id, args.decision, token)
        return _print({"ok": ok, "approval_id": args.approval_id, "decision": msg})
    if args.cmd == "policy" and args.level:
        from .mcp_server import _load_or_create_token
        kernel = CapabilityKernel(policy=PolicyEngine(approval_token=_load_or_create_token()))
        return _print(kernel.set_policy(args.level))
    if args.cmd == "engine":
        kernel = CapabilityKernel()
        if args.action == "detect":
            return _print(kernel.call("detect_engines"))
        return _print(kernel.call("launch_engine", None, {"name": args.name or ""}))

    cfg = PolicyConfig.from_yaml(args.policy_file) if args.policy_file else PolicyConfig()
    if args.level:
        cfg.level = PolicyLevel(args.level)
    kernel = CapabilityKernel(policy=PolicyEngine(cfg))
    dev = args.device
    cmd = args.cmd

    if cmd == "devices":
        if args.refresh:
            res = kernel.refresh_devices(include_chained=not args.no_chain, max_depth=args.max_depth)
        else:
            res = kernel.list_devices(args.filter)
        return _print({"ok": True, "devices": res})
    if cmd == "topology":
        return _print(kernel.list_topology())
    if cmd == "connect":
        return _print(kernel.connect(args.device_id, args.prefer_link))
    if cmd == "pair":
        return _print(kernel.call("pair_device", None, {
            "agent_url": args.agent_url, "pairing_token": args.pairing_token,
            "pin": args.pin, "peer_hint": args.name or "",
        }))
    if cmd == "status":
        return _print(kernel.device_status(dev))
    if cmd == "info":
        return _print(kernel.call("get_device_info", dev))
    if cmd == "capture":
        kwargs: dict[str, Any] = {"scale": args.scale, "format": args.format,
                                  "include_image": not args.no_image}
        if args.region:
            x, y, w, h = (int(v) for v in args.region.split(","))
            kwargs["region"] = {"x": x, "y": y, "width": w, "height": h}
        if args.window_id:
            kwargs["window_id"] = args.window_id
        if args.diff_from:
            kwargs["diff_from"] = args.diff_from
        res = kernel.call("capture_screen", dev, kwargs)
        if args.out and res.get("image_base64"):
            Path(args.out).write_bytes(base64.b64decode(res["image_base64"]))
            res["image_base64"] = f"<saved to {args.out}>"
        return _print(res)
    if cmd == "windows":
        return _print(kernel.call("list_windows", dev))
    if cmd == "ui-tree":
        return _print(kernel.call("get_ui_tree", dev, {"selector": args.selector, "max_depth": args.max_depth}))
    if cmd == "ocr":
        return _print(kernel.call("ocr", dev, {"language": args.language}))
    if cmd == "click":
        return _print(kernel.call("click", dev, {"x": args.x, "y": args.y, "x_norm": args.x_norm,
                                                  "y_norm": args.y_norm, "button": args.button,
                                                  "click_count": args.count}))
    if cmd == "type":
        return _print(kernel.call("type_text", dev, {"text": args.text, "mode": args.mode}))
    if cmd == "hotkey":
        return _print(kernel.call("hotkey", dev, {"combo": args.combo}))
    if cmd == "exec":
        command = args.command.split() if args.argv else args.command
        return _print(kernel.call("exec_command", dev, {"command": command, "shell": args.shell,
                                                         "cwd": args.cwd, "timeout_ms": args.timeout_ms}))
    if cmd == "fs":
        if args.action == "list":
            return _print(kernel.call("fs_list", dev, {"path": args.path, "recursive": args.recursive}))
        if args.action == "read":
            return _print(kernel.call("fs_read", dev, {"path": args.path}))
        if args.action == "write":
            return _print(kernel.call("fs_write", dev, {"path": args.path, "content": args.content or ""}))
        if args.action == "transfer":
            return _print(kernel.call("fs_transfer", dev, {"src_path": args.path, "dst_path": args.dst}))
        return _print(kernel.call("fs_delete", dev, {"path": args.path, "recursive": args.recursive}))
    if cmd == "wake":
        return _print(kernel.call("wake", dev, {"mac": args.mac, "relay_url": args.relay_url,
                                                 "relay_token": args.relay_token,
                                                 "verify_host": args.verify_host,
                                                 "verify_timeout_ms": args.verify_timeout_ms}))
    if cmd == "power":
        return _print(kernel.call(args.action, dev, {"delay_sec": args.delay, "cancel": args.cancel}))
    if cmd == "clipboard":
        if args.set is not None:
            return _print(kernel.call("set_clipboard", dev, {"text": args.set}))
        return _print(kernel.call("get_clipboard", dev))
    if cmd == "policy":
        return _print(cfg.to_dict())
    if cmd == "audit":
        return _print(kernel.call("audit_recent", None, {"limit": 50}))
    return _print({"ok": False, "error": {"code": "unknown_command", "message": cmd}})


if __name__ == "__main__":
    main()
