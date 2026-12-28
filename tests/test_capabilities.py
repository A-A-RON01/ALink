"""Verification of every documented MCP capability through CapabilityKernel."""

from __future__ import annotations

import base64
import io
import json
import sys
import time
from pathlib import Path

import pytest
from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.capabilities import input as input_cap, power as power_cap, screen as screen_cap
from omnilink.core.kernel import CapabilityKernel
from omnilink.core.models import PolicyLevel
from omnilink.core.policy import PolicyConfig, PolicyEngine


@pytest.fixture
def kernel(tmp_path):
    return CapabilityKernel(audit=tmp_path / "audit.jsonl")


def approve(kernel, result):
    assert result["error"]["code"] == "approval_required"
    aid = result["error"]["approval_id"]
    ok, _ = kernel.policy.resolve_approval(aid, "approve", kernel.policy.approval_token)
    assert ok
    return aid


# ---- §2.1 Discovery & connection ----
def test_discovery_and_connect(kernel):
    r = kernel.call("list_devices", None, {"filter": "local", "include_offline": True})
    assert r["ok"] and len(r["devices"]) >= 1
    dev = r["devices"][0]
    assert set(dev["capabilities"]) >= {"capture", "ui_tree", "input", "exec", "fs", "power", "clipboard", "ocr"}

    st = kernel.call("device_status", dev["id"])
    assert st["ok"] and st["device"]["id"] == dev["id"]
    assert "permissions" in st["device"] and "policy" in st

    conn = kernel.call("connect", dev["id"], {"prefer_link": "local"})
    assert conn["ok"] and conn["session_id"].startswith("ses_") and conn["link"] == "local"
    dis = kernel.call("disconnect", dev["id"], {"session_id": conn["session_id"]})
    assert dis["ok"] and dis["device_id"] == dev["id"]

    missing = kernel.call("connect", "nonexistent")
    assert missing["error"]["code"] == "device_not_found"


# ---- §2.2 Perception ----
def test_capture_screen_variants_and_diff(kernel):
    r = kernel.call("capture_screen", None, {"scale": 0.25, "format": "jpeg", "include_image": True})
    assert r["ok"] and r["mime_type"] == "image/jpeg" and r["sha256"]
    assert r["viewport"]["width"] > 0 and "display_index" in r["viewport"] and "scale_factor" in r["viewport"]
    assert base64.b64decode(r["image_base64"]).startswith(b"\xff\xd8")

    r2 = kernel.call("capture_screen", None, {"region": {"x": 0, "y": 0, "width": 60, "height": 40},
                                              "format": "png", "include_image": True})
    assert r2["ok"] and r2["mime_type"] == "image/png"
    img = Image.open(io.BytesIO(base64.b64decode(r2["image_base64"])))
    assert img.size == (60, 40)

    # diff_from by previous audit_id (no screen change between rapid captures)
    r3 = kernel.call("capture_screen", None, {"diff_from": r["audit_id"], "include_image": False})
    assert r3["ok"] and "changed" in r3

    # window capture
    wins = kernel.call("list_windows")
    assert wins["ok"] and "windows" in wins
    if wins["windows"]:
        w = wins["windows"][0]
        assert {"id", "title", "bounds", "visible", "focused"} <= set(w)
        rw = kernel.call("capture_screen", None, {"window_id": w["id"], "include_image": False})
        assert rw["ok"] and rw["viewport"]["window_id"] == w["id"]


def test_ocr_offline(kernel, monkeypatch):
    img = Image.new("RGB", (420, 90), "white")
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("C:/Windows/Fonts/arial.ttf", 36)
    except Exception:
        font = ImageFont.load_default()
    d.text((12, 12), "Hello OmniLink", fill="black", font=font)
    monkeypatch.setattr(screen_cap, "_grab", lambda display_index=0: img)
    r = kernel.call("ocr", None, {"language": "eng"})
    assert r["ok"] and r["engine"] == "rapidocr"
    assert "Hello" in r["text"] or "OmniLink" in r["text"]
    assert r["blocks"] and "confidence" in r["blocks"][0] and "bounds" in r["blocks"][0]


def test_ui_tree_and_device_info(kernel):
    r = kernel.call("get_ui_tree", None, {"max_depth": 2, "selector": "Edit"})
    assert r["ok"] and "controls" in r and r["source"]
    assert kernel.call("get_window_tree", None, {"max_depth": 1})["ok"]
    assert kernel.call("get_active_window")["ok"]

    info = kernel.call("get_device_info")
    assert info["ok"]
    for field in ("os", "os_version", "resolution", "dpi_scale", "network", "battery", "process_count"):
        assert field in info, f"missing get_device_info field: {field}"


def test_clipboard_roundtrip(kernel):
    w = kernel.call("set_clipboard", None, {"text": "OmniLink 中文测试"})
    assert w["ok"]
    r = kernel.call("get_clipboard")
    assert r["ok"] and r["text"] == "OmniLink 中文测试"
    assert "image_summary" in r


# ---- §2.3 Input (real OS events) ----
def test_input_tools(kernel):
    assert kernel.call("move", None, {"x": 8, "y": 8})["ok"]
    assert kernel.call("move", None, {"x": 0.01, "y": 0.01, "absolute": False})["ok"]
    c = kernel.call("click", None, {"x": 8, "y": 8, "include_evidence": True})
    assert c["ok"] and "evidence" in c and "focus_changed" in c["evidence"]
    assert kernel.call("double_click", None, {"x": 8, "y": 8})["ok"]
    assert kernel.call("click", None, {"x": 8, "y": 8, "button": "right"})["ok"]
    kernel.call("key", None, {"keys": ["Esc"]})  # close desktop context menu if any
    assert kernel.call("drag", None, {"from": {"x": 8, "y": 8}, "to": {"x": 20, "y": 20}, "duration_ms": 10})["ok"]
    assert kernel.call("scroll", None, {"x": 8, "y": 8, "delta_y": 0, "steps": 1})["ok"]
    assert kernel.call("type_text", None, {"text": "", "mode": "unicode"})["ok"]
    assert kernel.call("type_text", None, {"text": "", "mode": "paste"})["ok"]
    assert kernel.call("key", None, {"keys": ["Shift"]})["ok"]
    assert kernel.call("hotkey", None, {"combo": "Shift"})["ok"]
    assert kernel.call("tap", None, {"x": 8, "y": 8})["ok"]
    assert kernel.call("swipe", None, {"x": 8, "y": 8, "end_x": 20, "end_y": 20, "duration_ms": 10})["ok"]


# ---- §2.4 Command & file ----
def test_exec_command_variants(kernel, tmp_path):
    r = kernel.call("exec_command", None, {"command": ["python", "-c", "print('argv-ok')"]})
    approve(kernel, r)
    ok = kernel.call("exec_command", None, {"command": ["python", "-c", "print('argv-ok')"]})
    assert ok["ok"] and "argv-ok" in ok["stdout"] and ok["exit_code"] == 0

    r = kernel.call("exec_command", None, {"command": "echo no-capture", "shell": "cmd", "capture_output": False})
    approve(kernel, r)
    nc = kernel.call("exec_command", None, {"command": "echo no-capture", "shell": "cmd", "capture_output": False})
    assert nc["ok"] and nc["stdout"] == "" and nc["capture_output"] is False

    # env whitelist & denylist
    denied = kernel.call("exec_command", None, {"command": "echo hi", "env": {"SECRET_KEY": "x"}})
    assert denied["error"]["code"] == "policy_denied"
    assert kernel.call("exec_command", None, {"command": "rm -rf /"})["error"]["code"] == "policy_denied"

    # timeout kills child tree
    r = kernel.call("exec_command", None, {"command": "python -c \"import time; time.sleep(5)\"", "timeout_ms": 400})
    approve(kernel, r)
    t = kernel.call("exec_command", None, {"command": "python -c \"import time; time.sleep(5)\"", "timeout_ms": 400})
    assert t["ok"] is False and t["timed_out"] is True and t["error"]["code"] == "timeout"


def test_fs_operations_and_transfer(kernel, tmp_path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    r = kernel.call("fs_write", None, {"path": str(a), "content": "v1"})
    approve(kernel, r)
    assert kernel.call("fs_write", None, {"path": str(a), "content": "v1"})["ok"]
    assert kernel.call("fs_read", None, {"path": str(a)})["text"] == "v1"
    assert kernel.call("fs_list", None, {"path": str(tmp_path)})["count"] >= 1
    tr = kernel.call("fs_transfer", None, {"src_path": str(a), "dst_path": str(b)})
    assert tr["ok"] and tr["sha256"] and b.read_text(encoding="utf-8") == "v1"

    # fs_delete denied by default
    assert kernel.call("fs_delete", None, {"path": str(b)})["error"]["code"] == "policy_denied"
    kernel.set_policy(fs_delete_mode="approval")
    r = kernel.call("fs_delete", None, {"path": str(b)})
    approve(kernel, r)
    assert kernel.call("fs_delete", None, {"path": str(b)})["ok"] and not b.exists()


# ---- §2.5 Power & orchestration ----
def test_power_and_orchestration(kernel, tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(power_cap, "_run_power", lambda args: (calls.append(args), {"ok": True, "command": args})[1])

    # honest WoL: packet sent but no verification -> boot_unverified
    w = kernel.call("wake", None, {"mac": "AA:BB:CC:DD:EE:FF", "verify_host": "127.0.0.1",
                                   "verify_port": 1, "verify_timeout_ms": 200})
    assert w["packet_sent"] is True and w["verified_online"] is False
    assert w["ok"] is False and w["error"]["code"] == "boot_unverified"

    for tool in ("shutdown", "reboot"):
        r = kernel.call(tool, None, {"delay_sec": 60})
        approve(kernel, r)
        res = kernel.call(tool, None, {"delay_sec": 60})
        assert res["ok"] and "cancel_handle" in res, f"{tool} missing cancel_handle"
        cancel = kernel.call("cancel_task", None, {"task_id": res["cancel_handle"]["task_id"]})
        assert cancel["ok"] and cancel["task"]["status"] == "cancelled"
    r = kernel.call("sleep", None, {"delay_sec": 0})
    approve(kernel, r)
    assert kernel.call("sleep", None, {"delay_sec": 0})["ok"]

    assert kernel.call("wait_for", None, {"condition": {"type": "process", "name": "python.exe"}, "timeout_ms": 100})["ok"]
    assert kernel.call("assert", None, {"condition": {"type": "process", "name": "python.exe"}})["ok"]
    assert kernel.call("assert_condition", None, {"condition": {"type": "pixel", "x": 0, "y": 0, "rgb": [0, 0, 0], "tolerance": 255}})["ok"]
    assert kernel.call("wait_for", None, {"condition": {"type": "ui_element", "selector": "Edit"}, "timeout_ms": 100})["ok"]
    assert kernel.call("wait_for", None, {"condition": {"type": "unknown"}, "timeout_ms": 10})["error"]["code"] == "unsupported_condition"

    b = kernel.call("batch", None, {"steps": [
        {"tool": "get_active_window", "arguments": {}},
        {"tool": "device_status", "arguments": {}},
    ], "stop_on_error": True})
    assert b["ok"] and b["completed"] == 2 and b["task_id"].startswith("tsk_")

    # power audit separated
    assert kernel.audit.recent(10, power_only=True)


def test_autonomous_batch_cannot_bypass_power_approval(tmp_path, monkeypatch):
    executed = []
    monkeypatch.setattr(power_cap, "_run_power",
                        lambda args: (executed.append(args), {"ok": True, "command": args})[1])
    kernel = CapabilityKernel(
        policy=PolicyEngine(PolicyConfig(level=PolicyLevel.AUTONOMOUS)),
        audit=tmp_path / "audit.jsonl",
    )
    res = kernel.call("batch", None, {"steps": [
        {"tool": "shutdown", "arguments": {"delay_sec": 0}},
    ], "stop_on_error": True})
    assert res["ok"] is False
    assert res["steps"][0]["result"]["error"]["code"] == "approval_required"
    assert executed == []


# ---- Policy / control state / identity ----
def test_yaml_policy_control_state_and_identity(tmp_path, monkeypatch):
    from omnilink.core.control_state import ControlState
    from omnilink.core.identity import DeviceIdentity, PinPairing

    cfg = PolicyConfig.from_yaml("config/policy.example.yaml")
    assert cfg.level == PolicyLevel.SUPERVISED and cfg.capabilities["click"] == "allow"
    assert cfg.capabilities["power.*"] == "require_approval" and cfg.max_concurrent_calls == 4

    state = ControlState(tmp_path / "control.json")
    k = CapabilityKernel(policy=PolicyEngine(cfg), audit=tmp_path / "audit.jsonl", control_state=state)
    assert k.call("device_status")["ok"]
    state.pause()
    blocked = k.call("device_status")
    assert blocked["error"]["code"] == "permission_denied" and "paused" in blocked["error"]["message"]
    state.resume()
    assert k.call("device_status")["ok"]
    state.stop()
    assert k.call("device_status")["error"]["code"] == "permission_denied"
    state.reset()
    assert k.call("device_status")["ok"]

    ident = DeviceIdentity(tmp_path / "id.pem")
    assert ident.device_id.startswith("dev-") and len(ident.public_key_hex) == 64
    assert DeviceIdentity.verify(ident.public_key_hex, b"hello", ident.sign(b"hello"))
    assert not DeviceIdentity.verify(ident.public_key_hex, b"tampered", ident.sign(b"hello"))
    pair = PinPairing()
    issued = pair.issue()
    wrong = "000001" if issued["pin"] == "000000" else "000000"
    assert pair.verify(issued["pairing_token"], wrong)[0] is False
    ok, msg = pair.verify(issued["pairing_token"], issued["pin"])
    assert ok and msg == "paired"
    assert pair.verify(issued["pairing_token"], issued["pin"])[0] is False  # one-time
