"""New features: health_check, screen_record, notify/lock_screen, clipboard_sync, cross-device fs_transfer."""

from __future__ import annotations

import base64
import hashlib
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.agent import AgentState, make_handler
from omnilink.capabilities import fs as fs_cap, health as health_cap, notify as notify_cap, record as record_cap
from omnilink.core.kernel import CapabilityKernel
from omnilink.core.models import PolicyLevel
from omnilink.core.policy import PolicyConfig, PolicyEngine


def _autonomous_kernel(tmp_path):
    return CapabilityKernel(policy=PolicyEngine(PolicyConfig(level=PolicyLevel.AUTONOMOUS)), audit=tmp_path / "audit.jsonl")


# ---- health_check ----
def test_health_check_scores_and_warnings(tmp_path):
    kernel = _autonomous_kernel(tmp_path)
    res = kernel.call("health_check")
    assert res["ok"] and res["action"] == "health_check" and 0 <= res["score"] <= 100
    health = res["health"]
    assert health["cpu"]["percent"] >= 0 and health["memory"]["percent"] > 0 and health["os"]
    assert isinstance(health["disks"], list) and health["uptime_sec"] > 0
    assert len(health["top_cpu"]) <= 5


def test_health_thresholds_produce_expected_warnings():
    data = {"cpu": {"percent": 99}, "memory": {"percent": 50}, "swap": {"percent": 95},
            "disks": [{"mount": "C:", "percent": 97}], "battery": {"percent": 10, "plugged": False}}
    res = health_cap.summarize(data)
    codes = {w["code"] for w in res["warnings"]}
    assert codes == {"cpu_high", "swap_high", "disk_high", "battery_low"}
    assert res["score"] == 30 and res["status"] == "critical"
    ok = health_cap.summarize({"cpu": {"percent": 5}, "battery": {"percent": 10, "plugged": True}})
    assert ok["warnings"] == [] and ok["score"] == 100


def test_health_check_is_read_only():
    assert PolicyConfig().level == PolicyLevel.SUPERVISED
    kernel = CapabilityKernel(policy=PolicyEngine(PolicyConfig(level=PolicyLevel.READONLY)))
    assert kernel.call("health_check")["ok"]


# ---- screen_record ----
def test_screen_record_gif_bounded_and_saved(tmp_path):
    res = record_cap.screen_record(duration_sec=1.0, fps=2, scale=0.2, include_preview=True, output_path=str(tmp_path / "rec.gif"))
    assert res["ok"] and res["format"] == "gif" and Path(res["path"]).exists()
    assert 1 <= res["frames"] <= 2 and res["bytes"] > 0 and res["preview_mime_type"] == "image/jpeg"
    from PIL import Image
    assert Image.open(res["path"]).size == tuple(res["size"])


def test_screen_record_rejects_bad_arguments():
    for kwargs in ({"duration_sec": 0}, {"duration_sec": 999}, {"fps": 50}, {"fps": "fast"},
                   {"image_format": "avi"}, {"scale": 5}):
        assert record_cap.screen_record(**kwargs)["error"]["code"] == "invalid_arguments"
    assert record_cap.screen_record(duration_sec="abc")["error"]["code"] == "invalid_arguments"


def test_screen_record_through_kernel_requires_write_policy(tmp_path):
    readonly = CapabilityKernel(policy=PolicyEngine(PolicyConfig(level=PolicyLevel.READONLY)))
    assert readonly.call("screen_record")["error"]["code"] == "policy_denied"
    kernel = _autonomous_kernel(tmp_path)
    res = kernel.call("screen_record", None, {"duration_sec": 0.6, "fps": 1, "scale": 0.2, "include_preview": False})
    assert res["ok"] and res["device_id"].startswith("local")


# ---- notify & lock ----
def test_notify_validates_and_reports(monkeypatch):
    assert notify_cap.notify(message="")["error"]["code"] == "invalid_arguments"
    monkeypatch.setattr(notify_cap, "_SYSTEM", "Linux")
    monkeypatch.setattr(notify_cap.shutil, "which", lambda name: "/usr/bin/notify-send" if name == "notify-send" else None)
    seen = []
    def fake_run(cmd, **kw):
        seen.append(cmd)
        return type("R", (), {"returncode": 0, "stderr": b""})()
    monkeypatch.setattr(notify_cap.subprocess, "run", fake_run)
    res = notify_cap.notify("标题" * 60, "hello", timeout_sec=5)
    assert res["ok"] and res["backend"] == "notify-send" and len(res["title"]) <= notify_cap.MAX_TITLE
    assert seen[0][0] == "/usr/bin/notify-send" and seen[0][1] == "-t" and seen[0][2] == "5000"
    monkeypatch.setattr(notify_cap.shutil, "which", lambda name: None)
    assert notify_cap.notify("t", "m")["error"]["code"] == "missing_tool"


def test_lock_screen_through_kernel(tmp_path, monkeypatch):
    monkeypatch.setattr(notify_cap, "lock_screen", lambda: {"ok": True, "action": "lock_screen"})
    kernel = _autonomous_kernel(tmp_path)
    assert kernel.call("lock_screen")["ok"]
    # power permission switch governs lock_screen
    cfg = PolicyConfig(level=PolicyLevel.AUTONOMOUS)
    cfg.power_permissions.power = False
    denied = CapabilityKernel(policy=PolicyEngine(cfg))
    assert denied.call("lock_screen")["error"]["code"] == "permission_denied"


# ---- clipboard_sync ----
def test_clipboard_sync_between_two_registered_devices(tmp_path, monkeypatch):
    kernel = _autonomous_kernel(tmp_path)
    kernel.register_device({"id": "dev-b", "name": "B", "os": "linux", "link": "lan", "agent_url": "http://127.0.0.1:9/x"})
    calls = []
    original = kernel._execute
    def fake_execute(tool, dev, args):
        if tool == "clipboard_sync":
            return original(tool, dev, args)
        calls.append((tool, dev.id, args))
        return {"ok": True, "text": "hello-clip"} if tool == "get_clipboard" else {"ok": True, "length": len(args.get("text", ""))}
    monkeypatch.setattr(kernel, "_execute", fake_execute)
    res = kernel.call("clipboard_sync", None, {"src_device": None, "dst_device": "dev-b"})
    assert res["ok"] and res["length"] == 10 and res["src_device"] != res["dst_device"]
    assert [c[0] for c in calls] == ["get_clipboard", "set_clipboard"] and calls[1][2]["text"] == "hello-clip"
    # same device on both ends
    assert kernel.call("clipboard_sync", None, {"src_device": "dev-b", "dst_device": "dev-b"})["error"]["code"] == "invalid_arguments"


def test_clipboard_sync_respects_clipboard_permission(tmp_path):
    cfg = PolicyConfig(level=PolicyLevel.AUTONOMOUS)
    cfg.permissions.clipboard = False
    kernel = CapabilityKernel(policy=PolicyEngine(cfg))
    res = kernel.call("clipboard_sync", None, {"src_device": None, "dst_device": "dev-b"})
    assert res["error"]["code"] == "permission_denied"


# ---- cross-device file transfer ----
@pytest.fixture
def agent(tmp_path):
    state = AgentState(PolicyLevel.AUTONOMOUS, None, "feature-channel-token-01234567890", expose=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_remote_upload_and_download(agent, tmp_path):
    state, url = agent
    kernel = _autonomous_kernel(tmp_path)
    dev = kernel.register_device({"id": state.identity.device_id, "name": "peer", "os": "windows", "link": "lan",
                                 "agent_url": url, "agent_token": "feature-channel-token-01234567890"})
    local = tmp_path / "upload.bin"
    payload = b"omnilink-transfer-" * 100
    local.write_bytes(payload)
    remote_path = str(tmp_path / "remote-copy.bin")
    up = kernel.call("fs_transfer", None, {"src_path": str(local), "dst_path": remote_path, "dst_device": dev.id, "direction": "upload"})
    assert up["ok"] and up["mode"] == "remote" and up["bytes"] == len(payload) and Path(remote_path).read_bytes() == payload
    assert up["sha256"] == hashlib.sha256(payload).hexdigest()

    down_target = tmp_path / "download.bin"
    down = kernel.call("fs_transfer", None, {"src_path": remote_path, "dst_path": str(down_target), "src_device": dev.id, "direction": "download"})
    assert down["ok"] and down_target.read_bytes() == payload and down["sha256"] == up["sha256"]


def test_remote_transfer_is_policy_checked_and_bounded(agent, tmp_path):
    state, url = agent
    kernel = _autonomous_kernel(tmp_path)
    dev = kernel.register_device({"id": state.identity.device_id, "name": "peer", "os": "windows", "link": "lan",
                                 "agent_url": url, "agent_token": "feature-channel-token-01234567890"})
    # Sensitive local path cannot leave the controller
    secret = tmp_path / ".ssh" / "id_rsa"
    secret.parent.mkdir()
    secret.write_text("key")
    res = kernel.call("fs_transfer", None, {"src_path": str(secret), "dst_path": "/tmp/x", "dst_device": dev.id})
    assert res["error"]["code"] == "policy_denied"
    # Unknown device
    res = kernel.call("fs_transfer", None, {"src_path": "x", "dst_path": "y", "dst_device": "nope"})
    assert res["error"]["code"] == "device_not_found"
    # Local copy with identical src/dst
    same = tmp_path / "same.txt"
    same.write_text("s")
    assert kernel.call("fs_transfer", None, {"src_path": str(same), "dst_path": str(same)})["error"]["code"] == "invalid_arguments"


def test_mcp_caller_cannot_reach_fs_put_directly(tmp_path):
    kernel = _autonomous_kernel(tmp_path)
    res = kernel.call("fs_put", None, {"path": str(tmp_path / "x"), "data_base64": "YQ=="}, agent="mcp-client")
    assert res["error"]["code"] == "policy_denied"
    assert not (tmp_path / "x").exists()
    assert fs_cap.fs_put(str(tmp_path / "x"), base64.b64encode(b"a").decode(), None)["sha256"] == hashlib.sha256(b"a").hexdigest()


def test_local_transfer_keeps_working(tmp_path):
    kernel = _autonomous_kernel(tmp_path)
    src, dst = tmp_path / "src.txt", tmp_path / "sub" / "dst.txt"
    src.write_text("local", encoding="utf-8")
    res = kernel.call("fs_transfer", None, {"src_path": str(src), "dst_path": str(dst)})
    assert res["ok"] and res["mode"] == "local" and dst.read_text(encoding="utf-8") == "local"
