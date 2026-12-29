"""Chained management tests: controller -> controlled PC -> USB phone (and multi-hop agents)."""

from __future__ import annotations

import json
import sys
import threading
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.agent import AgentState, make_handler
from omnilink.core.kernel import CapabilityKernel
from omnilink.core.models import PolicyLevel
from omnilink.transport import android_adb, discovery, link

PHONE_POLICY = (
    "policy:\n  default_level: autonomous\n  capabilities:\n    exec_command: allow\n"
)


@contextmanager
def _running_agent(tmp_path: Path, dev_id: str, token: str):
    policy_file = tmp_path / f"{dev_id}-policy.yaml"
    policy_file.write_text(PHONE_POLICY, encoding="utf-8")
    state = AgentState(PolicyLevel.AUTONOMOUS, str(policy_file), token, expose=False)
    state.identity.device_id = dev_id
    state.kernel.self_identity_id = dev_id
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield state, f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def _fake_adb(calls: list[tuple[str, str, dict]]):
    def fake(dev, tool, args):
        calls.append((dev.id, tool, dict(args)))
        if tool == "get_device_info":
            return {"ok": True, "os": "android", "model": "Pixel 9", "android_release": ["15"]}
        if tool == "capture_screen":
            return {"ok": True, "image_base64": "", "viewport": {"width": 1080, "height": 2400},
                    "mime_type": "image/png"}
        return {"ok": True, "action": tool, "serial": dev.metadata.get("serial")}
    return fake


@pytest.fixture
def no_local_scan(monkeypatch):
    monkeypatch.setattr(discovery, "discover_lan", lambda timeout_ms=1500: [])
    monkeypatch.setattr(discovery, "discover_usb_phones", lambda: [])


def test_chained_phone_discovery_and_control(tmp_path, monkeypatch, no_local_scan):
    calls: list[tuple[str, str, dict]] = []
    monkeypatch.setattr(android_adb, "execute_adb_tool", _fake_adb(calls))

    with _running_agent(tmp_path, "dev-b", "token-b") as (state_b, url_b):
        state_b.kernel.register_device({
            "id": "android-demo", "name": "Pixel 9", "os": "android", "link": "usb_adb",
            "address": "SERIAL123", "engine": "scrcpy+adb", "metadata": {"serial": "SERIAL123"},
        }, persist=False)

        kernel = CapabilityKernel(audit=tmp_path / "controller-audit.jsonl")
        kernel.register_device({
            "id": "dev-b", "name": "Controlled PC", "os": "windows", "link": "lan",
            "address": "127.0.0.1", "agent_url": url_b, "agent_token": "token-b",
        }, persist=False)

        res = kernel.call("refresh_devices", None, {"timeout_ms": 80})
        assert res["ok"] is True
        by_id = {d["id"]: d for d in res["devices"]}
        assert "dev-b" in by_id and "dev-b/android-demo" in by_id
        child = by_id["dev-b/android-demo"]
        assert child["parent_id"] == "dev-b" and child["chained"] is True
        assert child["os"] == "android" and child["link"] == "usb_adb"
        by_id["dev-b"]  # gateway host stays directly addressable

        topology = kernel.call("list_topology", None, {})
        assert topology["ok"] is True and topology["chained_count"] == 1
        gateway = next(n for n in topology["roots"] if n["id"] == "dev-b")
        assert [c["id"] for c in gateway["children"]] == ["dev-b/android-demo"]

        # Control the phone attached to the controlled PC in one hop.
        tap = kernel.call("tap", "dev-b/android-demo", {"x": 12, "y": 34})
        assert tap["ok"] is True and tap["device_id"] == "dev-b/android-demo"
        assert calls[-1] == ("android-demo", "tap", {"x": 12, "y": 34})

        # Control the gateway PC itself still works.
        pc_status = kernel.call("device_status", "dev-b")
        assert pc_status["ok"] is True and pc_status["device"]["agent_url"] == url_b
        assert pc_status["host"].get("os")

        # Chained device_status is forwarded and reports the phone's own info.
        phone_status = kernel.call("device_status", "dev-b/android-demo")
        assert phone_status["ok"] is True
        assert phone_status["device"]["id"] == "dev-b/android-demo"
        assert phone_status["host"]["model"] == "Pixel 9"
        assert calls[-1][:2] == ("android-demo", "get_device_info")

        connected = kernel.call("connect", "dev-b/android-demo", {})
        assert connected["ok"] is True and connected["device_id"] == "dev-b/android-demo"

        # Each hop enforces its own policy: gateway readonly blocks phone input.
        state_b.kernel.set_policy("readonly")
        before = len(calls)
        blocked = kernel.call("tap", "dev-b/android-demo", {"x": 1, "y": 2})
        assert blocked["ok"] is False and blocked["error"]["code"] == "policy_denied"
        assert len(calls) == before

        # Remote callers still cannot invoke controller-only tools via a chained device_id.
        forbidden = link.execute_on_agent(kernel.devices["dev-b"], "pair_device",
                                          {"peer_hint": "x"}, target_device_id="android-demo")
        assert forbidden["ok"] is False and forbidden["error"]["code"] == "permission_denied"


def test_three_hop_chain_phone_control(tmp_path, monkeypatch, no_local_scan):
    calls: list[tuple[str, str, dict]] = []
    monkeypatch.setattr(android_adb, "execute_adb_tool", _fake_adb(calls))

    with _running_agent(tmp_path, "dev-c", "token-c") as (state_c, url_c):
        state_c.kernel.register_device({
            "id": "android-hop", "name": "Hop Phone", "os": "android", "link": "usb_adb",
            "address": "HOP1", "metadata": {"serial": "HOP1"},
        }, persist=False)
        with _running_agent(tmp_path, "dev-b", "token-b") as (state_b, url_b):
            state_b.kernel.register_device({
                "id": "dev-c", "name": "Downstream Agent PC", "os": "linux", "link": "lan",
                "address": "127.0.0.1", "agent_url": url_c, "agent_token": "token-c",
            }, persist=False)

            kernel = CapabilityKernel(audit=tmp_path / "controller-audit.jsonl")
            kernel.register_device({
                "id": "dev-b", "name": "First Agent PC", "os": "windows", "link": "lan",
                "address": "127.0.0.1", "agent_url": url_b, "agent_token": "token-b",
            }, persist=False)

            res = kernel.call("refresh_devices", None, {"timeout_ms": 80, "max_depth": 3})
            ids = {d["id"] for d in res["devices"]}
            assert {"dev-b/dev-c", "dev-b/dev-c/android-hop"} <= ids
            # Gateway B also learned about C's phone as its own downstream id.
            b_ids = {d["id"]: d for d in state_b.kernel.list_devices()}
            assert "dev-c/android-hop" in b_ids and b_ids["dev-c/android-hop"]["parent_id"] == "dev-c"

            hop = next(d for d in res["devices"] if d["id"] == "dev-b/dev-c/android-hop")
            assert hop["parent_id"] == "dev-b/dev-c" and hop["chained"] is True

            tap = kernel.call("tap", "dev-b/dev-c/android-hop", {"x": 7, "y": 8})
            assert tap["ok"] is True
            assert calls[-1] == ("android-hop", "tap", {"x": 7, "y": 8})

            status = kernel.call("device_status", "dev-b/dev-c/android-hop")
            assert status["ok"] is True
            assert status["device"]["id"] == "dev-b/dev-c/android-hop"
            assert status["host"]["model"] == "Pixel 9"


def test_chain_guards_broken_and_too_deep(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    kernel.register_device({
        "id": "ghost/phone", "name": "Orphan Phone", "os": "android", "link": "usb_adb",
        "parent_id": "ghost",
    }, persist=False)
    broken = kernel.call("tap", "ghost/phone", {"x": 1, "y": 1})
    assert broken["ok"] is False and broken["error"]["code"] == "chain_broken"

    deep_id = "/".join(f"hop{i}" for i in range(8))
    kernel.register_device({
        "id": deep_id, "name": "Too Deep", "os": "android", "link": "usb_adb",
        "parent_id": "/".join(f"hop{i}" for i in range(7)),
    }, persist=False)
    too_deep = kernel.call("tap", deep_id, {"x": 1, "y": 1})
    assert too_deep["ok"] is False and too_deep["error"]["code"] == "chain_too_deep"


def test_topology_handles_cycle_safely(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    kernel.register_device({"id": "x", "name": "X", "os": "linux", "link": "lan", "parent_id": "y"}, persist=False)
    kernel.register_device({"id": "y", "name": "Y", "os": "linux", "link": "lan", "parent_id": "x"}, persist=False)
    topo = kernel.list_topology()
    assert topo["ok"] and topo["device_count"] == 3
    dumped = json.dumps(topo)
    assert '"cycle": true' in dumped
