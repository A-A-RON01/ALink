"""Cross-device transport, Agent RPC, MRTR, Wake Relay, ADB and CoreDevice tests."""

from __future__ import annotations

import asyncio
import base64
import json
import sys
import threading
import time
from http.server import ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.agent import AgentState, make_handler
from omnilink.core.approval import ApprovalState
from omnilink.core.kernel import CapabilityKernel
from omnilink.core.models import Device, LinkKind, PolicyLevel
from omnilink.core.policy import PolicyConfig, PolicyEngine
from omnilink.transport import android_adb, ios_coredev, link
from omnilink.transport.discovery import discover_usb_phones


@pytest.fixture
def agent(tmp_path):
    policy_file = tmp_path / "agent_policy.yaml"
    policy_file.write_text(
        "policy:\n  default_level: autonomous\n  capabilities:\n    exec_command: allow\n",
        encoding="utf-8",
    )
    state = AgentState(PolicyLevel.AUTONOMOUS, str(policy_file), "test-channel-token-0123456789", expose=False)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def test_agent_rpc_real_cross_device(agent, tmp_path):
    state, url = agent
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    dev = kernel.register_device({
        "id": state.identity.device_id, "name": "remote-test-pc", "os": "windows",
        "link": "lan", "address": "127.0.0.1", "agent_url": url,
        "agent_token": "test-channel-token-0123456789", "public_key": state.identity.public_key_hex,
    })
    assert dev.id in [d["id"] for d in kernel.list_devices()]

    st = kernel.call("device_status", dev.id)
    assert st["ok"] and st["device"]["agent_url"] == url and st["device"]["latency_ms"] is not None

    conn = kernel.call("connect", dev.id, {"prefer_link": "lan"})
    assert conn["ok"] and conn["link"] == "lan" and conn["latency_ms"] is not None

    # Remote command execution is gated by the controller policy, then executed on the agent.
    r = kernel.call("exec_command", dev.id, {"command": ["python", "-c", "print('remote-ok')"]})
    assert r["error"]["code"] == "approval_required"
    ok, _ = kernel.policy.resolve_approval(r["error"]["approval_id"], "approve", kernel.policy.approval_token)
    assert ok
    r = kernel.call("exec_command", dev.id, {"command": ["python", "-c", "print('remote-ok')"]})
    assert r["ok"] and "remote-ok" in r["stdout"] and r["device_id"] == dev.id

    # Real remote perception
    cap = kernel.call("capture_screen", dev.id, {"include_image": False, "scale": 0.2})
    assert cap["ok"] and cap["viewport"]["width"] > 0

    # Remote caller cannot escalate policy or kill human control
    for forbidden in ("set_policy", "approve_action", "stop_mcp", "pause_mcp", "launch_engine"):
        res = link.execute_on_agent(dev, forbidden, {})
        assert res["ok"] is False and res["error"]["code"] == "permission_denied"

    # Unauthorized token rejected
    bad = Device(id="bad", name="bad", os="windows", link=LinkKind.LAN,
                 agent_url=url, agent_token="wrong-token")
    res = link.execute_on_agent(bad, "device_status", {})
    assert res["ok"] is False and res["error"]["code"] == "unauthorized"


def test_full_pin_pairing_flow(agent, tmp_path, monkeypatch):
    """Controller can exchange the agent's PIN and persist a usable channel token."""
    import omnilink.agent as agent_mod

    monkeypatch.setattr(agent_mod, "PAIR_FILE", tmp_path / "agent_pairing.json")
    state, url = agent
    issued = state.pairing.issue("controller")
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")

    bad = kernel.call("pair_device", None, {"agent_url": url, "pin": issued["pin"]})
    assert bad["ok"] is False and bad["error"]["code"] == "invalid_arguments"

    res = kernel.call("pair_device", None, {
        "agent_url": url, "pairing_token": issued["pairing_token"],
        "pin": issued["pin"], "peer_hint": "paired-pc",
    })
    assert res["ok"] is True and res["paired"] is True
    dev_id = res["device"]["id"]
    assert dev_id == state.identity.device_id

    status = kernel.call("device_status", dev_id)
    assert status["ok"] is True and status["device"]["agent_url"] == url
    remote = link.execute_on_agent(kernel.devices[dev_id], "list_devices", {})
    assert remote["ok"] is True


def test_link_priority():
    assert link.choose_link(Device("a", "a", "ios", link=LinkKind.USB_COREDEV)) == LinkKind.USB_COREDEV
    assert link.choose_link(Device("b", "b", "linux", agent_url="http://100.100.1.2:8767")) == LinkKind.VPN
    assert link.choose_link(Device("c", "c", "linux", agent_url="http://192.168.1.10:8767")) == LinkKind.LAN
    assert link.choose_link(Device("d", "d", "linux", agent_url="http://x:8767"), "relay") == LinkKind.RELAY


def test_mrtr_input_required_and_hmac():
    approval = ApprovalState(secret="hmac-secret", ttl_sec=60)
    args = {"command": "echo hi"}
    state = approval.create("exec_command", "dev-1", args, "aud_1")
    assert approval.verify(state, "exec_command", "dev-1", args)
    assert approval.verify(state, "exec_command", "dev-2", args) is None
    assert approval.verify(state, "exec_command", "dev-1", {"command": "echo bye"}) is None
    assert approval.verify(state + "tamper", "exec_command", "dev-1", args) is None

    # Exercise MCP _invoke MRTR branch with a modern-protocol client context.
    import asyncio
    from mcp.types import ClientCapabilities, ElicitationCapability, ElicitResult, FormElicitationCapability, InputRequiredResult
    from omnilink.mcp_server import create_server

    mcp, kernel = create_server(PolicyLevel.SUPERVISED)
    invoke = None
    # Locate _invoke via closure on a registered tool by calling create_server's internal function.
    # Instead use the server tool directly through a fake Context passed to Tool.run.
    tool = mcp._tool_manager.get_tool("exec_command")
    caps = ClientCapabilities(elicitation=ElicitationCapability(form=FormElicitationCapability()))

    async def _run():
        ctx1 = SimpleNamespace(client_capabilities=caps, protocol_version="2026-07-28",
                               input_responses=None, request_state=None)
        res1 = await tool.run({"command": "echo mrtr"}, ctx1, convert_result=True)
        assert isinstance(res1, InputRequiredResult)
        assert res1.request_state and "inputRequests" in res1.model_dump(by_alias=True, exclude_none=True)

        ctx2 = SimpleNamespace(client_capabilities=caps, protocol_version="2026-07-28",
                               input_responses={"approval": ElicitResult(action="accept", content={"decision": "approve"})},
                               request_state=res1.request_state)
        res2 = await tool.run({"command": "echo mrtr"}, ctx2, convert_result=True)
        text = res2.content[0].text
        assert "mrtr" in json.loads(text)["stdout"]

        # Tampered requestState must be denied.
        ctx3 = SimpleNamespace(client_capabilities=caps, protocol_version="2026-07-28",
                               input_responses={"approval": ElicitResult(action="accept", content={"decision": "approve"})},
                               request_state=res1.request_state + "x")
        res3 = await tool.run({"command": "echo mrtr"}, ctx3, convert_result=True)
        assert json.loads(res3.content[0].text)["error"]["code"] == "permission_denied"

        # A verified requestState is single-use: replay must be denied.
        res4 = await tool.run({"command": "echo mrtr"}, ctx2, convert_result=True)
        assert json.loads(res4.content[0].text)["error"]["code"] == "permission_denied"

    asyncio.run(_run())


def test_remote_approval_without_request_state_fails_closed(monkeypatch):
    """A remote agent can require approval but cannot mint our HMAC requestState."""
    from omnilink.mcp_server import create_server

    mcp, kernel = create_server(PolicyLevel.SUPERVISED)
    original = kernel.call

    def fake_call(tool, device_id=None, arguments=None, **kwargs):
        if tool == "exec_command":
            return {"ok": False, "error": {"code": "approval_required", "message": "remote policy",
                                           "approval_id": "apr_remote", "device_id": "dev-remote"}}
        return original(tool, device_id, arguments, **kwargs)

    monkeypatch.setattr(kernel, "call", fake_call)
    from mcp.types import ClientCapabilities, ElicitationCapability, FormElicitationCapability
    ctx = SimpleNamespace(client_capabilities=ClientCapabilities(
        elicitation=ElicitationCapability(form=FormElicitationCapability())),
        protocol_version="2026-07-28", input_responses=None, request_state=None)

    async def _run():
        tool = mcp._tool_manager.get_tool("exec_command")
        res = await tool.run({"command": "echo hi"}, ctx, convert_result=True)
        data = json.loads(res.content[0].text)
        assert data["error"]["code"] == "permission_denied" and data["error"]["requires_approval"] is True

    asyncio.run(_run())


def test_agent_replay_and_pin_attempt_limit(agent):
    import urllib.error
    import urllib.request

    state, url = agent
    dev = Device(id=state.identity.device_id, name="agent", os="windows", link=LinkKind.LAN,
                 agent_url=url, agent_token="test-channel-token-0123456789")
    body = json.dumps({"tool": "list_devices", "arguments": {}}).encode("utf-8")
    headers = link._auth_headers(dev, body)
    request = urllib.request.Request(url + "/rpc", data=body, headers=headers)

    def _send(req):
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status
        except urllib.error.HTTPError as exc:
            return exc.code

    assert _send(request) == 200
    assert _send(urllib.request.Request(url + "/rpc", data=body, headers=headers)) == 401  # replay

    unsigned = {k: v for k, v in headers.items() if k != "X-OmniLink-Sig"}
    assert _send(urllib.request.Request(url + "/rpc", data=body, headers=unsigned)) == 401

    from omnilink.core.identity import PinPairing
    pairing = PinPairing(secret="pin-secret")
    issued = pairing.issue("test")
    wrong_pin = "000000" if issued["pin"] != "000000" else "999999"
    for _ in range(5):
        ok, msg = pairing.verify(issued["pairing_token"], wrong_pin)
        assert ok is False
    assert "too many" in msg
    ok, _ = pairing.verify(issued["pairing_token"], issued["pin"])
    assert ok is False


def test_wake_relay_http(monkeypatch):
    import apps.wake_relay.server as relay
    sent = []
    monkeypatch.setattr(relay, "TOKEN", "relay-secret")
    monkeypatch.setattr(relay, "send_magic_packet", lambda pkt, bcast, port: sent.append((pkt, bcast, port)))
    server = ThreadingHTTPServer(("127.0.0.1", 0), relay.RelayHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}"
        from omnilink.capabilities.power import wake
        res = wake("AA:BB:CC:DD:EE:FF", relay_url=url, relay_token="relay-secret")
        assert res["ok"] and res["packet_sent"] and len(sent) == 1
        assert sent[0][0] == b"\xff" * 6 + bytes.fromhex("aabbccddeeff") * 16
        bad = wake("AA:BB:CC:DD:EE:FF", relay_url=url, relay_token="wrong")
        assert bad["ok"] is False
        # A Relay without a configured token must fail closed.
        monkeypatch.setattr(relay, "TOKEN", "")
        no_token = wake("AA:BB:CC:DD:EE:FF", relay_url=url, relay_token="relay-secret")
        assert no_token["ok"] is False
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)


def test_wake_relay_cli_and_body_bounds(monkeypatch):
    import apps.wake_relay.server as relay
    import urllib.request
    import urllib.error

    monkeypatch.setattr(relay, "TOKEN", "relay-secret")
    server = ThreadingHTTPServer(("127.0.0.1", 0), relay.RelayHandler)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        url = f"http://127.0.0.1:{server.server_address[1]}/wake"
        req = urllib.request.Request(url, data=b"x" * 5000,
                                     headers={"Authorization": "Bearer relay-secret", "Content-Type": "application/json"})
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=5)
        assert exc.value.code == 413
        req = urllib.request.Request(url, data=b'{"mac":"AA:BB:CC:DD:EE:FF"}',
                                     headers={"Authorization": "Bearer relay-secret", "Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=5) as resp:
            assert resp.status == 200
    finally:
        server.shutdown()
        server.server_close()
        t.join(timeout=2)

    with pytest.raises(SystemExit) as exc:
        relay.main(["--help"])
    assert exc.value.code == 0


def test_android_adb_adapter(monkeypatch):
    calls = []
    def fake_run(serial, args, timeout=20, binary=False):
        calls.append(args)
        if "screencap" in args:
            from PIL import Image
            import io
            buf = io.BytesIO()
            Image.new("RGB", (100, 200), "blue").save(buf, format="PNG")
            return SimpleNamespace(returncode=0, stdout=buf.getvalue(), stderr=b"")
        return SimpleNamespace(returncode=0, stdout="ok\n", stderr="")
    monkeypatch.setattr(android_adb, "adb_run", fake_run)
    dev = Device("android-1", "pixel", "android", link=LinkKind.USB_ADB, metadata={"serial": "ABC123"})
    assert android_adb.execute_adb_tool(dev, "capture_screen", {})["viewport"]["width"] == 100
    assert android_adb.execute_adb_tool(dev, "tap", {"x": 10, "y": 20})["ok"]
    assert android_adb.execute_adb_tool(dev, "type_text", {"text": "你好"})["error"]["code"] == "unsupported"
    assert android_adb.execute_adb_tool(dev, "wake", {})["error"]["code"] == "unsupported"
    assert ["shell", "input", "tap", "10", "20"] in calls


def test_ios_coredev_adapter_boundaries():
    dev = Device("ios-1", "iphone", "ios", link=LinkKind.USB_COREDEV, metadata={"udid": "00008030-001"})
    exec_res = ios_coredev.execute_coredev_tool(dev, "exec_command", {"command": "ls"})
    assert exec_res["error"]["code"] == "unsupported" and "no general shell" in exec_res["error"]["message"]
    assert ios_coredev.execute_coredev_tool(dev, "wake", {})["error"]["code"] == "unsupported"
    assert ios_coredev.execute_coredev_tool(dev, "get_ui_tree", {})["error"]["code"] == "unsupported"
