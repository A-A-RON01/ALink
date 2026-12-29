"""Security hardening regression tests (policy approvals, chain loops, secrets)."""

from __future__ import annotations

import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.agent import AgentState, make_handler
from omnilink.capabilities import power as power_cap
from omnilink.core.kernel import CapabilityKernel
from omnilink.core.models import Device, LinkKind, PolicyLevel
from omnilink.core.audit import redact_value
from omnilink.core.policy import PolicyConfig, PolicyEngine, action_signature
from omnilink.transport import link


def test_approval_cannot_bypass_policy_downgrade(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    first = kernel.call("exec_command", None, {"command": "echo ok"})
    assert first["error"]["code"] == "approval_required"
    kernel.policy.resolve_approval(first["error"]["approval_id"], "approve", kernel.policy.approval_token)

    # Switching to readonly after approval must still block the exact same action.
    kernel.set_policy("readonly")
    blocked = kernel.call("exec_command", None, {"command": "echo ok"})
    assert blocked["ok"] is False and blocked["error"]["code"] == "policy_denied"

    # Permission switches and deny patterns also stay authoritative.
    kernel.set_policy("supervised")
    kernel.policy.config.permissions.shell = False
    assert kernel.call("exec_command", None, {"command": "echo ok"})["error"]["code"] == "permission_denied"
    kernel.policy.config.permissions.shell = True
    kernel.policy.config.denylist.append("echo ok")
    assert kernel.call("exec_command", None, {"command": "echo ok"})["error"]["code"] == "policy_denied"
    kernel.policy.config.denylist.pop()

    # With policy restored, the single-use approval works once and is consumed.
    ok = kernel.call("exec_command", None, {"command": "echo ok"})
    assert ok["ok"] and "ok" in ok["stdout"]
    assert kernel.call("exec_command", None, {"command": "echo ok"})["error"]["code"] == "approval_required"


def test_power_single_use_approval_and_readonly(tmp_path, monkeypatch):
    monkeypatch.setattr(power_cap, "_run_power", lambda args: {"ok": True, "command": args})
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    first = kernel.call("shutdown", None, {"delay_sec": 60})
    assert first["error"]["code"] == "approval_required"
    kernel.policy.resolve_approval(first["error"]["approval_id"], "approve", kernel.policy.approval_token)
    res = kernel.call("shutdown", None, {"delay_sec": 60})
    assert res["ok"] and "cancel_handle" in res
    assert kernel.call("shutdown", None, {"delay_sec": 60})["error"]["code"] == "approval_required"

    # An approval granted before a policy downgrade cannot bypass readonly.
    second = kernel.call("shutdown", None, {"delay_sec": 60})
    kernel.policy.resolve_approval(second["error"]["approval_id"], "approve", kernel.policy.approval_token)
    kernel.set_policy("readonly")
    assert kernel.call("shutdown", None, {"delay_sec": 60})["error"]["code"] == "policy_denied"


def test_chain_loop_detection_on_controller(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    kernel.register_device({
        "id": "gw", "name": "Gateway", "os": "windows", "link": "lan",
        "agent_url": "http://127.0.0.1:1", "agent_token": "tok",
    }, persist=False)
    self_id = kernel.local_device_id
    kernel.register_device({
        "id": f"gw/{self_id}", "name": "Mirror", "os": "android", "link": "usb_adb", "parent_id": "gw",
    }, persist=False)
    kernel.register_device({
        "id": "gw/gw", "name": "Loop", "os": "android", "link": "usb_adb", "parent_id": "gw",
    }, persist=False)
    assert kernel.call("tap", f"gw/{self_id}", {"x": 1, "y": 1})["error"]["code"] == "chain_loop"
    assert kernel.call("tap", "gw/gw", {"x": 1, "y": 1})["error"]["code"] == "chain_loop"


def test_agent_rejects_looping_device_id(tmp_path):
    state = AgentState(PolicyLevel.AUTONOMOUS, None, "token-b", expose=False)
    state.identity.device_id = "dev-b"
    state.kernel.self_identity_id = "dev-b"
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        dev = Device(id="dev-b", name="B", os="windows", link=LinkKind.LAN,
                     address="127.0.0.1", agent_url=f"http://127.0.0.1:{server.server_address[1]}",
                     agent_token="token-b")
        for bad in ("dev-b/dev-b", f"dev-b/{state.kernel.local_device_id}", "dev-b/../dev-b"):
            res = link.execute_on_agent(dev, "get_active_window", {}, target_device_id=bad)
            assert res["ok"] is False and res["error"]["code"] == "chain_loop", bad
        ok = link.execute_on_agent(dev, "get_active_window", {})
        assert ok["ok"] is True
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_agent_approval_secret_independent_of_channel_token():
    state = AgentState(PolicyLevel.SUPERVISED, None, "shared-channel-token", expose=False)
    assert state.channel_token == "shared-channel-token"
    assert state.kernel.policy.approval_token != "shared-channel-token"
    assert state.kernel.approval_state.secret == state.kernel.policy.approval_token


def test_command_protection_separator_variants():
    base = str(Path.home() / ".omnilink")
    assert PolicyConfig.command_touches_protected(f"cat {base.replace(chr(92), '/')}/approval_token")
    assert PolicyConfig.command_touches_protected("cat ~/.omnilink/agent_pairing.json")
    assert PolicyConfig.command_touches_protected("cat ~/.omnilink/future_secret.txt")
    assert PolicyConfig.command_touches_protected("type .omnilink\\future_secret.txt")


def test_shared_approval_consumption_invalidates_other_process_cache(tmp_path):
    shared = tmp_path / "pending_approvals.json"
    engine_a = PolicyEngine(pending_file=shared, approval_token="tok")
    engine_b = PolicyEngine(pending_file=shared, approval_token="tok")
    sig = action_signature("exec_command", "local", {"command": "echo hi"})
    engine_a.approve_signature("exec_command", "local", {"command": "echo hi"})
    assert engine_b.evaluate_detailed("exec_command", "local", {"command": "echo hi"}).decision == "allow"
    # Engine A consumes the one-time approval; engine B must not replay from cache.
    engine_a.consume_approval("exec_command", "local", {"command": "echo hi"})
    assert engine_b.evaluate_detailed("exec_command", "local", {"command": "echo hi"}).decision == "approval_required"
    assert sig not in engine_b.approved


def test_concurrent_shared_approvals_are_not_lost(tmp_path):
    shared = tmp_path / "pending_approvals.json"
    engines = [PolicyEngine(pending_file=shared, approval_token="tok") for _ in range(3)]
    created = []
    barrier = threading.Barrier(len(engines))

    def worker(engine, idx):
        barrier.wait()
        created.append(engine.create_approval("exec_command", "local", f"cmd {idx}", f"sig-{idx}"))

    threads = [threading.Thread(target=worker, args=(e, i)) for i, e in enumerate(engines)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10)
    assert len({a.approval_id for a in created}) == 3
    assert len(PolicyEngine(pending_file=shared, approval_token="tok").pending_approvals()) == 3


def test_audit_redacts_pin_and_pairing_token():
    masked = redact_value({"pin": "123456", "pairing_token": "PT-ABC", "note": "token=XYZ"})
    assert masked["pin"] == "[REDACTED]"
    assert masked["pairing_token"] == "[REDACTED]"
    assert "XYZ" not in masked["note"]


def test_call_human_recovery_under_readonly_and_stop(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    kernel.set_policy("readonly")
    kernel.control_state.stop()
    assert kernel.call("set_policy", None, {"level": "supervised"})["error"]["code"] == "permission_denied"
    res = kernel.call_human("set_policy", {"level": "supervised"})
    assert res["ok"] and kernel.policy.config.level.value == "supervised"
    assert kernel.call_human("exec_command", {"command": "echo hi"})["error"]["code"] == "policy_denied"
    assert kernel.audit.recent(limit=5, tool="set_policy")


def test_failed_execution_keeps_one_time_approval(tmp_path, monkeypatch):
    from omnilink.core import kernel as kernel_mod
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    first = kernel.call("exec_command", None, {"command": "echo retry"})
    kernel.policy.resolve_approval(first["error"]["approval_id"], "approve", kernel.policy.approval_token)
    calls = {"n": 0}
    original = kernel_mod.exec_cap.exec_command

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return {"ok": False, "error": {"code": "transient", "message": "retry"}}
        return original(*args, **kwargs)

    monkeypatch.setattr(kernel_mod.exec_cap, "exec_command", flaky)
    failed = kernel.call("exec_command", None, {"command": "echo retry"})
    assert failed["ok"] is False
    assert kernel.call("exec_command", None, {"command": "echo retry"})["ok"] is True

