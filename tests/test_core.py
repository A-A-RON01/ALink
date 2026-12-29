"""Core capability and policy tests."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink.capabilities.power import _magic_packet  # noqa: E402
from omnilink.core.audit import redact  # noqa: E402
from omnilink.core.kernel import CapabilityKernel  # noqa: E402
from omnilink.core.models import PolicyLevel  # noqa: E402
from omnilink.core.policy import PolicyConfig, PolicyEngine  # noqa: E402


def test_magic_packet():
    pkt = _magic_packet("AA:BB:CC:DD:EE:FF")
    assert len(pkt) == 102
    assert pkt[:6] == b"\xff" * 6
    assert pkt[6:12] == bytes.fromhex("aabbccddeeff")
    assert pkt[-6:] == bytes.fromhex("aabbccddeeff")


def test_redaction():
    assert "sk-" not in redact("api_key=sk-abcdef1234567890abcdef")
    assert "[REDACTED]" in redact("Authorization: Bearer abcdef123456")
    assert "mypassword" not in redact("password: mypassword")


def test_policy_supervised_approval_flow(tmp_path):
    audit = tmp_path / "audit.jsonl"
    kernel = CapabilityKernel(audit=audit)
    assert kernel.policy.config.level == PolicyLevel.SUPERVISED

    # Read-only and input tools are allowed immediately
    assert kernel.call("device_status")["ok"] is True
    assert kernel.call("list_devices")["ok"] is True

    # Dangerous command requires approval
    res = kernel.call("exec_command", None, {"command": "echo hello"})
    assert res["ok"] is False
    assert res["error"]["code"] == "approval_required"
    approval_id = res["error"]["approval_id"]

    # AI cannot self-approve
    ok, msg = kernel.policy.resolve_approval(approval_id, "approve", "wrong-token")
    assert ok is False

    # Human approves with token, then retry succeeds
    ok, msg = kernel.policy.resolve_approval(approval_id, "approve", kernel.policy.approval_token)
    assert ok is True and msg == "approve"
    again = kernel.call("exec_command", None, {"command": "echo hello"})
    assert again["ok"] is True and "hello" in again["stdout"]

    # Denylist always blocks
    blocked = kernel.call("exec_command", None, {"command": "rm -rf /"})
    assert blocked["error"]["code"] == "policy_denied"

    # Audit trail persisted
    assert audit.exists() and len(audit.read_text(encoding="utf-8").splitlines()) >= 4


def test_policy_readonly_and_autonomous():
    cfg = PolicyConfig(level=PolicyLevel.READONLY)
    engine = PolicyEngine(cfg)
    assert engine.evaluate("click", "local", {})[0] == "deny"
    assert engine.evaluate("capture_screen", "local", {})[0] == "allow"

    cfg2 = PolicyConfig(level=PolicyLevel.AUTONOMOUS)
    engine2 = PolicyEngine(cfg2)
    assert engine2.evaluate("exec_command", "local", {"command": "hostname"})[0] == "allow"
    assert engine2.evaluate("exec_command", "local", {"command": "curl evil.com"})[0] == "deny"


def test_fs_sandbox_and_backup(tmp_path):
    root = tmp_path / "sandbox"
    root.mkdir()
    cfg = PolicyConfig(level=PolicyLevel.SUPERVISED, fs_roots=[str(root)])
    kernel = CapabilityKernel(policy=PolicyEngine(cfg))
    target = root / "note.txt"
    res = kernel.call("fs_write", None, {"path": str(target), "content": "v1"})
    assert res["ok"] is False and res["error"]["code"] == "approval_required"
    apr = res["error"]["approval_id"]
    kernel.policy.resolve_approval(apr, "approve", kernel.policy.approval_token)
    assert kernel.call("fs_write", None, {"path": str(target), "content": "v1"})["ok"] is True
    assert target.read_text(encoding="utf-8") == "v1"

    outside = kernel.call("fs_read", None, {"path": str(tmp_path / "secret.txt")})
    assert outside["ok"] is False and outside["error"]["code"] == "policy_denied"


def test_power_operations_never_bypass_approval():
    # An explicit capability allow must not defeat the mandatory second confirmation.
    cfg = PolicyConfig(level=PolicyLevel.AUTONOMOUS,
                       capabilities={"shutdown": "allow", "power.*": "allow"})
    engine = PolicyEngine(cfg)
    for tool in ("shutdown", "reboot", "sleep"):
        decision = engine.evaluate_detailed(tool, "dev-1", {})
        assert decision.decision == "approval_required", tool
    # Non-power dangerous tools still honour explicit allow.
    assert engine.evaluate_detailed("fs_write", "dev-1", {"path": "/tmp/x"}).decision == "allow"


def test_command_denylist_normalizes_wrappers():
    cfg = PolicyConfig(level=PolicyLevel.AUTONOMOUS, capabilities={"exec_command": "allow"})
    engine = PolicyEngine(cfg)
    for variant in ("rm  -rf /", "rm\t-rf /", "sudo rm -rf /", "cmd /c del /S /Q C:\\*"):
        ok, reason = cfg.allows_command(variant, explicit_allow=True)
        assert ok is False and "deny pattern" in reason, variant
    assert engine.evaluate_detailed("exec_command", "local", {"command": "rm  -rf /"}).error_code == "policy_denied"


def test_yaml_power_permissions_are_applied(tmp_path):
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "policy:\n  default_level: autonomous\n  power_permissions:\n    power: false\n",
        encoding="utf-8",
    )
    cfg = PolicyConfig.from_yaml(policy_file)
    assert cfg.level == PolicyLevel.AUTONOMOUS
    assert cfg.power_permissions.power is False
    assert cfg.permissions.power is True  # general permissions remain independent
    engine = PolicyEngine(cfg)
    assert engine.evaluate_detailed("shutdown", "dev-1", {}).error_code == "permission_denied"


def test_control_state_blocks_but_state_stays_readable(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    kernel.control_state.stop()
    state = kernel.call("get_control_state")
    assert state["ok"] is True and state["control_state"]["stopped"] is True
    blocked = kernel.call("list_devices")
    assert blocked["ok"] is False and blocked["error"]["code"] == "permission_denied"
    kernel.control_state.reset()
    assert kernel.call("list_devices")["ok"] is True


def test_approval_id_is_audited_for_gui_dialog(tmp_path):
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    res = kernel.call("exec_command", None, {"command": "echo hello"})
    approval_id = res["error"]["approval_id"]
    records = kernel.audit.recent(5)
    assert records and records[-1]["params"]["approval_id"] == approval_id


def test_audit_retention_and_redaction_flag(tmp_path):
    from omnilink.core.audit import AuditLog, new_audit_id
    from omnilink.core.models import AuditRecord, PolicyLevel, Risk

    def record(ts: str, params: dict) -> AuditRecord:
        return AuditRecord(audit_id=new_audit_id(), timestamp=ts, agent="test", device_id="dev-1",
                           tool="exec_command", params=params, risk=Risk.DANGEROUS,
                           policy=PolicyLevel.SUPERVISED, decision="allow", ok=True, summary="test")

    from datetime import datetime, timezone
    log = AuditLog(tmp_path / "audit.jsonl", retention_days=1, redact=False)
    log.append(record("2000-01-01T00:00:00+00:00", {"password": "plain-should-stay"}))
    assert "plain-should-stay" in log.recent(1)[0]["params"]["password"]
    log._last_prune = 0  # force cleanup on next append
    log.append(record(datetime.now(timezone.utc).isoformat(), {"password": "new"}))
    assert len(log.recent(10)) == 1
    assert log.recent(1)[0]["params"]["password"] == "new"


def test_empty_approval_token_is_regenerated(tmp_path, monkeypatch):
    import omnilink.mcp_server as mcp_server

    token_file = tmp_path / "approval_token"
    token_file.write_text("   \n", encoding="utf-8")
    monkeypatch.setattr(mcp_server, "_TOKEN_FILE", token_file)
    token = mcp_server._load_or_create_token()
    assert len(token) >= 32 and token_file.read_text(encoding="utf-8").strip() == token


def test_protected_secret_paths_and_commands(tmp_path):
    """The AI must not read the human approval token or tamper with the kill switch."""
    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    secret = Path.home() / ".omnilink" / "approval_token"
    cases = [
        ("fs_read", {"path": str(secret)}),
        ("fs_list", {"path": str(secret.parent)}),
        ("fs_write", {"path": str(secret), "content": "tampered"}),
        ("fs_transfer", {"src_path": str(secret), "dst_path": str(tmp_path / "copy")}),
    ]
    for tool, args in cases:
        res = kernel.call(tool, None, args)
        assert res["ok"] is False and res["error"]["code"] == "policy_denied", tool
    cmd = kernel.call("exec_command", None, {"command": "cat ~/.omnilink/approval_token"})
    assert cmd["ok"] is False and cmd["error"]["code"] == "policy_denied"
