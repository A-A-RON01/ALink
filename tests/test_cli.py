"""CLI smoke tests: the unified kernel is reachable from omnilink-cli."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink import cli


def _out(capsys) -> dict:
    captured = capsys.readouterr()
    return json.loads(captured.out[captured.out.index("{"):])


def test_cli_devices_status_info_and_policy(capsys):
    cli.main(["devices"])
    data = _out(capsys)
    assert data["ok"] is True and any(d["link"] == "local" for d in data["devices"])

    cli.main(["status"])
    st = _out(capsys)
    assert st["ok"] is True and st["device"]["id"]

    cli.main(["info"])
    info = _out(capsys)
    assert info["ok"] is True and info["device_id"]

    cli.main(["policy"])
    pol = _out(capsys)
    assert pol["level"] == "supervised" and "env_allowlist" in pol


def test_cli_readonly_blocks_exec(capsys):
    cli.main(["--level", "readonly", "exec", "echo hi"])
    res = _out(capsys)
    assert res["ok"] is False and res["error"]["code"] == "policy_denied"


def test_cli_exec_requires_approval_then_runs(capsys):
    cli.main(["exec", "echo cli-ok"])
    res = _out(capsys)
    assert res["ok"] is False and res["error"]["code"] == "approval_required"
    assert res["error"]["approval_id"].startswith("apr_")


def test_kernel_default_device_resolution(tmp_path):
    from omnilink.core.kernel import CapabilityKernel

    kernel = CapabilityKernel(audit=tmp_path / "audit.jsonl")
    local_id = kernel.list_devices()[0]["id"]
    kernel.register_device({"id": "dev-x", "name": "x", "os": "linux", "link": "lan", "address": "10.0.0.9"},
                           persist=False)
    kernel.default_device = "dev-x"
    assert kernel._resolve_device(None, write=True).id == "dev-x"
    kernel.default_device = local_id
    assert kernel._resolve_device(None, write=True).id == local_id


def test_cli_engine_detect(capsys):
    cli.main(["engine", "detect"])
    res = _out(capsys)
    assert res["ok"] is True and len(res["engines"]) >= 6
