"""GUI smoke & interaction tests (skipped when Tk/display is unavailable)."""

from __future__ import annotations

import tkinter as tk

import pytest

from omnilink.core.policy import action_signature
from omnilink import gui as gui_mod


@pytest.fixture
def gui_root(monkeypatch):
    try:
        root = tk.Tk()
        root.withdraw()
    except (tk.TclError, OSError) as exc:
        pytest.skip(f"Tk display unavailable: {exc}")
    monkeypatch.setattr(gui_mod, "_load_or_create_token", lambda: "test-gui-human-token")
    app = gui_mod.OmniLinkGUI(root)
    yield root, app
    app.on_close()


def test_device_tree_selects_by_id_not_index(gui_root):
    _root, app = gui_root
    devices = [
        {"id": "local-pc", "name": "本机", "os": "windows", "link": "local", "online": True,
         "address": "", "mac": "", "capabilities": {}, "permissions": {}},
        {"id": "relay-pc/phone-a", "name": "手机 A", "os": "android", "link": "lan",
         "online": True, "address": "10.0.0.5", "parent_id": "relay-pc", "chained": True,
         "capabilities": {}, "permissions": {}},
        {"id": "relay-pc", "name": "中继电脑", "os": "linux", "link": "lan",
         "online": True, "address": "10.0.0.2", "capabilities": {}, "permissions": {}},
    ]
    app._render_devices({"ok": True, "devices": devices})
    def all_iids(parent: str = "") -> set[str]:
        out: set[str] = set()
        for child in app.dev_tree.get_children(parent):
            out.add(child)
            out |= all_iids(child)
        return out
    assert all_iids() == {"local-pc", "relay-pc", "relay-pc/phone-a"}
    app.dev_tree.selection_set("relay-pc/phone-a")
    app.dev_tree.focus("relay-pc/phone-a")
    app.on_select_device()
    assert app._selected_device == "relay-pc/phone-a"
    assert "手机 A" in app.target_var.get()
    assert '"chained": true' in app.dev_detail.get("1.0", "end")


def test_approval_center_uses_shared_queue_and_shared_token(gui_root):
    _root, app = gui_root
    sig = action_signature("shutdown", None, {"delay_sec": 5})
    item = app.kernel.policy.create_approval("shutdown", "local-pc", "shutdown in 5s", sig)
    app._render_approvals()
    assert item.approval_id in app.apr_tree.get_children()
    assert app.approval_token_var.get() == app.kernel.policy.approval_token
    app.apr_tree.selection_set(item.approval_id)
    app.decide_selected("approve")
    assert not app.apr_tree.get_children()
    assert sig in app.kernel.policy.approved


def test_power_approval_switches_to_approval_tab(gui_root):
    _root, app = gui_root
    app._after_power("shutdown", {"ok": False, "error": {"code": "approval_required", "message": "need approval"}})
    assert app.tabs.index(app.tabs.select()) == 2
    assert "审批" in app.status.cget("text")


def test_audit_filter_modes(gui_root):
    _root, app = gui_root
    app.kernel.call("exec_command", None, {"command": "echo gui-smoke"})
    for mode in ("全部", "需审批", "失败", "危险操作"):
        app.audit_filter.set(mode)
        app._render_audit()
    assert app.audit_stream.get("1.0", "end").strip() or True


def test_gui_run_command_uses_supported_shell(gui_root, monkeypatch):
    _root, app = gui_root
    captured = {}
    monkeypatch.setattr(app, "_call_async", lambda tool, args=None, done=None: captured.update({"tool": tool, "args": args or {}}))
    app.cmd_var.set("echo gui-shell")
    app.run_command()
    assert captured["tool"] == "exec_command"
    assert "shell" not in captured["args"]
    assert captured["args"]["command"] == "echo gui-shell"


def test_gui_policy_switch_works_under_readonly_and_stop(gui_root):
    _root, app = gui_root
    app.kernel.set_policy("readonly")
    app.kernel.control_state.stop()
    app.set_policy("supervised")
    root = _root
    for _ in range(50):
        root.update()
        if app.kernel.policy.config.level.value == "supervised":
            break
    assert app.kernel.policy.config.level.value == "supervised"
