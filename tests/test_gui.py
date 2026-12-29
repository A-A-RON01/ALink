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
    monkeypatch.setattr(gui_mod.messagebox, "showinfo", lambda *a, **k: None)  # welcome dialog must never block tests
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


def test_first_run_hint_shows_once(gui_root, monkeypatch):
    _root, app = gui_root
    from omnilink.i18n import load_settings
    assert load_settings().get("first_run_done") is True  # constructor recorded the welcome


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
    from omnilink.i18n import t
    assert t("gui.power_needs_approval") in app.status.cget("text")


def test_audit_filter_modes(gui_root):
    _root, app = gui_root
    app.kernel.call("exec_command", None, {"command": "echo gui-smoke"})
    for index in range(4):
        app.audit_filter.current(index)
        app._render_audit(force=True)
    assert app.audit_filter.get()  # labels are localized strings, logic uses the index


def test_click_mode_is_index_not_label(gui_root):
    from types import SimpleNamespace
    _root, app = gui_root
    app._photo = object()
    app._scale_x = app._scale_y = 1.0
    captured = {}
    app._call_async = lambda tool, args=None, done=None: captured.update({"tool": tool, "args": args})
    for index, expected in enumerate(("click", "right_click", "double_click", "move")):
        app.click_mode.current(index)
        captured.clear()
        app.on_canvas_click(SimpleNamespace(x=10, y=20))
        assert captured["tool"] == expected and captured["args"] == {"x": 10, "y": 20}


def test_language_switch_rebuilds_widgets_and_persists(gui_root, monkeypatch):
    _root, app = gui_root
    from omnilink.i18n import get_language, load_settings
    codes = app.lang_codes
    app.lang_box.current(codes.index("ja"))
    app.on_language_change()
    assert get_language() == "ja" and load_settings().get("language") == "ja"
    assert "コンソール" in _root.title()
    topbar_buttons = [w.cget("text") for w in _root.winfo_children()[0].winfo_children() if isinstance(w, gui_mod.ttk.Button)]
    assert "デバイスを更新" in topbar_buttons and "環境診断" in topbar_buttons
    app.lang_box.current(codes.index("zh_CN"))
    app.on_language_change()
    assert "统一跨设备控制台" in _root.title()
    assert load_settings().get("language") == "zh_CN"


def test_health_render_localizes_warnings(gui_root, monkeypatch):
    _root, app = gui_root
    shown = {}
    monkeypatch.setattr(app, "_show_text", lambda title, text: shown.update({"title": title, "text": text}))
    app._render_health({"ok": True, "score": 60, "status": "degraded",
                        "health": {"cpu": {"percent": 95}, "memory": {"percent": 40}, "disks": [{"mount": "C:", "percent": 95.2}],
                                   "battery": {"percent": 15, "plugged": False}, "uptime_sec": 7200},
                        "warnings": [{"code": "cpu_high", "value": 95, "limit": 90}, {"code": "disk_high", "value": {"mount": "C:"}, "limit": 90},
                                     {"code": "battery_low", "value": 15, "limit": 20}]})
    assert "60" in shown["text"] and "95" in shown["text"] and "2" in shown["text"]  # score, warning, uptime hours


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
