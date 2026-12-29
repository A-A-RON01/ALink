"""OmniLink GUI mode (Tkinter, zero extra GUI dependencies).

Shares the exact same CapabilityKernel and human approval token as MCP/CLI.
Provides a chained device tree, live preview with real OS input injection,
a cross-process human approval center, PIN pairing, quick actions, health
inspection, screen recording, notifications, clipboard sync and file transfer.
The interface language can be switched live (zh-CN / en / ja).

All Tk widget access happens on the Tk main thread; slow kernel calls run in
worker threads and post their results through ``_ui_queue``.
"""

from __future__ import annotations

import base64
import io
import json
import queue
import threading
import time
from typing import Any

try:
    import tkinter as tk
    from tkinter import messagebox, ttk
except ImportError as exc:  # pragma: no cover - environment dependent
    raise SystemExit(
        "OmniLink GUI requires tkinter (bundled with official Python builds). "
        f"Current interpreter lacks it: {exc}. Install a Python with Tk "
        "(Windows/macOS official installer includes it; Linux: apt install python3-tk), "
        "or use headless modes: python -m omnilink.mcp_server --stdio / omnilink-cli."
    ) from exc

from PIL import Image, ImageTk

from .core.errors import error_text
from .core.kernel import CapabilityKernel
from .core.policy import PolicyEngine
from .i18n import available_languages, get_language, init_language, load_settings, save_language, t, update_settings
from .mcp_server import _load_or_create_token
from .transport.discovery import start_responder

CLICK_MODES = ("left", "right", "double", "move")
AUDIT_FILTERS = ("all", "approval", "failed", "dangerous")


class OmniLinkGUI:
    def __init__(self, root: tk.Tk, language: str | None = None) -> None:
        self.root = root
        init_language(language)
        self.approval_token = _load_or_create_token()
        # Share the human-held approval token with MCP/CLI (cross-process approvals).
        self.kernel = CapabilityKernel(policy=PolicyEngine(approval_token=self.approval_token))
        self._photo: ImageTk.PhotoImage | None = None
        self._preview_size = (960, 540)
        self._scale_x = self._scale_y = 1.0
        self._selected_device: str | None = None
        self._devices_by_id: dict[str, dict[str, Any]] = {}
        self._last_devices: list[dict[str, Any]] = []
        self._stop_poll = threading.Event()
        self._ui_queue: queue.Queue[tuple[Any, dict[str, Any]]] = queue.Queue()
        self._audit_signature: str | None = None
        self._built = False
        self.mac_var = tk.StringVar()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        start_responder()

        self.rebuild_ui()
        self._first_run_hint()
        self.refresh()
        self._poll()

    # ------------------------------------------------------------------
    # Layout (re-runnable so the language can change without restarting)
    # ------------------------------------------------------------------
    def rebuild_ui(self) -> None:
        for widget in self.root.winfo_children():
            widget.destroy()
        self._audit_signature = None
        self._photo = None
        self.root.title(t("gui.title"))
        self.root.geometry("1360x860")
        self._build_topbar()
        self._build_body()
        self._build_bottom()
        self._built = True
        self._render_devices(None)
        self._render_approvals()
        self._render_audit(force=True)

    def _build_topbar(self) -> None:
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        self.ai_indicator = ttk.Label(top, text=t("gui.ai_idle"), foreground="#6b7280",
                                      font=("Segoe UI", 10, "bold"))
        self.ai_indicator.pack(side="left", padx=6)
        ttk.Separator(top, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Button(top, text=t("gui.refresh"), command=self.refresh).pack(side="left", padx=3)
        ttk.Button(top, text=t("gui.engines"), command=self.engines).pack(side="left", padx=3)
        ttk.Button(top, text=t("gui.doctor"), command=self.doctor).pack(side="left", padx=3)
        self.approval_button = ttk.Button(top, text=t("gui.approval_center"), command=self.show_approvals)
        self.approval_button.pack(side="left", padx=3)

        ttk.Separator(top, orient="vertical").pack(side="right", fill="y", padx=6)
        langs = available_languages()
        names = [name for _, name in langs]
        self.lang_codes = [code for code, _ in langs]
        self.lang_box = ttk.Combobox(top, width=10, state="readonly", values=names)
        current = get_language()
        self.lang_box.current(self.lang_codes.index(current) if current in self.lang_codes else 0)
        self.lang_box.bind("<<ComboboxSelected>>", self.on_language_change)
        self.lang_box.pack(side="right", padx=6)
        ttk.Button(top, text=t("gui.resume_mcp"), command=self.resume_mcp).pack(side="right", padx=2)
        ttk.Button(top, text=t("gui.pause_mcp"), command=self.pause_mcp).pack(side="right", padx=2)
        ttk.Button(top, text=t("gui.stop_mcp"), command=self.stop_mcp).pack(side="right", padx=2)
        self.policy_label = ttk.Label(top, text=t("gui.policy", level=self.kernel.policy.config.level.value))
        self.policy_label.pack(side="right", padx=8)
        for level in ("readonly", "supervised", "autonomous"):
            ttk.Button(top, text=level, command=lambda lv=level: self.set_policy(lv)).pack(side="right", padx=2)

    def _build_body(self) -> None:
        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(body, text=t("gui.devices_title"), width=330)
        left.pack(side="left", fill="y", padx=(0, 8))
        left.pack_propagate(False)

        filter_row = ttk.Frame(left)
        filter_row.pack(fill="x", padx=6, pady=(6, 2))
        self.search_var = getattr(self, "search_var", None) or tk.StringVar()
        ttk.Entry(filter_row, textvariable=self.search_var, width=14).pack(side="left", padx=(0, 4))
        ttk.Button(filter_row, text=t("gui.filter"), command=self._render_devices).pack(side="left")
        depth_row = ttk.Frame(left)
        depth_row.pack(fill="x", padx=6, pady=2)
        ttk.Label(depth_row, text=t("gui.chain_depth")).pack(side="left")
        self.depth_var = getattr(self, "depth_var", None) or tk.IntVar(value=3)
        ttk.Spinbox(depth_row, from_=1, to=5, width=3, textvariable=self.depth_var).pack(side="left", padx=4)
        self.chain_var = getattr(self, "chain_var", None) or tk.BooleanVar(value=True)
        ttk.Checkbutton(depth_row, text=t("gui.include_chain"), variable=self.chain_var).pack(side="left")

        cols = ("os", "link", "status")
        self.dev_tree = ttk.Treeview(left, columns=cols, show="tree headings", height=14, selectmode="browse")
        self.dev_tree.heading("#0", text=t("gui.col_name"))
        self.dev_tree.heading("os", text=t("gui.col_os"))
        self.dev_tree.heading("link", text=t("gui.col_link"))
        self.dev_tree.heading("status", text=t("gui.col_status"))
        self.dev_tree.column("#0", width=150, stretch=True)
        self.dev_tree.column("os", width=45, anchor="center")
        self.dev_tree.column("link", width=55, anchor="center")
        self.dev_tree.column("status", width=50, anchor="center")
        self.dev_tree.pack(fill="both", expand=True, padx=6, pady=4)
        self.dev_tree.bind("<<TreeviewSelect>>", self.on_select_device)
        self.dev_tree.tag_configure("offline", foreground="#9ca3af")

        dev_btns = ttk.Frame(left)
        dev_btns.pack(fill="x", padx=6)
        ttk.Button(dev_btns, text=t("gui.connect"), command=self.connect_selected).pack(side="left", padx=2, pady=4)
        ttk.Button(dev_btns, text=t("gui.status"), command=self.device_status).pack(side="left", padx=2)
        ttk.Button(dev_btns, text=t("gui.pin_pair"), command=self.pair_dialog).pack(side="left", padx=2)
        ttk.Button(dev_btns, text=t("gui.issue_pair_code"), command=self.issue_pair_code).pack(side="left", padx=2)
        self.dev_detail = tk.Text(left, height=15, width=38, wrap="word")
        self.dev_detail.pack(fill="x", padx=6, pady=6)

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self.tabs = ttk.Notebook(right)
        self.tabs.pack(fill="both", expand=True)
        self._build_preview_tab()
        self._build_actions_tab()
        self._build_approval_tab()
        self._build_audit_tab()

    def _build_preview_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text=t("gui.tab_preview"))
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Button(bar, text=t("gui.capture"), command=self.capture).pack(side="left", padx=3)
        ttk.Button(bar, text=t("gui.record"), command=self.record).pack(side="left", padx=3)
        ttk.Button(bar, text=t("gui.ocr"), command=self.do_ocr).pack(side="left", padx=3)
        ttk.Button(bar, text=t("gui.windows"), command=self.list_windows).pack(side="left", padx=3)
        ttk.Button(bar, text=t("gui.ui_tree"), command=self.get_ui_tree).pack(side="left", padx=3)
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Label(bar, text=t("gui.click_mode")).pack(side="left")
        self.click_mode = ttk.Combobox(bar, width=10, state="readonly",
                                       values=tuple(t(f"gui.click_{mode}") for mode in CLICK_MODES))
        self.click_mode.current(0)
        self.click_mode.pack(side="left", padx=3)
        self.coord_var = tk.StringVar(value=t("gui.coord_none"))
        ttk.Label(bar, textvariable=self.coord_var).pack(side="right", padx=6)

        self.canvas = tk.Label(tab, text=t("gui.canvas_hint"), bg="#20242c", fg="#d8dee9")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Button-1>", self.on_canvas_click)
        self.canvas.bind("<Motion>", self.on_canvas_motion)

        input_row = ttk.Frame(tab)
        input_row.pack(fill="x", pady=(6, 0))
        ttk.Label(input_row, text=t("gui.text")).pack(side="left")
        self.type_var = getattr(self, "type_var", None) or tk.StringVar()
        ttk.Entry(input_row, textvariable=self.type_var, width=48).pack(side="left", padx=4)
        ttk.Button(input_row, text=t("gui.type_text"), command=self.type_text).pack(side="left", padx=3)
        ttk.Label(input_row, text=t("gui.hotkey")).pack(side="left", padx=(12, 2))
        self.hotkey_var = getattr(self, "hotkey_var", None) or tk.StringVar(value="ctrl+c")
        ttk.Entry(input_row, textvariable=self.hotkey_var, width=12).pack(side="left", padx=4)
        ttk.Button(input_row, text=t("gui.send"), command=self.send_hotkey).pack(side="left", padx=3)

    def _build_actions_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text=t("gui.tab_actions"))

        cmd_box = ttk.LabelFrame(tab, text=t("gui.cmd_title"))
        cmd_box.pack(fill="x", pady=(0, 8))
        cmd_row = ttk.Frame(cmd_box)
        cmd_row.pack(fill="x", padx=6, pady=6)
        self.cmd_var = getattr(self, "cmd_var", None) or tk.StringVar()
        ttk.Entry(cmd_row, textvariable=self.cmd_var, width=80).pack(side="left", padx=(0, 6))
        ttk.Button(cmd_row, text=t("gui.run"), command=self.run_command).pack(side="left")
        self.cmd_out = tk.Text(cmd_box, height=6, wrap="word")
        self.cmd_out.pack(fill="x", padx=6, pady=(0, 6))

        mid = ttk.Frame(tab)
        mid.pack(fill="x", pady=(0, 8))
        clip_box = ttk.LabelFrame(mid, text=t("gui.clipboard"))
        clip_box.pack(side="left", fill="both", expand=True, padx=(0, 4))
        self.clip_var = getattr(self, "clip_var", None) or tk.StringVar()
        ttk.Entry(clip_box, textvariable=self.clip_var, width=44).pack(fill="x", padx=6, pady=6)
        btns = ttk.Frame(clip_box)
        btns.pack(pady=(0, 6))
        ttk.Button(btns, text=t("gui.read"), command=self.clip_get).pack(side="left", padx=4)
        ttk.Button(btns, text=t("gui.write"), command=self.clip_set).pack(side="left", padx=4)
        ttk.Button(btns, text=t("gui.clip_send"), command=lambda: self.clip_sync("send")).pack(side="left", padx=4)
        ttk.Button(btns, text=t("gui.clip_pull"), command=lambda: self.clip_sync("pull")).pack(side="left", padx=4)

        fs_box = ttk.LabelFrame(mid, text=t("gui.files"))
        fs_box.pack(side="left", fill="both", expand=True, padx=(4, 0))
        fs_row = ttk.Frame(fs_box)
        fs_row.pack(fill="x", padx=6, pady=6)
        self.path_var = getattr(self, "path_var", None) or tk.StringVar()
        ttk.Entry(fs_row, textvariable=self.path_var, width=40).pack(side="left", padx=(0, 4))
        ttk.Button(fs_row, text=t("gui.list"), command=self.fs_list).pack(side="left", padx=2)
        ttk.Button(fs_row, text=t("gui.read"), command=self.fs_read).pack(side="left", padx=2)
        fs_row2 = ttk.Frame(fs_box)
        fs_row2.pack(fill="x", padx=6, pady=(0, 6))
        self.remote_path_var = getattr(self, "remote_path_var", None) or tk.StringVar()
        ttk.Label(fs_row2, text=t("gui.remote_path")).pack(side="left")
        ttk.Entry(fs_row2, textvariable=self.remote_path_var, width=24).pack(side="left", padx=4)
        ttk.Button(fs_row2, text=t("gui.upload"), command=lambda: self.fs_transfer("upload")).pack(side="left", padx=2)
        ttk.Button(fs_row2, text=t("gui.download"), command=lambda: self.fs_transfer("download")).pack(side="left", padx=2)
        self.fs_out = tk.Text(fs_box, height=3, wrap="word")
        self.fs_out.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        tools = ttk.LabelFrame(tab, text=t("gui.tools"))
        tools.pack(fill="x", pady=(0, 8))
        row = ttk.Frame(tools)
        row.pack(fill="x", padx=6, pady=6)
        ttk.Button(row, text=t("gui.health"), command=self.health_check).pack(side="left", padx=3)
        ttk.Button(row, text=t("gui.lock"), command=self.lock_screen).pack(side="left", padx=3)
        ttk.Separator(row, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Label(row, text=t("gui.notify_text")).pack(side="left")
        self.notify_var = getattr(self, "notify_var", None) or tk.StringVar()
        ttk.Entry(row, textvariable=self.notify_var, width=48).pack(side="left", padx=4)
        ttk.Button(row, text=t("gui.notify_send"), command=self.send_notify).pack(side="left", padx=3)

        power_box = ttk.LabelFrame(tab, text=t("gui.power_title"))
        power_box.pack(fill="x")
        power_row = ttk.Frame(power_box)
        power_row.pack(fill="x", padx=6, pady=6)
        ttk.Label(power_row, text="WoL MAC:").pack(side="left")
        ttk.Entry(power_row, textvariable=self.mac_var, width=20).pack(side="left", padx=4)
        ttk.Button(power_row, text=t("gui.wake"), command=self.wake).pack(side="left", padx=3)
        ttk.Button(power_row, text=t("gui.reboot"), command=lambda: self._power("reboot")).pack(side="left", padx=3)
        ttk.Button(power_row, text=t("gui.shutdown"), command=lambda: self._power("shutdown")).pack(side="left", padx=3)
        ttk.Button(power_row, text=t("gui.sleep"), command=lambda: self._power("sleep")).pack(side="left", padx=3)
        ttk.Button(power_row, text=t("gui.cancel_power"), command=self.cancel_power).pack(side="left", padx=3)

    def _build_approval_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text=t("gui.tab_approvals"))
        ttk.Label(tab, text=t("gui.approval_intro")).pack(anchor="w")
        cols = ("tool", "device", "summary", "ttl")
        self.apr_tree = ttk.Treeview(tab, columns=cols, show="headings", height=12, selectmode="extended")
        for col, key, width in (("tool", "gui.col_tool", 110), ("device", "gui.col_device", 120),
                                ("summary", "gui.col_summary", 430), ("ttl", "gui.col_ttl", 70)):
            self.apr_tree.heading(col, text=t(key))
            self.apr_tree.column(col, width=width, anchor="w" if col == "summary" else "center")
        self.apr_tree.pack(fill="both", expand=True, pady=(6, 4))

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text=t("gui.approval_token")).pack(side="left")
        self.approval_token_var = getattr(self, "approval_token_var", None) or tk.StringVar(value=self.approval_token)
        ttk.Entry(row, textvariable=self.approval_token_var, width=60, show="*").pack(side="left", padx=4)
        ttk.Button(row, text=t("gui.approve_selected"), command=lambda: self.decide_selected("approve")).pack(side="left", padx=3)
        ttk.Button(row, text=t("gui.deny_selected"), command=lambda: self.decide_selected("deny")).pack(side="left", padx=3)
        ttk.Button(row, text=t("gui.deny_all"), command=self.deny_all).pack(side="left", padx=3)
        ttk.Button(row, text=t("gui.refresh"), command=self._render_approvals).pack(side="left", padx=3)

    def _build_audit_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text=t("gui.tab_audit"))
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Label(bar, text=t("gui.filter")).pack(side="left")
        self.audit_filter = ttk.Combobox(bar, width=12, state="readonly",
                                         values=tuple(t(f"gui.audit_{name}") for name in AUDIT_FILTERS))
        self.audit_filter.current(0)
        self.audit_filter.pack(side="left", padx=4)
        ttk.Button(bar, text=t("gui.clear_view"), command=lambda: self.audit_stream.delete("1.0", "end")).pack(side="left", padx=3)
        self.audit_stream = tk.Text(tab, height=16, wrap="none")
        self.audit_stream.pack(fill="both", expand=True)

    def _build_bottom(self) -> None:
        bottom = ttk.Frame(self.root, padding=8)
        bottom.pack(fill="x")
        self.status = ttk.Label(bottom, text=t("gui.ready"))
        self.status.pack(side="right")
        ttk.Label(bottom, text=t("gui.target")).pack(side="left")
        self.target_var = getattr(self, "target_var", None) or tk.StringVar(value=t("gui.local_device"))
        ttk.Label(bottom, textvariable=self.target_var, foreground="#2563eb").pack(side="left", padx=4)
        ttk.Label(bottom, text=t("gui.approval_hint"), foreground="#6b7280").pack(side="left", padx=(16, 0))

    # ------------------------------------------------------------------
    # Language
    # ------------------------------------------------------------------
    def on_language_change(self, _event: Any = None) -> None:
        code = self.lang_codes[self.lang_box.current()]
        save_language(code)
        self.rebuild_ui()
        self._say(t("gui.language_switched", name=self.lang_box.get()))

    def _first_run_hint(self) -> None:
        if load_settings().get("first_run_done"):
            return
        update_settings(first_run_done=True)
        self.root.after(400, lambda: messagebox.showinfo(t("gui.welcome_title"), t("gui.welcome_text"), parent=self.root))

    # ------------------------------------------------------------------
    # Thread-safe kernel bridge
    # ------------------------------------------------------------------
    def _say(self, text: str) -> None:
        self.status.config(text=str(text)[:180])

    def on_close(self) -> None:
        self._stop_poll.set()
        self.root.destroy()

    def _call(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.kernel.call(tool, self._selected_device, args or {}, agent="gui")

    def _call_async(self, tool: str, args: dict[str, Any] | None = None,
                    done: Any = None) -> None:
        """Run a potentially slow tool off the Tk thread; callback runs on Tk thread."""
        def worker() -> None:
            try:
                res = self._call(tool, args)
            except Exception as exc:  # keep the GUI alive on backend errors
                res = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}}
            self._ui_queue.put((done, res))
        threading.Thread(target=worker, name=f"omnilink-{tool}", daemon=True).start()

    def _human_async(self, fn: Any, done: Any = None) -> None:
        """Run a human-only console action off the Tk thread (not AI-policy gated).

        Policy switching, pairing and resume must remain available to the human even
        when the current policy is readonly or MCP execution has been emergency stopped.
        """
        def worker() -> None:
            try:
                res = fn()
            except Exception as exc:
                res = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}}
            self._ui_queue.put((done, res))
        threading.Thread(target=worker, name="omnilink-human", daemon=True).start()

    def _poll(self) -> None:
        while True:
            try:
                callback, res = self._ui_queue.get_nowait()
            except queue.Empty:
                break
            try:
                if callback is not None:
                    callback(res)
            except Exception as exc:
                self._say(t("gui.callback_error", error=exc))

        state = self.kernel.control_state.snapshot()
        if state.get("stopped"):
            self.ai_indicator.config(text=t("gui.ai_stopped"), foreground="#dc2626")
        elif state.get("paused"):
            self.ai_indicator.config(text=t("gui.ai_paused"), foreground="#d97706")
        elif state.get("ai_active"):
            self.ai_indicator.config(text=t("gui.ai_active"), foreground="#dc2626")
        else:
            self.ai_indicator.config(text=t("gui.ai_idle"), foreground="#6b7280")

        pending = self.kernel.policy.pending_approvals()
        self.approval_button.config(text=t("gui.approval_center_n", n=len(pending)) if pending else t("gui.approval_center"))
        if self.tabs.index(self.tabs.select()) == 2:
            self._render_approvals(pending)
        self._render_audit()
        if not self._stop_poll.is_set():
            self.root.after(1000, self._poll)

    def _show_text(self, title: str, text: str) -> None:
        """Scrollable read-only viewer for long results (messagebox cannot scroll)."""
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry("720x480")
        win.transient(self.root)
        text_box = tk.Text(win, wrap="word")
        scroll = ttk.Scrollbar(win, orient="vertical", command=text_box.yview)
        text_box.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        text_box.pack(fill="both", expand=True, padx=6, pady=6)
        text_box.insert("1.0", text)
        text_box.configure(state="disabled")
        ttk.Button(win, text=t("gui.close"), command=win.destroy).pack(pady=4)

    @staticmethod
    def _fmt(res: dict[str, Any]) -> str:
        return "OK" if res.get("ok") else error_text(res)

    # ------------------------------------------------------------------
    # Device tree & topology
    # ------------------------------------------------------------------
    def refresh(self) -> None:
        self._say(t("gui.discovering"))
        self._call_async("refresh_devices", {
            "timeout_ms": 1200,
            "include_chained": bool(self.chain_var.get()),
            "max_depth": int(self.depth_var.get()),
        }, self._render_devices)

    def _render_devices(self, res: dict[str, Any] | None = None) -> None:
        if not hasattr(self, "dev_tree"):
            return
        if res is not None and not res.get("ok"):
            self._say(error_text(res))
            return
        devices = (res or {}).get("devices")
        if devices is None:
            devices = self._last_devices or self.kernel.list_devices()
        self._last_devices = list(devices)
        self._devices_by_id = {str(d["id"]): d for d in devices}
        needle = self.search_var.get().strip().lower()
        if needle:
            devices = [d for d in devices if needle in str(d["id"]).lower()
                       or needle in str(d.get("name", "")).lower()
                       or needle in str(d.get("address", "")).lower()]
        devices = sorted(devices, key=lambda d: (str(d["id"]).count("/"), str(d.get("name", ""))))
        self.dev_tree.delete(*self.dev_tree.get_children())
        seen: set[str] = set()
        for d in devices:
            dev_id = str(d["id"])
            parent = str(d.get("parent_id") or "")
            parent_iid = parent if parent in seen else ""
            label = d.get("name", dev_id)
            if parent_iid:
                label = "↳ " + label
            elif "/" in dev_id:
                label = "  " * dev_id.count("/") + "↳ " + label
            self.dev_tree.insert(parent_iid, "end", iid=dev_id, text=label,
                                 values=(d.get("os", ""), d.get("link", ""),
                                         t("gui.online") if d.get("online", True) else t("gui.offline")),
                                 tags=("offline",) if not d.get("online", True) else ())
            seen.add(dev_id)
        if self._selected_device in self._devices_by_id and self._selected_device in seen:
            self.dev_tree.selection_set(self._selected_device)
            self.dev_tree.focus(self._selected_device)
        else:
            self._selected_device = self.dev_tree.focus() or None
        self.on_select_device()
        chained = sum(1 for d in devices if d.get("parent_id") or "/" in str(d["id"]))
        self._say(t("gui.device_count", n=len(devices), chained=chained) if chained
                  else t("gui.device_count_simple", n=len(devices)))

    def on_select_device(self, _event: Any = None) -> None:
        if not hasattr(self, "dev_tree"):
            return
        dev_id = self.dev_tree.focus()
        if not dev_id:
            return
        self._selected_device = dev_id
        dev = self._devices_by_id.get(dev_id)
        if not dev:
            return
        self.target_var.set(f"{dev.get('name', dev_id)} [{dev_id}]")
        if dev.get("mac") and not self.mac_var.get():
            self.mac_var.set(dev["mac"])
        detail = json.dumps({
            "id": dev["id"], "os": dev["os"], "link": dev["link"],
            "address": dev.get("address"), "mac": dev.get("mac"),
            "engine": dev.get("engine"), "online": dev.get("online"),
            "latency_ms": dev.get("latency_ms"),
            "parent_id": dev.get("parent_id"), "chained": dev.get("chained", False),
            "capabilities": dev.get("capabilities"), "permissions": dev.get("permissions"),
        }, ensure_ascii=False, indent=2)
        self.dev_detail.delete("1.0", "end")
        self.dev_detail.insert("1.0", detail)

    def connect_selected(self) -> None:
        if not self._selected_device:
            self.on_select_device()
        if not self._selected_device:
            return
        self._call_async("connect", {"device_id": self._selected_device}, self._after_connect)

    def _after_connect(self, res: dict[str, Any]) -> None:
        self._say(t("gui.connected", session=res.get("session", {}).get("session_id")) if res.get("ok")
                  else error_text(res))

    def device_status(self) -> None:
        if not self._selected_device:
            self.on_select_device()
        self._call_async("device_status", {"device_id": self._selected_device},
                         lambda res: self._show_text(t("gui.status_result"), json.dumps(res, ensure_ascii=False, indent=2)))

    def issue_pair_code(self) -> None:
        self._human_async(
            lambda: self.kernel.call_human("pair_device", {"peer_hint": "GUI"}),
            self._render_pair_code,
        )

    def _render_pair_code(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror(t("gui.pair_code"), error_text(res), parent=self.root)
            return
        text = t("gui.pair_code_text", pin=res.get("pin", ""), token=res.get("pairing_token", ""))
        messagebox.showinfo(t("gui.pair_code"), text, parent=self.root)

    def pair_dialog(self) -> None:
        win = tk.Toplevel(self.root)
        win.title(t("gui.pin_pair"))
        win.geometry("560x300")
        win.transient(self.root)
        fields: dict[str, tk.StringVar] = {}
        for label, key in (("Agent URL", "agent_url"), ("pairing_token", "pairing_token"),
                           ("PIN", "pin"), (t("gui.device_note"), "peer_hint")):
            ttk.Label(win, text=label).pack(anchor="w", padx=12, pady=(8, 0))
            var = tk.StringVar()
            ttk.Entry(win, textvariable=var, width=64, show="*" if key == "pin" else "").pack(anchor="w", padx=12)
            fields[key] = var

        def submit() -> None:
            args = {k: v.get().strip() for k, v in fields.items() if v.get().strip()}
            missing = [k for k in ("agent_url", "pairing_token", "pin") if not args.get(k)]
            if missing:
                messagebox.showerror(t("gui.pair_missing_title"), t("gui.pair_missing", fields=", ".join(missing)), parent=win)
                return
            self._human_async(
                lambda: self.kernel.call_human("pair_device", args),
                lambda res: self._after_pair(win, res),
            )

        ttk.Button(win, text=t("gui.pair_submit"), command=submit).pack(pady=12)

    def _after_pair(self, win: tk.Toplevel, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror(t("gui.pair_failed"), error_text(res), parent=self.root)
            return
        win.destroy()
        self._say(t("gui.pair_ok", device=res.get("device", {}).get("id")))
        self.refresh()

    # ------------------------------------------------------------------
    # Policy & human kill switch
    # ------------------------------------------------------------------
    def set_policy(self, level: str) -> None:
        def apply(res: dict[str, Any]) -> None:
            level_now = self.kernel.policy.config.level.value
            self.policy_label.config(text=t("gui.policy", level=level_now))
            self._say(t("gui.policy_switched", level=level) if res.get("ok") else error_text(res))
        self._human_async(lambda: self.kernel.call_human("set_policy", {"level": level}), apply)

    def pause_mcp(self) -> None:
        self.kernel.control_state.pause()
        self._say(t("gui.paused"))

    def resume_mcp(self) -> None:
        self.kernel.control_state.resume()
        self._say(t("gui.resumed"))

    def stop_mcp(self) -> None:
        self.kernel.control_state.stop()
        self._say(t("gui.stopped"))

    # ------------------------------------------------------------------
    # Approval center (shared cross-process queue)
    # ------------------------------------------------------------------
    def show_approvals(self) -> None:
        self.tabs.select(2)
        self._render_approvals()
        self._say(t("gui.approval_opened"))

    def _render_approvals(self, pending: list[Any] | None = None) -> None:
        if not hasattr(self, "apr_tree"):
            return
        if pending is None:
            pending = self.kernel.policy.pending_approvals()
        now = time.time()
        self.apr_tree.delete(*self.apr_tree.get_children())
        for item in pending:
            self.apr_tree.insert("", "end", iid=item.approval_id,
                                 values=(item.tool, item.device_id,
                                         (item.summary or "")[:120],
                                         max(0, int(item.expires_at - now))))

    def decide_selected(self, decision: str) -> None:
        ids = list(self.apr_tree.selection())
        token = self.approval_token_var.get().strip()
        if not ids:
            self._say(t("gui.select_first"))
            return
        ok_count = 0
        last_msg = ""
        for aid in ids:
            ok, msg = self.kernel.policy.resolve_approval(aid, decision, token)
            if ok:
                ok_count += 1
            last_msg = msg
        self._render_approvals()
        self._say(t("gui.decided", decision=decision, ok=ok_count, total=len(ids)) if ok_count
                  else t("gui.not_applied", msg=last_msg))

    def deny_all(self) -> None:
        ids = list(self.apr_tree.get_children())
        token = self.approval_token_var.get().strip()
        for aid in ids:
            self.kernel.policy.resolve_approval(aid, "deny", token)
        self._render_approvals()
        self._say(t("gui.denied_all", n=len(ids)))

    # ------------------------------------------------------------------
    # Preview, input & capabilities
    # ------------------------------------------------------------------
    def capture(self) -> None:
        self._say(t("gui.capturing"))
        self._call_async("capture_screen", {"scale": 0.7, "format": "jpeg"}, self._render_capture)

    def _render_capture(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror(t("gui.capture_failed"), error_text(res), parent=self.root)
            return
        raw = base64.b64decode(res["image_base64"])
        img = Image.open(io.BytesIO(raw))
        img.thumbnail(self._preview_size)
        self._photo = ImageTk.PhotoImage(img)
        self.canvas.config(image=self._photo, text="")
        vp = res["viewport"]
        self._scale_x = vp["width"] / max(1, img.width)
        self._scale_y = vp["height"] / max(1, img.height)
        self._say(t("gui.captured", w=vp["width"], h=vp["height"], pw=img.width, ph=img.height))

    def record(self) -> None:
        self._say(t("gui.recording"))
        def done(res: dict[str, Any]) -> None:
            if res.get("ok"):
                messagebox.showinfo(t("gui.record_done"), t("gui.record_text", path=res.get("path"),
                                                              frames=res.get("frames"), changed=res.get("changed_frames")),
                                    parent=self.root)
            else:
                messagebox.showerror(t("gui.record_failed"), error_text(res), parent=self.root)
        self._call_async("screen_record", {"duration_sec": 5, "fps": 2, "scale": 0.5, "include_preview": False}, done)

    def on_canvas_motion(self, event: tk.Event) -> None:
        if self._photo is None:
            return
        self.coord_var.set(t("gui.coord", x=int(event.x * self._scale_x), y=int(event.y * self._scale_y)))

    def on_canvas_click(self, event: tk.Event) -> None:
        if self._photo is None:
            self._say(t("gui.capture_first"))
            return
        x, y = int(event.x * self._scale_x), int(event.y * self._scale_y)
        mode = CLICK_MODES[max(0, self.click_mode.current())]
        tool, args = {"left": ("click", {"x": x, "y": y}), "right": ("right_click", {"x": x, "y": y}),
                      "double": ("double_click", {"x": x, "y": y}), "move": ("move", {"x": x, "y": y})}[mode]
        self._call_async(tool, args, lambda res: self._after_click(tool, x, y, res))

    def _after_click(self, tool: str, x: int, y: int, res: dict[str, Any]) -> None:
        self._say(t("gui.action_result", tool=tool, result=f"({x},{y}) {self._fmt(res)}"))
        if res.get("ok") and tool != "move":
            self.capture()

    def type_text(self) -> None:
        text = self.type_var.get()
        if text:
            self._call_async("type_text", {"text": text}, lambda res: self._say(t("gui.action_result", tool="type_text", result=self._fmt(res))))

    def send_hotkey(self) -> None:
        combo = self.hotkey_var.get().strip()
        if combo:
            self._call_async("hotkey", {"combo": combo}, lambda res: self._say(t("gui.action_result", tool=combo, result=self._fmt(res))))

    def do_ocr(self) -> None:
        self._call_async("ocr", {}, self._render_ocr)

    def _render_ocr(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            self._show_text(t("gui.ocr_result"), res.get("text", "")[:1500] or t("gui.ocr_empty"))
        else:
            messagebox.showerror(t("gui.ocr_failed"), error_text(res), parent=self.root)

    def list_windows(self) -> None:
        self._call_async("list_windows", {}, self._render_list)

    def get_ui_tree(self) -> None:
        self._call_async("get_ui_tree", {"max_depth": 6}, self._render_list)

    def _render_list(self, res: dict[str, Any]) -> None:
        text = json.dumps(res, ensure_ascii=False, indent=2)[:4000] if res.get("ok") else error_text(res)
        self._show_text(t("gui.query_result"), text)

    def engines(self) -> None:
        self._call_async("detect_engines", None, self._render_engines)

    def _render_engines(self, res: dict[str, Any]) -> None:
        lines = [f"{e['name']}: {t('gui.installed') if e['installed'] else t('gui.not_installed')} ({e['license']})"
                 for e in res.get("engines", [])]
        self._show_text(t("gui.engines_title"), "\n".join(lines))

    def doctor(self) -> None:
        def worker() -> None:
            from .doctor import run_doctor
            self._ui_queue.put((self._render_doctor, run_doctor()))
        threading.Thread(target=worker, name="omnilink-doctor", daemon=True).start()

    def _render_doctor(self, res: dict[str, Any]) -> None:
        icon = {"ok": "✔", "missing": "○", "warn": "⚠", "error": "✖"}
        lines = [f"{icon.get(c['status'], '?')} {c['name']}: {c['detail']}" + (f"\n    → {c['hint']}" if c.get("hint") else "")
                 for c in res.get("checks", [])]
        self._show_text(t("gui.doctor_title"), "\n".join(lines))

    def health_check(self) -> None:
        self._say(t("gui.checking"))
        self._call_async("health_check", {}, self._render_health)

    def _render_health(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror(t("gui.health_failed"), error_text(res), parent=self.root)
            return
        health = res.get("health", {})
        cpu = (health.get("cpu") or {}).get("percent")
        mem = (health.get("memory") or {}).get("percent")
        disks = ", ".join(f"{d.get('mount')} {d.get('percent')}%" for d in (health.get("disks") or [])[:4])
        battery = (health.get("battery") or {}).get("percent")
        lines = [t("gui.health_score", score=res.get("score"), status=res.get("status")),
                 t("gui.health_cpu", cpu=cpu), t("gui.health_mem", mem=mem), t("gui.health_disk", disks=disks or "-")]
        if battery is not None:
            lines.append(t("gui.health_battery", battery=battery))
        lines.append(t("gui.health_uptime", hours=int((health.get("uptime_sec") or 0) // 3600)))
        for warning in res.get("warnings", []):
            lines.append(t(f"gui.warn_{warning['code']}", value=warning.get("value"), limit=warning.get("limit")))
        self._show_text(t("gui.health_title"), "\n".join(lines))

    def run_command(self) -> None:
        cmd = self.cmd_var.get().strip()
        if not cmd:
            return
        self._say(t("gui.running"))
        self.cmd_out.delete("1.0", "end")
        self.cmd_out.insert("1.0", t("gui.running"))

        def done(res: dict[str, Any]) -> None:
            if res.get("error", {}).get("code") == "approval_required":
                self.show_approvals()
                self.cmd_out.delete("1.0", "end")
                self.cmd_out.insert("1.0", t("gui.needs_approval"))
                return
            text = res.get("stdout") or res.get("stderr") or json.dumps(res, ensure_ascii=False)
            self.cmd_out.delete("1.0", "end")
            self.cmd_out.insert("1.0", str(text)[:8000])
            self._say(t("gui.action_result", tool="exec", result=self._fmt(res)))
        self._call_async("exec_command", {"command": cmd}, done)

    def clip_get(self) -> None:
        self._call_async("get_clipboard", {},
                         lambda res: self.clip_var.set(res.get("text", "") if res.get("ok") else error_text(res)))

    def clip_set(self) -> None:
        self._call_async("set_clipboard", {"text": self.clip_var.get()},
                         lambda res: self._say(t("gui.action_result", tool="clipboard", result=self._fmt(res))))

    def clip_sync(self, direction: str) -> None:
        if not self._selected_device:
            self._say(t("gui.select_device_first"))
            return
        args = {"src_device": None, "dst_device": self._selected_device} if direction == "send" \
            else {"src_device": self._selected_device, "dst_device": None}
        self._call_async("clipboard_sync", args,
                         lambda res: self._say(t("gui.action_result", tool="clipboard_sync", result=self._fmt(res))))

    def fs_list(self) -> None:
        path = self.path_var.get().strip()
        if path:
            self._call_async("fs_list", {"path": path}, self._render_fs)

    def fs_read(self) -> None:
        path = self.path_var.get().strip()
        if path:
            self._call_async("fs_read", {"path": path}, self._render_fs)

    def fs_transfer(self, direction: str) -> None:
        path = self.path_var.get().strip()
        remote = self.remote_path_var.get().strip() or path
        if not path:
            self._say(t("gui.enter_path"))
            return
        if not self._selected_device:
            self._say(t("gui.select_device_first"))
            return
        if direction == "upload":
            args = {"src_path": path, "dst_path": remote, "dst_device": self._selected_device, "direction": "upload"}
        else:
            args = {"src_path": remote, "dst_path": path, "src_device": self._selected_device, "direction": "download"}
        self._say(t("gui.transferring"))
        self._call_async("fs_transfer", args, lambda res: self._say(
            t("gui.transfer_done", path=res.get("dst") or res.get("src"), bytes=res.get("bytes")) if res.get("ok")
            else error_text(res)))

    def _render_fs(self, res: dict[str, Any]) -> None:
        self.fs_out.delete("1.0", "end")
        self.fs_out.insert("1.0", json.dumps(res, ensure_ascii=False, indent=2)[:4000] if res.get("ok") else error_text(res))
        self._say(t("gui.action_result", tool="fs", result=self._fmt(res)))

    def send_notify(self) -> None:
        text = self.notify_var.get().strip()
        if not text:
            return
        self._call_async("notify", {"message": text}, lambda res: self._say(
            t("gui.notified") if res.get("ok") else error_text(res)))

    def lock_screen(self) -> None:
        if not messagebox.askyesno(t("gui.lock_confirm_title"), t("gui.lock_confirm"), parent=self.root):
            return
        self._call_async("lock_screen", {}, lambda res: self._say(t("gui.locked") if res.get("ok") else error_text(res)))

    def wake(self) -> None:
        mac = self.mac_var.get().strip()
        if not mac:
            return
        self._call_async("wake", {"mac": mac},
                         lambda res: self._say(t("gui.wake_result", mac=mac, sent=res.get("packet_sent"),
                                                 verified=res.get("verified_online"))))

    def _power(self, tool: str) -> None:
        self._call_async(tool, {"delay_sec": 5}, lambda res: self._after_power(tool, res))

    def _after_power(self, tool: str, res: dict[str, Any]) -> None:
        if res.get("error", {}).get("code") == "approval_required":
            self.show_approvals()
            self._say(t("gui.power_needs_approval"))
        else:
            handle = res.get("cancel_handle", {})
            self._say(str(res.get("error") or t("gui.power_scheduled", tool=tool, task=handle.get("task_id", ""))))

    def cancel_power(self) -> None:
        task_id = self._last_power_task()
        if not task_id:
            self._say(t("gui.no_power_task"))
            return
        self._call_async("cancel_task", {"task_id": task_id},
                         lambda res: self._say(t("gui.action_result", tool="cancel", result=self._fmt(res))))

    def _last_power_task(self) -> str | None:
        for task in reversed(list(self.kernel.tasks.values())):
            if task.kind in ("shutdown", "reboot", "sleep") and task.status == "running":
                return task.task_id
        return None

    # ------------------------------------------------------------------
    # Audit stream
    # ------------------------------------------------------------------
    def _render_audit(self, force: bool = False) -> None:
        if not hasattr(self, "audit_stream"):
            return
        records = self.kernel.audit.recent(limit=20)
        mode = AUDIT_FILTERS[max(0, self.audit_filter.current())]
        if mode == "approval":
            records = [r for r in records if r.get("decision") == "approval_required"]
        elif mode == "failed":
            records = [r for r in records if not r.get("ok")]
        elif mode == "dangerous":
            from .core.policy import TOOL_RISK
            from .core.models import Risk
            records = [r for r in records if TOOL_RISK.get(r.get("tool", "")) == Risk.DANGEROUS]
        lines = [f"{rec['timestamp'][11:23]} | {rec['tool']:<16} | {rec['decision']:<17} | "
                 f"{'OK' if rec['ok'] else 'ERR'} | {rec.get('summary', '')[:70]}"
                 for rec in reversed(records)]
        signature = "\n".join(lines)
        if not force and signature == self._audit_signature:
            return
        self._audit_signature = signature
        self.audit_stream.delete("1.0", "end")
        self.audit_stream.insert("1.0", signature)


def main() -> None:
    import argparse
    parser = argparse.ArgumentParser(description="OmniLink GUI console")
    parser.add_argument("--lang", default=None, help="interface language, e.g. zh-CN, en, ja")
    args = parser.parse_args()
    root = tk.Tk()
    OmniLinkGUI(root, language=args.lang)
    root.mainloop()


if __name__ == "__main__":
    main()
