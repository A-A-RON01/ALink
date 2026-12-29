"""OmniLink GUI mode (Tkinter, zero extra GUI dependencies).

Shares the exact same CapabilityKernel and human approval token as MCP/CLI.
Provides a chained device tree, live preview with real OS input injection,
a cross-process human approval center, PIN pairing and quick actions.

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

from .core.kernel import CapabilityKernel
from .core.policy import PolicyEngine
from .mcp_server import _load_or_create_token
from .transport.discovery import start_responder


class OmniLinkGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("OmniLink - 统一跨设备控制台")
        self.root.geometry("1320x840")
        self.approval_token = _load_or_create_token()
        # Share the human-held approval token with MCP/CLI (cross-process approvals).
        self.kernel = CapabilityKernel(policy=PolicyEngine(approval_token=self.approval_token))
        self._photo: ImageTk.PhotoImage | None = None
        self._preview_size = (960, 540)
        self._scale_x = self._scale_y = 1.0
        self._selected_device: str | None = None
        self._devices_by_id: dict[str, dict[str, Any]] = {}
        self._stop_poll = threading.Event()
        self._ui_queue: queue.Queue[tuple[Any, dict[str, Any]]] = queue.Queue()
        self._audit_signature: str | None = None
        self.mac_var = tk.StringVar()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        start_responder()

        self._build_topbar()
        self._build_body()
        self._build_bottom()

        self.refresh()
        self._poll()

    # ------------------------------------------------------------------
    # Layout
    # ------------------------------------------------------------------
    def _build_topbar(self) -> None:
        top = ttk.Frame(self.root, padding=8)
        top.pack(fill="x")
        self.ai_indicator = ttk.Label(top, text="AI 空闲", foreground="#6b7280",
                                      font=("Segoe UI", 10, "bold"))
        self.ai_indicator.pack(side="left", padx=6)
        ttk.Separator(top, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Button(top, text="刷新设备", command=self.refresh).pack(side="left", padx=3)
        ttk.Button(top, text="检测引擎", command=self.engines).pack(side="left", padx=3)
        self.approval_button = ttk.Button(top, text="审批中心", command=self.show_approvals)
        self.approval_button.pack(side="left", padx=3)

        ttk.Separator(top, orient="vertical").pack(side="right", fill="y", padx=6)
        ttk.Button(top, text="恢复 MCP", command=self.resume_mcp).pack(side="right", padx=2)
        ttk.Button(top, text="暂停 MCP", command=self.pause_mcp).pack(side="right", padx=2)
        ttk.Button(top, text="终止 MCP", command=self.stop_mcp).pack(side="right", padx=2)
        self.policy_label = ttk.Label(top, text=f"策略: {self.kernel.policy.config.level.value}")
        self.policy_label.pack(side="right", padx=8)
        for level in ("readonly", "supervised", "autonomous"):
            ttk.Button(top, text=level, command=lambda lv=level: self.set_policy(lv)).pack(side="right", padx=2)

    def _build_body(self) -> None:
        body = ttk.Frame(self.root)
        body.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(body, text="设备与链式拓扑", width=330)
        left.pack(side="left", fill="y", padx=(0, 8))
        left.pack_propagate(False)

        filter_row = ttk.Frame(left)
        filter_row.pack(fill="x", padx=6, pady=(6, 2))
        self.search_var = tk.StringVar()
        ttk.Entry(filter_row, textvariable=self.search_var, width=14).pack(side="left", padx=(0, 4))
        ttk.Button(filter_row, text="筛选", command=self._render_devices).pack(side="left")
        depth_row = ttk.Frame(left)
        depth_row.pack(fill="x", padx=6, pady=2)
        ttk.Label(depth_row, text="链式深度").pack(side="left")
        self.depth_var = tk.IntVar(value=3)
        ttk.Spinbox(depth_row, from_=1, to=5, width=3, textvariable=self.depth_var).pack(side="left", padx=4)
        self.chain_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(depth_row, text="含链式下游", variable=self.chain_var).pack(side="left")

        cols = ("os", "link", "status")
        self.dev_tree = ttk.Treeview(left, columns=cols, show="tree headings", height=14, selectmode="browse")
        self.dev_tree.heading("#0", text="设备名称")
        self.dev_tree.heading("os", text="系统")
        self.dev_tree.heading("link", text="链路")
        self.dev_tree.heading("status", text="状态")
        self.dev_tree.column("#0", width=150, stretch=True)
        self.dev_tree.column("os", width=45, anchor="center")
        self.dev_tree.column("link", width=55, anchor="center")
        self.dev_tree.column("status", width=50, anchor="center")
        self.dev_tree.pack(fill="both", expand=True, padx=6, pady=4)
        self.dev_tree.bind("<<TreeviewSelect>>", self.on_select_device)
        self.dev_tree.tag_configure("offline", foreground="#9ca3af")

        dev_btns = ttk.Frame(left)
        dev_btns.pack(fill="x", padx=6)
        ttk.Button(dev_btns, text="连接", command=self.connect_selected).pack(side="left", padx=2, pady=4)
        ttk.Button(dev_btns, text="状态", command=self.device_status).pack(side="left", padx=2)
        ttk.Button(dev_btns, text="PIN 配对", command=self.pair_dialog).pack(side="left", padx=2)
        ttk.Button(dev_btns, text="生成配对码", command=self.issue_pair_code).pack(side="left", padx=2)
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
        self.tabs.add(tab, text="画面与输入")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Button(bar, text="截图", command=self.capture).pack(side="left", padx=3)
        ttk.Button(bar, text="OCR", command=self.do_ocr).pack(side="left", padx=3)
        ttk.Button(bar, text="窗口列表", command=self.list_windows).pack(side="left", padx=3)
        ttk.Button(bar, text="UI 树", command=self.get_ui_tree).pack(side="left", padx=3)
        ttk.Separator(bar, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Label(bar, text="点击方式:").pack(side="left")
        self.click_mode = ttk.Combobox(bar, width=12, state="readonly",
                                       values=("左键单击", "右键单击", "双击", "仅移动"))
        self.click_mode.current(0)
        self.click_mode.pack(side="left", padx=3)
        self.coord_var = tk.StringVar(value="坐标: -")
        ttk.Label(bar, textvariable=self.coord_var).pack(side="right", padx=6)

        self.canvas = tk.Label(tab, text="点击「截图」采集画面，点击预览即注入真实 OS 输入",
                               bg="#20242c", fg="#d8dee9")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Button-1>", self.on_canvas_click)
        self.canvas.bind("<Motion>", self.on_canvas_motion)

        input_row = ttk.Frame(tab)
        input_row.pack(fill="x", pady=(6, 0))
        ttk.Label(input_row, text="文本:").pack(side="left")
        self.type_var = tk.StringVar()
        ttk.Entry(input_row, textvariable=self.type_var, width=48).pack(side="left", padx=4)
        ttk.Button(input_row, text="输入文字", command=self.type_text).pack(side="left", padx=3)
        ttk.Label(input_row, text="快捷键:").pack(side="left", padx=(12, 2))
        self.hotkey_var = tk.StringVar(value="ctrl+c")
        ttk.Entry(input_row, textvariable=self.hotkey_var, width=12).pack(side="left", padx=4)
        ttk.Button(input_row, text="发送", command=self.send_hotkey).pack(side="left", padx=3)

    def _build_actions_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="快捷操作")

        cmd_box = ttk.LabelFrame(tab, text="命令执行（受策略白名单/黑名单约束）")
        cmd_box.pack(fill="x", pady=(0, 8))
        cmd_row = ttk.Frame(cmd_box)
        cmd_row.pack(fill="x", padx=6, pady=6)
        self.cmd_var = tk.StringVar()
        ttk.Entry(cmd_row, textvariable=self.cmd_var, width=80).pack(side="left", padx=(0, 6))
        ttk.Button(cmd_row, text="执行", command=self.run_command).pack(side="left")
        self.cmd_out = tk.Text(cmd_box, height=7, wrap="word")
        self.cmd_out.pack(fill="x", padx=6, pady=(0, 6))

        mid = ttk.Frame(tab)
        mid.pack(fill="x", pady=(0, 8))
        clip_box = ttk.LabelFrame(mid, text="剪贴板")
        clip_box.pack(side="left", fill="both", expand=True, padx=(0, 4))
        self.clip_var = tk.StringVar()
        ttk.Entry(clip_box, textvariable=self.clip_var, width=44).pack(fill="x", padx=6, pady=6)
        btns = ttk.Frame(clip_box)
        btns.pack(pady=(0, 6))
        ttk.Button(btns, text="读取", command=self.clip_get).pack(side="left", padx=4)
        ttk.Button(btns, text="写入", command=self.clip_set).pack(side="left", padx=4)

        fs_box = ttk.LabelFrame(mid, text="文件")
        fs_box.pack(side="left", fill="both", expand=True, padx=(4, 0))
        fs_row = ttk.Frame(fs_box)
        fs_row.pack(fill="x", padx=6, pady=6)
        self.path_var = tk.StringVar()
        ttk.Entry(fs_row, textvariable=self.path_var, width=40).pack(side="left", padx=(0, 4))
        ttk.Button(fs_row, text="列出", command=self.fs_list).pack(side="left", padx=2)
        ttk.Button(fs_row, text="读取", command=self.fs_read).pack(side="left", padx=2)
        self.fs_out = tk.Text(fs_box, height=3, wrap="word")
        self.fs_out.pack(fill="both", expand=True, padx=6, pady=(0, 6))

        power_box = ttk.LabelFrame(tab, text="电源与唤醒（均需人工二次确认）")
        power_box.pack(fill="x")
        power_row = ttk.Frame(power_box)
        power_row.pack(fill="x", padx=6, pady=6)
        ttk.Label(power_row, text="WoL MAC:").pack(side="left")
        ttk.Entry(power_row, textvariable=self.mac_var, width=20).pack(side="left", padx=4)
        ttk.Button(power_row, text="唤醒", command=self.wake).pack(side="left", padx=3)
        ttk.Button(power_row, text="重启", command=lambda: self._power("reboot")).pack(side="left", padx=3)
        ttk.Button(power_row, text="关机", command=lambda: self._power("shutdown")).pack(side="left", padx=3)
        ttk.Button(power_row, text="休眠", command=lambda: self._power("sleep")).pack(side="left", padx=3)
        ttk.Button(power_row, text="取消排程", command=self.cancel_power).pack(side="left", padx=3)

    def _build_approval_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=8)
        self.tabs.add(tab, text="审批中心")
        ttk.Label(tab, text="跨进程待审批队列（MCP / CLI / GUI 共享，仅可凭本机人类令牌批准）").pack(anchor="w")
        cols = ("tool", "device", "summary", "ttl")
        self.apr_tree = ttk.Treeview(tab, columns=cols, show="headings", height=12, selectmode="extended")
        for col, title, width in (("tool", "工具", 110), ("device", "设备", 120),
                                  ("summary", "操作摘要", 430), ("ttl", "剩余秒", 70)):
            self.apr_tree.heading(col, text=title)
            self.apr_tree.column(col, width=width, anchor="w" if col == "summary" else "center")
        self.apr_tree.pack(fill="both", expand=True, pady=(6, 4))

        row = ttk.Frame(tab)
        row.pack(fill="x", pady=4)
        ttk.Label(row, text="人类审批令牌:").pack(side="left")
        self.approval_token_var = tk.StringVar(value=self.approval_token)
        ttk.Entry(row, textvariable=self.approval_token_var, width=60, show="*").pack(side="left", padx=4)
        ttk.Button(row, text="批准所选", command=lambda: self.decide_selected("approve")).pack(side="left", padx=3)
        ttk.Button(row, text="拒绝所选", command=lambda: self.decide_selected("deny")).pack(side="left", padx=3)
        ttk.Button(row, text="全部拒绝", command=self.deny_all).pack(side="left", padx=3)
        ttk.Button(row, text="刷新", command=self._render_approvals).pack(side="left", padx=3)

    def _build_audit_tab(self) -> None:
        tab = ttk.Frame(self.tabs, padding=6)
        self.tabs.add(tab, text="审计流水")
        bar = ttk.Frame(tab)
        bar.pack(fill="x", pady=(0, 4))
        ttk.Label(bar, text="筛选:").pack(side="left")
        self.audit_filter = ttk.Combobox(bar, width=16, state="readonly",
                                         values=("全部", "需审批", "失败", "危险操作"))
        self.audit_filter.current(0)
        self.audit_filter.pack(side="left", padx=4)
        ttk.Button(bar, text="清空显示", command=lambda: self.audit_stream.delete("1.0", "end")).pack(side="left", padx=3)
        self.audit_stream = tk.Text(tab, height=16, wrap="none")
        self.audit_stream.pack(fill="both", expand=True)

    def _build_bottom(self) -> None:
        bottom = ttk.Frame(self.root, padding=8)
        bottom.pack(fill="x")
        self.status = ttk.Label(bottom, text="就绪")
        self.status.pack(side="right")
        ttk.Label(bottom, text="目标设备:").pack(side="left")
        self.target_var = tk.StringVar(value="本地设备")
        ttk.Label(bottom, textvariable=self.target_var, foreground="#2563eb").pack(side="left", padx=4)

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
                self._say(f"UI callback error: {exc}")

        state = self.kernel.control_state.snapshot()
        if state.get("stopped"):
            self.ai_indicator.config(text="AI 已被人工终止", foreground="#dc2626")
        elif state.get("paused"):
            self.ai_indicator.config(text="AI 已暂停", foreground="#d97706")
        elif state.get("ai_active"):
            self.ai_indicator.config(text="AI 控制中", foreground="#dc2626")
        else:
            self.ai_indicator.config(text="AI 空闲", foreground="#6b7280")

        pending = self.kernel.policy.pending_approvals()
        self.approval_button.config(text=f"审批中心 ({len(pending)})" if pending else "审批中心")
        if self.tabs.index(self.tabs.select()) == 2:
            self._render_approvals(pending)
        self._render_audit()
        if not self._stop_poll.is_set():
            self.root.after(1000, self._poll)

    # ------------------------------------------------------------------
    # Device tree & topology
    # ------------------------------------------------------------------
    def refresh(self) -> None:
        self._say("正在发现设备…")
        self._call_async("refresh_devices", {
            "timeout_ms": 1200,
            "include_chained": bool(self.chain_var.get()),
            "max_depth": int(self.depth_var.get()),
        }, self._render_devices)

    def _render_devices(self, res: dict[str, Any] | None = None) -> None:
        if res is not None and not res.get("ok"):
            self._say(str(res.get("error")))
            return
        devices = (res or {}).get("devices")
        if devices is None:
            devices = self.kernel.list_devices()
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
                                         "在线" if d.get("online", True) else "离线"),
                                 tags=("offline",) if not d.get("online", True) else ())
            seen.add(dev_id)
        if self._selected_device in self._devices_by_id and self._selected_device in seen:
            self.dev_tree.selection_set(self._selected_device)
            self.dev_tree.focus(self._selected_device)
            self.on_select_device()
        else:
            self._selected_device = self.dev_tree.focus() or None
            self.on_select_device()
        chained = sum(1 for d in devices if d.get("parent_id") or "/" in str(d["id"]))
        self._say(f"共 {len(devices)} 台设备" + (f"（含 {chained} 台链式下游）" if chained else ""))

    def on_select_device(self, _event: Any = None) -> None:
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
        self._say(res.get("session", {}).get("session_id") if res.get("ok") else str(res.get("error")))

    def device_status(self) -> None:
        if not self._selected_device:
            self.on_select_device()
        self._call_async("device_status", {"device_id": self._selected_device},
                         lambda res: self._say(json.dumps(res, ensure_ascii=False)[:180]))

    def issue_pair_code(self) -> None:
        self._human_async(
            lambda: self.kernel.call_human("pair_device", {"peer_hint": "GUI 控制台"}),
            self._render_pair_code,
        )

    def _render_pair_code(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror("配对码", str(res.get("error")))
            return
        text = (f"PIN: {res.get('pin', '')}\n"
                f"pairing_token: {res.get('pairing_token', '')}\n\n"
                "请带外告知被控端，在被控端运行 omnilink-agent --pair 输入 PIN；"
                "或在下方「PIN 配对」中填写被控端提供的 URL/令牌/PIN。")
        messagebox.showinfo("一次性配对码", text)

    def pair_dialog(self) -> None:
        win = tk.Toplevel(self.root)
        win.title("PIN 配对被控端")
        win.geometry("520x280")
        fields: dict[str, tk.StringVar] = {}
        for label, key in (("Agent URL", "agent_url"), ("pairing_token", "pairing_token"),
                           ("PIN", "pin"), ("设备备注（可选）", "peer_hint")):
            ttk.Label(win, text=label).pack(anchor="w", padx=12, pady=(8, 0))
            var = tk.StringVar()
            ttk.Entry(win, textvariable=var, width=64, show="*" if key == "pin" else "").pack(anchor="w", padx=12)
            fields[key] = var

        def submit() -> None:
            args = {k: v.get().strip() for k, v in fields.items() if v.get().strip()}
            missing = [k for k in ("agent_url", "pairing_token", "pin") if not args.get(k)]
            if missing:
                messagebox.showerror("配对参数不完整", f"请填写: {', '.join(missing)}")
                return
            self._human_async(
                lambda: self.kernel.call_human("pair_device", args),
                lambda res: self._after_pair(win, res),
            )

        ttk.Button(win, text="配对并加入设备列表", command=submit).pack(pady=12)

    def _after_pair(self, win: tk.Toplevel, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror("配对失败", str(res.get("error")))
            return
        win.destroy()
        self._say(f"配对成功: {res.get('device', {}).get('id')}")
        self.refresh()

    # ------------------------------------------------------------------
    # Policy & human kill switch
    # ------------------------------------------------------------------
    def set_policy(self, level: str) -> None:
        def apply(res: dict[str, Any]) -> None:
            self.policy_label.config(text=f"策略: {level}" if res.get("ok")
                                     else f"策略: {self.kernel.policy.config.level.value}")
            self._say(f"策略切换为 {level}" if res.get("ok") else str(res.get("error")))
        self._human_async(lambda: self.kernel.call_human("set_policy", {"level": level}), apply)

    def pause_mcp(self) -> None:
        self.kernel.control_state.pause()
        self._say("已暂停 MCP 控制")

    def resume_mcp(self) -> None:
        self.kernel.control_state.resume()
        self._say("已恢复 MCP 控制")

    def stop_mcp(self) -> None:
        self.kernel.control_state.stop()
        self._say("已紧急终止 MCP 控制（需点击恢复才能重新启用）")

    # ------------------------------------------------------------------
    # Approval center (shared cross-process queue)
    # ------------------------------------------------------------------
    def show_approvals(self) -> None:
        self.tabs.select(2)
        self._render_approvals()
        self._say("审批中心已打开")

    def _render_approvals(self, pending: list[Any] | None = None) -> None:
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
            self._say("请先选择审批条目")
            return
        ok_count = 0
        last_msg = ""
        for aid in ids:
            ok, msg = self.kernel.policy.resolve_approval(aid, decision, token)
            if ok:
                ok_count += 1
            last_msg = msg
        self._render_approvals()
        self._say(f"已{decision} {ok_count}/{len(ids)} 项" if ok_count else f"未生效: {last_msg}")

    def deny_all(self) -> None:
        ids = list(self.apr_tree.get_children())
        token = self.approval_token_var.get().strip()
        for aid in ids:
            self.kernel.policy.resolve_approval(aid, "deny", token)
        self._render_approvals()
        self._say(f"已拒绝全部 {len(ids)} 项待审批操作")

    # ------------------------------------------------------------------
    # Preview, input & capabilities
    # ------------------------------------------------------------------
    def capture(self) -> None:
        self._say("正在采集画面…")
        self._call_async("capture_screen", {"scale": 0.7, "format": "jpeg"}, self._render_capture)

    def _render_capture(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            messagebox.showerror("截图失败", str(res.get("error")))
            return
        raw = base64.b64decode(res["image_base64"])
        img = Image.open(io.BytesIO(raw))
        img.thumbnail(self._preview_size)
        self._photo = ImageTk.PhotoImage(img)
        self.canvas.config(image=self._photo, text="")
        vp = res["viewport"]
        self._scale_x = vp["width"] / max(1, img.width)
        self._scale_y = vp["height"] / max(1, img.height)
        self._say(f"已采集 {vp['width']}x{vp['height']} -> 预览 {img.width}x{img.height}")

    def on_canvas_motion(self, event: tk.Event) -> None:
        if self._photo is None:
            return
        self.coord_var.set(f"坐标: ({int(event.x * self._scale_x)}, {int(event.y * self._scale_y)})")

    def on_canvas_click(self, event: tk.Event) -> None:
        if self._photo is None:
            self._say("请先点击「截图」采集画面，再点击预览注入输入")
            return
        x, y = int(event.x * self._scale_x), int(event.y * self._scale_y)
        mode = self.click_mode.get()
        if mode == "仅移动":
            tool, args = "move", {"x": x, "y": y}
        elif mode == "右键单击":
            tool, args = "right_click", {"x": x, "y": y}
        elif mode == "双击":
            tool, args = "double_click", {"x": x, "y": y}
        else:
            tool, args = "click", {"x": x, "y": y}
        self._call_async(tool, args, lambda res: self._after_click(tool, x, y, res))

    def _after_click(self, tool: str, x: int, y: int, res: dict[str, Any]) -> None:
        self._say(f"{tool} ({x},{y}) -> {'成功' if res.get('ok') else res.get('error')}")
        if res.get("ok") and tool != "move":
            self.capture()

    def type_text(self) -> None:
        text = self.type_var.get()
        if text:
            self._call_async("type_text", {"text": text},
                             lambda res: self._say(f"输入文字 -> {'成功' if res.get('ok') else res.get('error')}"))

    def send_hotkey(self) -> None:
        combo = self.hotkey_var.get().strip()
        if combo:
            self._call_async("hotkey", {"combo": combo},
                             lambda res: self._say(f"快捷键 {combo} -> {'成功' if res.get('ok') else res.get('error')}"))

    def do_ocr(self) -> None:
        self._call_async("ocr", {}, self._render_ocr)

    def _render_ocr(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            messagebox.showinfo("OCR 识别结果", res.get("text", "")[:1500] or "未识别到文字")
        else:
            messagebox.showerror("OCR 失败", str(res.get("error")))

    def list_windows(self) -> None:
        self._call_async("list_windows", {}, self._render_list)

    def get_ui_tree(self) -> None:
        self._call_async("get_ui_tree", {"max_depth": 6}, self._render_list)

    def _render_list(self, res: dict[str, Any]) -> None:
        text = json.dumps(res, ensure_ascii=False, indent=2)[:4000] if res.get("ok") else str(res.get("error"))
        messagebox.showinfo("查询结果", text)

    def engines(self) -> None:
        self._call_async("detect_engines", None, self._render_engines)

    def _render_engines(self, res: dict[str, Any]) -> None:
        lines = [f"{e['name']}: {'已安装' if e['installed'] else '未安装'} ({e['license']})"
                 for e in res.get("engines", [])]
        messagebox.showinfo("检测到的开源引擎", "\n".join(lines))

    def run_command(self) -> None:
        cmd = self.cmd_var.get().strip()
        if not cmd:
            return
        self._say("正在执行命令…")

        def done(res: dict[str, Any]) -> None:
            if res.get("error", {}).get("code") == "approval_required":
                self.show_approvals()
                self.cmd_out.insert("1.0", "需要人工审批，已在审批中心列出。\n")
                return
            text = res.get("stdout") or res.get("stderr") or json.dumps(res, ensure_ascii=False)
            self.cmd_out.delete("1.0", "end")
            self.cmd_out.insert("1.0", str(text)[:8000])
            self._say(f"命令执行 -> {'成功' if res.get('ok') else res.get('error')}")
        self._call_async("exec_command", {"command": cmd}, done)

    def clip_get(self) -> None:
        self._call_async("get_clipboard", {},
                         lambda res: self.clip_var.set(res.get("text", "") if res.get("ok") else str(res.get("error"))))

    def clip_set(self) -> None:
        self._call_async("set_clipboard", {"text": self.clip_var.get()},
                         lambda res: self._say(f"写入剪贴板 -> {'成功' if res.get('ok') else res.get('error')}"))

    def fs_list(self) -> None:
        path = self.path_var.get().strip()
        if path:
            self._call_async("fs_list", {"path": path}, self._render_fs)

    def fs_read(self) -> None:
        path = self.path_var.get().strip()
        if path:
            self._call_async("fs_read", {"path": path}, self._render_fs)

    def _render_fs(self, res: dict[str, Any]) -> None:
        self.fs_out.delete("1.0", "end")
        self.fs_out.insert("1.0", json.dumps(res, ensure_ascii=False, indent=2)[:4000])
        self._say(f"文件操作 -> {'成功' if res.get('ok') else res.get('error')}")

    def wake(self) -> None:
        mac = self.mac_var.get().strip()
        if not mac:
            return
        self._call_async("wake", {"mac": mac},
                         lambda res: self._say(f"WoL {mac}: packet_sent={res.get('packet_sent')}, "
                                               f"verified={res.get('verified_online')}"))

    def _power(self, tool: str) -> None:
        self._call_async(tool, {"delay_sec": 5}, lambda res: self._after_power(tool, res))

    def _after_power(self, tool: str, res: dict[str, Any]) -> None:
        if res.get("error", {}).get("code") == "approval_required":
            self._say("该电源操作需人工审批，已切换到审批中心")
            self.show_approvals()
        else:
            handle = res.get("cancel_handle", {})
            self._say(str(res.get("error") or f"{tool} 已排程 {handle.get('task_id', '')}"))

    def cancel_power(self) -> None:
        task_id = self._last_power_task()
        if not task_id:
            self._say("没有可取消的电源排程")
            return
        self._call_async("cancel_task", {"task_id": task_id},
                         lambda res: self._say(f"取消排程 {task_id} -> {'成功' if res.get('ok') else res.get('error')}"))

    def _last_power_task(self) -> str | None:
        for task in reversed(list(self.kernel.tasks.values())):
            if task.kind in ("shutdown", "reboot", "sleep") and task.status == "active":
                return task.task_id
        return None

    # ------------------------------------------------------------------
    # Audit stream
    # ------------------------------------------------------------------
    def _render_audit(self) -> None:
        records = self.kernel.audit.recent(limit=20)
        mode = self.audit_filter.get()
        if mode == "需审批":
            records = [r for r in records if r.get("decision") == "approval_required"]
        elif mode == "失败":
            records = [r for r in records if not r.get("ok")]
        elif mode == "危险操作":
            from .core.policy import TOOL_RISK
            from .core.models import Risk
            records = [r for r in records if TOOL_RISK.get(r.get("tool", "")) == Risk.DANGEROUS]
        lines = [f"{rec['timestamp'][11:23]} | {rec['tool']:<16} | {rec['decision']:<17} | "
                 f"{'OK' if rec['ok'] else 'ERR'} | {rec.get('summary', '')[:70]}"
                 for rec in reversed(records)]
        signature = "\n".join(lines)
        if signature == self._audit_signature:
            return
        self._audit_signature = signature
        self.audit_stream.delete("1.0", "end")
        self.audit_stream.insert("1.0", signature)


def main() -> None:
    root = tk.Tk()
    OmniLinkGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
