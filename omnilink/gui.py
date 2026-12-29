"""OmniLink GUI mode (Tkinter, zero extra GUI dependencies).

Shares the exact same CapabilityKernel as MCP and CLI. Shows 'AI 控制中' indicator,
live operation stream, human approval prompts and one-click pause/terminate of MCP.
"""

from __future__ import annotations

import base64
import io
import json
import queue
import threading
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
from .core.models import Risk
from .core.policy import TOOL_RISK
from .mcp_server import _load_or_create_token
from .transport.discovery import start_responder


class OmniLinkGUI:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.root.title("OmniLink - Unified Device Control")
        self.root.geometry("1220x800")
        self.kernel = CapabilityKernel()
        self._photo: ImageTk.PhotoImage | None = None
        self._preview_size = (960, 540)
        self._scale_x = self._scale_y = 1.0
        self._selected_device: str | None = None
        self._pending_approval_id: str | None = None
        self._stop_poll = threading.Event()
        self._ui_queue: queue.Queue[tuple[Any, dict[str, Any]]] = queue.Queue()
        self.root.protocol("WM_DELETE_WINDOW", self.on_close)
        start_responder()

        # ---- Top bar with AI live indicator + human kill switch ----
        top = ttk.Frame(root, padding=8)
        top.pack(fill="x")
        self.ai_indicator = ttk.Label(top, text="AI 空闲", foreground="#6b7280", font=("Segoe UI", 10, "bold"))
        self.ai_indicator.pack(side="left", padx=6)
        ttk.Separator(top, orient="vertical").pack(side="left", fill="y", padx=6)
        ttk.Button(top, text="刷新设备", command=self.refresh).pack(side="left", padx=3)
        ttk.Button(top, text="截图", command=self.capture).pack(side="left", padx=3)
        ttk.Button(top, text="OCR", command=self.do_ocr).pack(side="left", padx=3)
        ttk.Button(top, text="检测引擎", command=self.engines).pack(side="left", padx=3)
        ttk.Button(top, text="审批", command=self.approve_dialog).pack(side="left", padx=3)

        ttk.Separator(top, orient="vertical").pack(side="right", fill="y", padx=6)
        ttk.Button(top, text="恢复 MCP", command=self.resume_mcp).pack(side="right", padx=2)
        ttk.Button(top, text="暂停 MCP", command=self.pause_mcp).pack(side="right", padx=2)
        ttk.Button(top, text="终止 MCP", command=self.stop_mcp).pack(side="right", padx=2)
        self.policy_label = ttk.Label(top, text=f"策略: {self.kernel.policy.config.level.value}")
        self.policy_label.pack(side="right", padx=8)
        for level in ("readonly", "supervised", "autonomous"):
            ttk.Button(top, text=level, command=lambda lv=level: self.set_policy(lv)).pack(side="right", padx=2)

        body = ttk.Frame(root)
        body.pack(fill="both", expand=True, padx=8, pady=4)

        left = ttk.LabelFrame(body, text="设备")
        left.pack(side="left", fill="y", padx=(0, 8))
        self.dev_list = tk.Listbox(left, width=32, height=12)
        self.dev_list.pack(fill="both", expand=True, padx=6, pady=6)
        self.dev_list.bind("<<ListboxSelect>>", self.on_select_device)
        ttk.Button(left, text="连接选中设备", command=self.connect_selected).pack(fill="x", padx=6)
        self.dev_detail = tk.Text(left, height=14, width=36)
        self.dev_detail.pack(fill="x", padx=6, pady=6)

        right = ttk.Frame(body)
        right.pack(side="left", fill="both", expand=True)
        self.canvas = tk.Label(right, text="点击「截图」查看画面，点击预览即注入真实 OS 点击", bg="#20242c", fg="#d8dee9")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Button-1>", self.on_canvas_click)

        stream_frame = ttk.LabelFrame(right, text="AI 实时操作流水（审计）", height=130)
        stream_frame.pack(fill="x", pady=(6, 0))
        self.stream = tk.Text(stream_frame, height=7, wrap="none")
        self.stream.pack(fill="both", expand=True, padx=4, pady=4)

        bottom = ttk.Frame(root, padding=8)
        bottom.pack(fill="x")
        ttk.Label(bottom, text="WoL MAC:").pack(side="left")
        self.mac_var = tk.StringVar()
        ttk.Entry(bottom, textvariable=self.mac_var, width=22).pack(side="left", padx=4)
        ttk.Button(bottom, text="唤醒", command=self.wake).pack(side="left", padx=3)
        ttk.Button(bottom, text="重启", command=self.reboot).pack(side="left", padx=3)
        ttk.Button(bottom, text="关机", command=self.shutdown).pack(side="left", padx=3)
        ttk.Button(bottom, text="休眠", command=self.sleep).pack(side="left", padx=3)
        self.status = ttk.Label(bottom, text="就绪")
        self.status.pack(side="right")
        ttk.Button(bottom, text="执行审批", command=self.approve_dialog).pack(side="right", padx=4)

        self.refresh()
        self._poll()

    def _say(self, text: str) -> None:
        self.status.config(text=str(text)[:160])

    def on_close(self) -> None:
        self._stop_poll.set()
        self.root.destroy()

    def _call(self, tool: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
        return self.kernel.call(tool, self._selected_device, args or {}, agent="gui")

    def _call_async(self, tool: str, args: dict[str, Any] | None = None,
                    done: Any = None) -> None:
        """Run a potentially slow tool off the Tk thread.

        Results are queued and applied by `_poll`, which runs on the Tk thread;
        calling Tk widgets directly from a worker thread is not thread-safe.
        """
        def worker() -> None:
            try:
                res = self._call(tool, args)
            except Exception as exc:  # keep the GUI alive on backend errors
                res = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}}
            self._ui_queue.put((done, res))
        threading.Thread(target=worker, name=f"omnilink-{tool}", daemon=True).start()

    def _poll(self) -> None:
        # Apply tool results queued by worker threads on the Tk thread only.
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

        records = self.kernel.audit.recent(limit=12)
        lines = []
        for rec in reversed(records):
            lines.append(f"{rec['timestamp'][11:23]} | {rec['tool']:<16} | {rec['decision']:<17} | "
                         f"{'OK' if rec['ok'] else 'ERR'} | {rec.get('summary', '')[:70]}")
        self.stream.delete("1.0", "end")
        self.stream.insert("1.0", "\n".join(lines))
        if not self._stop_poll.is_set():
            self.root.after(1000, self._poll)

    def refresh(self) -> None:
        self._say("正在发现设备…")
        self._call_async("refresh_devices", {"timeout_ms": 1200}, self._render_devices)

    def _render_devices(self, res: dict[str, Any]) -> None:
        if not res.get("ok"):
            self._say(str(res.get("error")))
            return
        devices = res.get("devices", [])
        self.dev_list.delete(0, "end")
        for d in devices:
            depth = str(d.get("id", "")).count("/")
            prefix = "    " * depth + ("↳ " if depth else "")
            self.dev_list.insert("end", f"{prefix}{d['name']} [{d['os']}/{d['link']}]")
        self._say(f"发现 {len(devices)} 台设备" + (
            f"（其中 {sum(1 for d in devices if d.get('parent_id'))} 台链式下游设备）"
            if any(d.get("parent_id") for d in devices) else ""))

    def on_select_device(self, _event: Any = None) -> None:
        sel = self.dev_list.curselection()
        if not sel:
            return
        devices = self.kernel.list_devices()
        if sel[0] < len(devices):
            dev = devices[sel[0]]
            self._selected_device = dev["id"]
            if dev.get("mac") and not self.mac_var.get():
                self.mac_var.set(dev["mac"])
            detail = json.dumps({
                "id": dev["id"], "os": dev["os"], "link": dev["link"], "address": dev["address"],
                "mac": dev["mac"], "engine": dev["engine"], "latency_ms": dev.get("latency_ms"),
                "parent_id": dev.get("parent_id"), "chained": dev.get("chained", False),
                "capabilities": dev["capabilities"], "permissions": dev["permissions"],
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

    def set_policy(self, level: str) -> None:
        res = self.kernel.set_policy(level)
        self.policy_label.config(text=f"策略: {level}" if res.get("ok") else f"策略: {self.kernel.policy.config.level.value}")
        self._say(f"策略切换为 {level}" if res.get("ok") else str(res.get("error")))

    def pause_mcp(self) -> None:
        self.kernel.control_state.pause()
        self._say("已暂停 MCP 控制")

    def resume_mcp(self) -> None:
        self.kernel.control_state.resume()
        self._say("已恢复 MCP 控制")

    def stop_mcp(self) -> None:
        self.kernel.control_state.stop()
        self._say("已紧急终止 MCP 控制（需点击恢复才能重新启用）")

    def approve_dialog(self) -> None:
        """Human-only approval with a local token, showing pending destructive actions."""
        pending = [r for r in self.kernel.audit.recent(100) if r.get("decision") == "approval_required"]
        if not pending:
            messagebox.showinfo("审批", "当前没有待审批操作")
            return
        latest = pending[-1]
        aid = latest.get("params", {}).get("approval_id")
        window = tk.Toplevel(self.root)
        window.title("OmniLink 人工审批")
        window.geometry("560x260")
        ttk.Label(window, text=f"工具: {latest['tool']}   设备: {latest['device_id']}", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=12, pady=8)
        ttk.Label(window, text=f"审计 ID: {latest['audit_id']}\n时间: {latest['timestamp']}\n"
                               f"参数摘要: {json.dumps(latest.get('params', {}), ensure_ascii=False)[:320]}",
                  wraplength=530, justify="left").pack(anchor="w", padx=12)
        ttk.Label(window, text="人类审批令牌（仅本机持有，不向 AI 暴露）：").pack(anchor="w", padx=12, pady=(8, 0))
        token_var = tk.StringVar(value=_load_or_create_token())
        ttk.Entry(window, textvariable=token_var, width=70, show="*").pack(anchor="w", padx=12)
        approval_var = tk.StringVar(value=aid or "")
        ttk.Label(window, text="approval_id：").pack(anchor="w", padx=12, pady=(4, 0))
        ttk.Entry(window, textvariable=approval_var, width=70).pack(anchor="w", padx=12)

        def decide(choice: str) -> None:
            ok, msg = self.kernel.policy.resolve_approval(approval_var.get().strip(), choice, token_var.get().strip())
            messagebox.showinfo("审批结果", "已批准，AI 可重试原操作" if ok else f"未生效: {msg}")
            window.destroy()

        btns = ttk.Frame(window)
        btns.pack(pady=12)
        ttk.Button(btns, text="批准", command=lambda: decide("approve")).pack(side="left", padx=8)
        ttk.Button(btns, text="拒绝", command=lambda: decide("deny")).pack(side="left", padx=8)
        ttk.Button(btns, text="取消", command=window.destroy).pack(side="left", padx=8)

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
        self._preview_size = (img.width, img.height)
        self._scale_x = vp["width"] / max(1, img.width)
        self._scale_y = vp["height"] / max(1, img.height)
        self._say(f"已采集 {vp['width']}x{vp['height']} -> 预览 {img.width}x{img.height}")

    def on_canvas_click(self, event: tk.Event) -> None:
        x = int(event.x * self._scale_x)
        y = int(event.y * self._scale_y)
        self._call_async("click", {"x": x, "y": y},
                         lambda res: self._after_click(x, y, res))

    def _after_click(self, x: int, y: int, res: dict[str, Any]) -> None:
        self._say(f"真实点击 ({x},{y}) -> {res.get('ok')}")
        if res.get("ok"):
            self.capture()

    def do_ocr(self) -> None:
        self._call_async("ocr", {}, self._render_ocr)

    def _render_ocr(self, res: dict[str, Any]) -> None:
        if res.get("ok"):
            messagebox.showinfo("OCR 识别结果", res.get("text", "")[:1500] or "未识别到文字")
        else:
            messagebox.showerror("OCR 失败", str(res.get("error")))

    def engines(self) -> None:
        self._call_async("detect_engines", None, self._render_engines)

    def _render_engines(self, res: dict[str, Any]) -> None:
        lines = [f"{e['name']}: {'已安装' if e['installed'] else '未安装'} ({e['license']})" for e in res.get("engines", [])]
        messagebox.showinfo("检测到的开源引擎", "\n".join(lines))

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
            self._say("该电源操作需人工审批，请点击「审批」")
            self.approve_dialog()
        else:
            self._say(str(res.get("error") or f"{tool} 已排程"))

    def reboot(self) -> None:
        self._power("reboot")

    def shutdown(self) -> None:
        self._power("shutdown")

    def sleep(self) -> None:
        self._power("sleep")


def main() -> None:
    root = tk.Tk()
    OmniLinkGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
