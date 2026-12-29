"""CapabilityKernel: single execution core shared by GUI, CLI and MCP frontends."""

from __future__ import annotations

import json
import os
import platform
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from .. import __version__
from ..capabilities import (
    clipboard, exec as exec_cap, fs as fs_cap, health as health_cap, input as input_cap,
    notify as notify_cap, ocr as ocr_cap, power as power_cap, record as record_cap,
    screen as screen_cap, ui_tree,
)
from ..engines import adapters as engines
from ..transport import discovery
from .approval import ApprovalState
from .audit import AuditLog, new_audit_id, redact_value
from .control_state import ControlState
from .errors import error_result
from .models import (
    AuditRecord, CapabilityPermissions, CapabilitySet, Device, PolicyLevel, Risk, Session,
    TaskRecord, utc_now,
)
from .policy import (
    PolicyConfig, PolicyEngine, TOOL_CAPABILITY, TOOL_PERMISSION, TOOL_RISK, action_signature,
)

POWER_TOOLS = {"wake", "shutdown", "reboot", "sleep"}
# Internal transfer primitives that only a paired agent may invoke over RPC (used by
# fs_transfer). They are never registered as MCP tools and would otherwise let a
# caller sidestep the approval that guards fs_write.
RPC_ONLY = {"fs_put", "fs_fetch"}
RPC_AGENT = "paired-controller"
# Orchestrators that name their endpoints in src_device/dst_device arguments: omitting
# device_id must not be reported as ambiguous even when several devices are registered.
MULTI_DEVICE_TOOLS = {"clipboard_sync", "fs_transfer"}
# Controller-side orchestration must always run on the caller's kernel, never forwarded.
CONTROLLER_ONLY = {
    "list_devices", "refresh_devices", "list_topology", "device_status", "connect", "disconnect",
    "set_policy", "pair_device", "register_device", "detect_engines", "launch_engine",
    "audit_recent", "get_control_state", "pause_mcp", "resume_mcp", "stop_mcp", "reset_mcp",
    "approve_action", "cancel_task",
}
REGISTRY_FILE = Path(os.environ.get("OMNILINK_DEVICE_REGISTRY") or (Path.home() / ".omnilink" / "devices.json"))
MAX_CHAIN_DEPTH = 4      # maximum number of agent hops auto-discovered by refresh
MAX_CHAIN_HOPS = 6       # hard cap for a single hierarchical device_id path
MAX_CHAIN_DEVICES = 256  # per-gateway cap on mirrored downstream devices


class CapabilityKernel:
    def __init__(
        self,
        policy: PolicyEngine | None = None,
        audit: AuditLog | str | Path | None = None,
        control_state: ControlState | None = None,
        approval_state: ApprovalState | None = None,
    ) -> None:
        self.policy = policy or PolicyEngine()
        cfg = self.policy.config
        if isinstance(audit, AuditLog):
            self.audit = audit
        else:
            self.audit = AuditLog(
                path=audit or cfg.audit_log_file,
                power_path=cfg.power_audit_log_file,
                retention_days=cfg.retention_days,
                redact=cfg.redact,
            )
        self.control_state = control_state or ControlState()
        self.approval_state = approval_state or ApprovalState(
            secret=self.policy.approval_token, ttl_sec=cfg.approval_ttl_sec
        )
        self.devices: dict[str, Device] = {}
        self.sessions: dict[str, Session] = {}
        self.tasks: dict[str, TaskRecord] = {}
        self.default_device: str | None = None
        # Set by the agent runtime to its identity id; the controller uses its local id.
        # Both are compared during chain discovery/routing to prevent loops.
        self.self_identity_id: str | None = None
        self._cancel_events: dict[str, threading.Event] = {}
        self._semaphore = threading.BoundedSemaphore(max(1, cfg.max_concurrent_calls))
        self._register_local()
        self.self_identity_id = self.local_device_id
        self._load_registered_devices()
        self.audit_path = self.audit.path

    # ------------------------------------------------------------------
    # Device & session management
    # ------------------------------------------------------------------
    def _register_local(self) -> None:
        info = discovery.local_device()
        self.devices[info["id"]] = Device(
            id=info["id"], name=info["name"], os=info["os"],
            address=info["address"], mac=info["mac"],
            capabilities=CapabilitySet(audio=False),
        )

    def _load_registered_devices(self) -> None:
        """Load manually registered / paired agent devices (LAN, VPN, USB4, RNDIS)."""
        try:
            entries = json.loads(REGISTRY_FILE.read_text(encoding="utf-8")) if REGISTRY_FILE.exists() else []
        except (OSError, ValueError):
            return
        from .models import LinkKind
        for item in entries:
            try:
                dev = Device(
                    id=item["id"], name=item.get("name", item["id"]), os=item.get("os", "unknown"),
                    link=LinkKind(item.get("link", "lan")), address=item.get("address", ""),
                    mac=item.get("mac"), online=item.get("online", True),
                    agent_url=item.get("agent_url"), agent_token=item.get("agent_token"),
                    public_key=item.get("public_key"),
                    engine=item.get("engine", "omnilink-agent"),
                    parent_id=item.get("parent_id"),
                    metadata=item.get("metadata", {}),
                )
                self.devices[dev.id] = dev
            except (KeyError, ValueError):
                continue

    def register_device(self, device: dict[str, Any], persist: bool = True) -> Device:
        from .models import LinkKind
        dev = Device(
            id=str(device["id"]), name=device.get("name", device["id"]), os=device.get("os", "unknown"),
            link=LinkKind(device.get("link", "lan")), address=device.get("address", ""),
            mac=device.get("mac"), online=device.get("online", True),
            agent_url=device.get("agent_url"), agent_token=device.get("agent_token"),
            public_key=device.get("public_key"), engine=device.get("engine", "omnilink-agent"),
            parent_id=device.get("parent_id"),
            metadata=device.get("metadata", {}),
        )
        self.devices[dev.id] = dev
        if persist:
            keep = [
                {k: v for k, v in d.as_dict().items() if k in (
                    "id", "name", "os", "link", "address", "mac", "online", "agent_url", "public_key", "parent_id")}
                | {"agent_token": d.agent_token, "metadata": d.metadata}
                for d in self.devices.values()
                if d.link != LinkKind.LOCAL and d.agent_url and not d.parent_id
            ]
            REGISTRY_FILE.parent.mkdir(parents=True, exist_ok=True)
            REGISTRY_FILE.write_text(json.dumps(keep, ensure_ascii=False, indent=2), encoding="utf-8")
        return dev

    @property
    def local_device_id(self) -> str:
        for dev in self.devices.values():
            if dev.link.value == "local":
                return dev.id
        return next(iter(self.devices))

    def refresh_devices(
        self, timeout_ms: int = 1500, include_offline: bool = True,
        include_chained: bool = True, max_depth: int = 3,
    ) -> list[dict[str, Any]]:
        """Discover LAN peers, USB phones and (optionally) chained devices behind agents."""
        for peer in discovery.discover_lan(timeout_ms):
            self.register_device(peer, persist=False)
        for phone in discovery.discover_usb_phones():
            self.register_device(phone, persist=False)
        if include_chained:
            self.sync_chained_devices(max_depth=max_depth, timeout_ms=timeout_ms,
                                      include_offline=include_offline)
        return self.list_devices(include_offline=include_offline)

    def sync_chained_devices(
        self, max_depth: int = 3, timeout_ms: int = 800, include_offline: bool = True,
    ) -> dict[str, Any]:
        """Ask each directly paired agent to refresh, then mirror its downstream devices.

        Downstream devices are namespaced as ``<agent_id>/<remote_device_id>`` (recursively),
        carry ``parent_id`` and are intentionally ephemeral: the gateway agent owns their
        discovery and credentials, so re-running refresh reconciles additions/removals.
        """
        from ..transport.link import execute_on_agent

        max_depth = max(1, min(int(max_depth), MAX_CHAIN_DEPTH))
        summary: dict[str, Any] = {"ok": True, "roots": 0, "devices": 0, "offline_roots": []}
        roots = [
            d for d in list(self.devices.values())
            if d.agent_url and not d.parent_id and "/" not in d.id
            and d.id not in self._self_ids() and not d.metadata.get("chained")
        ]
        rpc_timeout = max(3.0, min(15.0, timeout_ms / 1000.0 * max_depth + 2.0))
        for root in roots:
            args = {
                "timeout_ms": max(50, min(int(timeout_ms), 2000)),
                "include_offline": bool(include_offline),
                "include_chained": max_depth > 1,
                "max_depth": max_depth - 1,
            }
            res = execute_on_agent(root, "refresh_devices", args, timeout=rpc_timeout)
            if not (isinstance(res, dict) and res.get("ok") and isinstance(res.get("devices"), list)):
                # Compatibility fallback for agents that only support list_devices.
                fallback = execute_on_agent(root, "list_devices", {"include_offline": include_offline},
                                            timeout=rpc_timeout)
                if isinstance(fallback, dict) and fallback.get("ok") and isinstance(fallback.get("devices"), list):
                    res = fallback
                else:
                    code = ((res or {}).get("error") or {}).get("code") if isinstance(res, dict) else None
                    if code == "device_offline":
                        root.online = False
                    self._mark_chain_offline(root.id)
                    summary["offline_roots"].append(root.id)
                    continue
            summary["roots"] += 1
            summary["devices"] += self._merge_chained_devices(root, res["devices"])
        return summary

    def _mark_chain_offline(self, root_id: str) -> None:
        for dev in self.devices.values():
            if dev.id.startswith(root_id + "/"):
                dev.online = False

    def _self_ids(self) -> set[str]:
        """Identities that must never be mirrored or forwarded as downstream devices."""
        return {i for i in (self.self_identity_id, self.local_device_id) if i}

    def _merge_chained_devices(self, root: Device, items: list[Any]) -> int:
        from .models import LinkKind

        prefix = root.id + "/"
        seen: set[str] = set()
        for raw in items:
            if len(seen) >= MAX_CHAIN_DEVICES:
                break
            if not isinstance(raw, dict):
                continue
            remote_id = str(raw.get("id") or "").strip()
            if not remote_id or remote_id.startswith("/") or remote_id.endswith("/"):
                continue
            parts = remote_id.split("/")
            if any(not part or part in (".", "..") for part in parts):
                continue
            if raw.get("link") == "local":
                continue  # the gateway host itself is already represented by `root`
            if any(remote_id == sid or remote_id.startswith(sid + "/") for sid in self._self_ids()):
                continue  # cycle guard: never register ourselves below a peer
            full_id = prefix + remote_id
            full_parts = full_id.split("/")
            if len(full_parts) - 1 > MAX_CHAIN_HOPS:
                continue
            if root.id in full_parts[1:] or len(set(full_parts)) != len(full_parts):
                continue  # loop back to the gateway or repeated segment
            try:
                link = LinkKind(str(raw.get("link") or "lan"))
            except ValueError:
                link = LinkKind.LAN
            if link == LinkKind.LOCAL:
                continue
            capabilities = CapabilitySet(**{
                k: bool(v) for k, v in (raw.get("capabilities") or {}).items()
                if k in CapabilitySet().as_dict()
            })
            permissions = CapabilityPermissions(**{
                k: bool(v) for k, v in (raw.get("permissions") or {}).items()
                if k in CapabilityPermissions().as_dict()
            })
            seen.add(full_id)
            self.devices[full_id] = Device(
                id=full_id, name=str(raw.get("name") or remote_id), os=str(raw.get("os") or "unknown"),
                link=link, address=str(raw.get("address") or ""), mac=raw.get("mac"),
                online=bool(raw.get("online", True)), capabilities=capabilities, permissions=permissions,
                engine=str(raw.get("engine") or "native"), agent_url=None, agent_token=None,
                public_key=raw.get("public_key"), latency_ms=raw.get("latency_ms"),
                battery=raw.get("battery"), parent_id="/".join(full_parts[:-1]),
                metadata={"chained": True, "chain_root": root.id, "remote_device_id": remote_id,
                          "chain_path": full_parts},
            )
        for device_id in [d for d in self.devices if d.startswith(prefix) and d not in seen]:
            self.devices.pop(device_id, None)
        return len(seen)

    def list_devices(self, filter: str | None = None, include_offline: bool = True) -> list[dict[str, Any]]:
        items = [d.as_dict() for d in self.devices.values() if include_offline or d.online]
        if filter:
            needle = filter.lower()
            items = [
                d for d in items
                if needle in " ".join(str(d.get(k) or "") for k in ("id", "name", "os", "link", "parent_id")).lower()
            ]
        return items

    def list_topology(self) -> dict[str, Any]:
        """Return the controller -> agents -> attached/chained devices hierarchy as a tree."""
        ids = set(self.devices)
        children: dict[str | None, list[Device]] = {}
        roots: list[Device] = []
        for dev in self.devices.values():
            parent = dev.parent_id if dev.parent_id in ids and dev.parent_id != dev.id else None
            if parent is None:
                roots.append(dev)
            else:
                children.setdefault(parent, []).append(dev)
        visited: set[str] = set()

        def build(dev: Device, ancestors: set[str]) -> dict[str, Any]:
            visited.add(dev.id)
            if dev.id in ancestors:
                return {"id": dev.id, "name": dev.name, "os": dev.os, "link": dev.link.value,
                        "online": dev.online, "parent_id": dev.parent_id,
                        "depth": max(0, dev.id.count("/")), "cycle": True, "children": []}
            next_ancestors = ancestors | {dev.id}
            return {
                "id": dev.id, "name": dev.name, "os": dev.os, "link": dev.link.value,
                "online": dev.online, "parent_id": dev.parent_id,
                "depth": max(0, dev.id.count("/")),
                "children": [build(c, next_ancestors) for c in children.get(dev.id, [])],
            }

        roots_out = [build(d, set()) for d in roots]
        for dev in self.devices.values():
            if dev.id not in visited:
                roots_out.append(build(dev, set()))
        return {
            "ok": True, "roots": roots_out, "device_count": len(self.devices),
            "chained_count": sum(1 for d in self.devices.values() if d.parent_id),
        }

    def device_status(self, device_id: str | None = None) -> dict[str, Any]:
        dev = self._resolve_device(device_id, write=False)
        if isinstance(dev, dict):
            return dev
        host_info: dict[str, Any] = {}
        if dev.link.value == "local":
            import psutil
            battery = psutil.sensors_battery()
            host_info = {
                "os": platform.system(), "release": platform.release(),
                "python": platform.python_version(), "omnilink": __version__,
                "cpu_percent": psutil.cpu_percent(interval=0.05),
                "memory_percent": psutil.virtual_memory().percent,
                "battery": int(battery.percent) if battery else None,
            }
        elif dev.parent_id or ("/" in dev.id and not dev.agent_url):
            route = self._chained_route(dev)
            if isinstance(route, dict):
                return route
            upstream, inner = route
            from ..transport.link import execute_on_agent
            res = execute_on_agent(upstream, "device_status", {}, target_device_id=inner)
            if not isinstance(res, dict) or not res.get("ok"):
                if isinstance(res, dict):
                    return res
                return error_result("device_offline", f"chain gateway {upstream.id} unreachable")
            dev.online = bool((res.get("device") or {}).get("online", True))
            if isinstance(res.get("device"), dict):
                res["device"]["id"] = dev.id
                res["device"]["parent_id"] = dev.parent_id
            res["device_id"] = dev.id
            res["active_sessions"] = [s.as_dict() for s in self.sessions.values()
                                      if s.device_id == dev.id and s.status == "active"]
            return res
        elif dev.agent_url:
            from ..transport.link import probe_agent
            probe = probe_agent(dev)
            dev.latency_ms = probe.get("latency_ms")
            dev.online = probe.get("ok", False)
            host_info = probe.get("host", {})
            if probe.get("battery") is not None:
                dev.battery = probe["battery"]
        else:
            # Directly attached USB phone (ADB / CoreDevice) without an HTTP agent.
            info: dict[str, Any] = {}
            try:
                info = self._execute("get_device_info", dev, {})
            except Exception as exc:  # keep status useful even when the phone bridge fails
                info = {"ok": False, "error": {"code": type(exc).__name__, "message": str(exc)}}
            if info.get("ok"):
                dev.online = True
                host_info = {k: v for k, v in info.items() if k not in (
                    "ok", "action", "device_id", "audit_id", "policy", "duration_ms", "result")}
            else:
                dev.online = False
                host_info = {"error": info.get("error")}
        return {
            "ok": True, "device": dev.as_dict(), "host": host_info,
            "policy": self.policy.config.level.value,
            "permissions": self.policy.config.permissions.as_dict(),
            "power_permissions": self.policy.config.power_permissions.as_dict(),
            "active_sessions": [s.as_dict() for s in self.sessions.values() if s.device_id == dev.id and s.status == "active"],
        }

    def connect(self, device_id: str, prefer_link: str | None = None) -> dict[str, Any]:
        dev = self.devices.get(device_id)
        if not dev:
            return error_result("device_not_found", f"unknown device_id: {device_id}")
        if dev.parent_id or ("/" in dev.id and not dev.agent_url):
            route = self._chained_route(dev)
            if isinstance(route, dict):
                return route
        from ..transport.link import choose_link, probe_agent
        link = choose_link(dev, prefer_link)
        if link is None:
            return error_result("unsupported", f"no usable link for {device_id}")
        latency = None
        if dev.agent_url:
            probe = probe_agent(dev)
            latency = probe.get("latency_ms")
            if not probe.get("ok"):
                dev.online = False
                return error_result("device_offline", f"agent unreachable: {dev.agent_url}")
        dev.link = link
        dev.online = True
        dev.latency_ms = latency
        sess = Session(
            session_id="ses_" + uuid.uuid4().hex[:12],
            device_id=dev.id, link=link, latency_ms=latency,
            capabilities=dev.capabilities, permissions=dev.permissions,
            negotiated={"prefer_link": prefer_link, "engine": dev.engine},
        )
        self.sessions[sess.session_id] = sess
        return {"ok": True, "action": "connect", "session": sess.as_dict(), "session_id": sess.session_id,
                "device_id": dev.id, "link": link.value, "capabilities": dev.capabilities.as_dict(),
                "permissions": dev.permissions.as_dict(), "latency_ms": latency}

    def disconnect(self, session_id: str) -> dict[str, Any]:
        sess = self.sessions.get(session_id)
        if not sess:
            return error_result("session_not_found", session_id)
        sess.status = "closed"
        return {"ok": True, "action": "disconnect", "session_id": session_id, "device_id": sess.device_id}

    def set_policy(
        self, level: str | None = None, allowlist: list[str] | None = None,
        denylist: list[str] | None = None, fs_roots: list[str] | None = None,
        config_file: str | Path | None = None, **kwargs: Any,
    ) -> dict[str, Any]:
        if config_file:
            self.policy.config = PolicyConfig.from_yaml(config_file)
        cfg = self.policy.config
        if level:
            cfg.level = PolicyLevel(level)
        if allowlist is not None:
            cfg.allowlist = allowlist
        if denylist is not None:
            cfg.denylist = denylist
        if fs_roots is not None:
            cfg.fs_roots = fs_roots
        for key, value in kwargs.items():
            if hasattr(cfg, key):
                setattr(cfg, key, value)
        self.approval_state.ttl_sec = cfg.approval_ttl_sec
        return {"ok": True, "action": "set_policy", **cfg.to_dict()}

    def _resolve_device(self, device_id: str | None, write: bool = False) -> Device | dict[str, Any]:
        if not device_id and self.default_device:
            device_id = self.default_device
        if device_id:
            dev = self.devices.get(device_id)
            if not dev:
                return error_result("device_not_found", f"unknown device_id: {device_id}")
            return dev
        # Default device is the local host. For write operations with multiple known
        # devices, require an explicit device_id to avoid ambiguous targeting.
        if write and len(self.devices) > 1:
            return error_result("ambiguous_device", "multiple devices known; specify device_id explicitly")
        return next(iter(self.devices.values()))

    def _chained_route(self, dev: Device) -> tuple[Device, str] | dict[str, Any]:
        """Resolve a hierarchical target id to (first-hop direct agent, downstream device_id)."""
        parts = [p for p in dev.id.split("/") if p]
        if len(parts) < 2:
            return error_result("chain_broken", f"device {dev.id} is not a chained device")
        if len(parts) - 1 > MAX_CHAIN_HOPS:
            return error_result("chain_too_deep", f"chain depth exceeds {MAX_CHAIN_HOPS} hops")
        if any(p in (".", "..") for p in parts) or len(set(parts)) != len(parts):
            return error_result("chain_loop", f"invalid or repeated segment in chain path: {dev.id}")
        if any(p in self._self_ids() for p in parts[1:]):
            return error_result("chain_loop", f"chain path loops back to this host: {dev.id}")
        root = self.devices.get(parts[0])
        if root is None or root is dev or root.parent_id or not root.agent_url:
            return error_result("chain_broken", f"upstream gateway agent for {dev.id} is not registered")
        return root, "/".join(parts[1:])

    # ------------------------------------------------------------------
    # Unified call pipeline
    # ------------------------------------------------------------------
    def call(
        self, tool: str, device_id: str | None = None, arguments: dict[str, Any] | None = None,
        agent: str = "mcp-client", session_id: str | None = None, task_id: str | None = None,
    ) -> dict[str, Any]:
        args = dict(arguments or {})
        started = time.monotonic()
        audit_id = new_audit_id()

        # Human emergency stop / pause checked before every action (技术方案 6.7).
        # Reading the control state stays available so a client can see why it was blocked.
        if tool != "get_control_state":
            allowed, reason = self.control_state.check_allowed()
            if not allowed:
                return self._finish_error(audit_id, agent, device_id or "unknown", tool, args, Risk.WRITE,
                                          "deny", "permission_denied", reason, started)

        if agent == "mcp-client":
            self.control_state.touch(session_id)

        if tool in RPC_ONLY and agent != RPC_AGENT:
            return self._finish_error(audit_id, agent, device_id or "unknown", tool, args, Risk.WRITE,
                                      "deny", "policy_denied", f"{tool} is only reachable through a paired agent RPC", started)

        is_write = TOOL_RISK.get(tool, Risk.WRITE) != Risk.READ and tool not in MULTI_DEVICE_TOOLS
        dev = self._resolve_device(device_id, write=is_write)
        if isinstance(dev, dict):
            dev["audit_id"] = audit_id
            dev["duration_ms"] = int((time.monotonic() - started) * 1000)
            return dev
        target = dev.id
        decision = self.policy.evaluate_detailed(tool, target, args, dev.capabilities, dev.permissions)

        if decision.decision == "deny":
            code = decision.error_code or "policy_denied"
            return self._finish_error(audit_id, agent, target, tool, args, decision.risk,
                                      "deny", code, decision.reason, started, session_id, task_id)
        if decision.decision == "approval_required":
            summary = f"{tool} on {target}: " + str(args.get("command") or args.get("path") or args.get("reason") or "")[:160]
            pending = self.policy.create_approval(tool, target, summary, action_signature(tool, target, args))
            req_state = self.approval_state.create(tool, target, args, audit_id)
            result = error_result(
                "approval_required", decision.reason,
                approval_id=pending.approval_id, request_state=req_state, summary=summary,
                audit_id=audit_id, policy=self.policy.config.level.value, device_id=target,
                hint="Human approves via MCP elicitation/create form, or approve_action with the local approval token.",
            )
            result.update({"device_id": target, "action": tool, "policy": self.policy.config.level.value})
            # Keep the approval handle in the audit trail so the GUI can present it
            # without asking the human to paste it manually.
            audit_args = {**args, "approval_id": pending.approval_id}
            self._write_audit(audit_id, agent, target, tool, audit_args, decision.risk, decision.decision,
                              False, decision.reason, started, session_id, task_id)
            result["duration_ms"] = int((time.monotonic() - started) * 1000)
            return result

        if not self._semaphore.acquire(timeout=max(1, self.policy.config.max_timeout_ms / 1000)):
            return self._finish_error(audit_id, agent, target, tool, args, decision.risk,
                                      "deny", "timeout", "max_concurrent_calls reached", started, session_id, task_id)
        try:
            self._last_audit_id = audit_id
            result = self._execute(tool, dev, args)
            if (result.get("ok") and decision.decision == "allow"
                    and "previously approved" in decision.reason):
                self.policy.consume_approval(tool, target, args)
            result["device_id"] = target
            result["action"] = result.get("action", tool)
            result["audit_id"] = audit_id
            result["policy"] = self.policy.config.level.value
            result["duration_ms"] = int((time.monotonic() - started) * 1000)
            if not result.get("ok"):
                attach_hint(result)
            if session_id:
                result["session_id"] = session_id
            if task_id:
                result["task_id"] = task_id
            if result.get("ok"):
                # Keep a compact structured result mirror per MCP §1.3.
                result["result"] = {k: v for k, v in result.items()
                                    if k not in ("image_base64", "preview_base64", "image", "result", "evidence")}
            if self.policy.config.redact:
                result = redact_value(result)
            self._write_audit(audit_id, agent, target, tool, args, decision.risk, "allow",
                              bool(result.get("ok")), summary_of(result), started, session_id, task_id)
            return result
        except Exception as exc:
            code = "uip_blocked" if any(k in str(exc).lower() for k in ("uac", "integrity", "access is denied", "permission denied")) else type(exc).__name__
            return self._finish_error(audit_id, agent, target, tool, args, decision.risk,
                                      "allow", code, str(exc), started, session_id, task_id)
        finally:
            self._semaphore.release()

    def call_human(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        """Run a human-console controller action with auditing, bypassing AI policy.

        Used by the GUI for policy switching and pairing so the human retains
        recovery control even under `readonly` or an emergency stop. Only
        controller-only tools are accepted; AI-facing tools always go through `call`.
        """
        if tool not in CONTROLLER_ONLY:
            return error_result("policy_denied", "call_human only accepts controller-only tools")
        args = dict(arguments or {})
        started = time.monotonic()
        audit_id = new_audit_id()
        try:
            result = self._dispatch(tool, None, args)
        except Exception as exc:
            result = error_result(type(exc).__name__, str(exc))
        result.setdefault("device_id", "local")
        result.setdefault("action", tool)
        result["audit_id"] = audit_id
        result["policy"] = self.policy.config.level.value
        result["duration_ms"] = int((time.monotonic() - started) * 1000)
        if self.policy.config.redact:
            result = redact_value(result)
        self._write_audit(audit_id, "gui-human", "local", tool, args,
                          TOOL_RISK.get(tool, Risk.WRITE), "allow",
                          bool(result.get("ok")), summary_of(result), started)
        return result

    def _finish_error(self, audit_id, agent, target, tool, args, risk, decision, code, message,
                      started, session_id=None, task_id=None) -> dict[str, Any]:
        result = attach_hint(error_result(code, message))
        result.update({
            "device_id": target, "action": tool, "audit_id": audit_id,
            "policy": self.policy.config.level.value,
            "duration_ms": int((time.monotonic() - started) * 1000),
        })
        if session_id:
            result["session_id"] = session_id
        if task_id:
            result["task_id"] = task_id
        self._write_audit(audit_id, agent, target, tool, args, risk, decision, False, message,
                          started, session_id, task_id)
        return result

    def _write_audit(self, audit_id, agent, target, tool, args, risk, decision, ok,
                     summary, started, session_id=None, task_id=None) -> None:
        params = redact_value(args) if self.policy.config.redact else args
        self.audit.append(AuditRecord(
            audit_id=audit_id, timestamp=utc_now(), agent=agent, device_id=target,
            tool=tool, params=params, risk=risk, policy=self.policy.config.level,
            decision=decision, ok=ok, summary=summary, duration_ms=int((time.monotonic() - started) * 1000),
            session_id=session_id, task_id=task_id,
        ), power=tool in POWER_TOOLS)

    def _execute(self, tool: str, dev: Device, args: dict[str, Any]) -> dict[str, Any]:
        """Route to remote agent / USB phone engine or local kernel."""
        if tool in CONTROLLER_ONLY or dev.link.value == "local":
            return self._dispatch(tool, dev, args)
        if dev.parent_id or ("/" in dev.id and not dev.agent_url):
            # Chained device: forward to the first-hop agent with the remaining device path.
            route = self._chained_route(dev)
            if isinstance(route, dict):
                return route
            upstream, inner = route
            from ..transport.link import execute_on_agent
            return execute_on_agent(upstream, tool, args, target_device_id=inner)
        if dev.link.value == "usb_adb":
            from ..transport.android_adb import execute_adb_tool
            return execute_adb_tool(dev, tool, args)
        if dev.link.value == "usb_coredev":
            from ..transport.ios_coredev import execute_coredev_tool
            return execute_coredev_tool(dev, tool, args)
        if dev.agent_url:
            from ..transport.link import execute_on_agent
            return execute_on_agent(dev, tool, args)
        # Discovered device without an agent endpoint (e.g. RustDesk peer):
        return error_result("unsupported", f"device {dev.id} has no OmniLink agent endpoint; connect via RustDesk or register agent_url")

    # ------------------------------------------------------------------
    # Local dispatch
    # ------------------------------------------------------------------
    def _dispatch(self, tool: str, dev: Device | None, args: dict[str, Any]) -> dict[str, Any]:
        if tool == "list_devices":
            return {"ok": True, "devices": self.list_devices(args.get("filter"), args.get("include_offline", True))}
        if tool == "refresh_devices":
            return {"ok": True, "devices": self.refresh_devices(
                timeout_ms=args.get("timeout_ms", 1500),
                include_offline=args.get("include_offline", True),
                include_chained=args.get("include_chained", True),
                max_depth=args.get("max_depth", 3),
            )}
        if tool == "list_topology":
            return self.list_topology()
        if tool == "connect":
            return self.connect(args.get("device_id") or (dev.id if dev else ""), args.get("prefer_link"))
        if tool == "disconnect":
            return self.disconnect(args["session_id"])
        if tool == "set_policy":
            return self.set_policy(**args)
        if tool == "device_status":
            return self.device_status(args.get("device_id") or (dev.id if dev else None))
        if tool == "detect_engines":
            return {"ok": True, "engines": [vars(e) for e in engines.detect_all()]}
        if tool == "launch_engine":
            name = args.get("name", "")
            matches = [e for e in engines.detect_all() if e.name == name]
            if not matches:
                return error_result("unknown_engine", name)
            return engines.launch(matches[0], args.get("extra_args"), args.get("background", True))
        if tool == "pair_device":
            from .identity import DeviceIdentity, PinPairing
            agent_url = args.get("agent_url")
            pairing_token = args.get("pairing_token")
            pin = args.get("pin")
            if agent_url or pairing_token or pin:
                missing = [name for name, value in (("agent_url", agent_url),
                                                     ("pairing_token", pairing_token), ("pin", pin)) if not value]
                if missing:
                    return error_result("invalid_arguments", f"pairing requires {', '.join(missing)}")
                import urllib.error
                import urllib.request
                payload = json.dumps({
                    "pin": str(pin), "pairing_token": str(pairing_token),
                    "public_key": DeviceIdentity().public_key_hex,
                }).encode("utf-8")
                req = urllib.request.Request(agent_url.rstrip("/") + "/pair", data=payload,
                                             headers={"Content-Type": "application/json"})
                from ..transport.link import open_direct
                try:
                    with open_direct(req, timeout=10) as resp:
                        reply = json.loads(resp.read().decode("utf-8"))
                except urllib.error.HTTPError as exc:
                    try:
                        reply = json.loads(exc.read().decode("utf-8"))
                    except (ValueError, OSError):
                        return error_result("pairing_failed", f"agent HTTP {exc.code}")
                except (urllib.error.URLError, OSError, ValueError) as exc:
                    return error_result("device_offline", str(exc))
                if not reply.get("ok"):
                    return error_result("pairing_failed",
                                        str((reply.get("error") or {}).get("message") or "agent rejected pairing"))
                agent_info = reply.get("agent") or {}
                agent_id = str(agent_info.get("device_id") or "")
                if not agent_id:
                    return error_result("pairing_failed", "agent did not return device_id")
                dev = self.register_device({
                    "id": agent_id,
                    "name": args.get("peer_hint") or agent_id,
                    "os": "unknown", "link": "lan", "address": "",
                    "agent_url": agent_url, "agent_token": reply.get("channel_token"),
                    "public_key": agent_info.get("public_key"),
                })
                return {"ok": True, "action": "pair_device", "paired": True,
                        "device": dev.as_dict(),
                        "note": "channel token stored in local registry; never share it with AI"}
            pairing = PinPairing()
            issued = pairing.issue(args.get("peer_hint", ""))
            return {"ok": True, "action": "pair_device", **issued,
                    "note": "Share the agent's PIN + pairing_token out-of-band, then call pair_device with agent_url/pairing_token/pin."}
        if tool == "capture_screen":
            return screen_cap.capture_screen(
                region=args.get("region"), window_id=args.get("window_id"), scope=args.get("scope", "screen"),
                scale=args.get("scale", 1.0), image_format=args.get("format", "jpeg"), quality=args.get("quality", 75),
                diff_from=args.get("diff_from"), include_image=args.get("include_image", True),
                display_index=args.get("display_index", 0), audit_id=self._current_audit_id,
            )
        if tool == "list_windows":
            return ui_tree.list_windows(args.get("include_invisible", False))
        if tool == "get_active_window":
            return {"ok": True, "title": ui_tree.get_active_window_title()}
        if tool in ("get_ui_tree", "get_window_tree"):
            return ui_tree.get_ui_tree(args.get("window_id"), args.get("max_depth", 6), args.get("selector"))
        if tool == "ocr":
            return ocr_cap.ocr(region=args.get("region"), language=args.get("language", "auto"))
        if tool == "get_clipboard":
            return clipboard.get_clipboard()
        if tool == "set_clipboard":
            if args.get("image"):
                return clipboard.set_clipboard_image(str(args["image"]))
            return clipboard.set_clipboard(str(args.get("text", "")))
        if tool == "get_device_info":
            import psutil
            return {
                "ok": True, "os": platform.system(), "os_version": platform.version(),
                "resolution": list(screen_cap.screen_size()), "dpi_scale": screen_cap.scale_factor(),
                "network": {name: [a.address for a in addrs if a.family.name == "AF_INET"]
                            for name, addrs in psutil.net_if_addrs().items()},
                "battery": (lambda b: {"percent": b.percent, "plugged": getattr(b, "power_plugged", getattr(b, "plugged", None))} if b else None)(psutil.sensors_battery()),
                "process_count": len(psutil.pids()),
                "cpu_percent": psutil.cpu_percent(interval=0.1),
                "memory": dict(psutil.virtual_memory()._asdict()),
                "disks": [dict(d._asdict()) for d in psutil.disk_partitions()[:8]],
            }
        if tool == "get_control_state":
            return {"ok": True, "control_state": self.control_state.snapshot()}
        if tool == "health_check":
            return health_cap.collect(top_processes=bool(args.get("top_processes", True)))
        if tool == "screen_record":
            return record_cap.screen_record(
                duration_sec=args.get("duration_sec", 5), fps=args.get("fps", 2), scale=args.get("scale", 0.5),
                image_format=args.get("format", "gif"), display_index=args.get("display_index", 0),
                region=args.get("region"), include_preview=args.get("include_preview", True),
                output_path=args.get("output_path"),
            )
        if tool == "notify":
            return notify_cap.notify(title=args.get("title", "OmniLink"), message=args.get("message", ""),
                                     timeout_sec=args.get("timeout_sec", 6))
        if tool == "lock_screen":
            return notify_cap.lock_screen()
        if tool == "clipboard_sync":
            return self._clipboard_sync(args)
        if tool in ("pause_mcp", "resume_mcp", "stop_mcp", "reset_mcp"):
            fn = {"pause_mcp": self.control_state.pause, "resume_mcp": self.control_state.resume,
                  "stop_mcp": self.control_state.stop, "reset_mcp": self.control_state.reset}[tool]
            return {"ok": True, "action": tool, "control_state": fn()}
        if tool == "click":
            return input_cap.click(
                args.get("x"), args.get("y"), args.get("x_norm"), args.get("y_norm"),
                args.get("button", "left"), args.get("click_count", 1),
                args.get("display_index", 0), args.get("window_id"), args.get("scope", "screen"),
                args.get("activate_window", False), args.get("include_evidence", False),
            )
        if tool in ("double_click", "right_click"):
            return input_cap.click(
                args.get("x"), args.get("y"), args.get("x_norm"), args.get("y_norm"),
                "right" if tool == "right_click" else "left",
                2 if tool == "double_click" else 1,
                args.get("display_index", 0), args.get("window_id"), args.get("scope", "screen"),
                args.get("activate_window", False), args.get("include_evidence", False),
            )
        if tool == "move":
            return input_cap.move(args.get("x"), args.get("y"), args.get("x_norm"), args.get("y_norm"),
                                  args.get("absolute", True))
        if tool == "drag":
            frm = args.get("from") or {"x": args.get("from_x"), "y": args.get("from_y")}
            to = args.get("to") or {"x": args.get("to_x"), "y": args.get("to_y")}
            return input_cap.drag(frm["x"], frm["y"], to["x"], to["y"],
                                  args.get("duration_ms", 300), args.get("button", "left"))
        if tool == "scroll":
            return input_cap.scroll(args.get("x"), args.get("y"), args.get("delta_x", 0),
                                    args.get("delta_y", 0), args.get("steps", 1))
        if tool == "type_text":
            return input_cap.type_text(str(args.get("text", "")), args.get("mode", "unicode"),
                                       args.get("delay_ms", 0))
        if tool == "key":
            keys = args.get("keys") or []
            return input_cap.key(keys if isinstance(keys, list) else [str(keys)], args.get("hold_ms", 0))
        if tool == "hotkey":
            return input_cap.hotkey(str(args.get("combo", "")), args.get("hold_ms", 0))
        if tool == "tap":
            return input_cap.tap(args.get("x"), args.get("y"), args.get("x_norm"), args.get("y_norm"))
        if tool == "swipe":
            return input_cap.swipe(args.get("x"), args.get("y"), args.get("end_x"), args.get("end_y"),
                                   args.get("duration_ms", 300))
        if tool == "exec_command":
            env = self.policy.config.filter_env(args.get("env"))
            return exec_cap.exec_command(
                args.get("command", ""), shell=args.get("shell"), cwd=args.get("cwd"),
                timeout_ms=min(int(args.get("timeout_ms", 30000)), self.policy.config.max_timeout_ms),
                env=env, max_output_bytes=self.policy.config.max_output_bytes,
                capture_output=args.get("capture_output", True),
            )
        if tool == "fs_list":
            return fs_cap.fs_list(args["path"], args.get("recursive", False))
        if tool == "fs_read":
            return fs_cap.fs_read(args["path"], args.get("max_bytes", 65536), args.get("encoding", "utf-8"))
        if tool == "fs_write":
            return fs_cap.fs_write(args["path"], str(args.get("content", "")), args.get("encoding", "utf-8"),
                                   args.get("create_backup", True), args.get("append", False))
        if tool == "fs_put":
            if not isinstance(args.get("data_base64"), str):
                return error_result("invalid_arguments", "data_base64 must be a base64 string")
            return fs_cap.fs_put(args["path"], args["data_base64"], args.get("sha256"), bool(args.get("overwrite", True)))
        if tool == "fs_fetch":
            return fs_cap.fs_fetch(args["path"], int(args.get("max_bytes", 12 * 1024 * 1024)))
        if tool == "fs_transfer":
            return self._fs_transfer(args, dev)
        if tool == "fs_delete":
            return fs_cap.fs_delete(args["path"], args.get("recursive", False))
        if tool == "wake":
            mac = args.get("mac") or (dev.mac if dev else None)
            if not mac:
                return error_result("unsupported", "wake requires mac or a device with known MAC address")
            relay_url = args.get("relay_url") or (dev.metadata.get("relay_url") if dev else None)
            relay_token = args.get("relay_token") or (dev.metadata.get("relay_token") if dev else None)
            return power_cap.wake(
                mac, args.get("broadcast", "255.255.255.255"), args.get("port", 9),
                relay_url, args.get("verify_timeout_ms", 10000), args.get("verify_host"),
                args.get("verify_port"), relay_token,
            )
        if tool in ("shutdown", "reboot", "sleep"):
            active = [s.session_id for s in self.sessions.values()
                      if s.device_id == (dev.id if dev else None) and s.status == "active"]
            fn = {"shutdown": power_cap.shutdown, "reboot": power_cap.reboot, "sleep": power_cap.sleep}[tool]
            res = fn(args.get("delay_sec", 0), args.get("reason", "OmniLink"), args.get("cancel", False)) if tool != "sleep" else fn(args.get("delay_sec", 0))
            res["active_sessions"] = active
            if int(args.get("delay_sec", 0)) > 0 and res.get("ok") and not args.get("cancel"):
                task_id = "tsk_" + uuid.uuid4().hex[:12]
                self.tasks[task_id] = TaskRecord(task_id=task_id, device_id=dev.id if dev else "local",
                                                 kind=tool, cancel_handle={"tool": tool})
                res["cancel_handle"] = {"task_id": task_id, "command": f"cancel_task(task_id='{task_id}')"}
            return res
        if tool == "wait_for":
            return self._wait_for(args)
        if tool in ("assert_condition", "assert"):
            w = self._wait_for({**args, "timeout_ms": 0})
            return {"ok": bool(w.get("matched")), "action": "assert", "condition": args.get("condition"), "detail": w}
        if tool == "batch":
            return self._batch(args, dev)
        if tool == "cancel_task":
            return self._cancel_task(args.get("task_id", ""))
        if tool == "audit_recent":
            return {"ok": True, "records": self.audit.recent(args.get("limit", 50),
                    tool=args.get("tool"), power_only=args.get("power_only", False))}
        raise ValueError(f"unknown tool: {tool}")

    def _fs_transfer(self, args: dict[str, Any], dev: Device | None = None) -> dict[str, Any]:
        """Copy a file locally or between the controller and a remote agent.

        ``direction=upload`` sends the local ``src_path`` to ``dst_path`` on ``dst_device``;
        ``direction=download`` fetches ``src_path`` from ``src_device`` into the local
        ``dst_path``. Without a remote counterpart the copy stays on this host. Remote
        transfers are capped at 12 MiB (the signed RPC body limit is 20 MiB).
        """
        import hashlib
        import shutil
        direction = str(args.get("direction", "upload") or "upload").lower()
        if direction not in ("upload", "download"):
            return error_result("invalid_arguments", "direction must be upload or download")
        src_path = args.get("src_path")
        dst_path = args.get("dst_path")
        if not src_path or not dst_path:
            return error_result("invalid_arguments", "src_path and dst_path are required")

        remote_id = args.get("dst_device") if direction == "upload" else args.get("src_device")
        remote = self._resolve_device(remote_id) if remote_id else None
        if isinstance(remote, dict):
            return remote
        if remote is not None and remote.link.value == "local":
            remote = None

        if remote is None:
            src = Path(src_path).expanduser().resolve()
            dst = Path(dst_path).expanduser().resolve()
            if direction == "download":
                src, dst = dst, src
            if not src.is_file():
                return error_result("not_found", str(src))
            if src == dst:
                return error_result("invalid_arguments", "src_path and dst_path point to the same file")
            dst.parent.mkdir(parents=True, exist_ok=True)
            try:
                shutil.copy2(src, dst)
            except OSError as exc:
                return error_result("io_error", str(exc))
            digest = hashlib.sha256()
            with dst.open("rb") as fp:
                for chunk in iter(lambda: fp.read(1024 * 1024), b""):
                    digest.update(chunk)
            return {"ok": True, "action": "fs_transfer", "direction": direction, "mode": "local",
                    "src": str(src), "dst": str(dst), "bytes": dst.stat().st_size, "sha256": digest.hexdigest()}

        from ..transport.link import execute_on_agent
        if direction == "upload":
            fetched = fs_cap.fs_fetch(src_path)
            if not fetched.get("ok"):
                return fetched
            sent = execute_on_agent(remote, "fs_put", {
                "path": dst_path, "data_base64": fetched["data_base64"],
                "sha256": fetched["sha256"], "overwrite": bool(args.get("overwrite", True)),
            })
            if not sent.get("ok"):
                return sent if isinstance(sent, dict) else error_result("device_offline", "agent returned no result")
            return {"ok": True, "action": "fs_transfer", "direction": "upload", "mode": "remote",
                    "src": fetched["path"], "dst": sent.get("path", dst_path), "device_id": remote.id,
                    "bytes": fetched["bytes"], "sha256": fetched["sha256"]}
        fetched = execute_on_agent(remote, "fs_fetch", {"path": src_path, "max_bytes": 12 * 1024 * 1024})
        if not fetched.get("ok"):
            return fetched if isinstance(fetched, dict) else error_result("device_offline", "agent returned no result")
        written = fs_cap.fs_put(dst_path, fetched["data_base64"], fetched.get("sha256"), overwrite=True)
        if not written.get("ok"):
            return written
        return {"ok": True, "action": "fs_transfer", "direction": "download", "mode": "remote",
                "src": fetched["path"], "dst": written["path"], "device_id": remote.id,
                "bytes": fetched["bytes"], "sha256": fetched["sha256"]}

    def _clipboard_sync(self, args: dict[str, Any]) -> dict[str, Any]:
        """One-shot clipboard hand-off: read on src_device, write to dst_device (both policy-checked)."""
        src = self._resolve_device(args.get("src_device"))
        dst = self._resolve_device(args.get("dst_device") or None)
        for dev in (src, dst):
            if isinstance(dev, dict):
                return dev
        if src.id == dst.id:
            return error_result("invalid_arguments", "src_device and dst_device must differ")
        for tool, target in (("get_clipboard", src), ("set_clipboard", dst)):
            decision = self.policy.evaluate_detailed(tool, target.id, {}, target.capabilities, target.permissions)
            if decision.decision != "allow":
                return error_result(decision.error_code or "policy_denied",
                                    f"{tool} on {target.id}: {decision.reason}")
        pulled = self._execute("get_clipboard", src, {})
        if not pulled.get("ok"):
            pulled["error"] = {**(pulled.get("error") or {}), "stage": "get_clipboard", "device_id": src.id}
            return pulled
        text = pulled.get("text") or ""
        pushed = self._execute("set_clipboard", dst, {"text": text})
        if not pushed.get("ok"):
            pushed["error"] = {**(pushed.get("error") or {}), "stage": "set_clipboard", "device_id": dst.id}
            return pushed
        return {"ok": True, "action": "clipboard_sync", "src_device": src.id, "dst_device": dst.id,
                "length": len(text), "had_image": bool((pulled.get("image_summary") or {}).get("available"))}

    def _batch(self, args: dict[str, Any], dev: Device | None) -> dict[str, Any]:
        steps = args.get("steps") or []
        stop_on_error = bool(args.get("stop_on_error", True))
        task_id = "tsk_" + uuid.uuid4().hex[:12]
        cancel_event = threading.Event()
        self._cancel_events[task_id] = cancel_event
        self.tasks[task_id] = TaskRecord(task_id=task_id, device_id=dev.id if dev else "local",
                                         kind="batch", steps_total=len(steps))
        results = []
        for idx, step in enumerate(steps, 1):
            if cancel_event.is_set():
                break
            step_tool = str(step.get("tool") or step.get("name") or "")
            step_args = step.get("arguments") or step.get("args") or {}
            # Autonomous batch may auto-approve ordinary dangerous steps, but never
            # power operations: those require a separate human confirmation.
            if (TOOL_RISK.get(step_tool) == Risk.DANGEROUS
                    and self.policy.config.level == PolicyLevel.AUTONOMOUS
                    and step_tool not in POWER_TOOLS):
                self.policy.approve_signature(step_tool, dev.id if dev else "local", step_args)
            res = self.call(step_tool, dev.id if dev else None, step_args, agent="mcp-batch", task_id=task_id)
            results.append({"step": idx, "tool": step_tool, "result": res})
            self.tasks[task_id].steps_done = idx
            if stop_on_error and not res.get("ok"):
                self.tasks[task_id].status = "failed"
                break
        if self.tasks[task_id].status == "running":
            self.tasks[task_id].status = "cancelled" if cancel_event.is_set() else "done"
        self._cancel_events.pop(task_id, None)
        return {"ok": all(r["result"].get("ok") for r in results) if stop_on_error else True,
                "action": "batch", "task_id": task_id, "steps": results,
                "completed": len(results), "total": len(steps), "cancelled": cancel_event.is_set()}

    def _cancel_task(self, task_id: str) -> dict[str, Any]:
        task = self.tasks.get(task_id)
        if not task:
            return error_result("task_not_found", task_id)
        event = self._cancel_events.get(task_id)
        if event:
            event.set()
        if task.cancel_handle.get("tool") == "shutdown":
            power_cap.shutdown(cancel=True)
        elif task.cancel_handle.get("tool") == "reboot":
            power_cap.reboot(cancel=True)
        task.status = "cancelled"
        return {"ok": True, "action": "cancel_task", "task": task.as_dict()}

    def _wait_for(self, args: dict[str, Any]) -> dict[str, Any]:
        import time
        cond = args.get("condition") or {}
        kind = cond.get("type") if isinstance(cond, dict) else "window_title"
        timeout_ms = int(args.get("timeout_ms", 10000))
        interval = max(0.05, args.get("interval_ms", 300) / 1000)
        deadline = time.monotonic() + timeout_ms / 1000
        while True:
            matched, detail, fatal = self._check_condition(kind, cond)
            if fatal:
                return error_result(fatal["code"], fatal["message"])
            if matched or time.monotonic() >= deadline:
                return {"ok": True, "action": "wait_for", "matched": matched,
                        "condition": cond, "detail": detail, "timed_out": not matched and timeout_ms > 0}
            time.sleep(interval)

    def _check_condition(self, kind: str, cond: dict[str, Any]) -> tuple[bool, Any, dict | None]:
        if kind in ("window", "window_title"):
            title = ui_tree.get_active_window_title() or ""
            needle = str(cond.get("text", ""))
            windows = ui_tree.list_windows().get("windows", [])
            matched = needle.lower() in title.lower() or any(needle.lower() in w.get("title", "").lower() for w in windows)
            return matched, {"active_window": title}, None
        if kind == "process":
            import psutil
            needle = str(cond.get("name", "")).lower()
            names = [p.name().lower() for p in psutil.process_iter(["name"])]
            return needle in names, {"matched": needle in names}, None
        if kind == "ocr_text":
            res = ocr_cap.ocr(region=cond.get("region"), language=cond.get("language", "auto"))
            if not res.get("ok"):
                return False, None, res.get("error")
            needle = str(cond.get("text", ""))
            text = res.get("text", "")
            return needle.lower() in text.lower(), {"contains": needle, "ocr_text": text[:400]}, None
        if kind == "pixel":
            from ..capabilities.screen import _grab
            img = _grab().convert("RGB")
            x, y = int(cond.get("x", 0)), int(cond.get("y", 0))
            expected = cond.get("rgb") or [int(v) for v in str(cond.get("color", "0,0,0")).split(",")]
            tol = int(cond.get("tolerance", 8))
            if not (0 <= x < img.width and 0 <= y < img.height):
                return False, None, {"code": "invalid_arguments", "message": "pixel coordinates out of bounds"}
            actual = list(img.getpixel((x, y))[:3])
            matched = all(abs(a - int(b)) <= tol for a, b in zip(actual, expected))
            return matched, {"x": x, "y": y, "actual_rgb": actual, "expected_rgb": expected}, None
        if kind == "ui_element":
            res = ui_tree.get_ui_tree(cond.get("window_id"), cond.get("max_depth", 6), cond.get("selector"))
            controls = res.get("controls", [])
            needle = str(cond.get("name") or cond.get("selector") or "")
            matched = any(needle.lower() in (c.get("name", "") + " " + c.get("role", "")).lower() for c in controls)
            return matched, {"matched_controls": [c for c in controls if needle.lower() in c.get("name", "").lower()][:5]}, None
        return False, None, {"code": "unsupported_condition", "message": str(kind)}

    @property
    def _current_audit_id(self) -> str:
        return getattr(self, "_last_audit_id", "")


def summary_of(result: dict[str, Any]) -> str:
    if not result.get("ok"):
        return str(result.get("error", {}).get("message", "failed"))[:200]
    parts = [f"{k}={str(v)[:60]}" for k, v in result.items()
             if k in ("x", "y", "length", "exit_code", "bytes", "matched", "count", "verified_online")]
    return ", ".join(parts)[:200] or "ok"


def attach_hint(result: dict[str, Any]) -> dict[str, Any]:
    """Add a localized, actionable hint for well-known error codes (UX: what do I do next?)."""
    error = result.get("error") if isinstance(result, dict) else None
    if isinstance(error, dict) and "hint" not in error:
        from ..i18n import t
        hint = t(f"hint.{error.get('code', '')}")
        if hint != f"hint.{error.get('code', '')}":
            error["hint"] = hint
    return result
