"""Shared data models for OmniLink."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class LinkKind(str, Enum):
    LOCAL = "local"                  # Control the host running OmniLink itself
    LAN = "lan"                      # Ethernet / Thunderbolt / USB4 / RNDIS virtual NIC
    VPN = "vpn"                      # Tailscale / WireGuard
    P2P = "p2p"                      # ICE / RustDesk P2P
    RELAY = "relay"                  # RustDesk hbbr relay
    USB_ADB = "usb_adb"              # Android scrcpy / adb
    USB_COREDEV = "usb_coredev"      # iOS 17.4+ CoreDevice / usbmuxd


class PolicyLevel(str, Enum):
    READONLY = "readonly"
    SUPERVISED = "supervised"
    AUTONOMOUS = "autonomous"


class Risk(str, Enum):
    READ = "read"
    WRITE = "write"
    DANGEROUS = "dangerous"


@dataclass
class CapabilitySet:
    capture: bool = True
    ui_tree: bool = True
    input: bool = True
    exec: bool = True
    fs: bool = True
    power: bool = True
    clipboard: bool = True
    audio: bool = False
    ocr: bool = True

    def as_dict(self) -> dict[str, bool]:
        return {k: v for k, v in vars(self).items() if isinstance(v, bool)}


@dataclass
class CapabilityPermissions:
    """Fine-grained per-session permission switches (技术方案 §7)."""

    view: bool = True
    input: bool = True
    clipboard: bool = True
    file: bool = True
    audio: bool = False
    shell: bool = True
    power: bool = True

    def as_dict(self) -> dict[str, bool]:
        return {k: v for k, v in vars(self).items() if isinstance(v, bool)}


@dataclass
class Device:
    id: str
    name: str
    os: str                          # windows | macos | linux | android | ios
    link: LinkKind = LinkKind.LOCAL
    address: str = "127.0.0.1"
    mac: str | None = None
    online: bool = True
    capabilities: CapabilitySet = field(default_factory=CapabilitySet)
    permissions: CapabilityPermissions = field(default_factory=CapabilityPermissions)
    engine: str = "native"
    agent_url: str | None = None
    agent_token: str | None = None
    public_key: str | None = None
    latency_ms: float | None = None
    battery: int | None = None
    parent_id: str | None = None       # upstream device id when this device is reached through an agent chain
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "os": self.os,
            "link": self.link.value,
            "address": self.address,
            "mac": self.mac,
            "online": self.online,
            "capabilities": self.capabilities.as_dict(),
            "permissions": self.permissions.as_dict(),
            "engine": self.engine,
            "agent_url": self.agent_url,
            "latency_ms": self.latency_ms,
            "battery": self.battery,
            "public_key": self.public_key,
            "parent_id": self.parent_id,
            "chained": self.parent_id is not None,
        }


@dataclass
class Session:
    session_id: str
    device_id: str
    link: LinkKind
    created_at: str = field(default_factory=lambda: utc_now())
    status: str = "active"           # active | closed | failed
    latency_ms: float | None = None
    capabilities: CapabilitySet = field(default_factory=CapabilitySet)
    permissions: CapabilityPermissions = field(default_factory=CapabilityPermissions)
    negotiated: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "device_id": self.device_id,
            "link": self.link.value,
            "created_at": self.created_at,
            "status": self.status,
            "latency_ms": self.latency_ms,
            "capabilities": self.capabilities.as_dict(),
            "permissions": self.permissions.as_dict(),
            "negotiated": self.negotiated,
        }


@dataclass
class TaskRecord:
    task_id: str
    device_id: str
    kind: str                        # batch | wait_for | shutdown
    status: str = "running"          # running | done | failed | cancelled
    steps_done: int = 0
    steps_total: int = 0
    cancel_handle: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: utc_now())

    def as_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "device_id": self.device_id,
            "kind": self.kind,
            "status": self.status,
            "steps_done": self.steps_done,
            "steps_total": self.steps_total,
            "cancel_handle": self.cancel_handle,
            "created_at": self.created_at,
        }


@dataclass
class AuditRecord:
    audit_id: str
    timestamp: str
    agent: str
    device_id: str
    tool: str
    params: dict[str, Any]
    risk: Risk
    policy: PolicyLevel
    decision: str                    # allow | deny | approval_required
    ok: bool
    summary: str
    duration_ms: int = 0
    session_id: str | None = None
    task_id: str | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "timestamp": self.timestamp,
            "agent": self.agent,
            "device_id": self.device_id,
            "tool": self.tool,
            "params": self.params,
            "risk": self.risk.value,
            "policy": self.policy.value,
            "decision": self.decision,
            "ok": self.ok,
            "summary": self.summary,
            "duration_ms": self.duration_ms,
            "session_id": self.session_id,
            "task_id": self.task_id,
        }


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")
