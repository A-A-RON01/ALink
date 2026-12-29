"""Offline LAN discovery (JSON ping/pong), USB phone detection and local host inventory."""

from __future__ import annotations

import json
import os
import platform
import re
import shutil
import socket
import subprocess
import time
import uuid
from typing import Any

DISCOVERY_PORT = 21120
RUSTDESK_LAN_PORT = 21118
_SAFE_ID = re.compile(r"[^A-Za-z0-9._-]+")


def safe_device_slug(value: str) -> str:
    """Serials / UDIDs come from external tools; keep only characters valid in a chain id."""
    return _SAFE_ID.sub("-", str(value)).strip("-")[:64]


def local_device() -> dict[str, Any]:
    system = platform.system().lower()
    os_name = {"windows": "windows", "darwin": "macos", "linux": "linux"}.get(system, system)
    mac = ":".join(format((uuid.getnode() >> (8 * i)) & 0xFF, "02x") for i in range(5, -1, -1))
    try:
        ip = socket.gethostbyname(socket.gethostname())
    except OSError:
        ip = "127.0.0.1"
    return {
        "id": "local-" + uuid.getnode().to_bytes(6, "big").hex()[-8:],
        "name": socket.gethostname(),
        "os": os_name,
        "link": "local",
        "address": ip,
        "mac": mac,
        "online": True,
        "engine": "native",
    }


def _broadcast_targets() -> list[str]:
    targets = {"255.255.255.255"}
    try:
        import psutil
        for addrs in psutil.net_if_addrs().values():
            for a in addrs:
                if a.family.name == "AF_INET" and a.broadcast:
                    targets.add(a.broadcast)
    except Exception:
        pass
    return list(targets)


def discover_lan(timeout_ms: int = 1500) -> list[dict[str, Any]]:
    """Broadcast JSON discovery pings on every local interface.

    Covers Ethernet, Thunderbolt/USB4 P2P, USB bridge and RNDIS virtual NICs,
    because all of them enumerate as standard IPv4 interfaces.
    """
    node_id = local_device()["id"]
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("", DISCOVERY_PORT))
    except OSError:
        return []
    sock.settimeout(max(0.05, min(0.25, timeout_ms / 3000)))
    payload = json.dumps({"cmd": "ping", "id": node_id, "device": local_device()}).encode("utf-8")
    for target in _broadcast_targets():
        try:
            sock.sendto(payload, (target, DISCOVERY_PORT))
        except OSError:
            pass
    peers: list[dict[str, Any]] = []
    deadline = time.monotonic() + timeout_ms / 1000
    while time.monotonic() < deadline:
        try:
            data, addr = sock.recvfrom(4096)
            msg = json.loads(data.decode("utf-8"))
            if msg.get("cmd") == "pong" and msg.get("id") != node_id:
                dev = dict(msg.get("device") or {})
                dev.setdefault("id", msg.get("id"))
                dev.setdefault("address", addr[0])
                dev["link"] = "lan"
                dev["online"] = True
                peers.append(dev)
        except socket.timeout:
            continue
        except (ValueError, OSError):
            continue
    sock.close()
    seen: dict[str, dict[str, Any]] = {}
    for p in peers:
        seen[p["id"]] = p
    return list(seen.values())


def discover_usb_phones() -> list[dict[str, Any]]:
    """Detect USB-connected Android (adb) and iOS (usbmuxd/idevice) devices."""
    out: list[dict[str, Any]] = []
    adb = shutil.which("adb")
    if adb:
        try:
            p = subprocess.run([adb, "devices"], capture_output=True, text=True, timeout=5)
            for line in p.stdout.splitlines()[1:]:
                parts = line.split()
                if len(parts) >= 2 and parts[1] == "device":
                    serial = parts[0]
                    out.append({
                        "id": "android-" + safe_device_slug(serial),
                        "name": f"Android ({serial[:32]})", "os": "android", "link": "usb_adb",
                        "address": serial, "online": True, "engine": "scrcpy+adb",
                        "metadata": {"serial": serial},
                    })
        except (OSError, subprocess.TimeoutExpired):
            pass
    idevice = shutil.which("idevice_id")
    if idevice:
        try:
            p = subprocess.run([idevice, "-l"], capture_output=True, text=True, timeout=5)
            for line in p.stdout.splitlines():
                udid = line.strip()
                if udid and len(udid) >= 16:
                    out.append({
                        "id": "ios-" + safe_device_slug(udid[:16]), "name": f"iOS ({udid[:8]})", "os": "ios",
                        "link": "usb_coredev", "address": udid, "online": True,
                        "engine": "mirros+pymobiledevice3", "metadata": {"udid": udid},
                    })
        except (OSError, subprocess.TimeoutExpired):
            pass
    return out


def start_responder() -> bool:
    """Run a background UDP responder so this host is discoverable on the LAN.

    The reply carries hostname / OS / IP, which some users do not want broadcast;
    set ``OMNILINK_DISCOVERABLE=0`` to keep the host silent. Returns whether it started.
    """
    import threading
    if os.environ.get("OMNILINK_DISCOVERABLE", "1").lower() in ("0", "false", "no", "off"):
        return False
    local = local_device()

    def _loop() -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("", DISCOVERY_PORT))
        except OSError:
            return
        while True:
            try:
                data, addr = sock.recvfrom(4096)
                msg = json.loads(data.decode("utf-8"))
                if msg.get("cmd") == "ping":
                    reply = json.dumps({"cmd": "pong", "id": local["id"], "device": local}).encode("utf-8")
                    sock.sendto(reply, addr)
            except (ValueError, OSError):
                continue

    threading.Thread(target=_loop, daemon=True, name="omnilink-discovery").start()
    return True
