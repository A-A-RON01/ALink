"""Link abstraction and router: LAN / VPN / P2P / Relay / USB-ADB / USB-CoreDevice.

All network-enumerated offline links (Ethernet, Thunderbolt/USB4 P2P, USB bridge,
RNDIS Gadget) converge on the same LAN agent protocol.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.request
from typing import Any

from ..core.models import Device, LinkKind


def choose_link(dev: Device, prefer_link: str | None = None) -> LinkKind:
    """Priority: USB phone tunnel -> LAN -> VPN -> P2P -> Relay (技术方案 3.2)."""
    if prefer_link:
        try:
            return LinkKind(prefer_link)
        except ValueError:
            pass
    if dev.link in (LinkKind.USB_ADB, LinkKind.USB_COREDEV):
        return dev.link
    url = (dev.agent_url or "").lower()
    # Tailscale MagicDNS (*.ts.net) or CGNAT 100.64.0.0/10 addresses indicate VPN overlay.
    tailscale_ip = any(url.startswith(f"http://100.{n}.") or url.startswith(f"https://100.{n}.") for n in range(64, 128))
    if "ts.net" in url or tailscale_ip or dev.metadata.get("vpn"):
        return LinkKind.VPN
    if dev.metadata.get("relay_url"):
        return LinkKind.RELAY
    if dev.metadata.get("p2p"):
        return LinkKind.P2P
    if dev.agent_url:
        return LinkKind.LAN
    return dev.link


def _auth_headers(dev: Device, body: bytes = b"") -> dict[str, str]:
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if dev.agent_token:
        from ..agent import signature_payload  # shared canonical HMAC input
        ts = str(int(time.time()))
        nonce = secrets.token_urlsafe(12)
        headers.update({
            "Authorization": f"Bearer {dev.agent_token}",
            "X-OmniLink-Ts": ts,
            "X-OmniLink-Nonce": nonce,
            "X-OmniLink-Sig": hmac.new(dev.agent_token.encode(), signature_payload(ts, nonce, body),
                                      hashlib.sha256).hexdigest(),
        })
    return headers


def open_direct(req: urllib.request.Request, timeout: float) -> Any:
    """Open a request to an agent without going through any proxy.

    ``urllib`` inherits HTTP(S)_PROXY and, on Windows, the system (registry) proxy.
    A desktop proxy such as Clash would then receive LAN agent traffic together with
    the Bearer token, or simply fail to reach 192.168.x.x / link-local peers.
    """
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    return opener.open(req, timeout=timeout)


def probe_agent(dev: Device, timeout_sec: float = 2.0) -> dict[str, Any]:
    if not dev.agent_url:
        return {"ok": False, "error": {"code": "no_agent", "message": "device has no agent_url"}}
    started = time.monotonic()
    try:
        req = urllib.request.Request(dev.agent_url.rstrip("/") + "/health", headers=_auth_headers(dev))
        with open_direct(req, timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        latency_ms = round((time.monotonic() - started) * 1000, 2)
        return {"ok": True, "latency_ms": latency_ms, "host": data.get("host", {}),
                "device_id": data.get("device_id"), "public_key": data.get("public_key"),
                "battery": data.get("host", {}).get("battery")}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": {"code": "device_offline", "message": str(exc)}, "latency_ms": None}


def execute_on_agent(
    dev: Device, tool: str, arguments: dict[str, Any],
    target_device_id: str | None = None, timeout: float = 130,
) -> dict[str, Any]:
    """Forward a tool call to the remote agent over LAN/VPN/P2P/Relay.

    `target_device_id` addresses a downstream device known to that agent
    (e.g. a USB phone or another chained agent); omitted/None targets the agent host itself.
    """
    if not dev.agent_url:
        return {"ok": False, "error": {"code": "no_agent", "message": "device has no agent_url"}}
    payload: dict[str, Any] = {"tool": tool, "arguments": arguments}
    if target_device_id:
        payload["device_id"] = target_device_id
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(dev.agent_url.rstrip("/") + "/rpc", data=body, headers=_auth_headers(dev, body))
    try:
        with open_direct(req, timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        try:
            return json.loads(exc.read().decode("utf-8"))
        except (ValueError, OSError):
            return {"ok": False, "error": {"code": f"http_{exc.code}", "message": str(exc)}}
    except (urllib.error.URLError, OSError, ValueError) as exc:
        return {"ok": False, "error": {"code": "device_offline", "retryable": True, "message": str(exc)}}


class LinkRouter:
    """Selects and fails over between candidate links for a device."""

    def __init__(self, kernel: Any) -> None:
        self.kernel = kernel

    def candidates(self, dev: Device) -> list[LinkKind]:
        out = [choose_link(dev)]
        if dev.agent_url:
            out.append(LinkKind.LAN)
        for extra in (LinkKind.VPN, LinkKind.P2P, LinkKind.RELAY):
            if extra not in out and (dev.metadata.get("relay_url") or dev.metadata.get("vpn") or dev.metadata.get("p2p")):
                out.append(extra)
        return out

    def execute(self, dev: Device, tool: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if dev.agent_url:
            return execute_on_agent(dev, tool, arguments)
        return {"ok": False, "error": {"code": "unsupported", "message": f"no transport for {dev.id}"}}
