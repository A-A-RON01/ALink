"""Power orchestration: Wake-on-LAN magic packet, relay wake, shutdown/reboot/sleep with honest verification."""

from __future__ import annotations

import json
import platform
import socket
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any

_SYSTEM = platform.system()
_SCHEDULED: dict[str, dict[str, Any]] = {}


def _magic_packet(mac: str) -> bytes:
    parts = mac.replace("-", ":").split(":")
    if len(parts) != 6:
        raise ValueError("MAC address must be 6 hex octets, e.g. AA:BB:CC:DD:EE:FF")
    hw = bytes(int(p, 16) for p in parts)
    return b"\xff" * 6 + hw * 16


def _probe_online(host: str, port: int | None, timeout_ms: int) -> bool:
    deadline = time.monotonic() + max(0, timeout_ms) / 1000
    while time.monotonic() < deadline:
        if port is None or port == 0:
            flag = "-n" if _SYSTEM == "Windows" else "-c"
            try:
                if subprocess.run(["ping", flag, "1", "-W", "1", host], capture_output=True, timeout=2).returncode == 0:
                    return True
            except (OSError, subprocess.TimeoutExpired):
                pass
        else:
            try:
                with socket.create_connection((host, port), timeout=0.5):
                    return True
            except OSError:
                pass
        time.sleep(0.4)
    return False


def wake(
    mac: str,
    broadcast: str = "255.255.255.255",
    port: int = 9,
    relay_url: str | None = None,
    verify_timeout_ms: int = 10000,
    verify_host: str | None = None,
    verify_port: int | None = None,
    relay_token: str | None = None,
) -> dict[str, Any]:
    """Send magic packet locally or via an always-on Wake Relay, then verify boot honestly."""
    packet = _magic_packet(mac)
    sent = False
    relay_verified = False
    if relay_url:
        headers = {"Content-Type": "application/json"}
        if relay_token:
            headers["Authorization"] = f"Bearer {relay_token}"
        payload = json.dumps({
            "mac": mac, "broadcast": broadcast, "port": port,
            "verify_host": verify_host, "verify_port": verify_port or (445 if _SYSTEM == "Windows" else 22),
            "verify_timeout_ms": verify_timeout_ms,
        }).encode("utf-8")
        req = urllib.request.Request(relay_url.rstrip("/") + "/wake", data=payload, headers=headers)
        from ..transport.link import open_direct  # bypass desktop proxies; relay is a private link
        try:
            with open_direct(req, timeout=max(8, verify_timeout_ms / 1000 + 5)) as resp:
                body = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            code = "relay_unauthorized" if exc.code in (401, 403) else f"relay_http_{exc.code}"
            return {"ok": False, "action": "wake", "mac": mac, "packet_sent": False,
                    "verified_online": None, "status": "relay_rejected",
                    "error": {"code": code, "message": f"Wake Relay rejected request: HTTP {exc.code}", "retryable": False}}
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"ok": False, "action": "wake", "mac": mac, "packet_sent": False,
                    "verified_online": None, "status": "relay_unreachable",
                    "error": {"code": "device_offline", "message": str(exc), "retryable": True}}
        sent = bool(body.get("packet_sent"))
        relay_verified = bool(body.get("verified_online"))
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.sendto(packet, (broadcast, port))
            sock.sendto(packet, ("<broadcast>", port))
        sent = True

    verified = relay_verified
    if verify_host and not relay_verified:
        verified = _probe_online(verify_host, verify_port if verify_port is not None else (445 if _SYSTEM == "Windows" else 22), verify_timeout_ms)
    honest_ok = sent and (verified if verify_host else True)
    out: dict[str, Any] = {
        "ok": honest_ok, "action": "wake", "mac": mac,
        "packet_sent": sent, "verified_online": verified if verify_host else None,
        "status": "verified_online" if verified else ("sent_unverified" if sent else "send_failed"),
        "note": "Magic packet sent is not proof of boot; set verify_host for heartbeat confirmation.",
    }
    if not honest_ok:
        out["error"] = {"code": "boot_unverified" if sent else "wake_failed",
                        "message": "magic packet sent but target did not come online before timeout",
                        "retryable": True}
    return out


def _run_power(args: list[str]) -> dict[str, Any]:
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=15)
        return {"ok": proc.returncode == 0, "action": "power", "command": args,
                "exit_code": proc.returncode, "stdout": proc.stdout.strip(), "stderr": proc.stderr.strip()}
    except (FileNotFoundError, subprocess.TimeoutExpired) as exc:
        return {"ok": False, "error": {"code": "power_failed", "message": str(exc)}}


def _cancel_power() -> dict[str, Any]:
    if _SYSTEM == "Windows":
        return _run_power(["shutdown", "/a"])
    if _SYSTEM in ("Linux", "Darwin"):
        pid = "/run/omnilink/power-delay.pid" if _SYSTEM == "Linux" else "/tmp/omnilink-power-delay.pid"
        try:
            with open(pid, encoding="utf-8") as fp:
                os_pid = int(fp.read().strip())
            import os
            os.kill(os_pid, 15)
            return {"ok": True, "action": "power_cancel", "pid": os_pid}
        except (OSError, ValueError) as exc:
            return {"ok": False, "error": {"code": "cancel_failed", "message": str(exc)}}
    return {"ok": False, "error": {"code": "unsupported", "message": "cancel not supported on this OS"}}


def shutdown(delay_sec: int = 0, reason: str = "OmniLink remote shutdown", cancel: bool = False) -> dict[str, Any]:
    if cancel:
        return _cancel_power()
    delay_sec = max(0, int(delay_sec))
    res: dict[str, Any]
    if _SYSTEM == "Windows":
        res = _run_power(["shutdown", "/s", "/t", str(delay_sec), "/c", reason[:120]])
    elif _SYSTEM == "Linux":
        res = _run_power(["shutdown", "-h", f"+{max(0, delay_sec // 60)}", reason[:120]])
    elif _SYSTEM == "Darwin":
        res = _run_power(["shutdown", "-h", f"+{max(0, delay_sec // 60)}"])
    else:
        return {"ok": False, "error": {"code": "unsupported_os", "message": _SYSTEM}}
    res["action"] = "shutdown"
    res["delay_sec"] = delay_sec
    if delay_sec > 0 and res.get("ok"):
        res["cancel_command"] = "shutdown(cancel=True) or cancel_task(task_id)"
    return res


def reboot(delay_sec: int = 0, reason: str = "OmniLink remote reboot", cancel: bool = False) -> dict[str, Any]:
    if cancel:
        return _cancel_power()
    delay_sec = max(0, int(delay_sec))
    res: dict[str, Any]
    if _SYSTEM == "Windows":
        res = _run_power(["shutdown", "/r", "/t", str(delay_sec), "/c", reason[:120]])
    elif _SYSTEM == "Linux":
        res = _run_power(["shutdown", "-r", f"+{max(0, delay_sec // 60)}", reason[:120]])
    elif _SYSTEM == "Darwin":
        res = _run_power(["shutdown", "-r", f"+{max(0, delay_sec // 60)}"])
    else:
        return {"ok": False, "error": {"code": "unsupported_os", "message": _SYSTEM}}
    res["action"] = "reboot"
    res["delay_sec"] = delay_sec
    if delay_sec > 0 and res.get("ok"):
        res["cancel_command"] = "reboot(cancel=True) or cancel_task(task_id)"
    return res


def sleep(delay_sec: int = 0) -> dict[str, Any]:
    res: dict[str, Any]
    if _SYSTEM == "Windows":
        res = _run_power(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"]) if delay_sec == 0 else {
            "ok": False, "error": {"code": "unsupported", "message": "delayed sleep not supported on Windows"}}
    elif _SYSTEM == "Linux":
        res = _run_power(["systemctl", "suspend"])
    elif _SYSTEM == "Darwin":
        res = _run_power(["pmset", "sleepnow"])
    else:
        return {"ok": False, "error": {"code": "unsupported_os", "message": _SYSTEM}}
    res["action"] = "sleep"
    return res
