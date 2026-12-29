"""OmniLink controlled-device Agent (Win/macOS/Linux).

Runs as a service/daemon on the controlled machine. Accepts authenticated,
HMAC-signed tool calls from a paired controller and executes them through the
exact same CapabilityKernel used by GUI and MCP.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import platform
import secrets
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

import psutil

from .core.audit import AuditLog
from .core.control_state import ControlState
from .core.identity import DeviceIdentity, PinPairing
from .core.kernel import MAX_CHAIN_HOPS, CapabilityKernel
from .core.models import PolicyLevel
from .core.policy import PolicyConfig, PolicyEngine

# Remote callers must never be able to change policy or kill the human control switch.
REMOTE_FORBIDDEN = {
    "approve_action", "set_policy", "pause_mcp", "resume_mcp", "stop_mcp",
    "reset_mcp", "pair_device", "register_device", "launch_engine",
}
PAIR_FILE = Path.home() / ".omnilink" / "agent_pairing.json"
MAX_RPC_BODY = 20 * 1024 * 1024
SIGN_MAX_SKEW_SEC = 300       # reject stale/future timestamps
NONCE_TTL_SEC = 600           # nonce replay cache window


def signature_payload(ts: str, nonce: str, body: bytes) -> bytes:
    """Canonical HMAC input shared by controller and agent."""
    return ts.encode("ascii") + b"." + nonce.encode("ascii") + b"." + body


class AgentState:
    def __init__(self, level: PolicyLevel, policy_file: str | None, token: str | None,
                 expose: bool = False) -> None:
        self.identity = DeviceIdentity()
        self.pairing = PinPairing()
        self.expose = expose
        cfg = PolicyConfig.from_yaml(policy_file) if policy_file else PolicyConfig(level=level)
        # Approval HMAC secret must be independent of the channel token: leaking one
        # credential must not also let a caller forge approvals or requestStates.
        self.approval_secret = secrets.token_urlsafe(32)
        self.kernel = CapabilityKernel(
            policy=PolicyEngine(
                cfg, approval_token=self.approval_secret,
                pending_file=Path.home() / ".omnilink" / "agent_pending_approvals.json",
            ),
            audit=AuditLog(cfg.audit_log_file, cfg.power_audit_log_file, cfg.retention_days, redact=cfg.redact),
            control_state=ControlState(Path.home() / ".omnilink" / "agent_control_state.json"),
        )
        self.local_device_id = self.kernel.local_device_id
        self.kernel.self_identity_id = self.identity.device_id
        self.channel_token = self._load_channel_token(token)
        self._auth_lock = threading.Lock()
        self._seen_nonces: dict[str, float] = {}

    def _load_channel_token(self, token: str | None) -> str:
        if token:
            return token
        if PAIR_FILE.exists():
            try:
                return json.loads(PAIR_FILE.read_text(encoding="utf-8")).get("channel_token", "")
            except (OSError, ValueError):
                pass
        return ""

    def is_authorized(self, headers: Any, body: bytes) -> bool:
        """Bearer + timestamped, single-use HMAC signature (fail-closed)."""
        if not self.channel_token:
            return False
        auth = headers.get("Authorization", "")
        if not hmac.compare_digest(auth, f"Bearer {self.channel_token}"):
            return False
        ts = headers.get("X-OmniLink-Ts", "")
        nonce = headers.get("X-OmniLink-Nonce", "")
        sig = headers.get("X-OmniLink-Sig", "")
        if not (ts and nonce and sig):
            return False
        try:
            timestamp = int(ts)
        except (TypeError, ValueError):
            return False
        if abs(time.time() - timestamp) > SIGN_MAX_SKEW_SEC:
            return False
        expected = hmac.new(self.channel_token.encode(), signature_payload(ts, nonce, body), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return False
        key = f"{ts}:{nonce}"
        with self._auth_lock:
            now = time.time()
            for seen_key, seen_at in list(self._seen_nonces.items()):
                if now - seen_at > NONCE_TTL_SEC:
                    self._seen_nonces.pop(seen_key, None)
            if key in self._seen_nonces:
                return False
            self._seen_nonces[key] = now
        return True


def make_handler(state: AgentState) -> type[BaseHTTPRequestHandler]:
    class AgentHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: Any) -> None:
            print(f"[omnilink-agent] {self.address_string()} {fmt % args}", file=sys.stderr)

        def _json(self, code: int, payload: dict[str, Any]) -> None:
            body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            if self.path == "/health":
                battery = psutil.sensors_battery()
                return self._json(200, {
                    "ok": True, "service": "omnilink-agent",
                    "device_id": state.identity.device_id,
                    "public_key": state.identity.public_key_hex,
                    "expose": state.expose,
                    "policy": state.kernel.policy.config.level.value,
                    "host": {
                        "os": platform.system(), "release": platform.release(),
                        "name": platform.node(), "python": platform.python_version(),
                        "cpu_percent": psutil.cpu_percent(interval=0.05),
                        "memory_percent": psutil.virtual_memory().percent,
                        "battery": int(battery.percent) if battery else None,
                    },
                    "capabilities": next(iter(state.kernel.devices.values())).capabilities.as_dict(),
                    "permissions": state.kernel.policy.config.permissions.as_dict(),
                })
            return self._json(404, {"ok": False, "error": {"code": "not_found", "message": self.path}})

        def do_POST(self) -> None:
            if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
                return self._json(400, {"ok": False, "error": {"code": "bad_request",
                                                                "message": "chunked requests are not accepted"}})
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                return self._json(400, {"ok": False, "error": {"code": "bad_request",
                                                                "message": "invalid Content-Length"}})
            if length < 0 or length > MAX_RPC_BODY:
                return self._json(413, {"ok": False, "error": {"code": "http_413",
                                                               "message": "request body too large"}})
            body = self.rfile.read(length) if length else b""
            if self.path == "/pair":
                try:
                    data = json.loads(body.decode("utf-8") or "{}")
                    pin = data.get("pin")
                    pairing_token = data.get("pairing_token", "")
                    ok, msg = state.pairing.verify(pairing_token, str(pin or ""), data.get("public_key", ""))
                    if not ok:
                        return self._json(403, {"ok": False, "error": {"code": "pairing_failed", "message": msg}})
                    channel_token = PinPairing.derive_channel_key(pairing_token, state.identity.public_key_hex)
                    state.channel_token = channel_token
                    PAIR_FILE.parent.mkdir(parents=True, exist_ok=True)
                    PAIR_FILE.write_text(json.dumps({
                        "channel_token": channel_token, "controller_public_key": data.get("public_key", ""),
                        "paired_at": time.time(),
                    }), encoding="utf-8")
                    try:
                        PAIR_FILE.chmod(0o600)
                    except OSError:
                        pass
                    return self._json(200, {"ok": True, "channel_token": channel_token,
                                            "agent": state.identity.pairing_payload()})
                except ValueError as exc:
                    return self._json(400, {"ok": False, "error": {"code": "bad_request", "message": str(exc)}})
            if self.path != "/rpc":
                return self._json(404, {"ok": False, "error": {"code": "not_found", "message": self.path}})
            if not state.is_authorized(self.headers, body):
                return self._json(401, {"ok": False, "error": {"code": "unauthorized", "message": "pairing token required"}})
            try:
                data = json.loads(body.decode("utf-8"))
                if not isinstance(data, dict):
                    return self._json(400, {"ok": False, "error": {"code": "bad_request", "message": "body must be a JSON object"}})
                tool = str(data.get("tool", ""))
                arguments = data.get("arguments") or {}
                if not isinstance(arguments, dict):
                    return self._json(400, {"ok": False, "error": {"code": "bad_request", "message": "arguments must be an object"}})
                if tool in REMOTE_FORBIDDEN:
                    return self._json(403, {"ok": False, "error": {"code": "permission_denied",
                                            "message": f"remote callers cannot invoke {tool}"}})
                requested = data.get("device_id")
                if requested is None or requested == "":
                    target = state.local_device_id
                elif isinstance(requested, str) and len(requested) <= 512:
                    parts = [p for p in requested.split("/") if p]
                    if (not parts or any(p in (".", "..") for p in parts)
                            or len(set(parts)) != len(parts)
                            or len(parts) - 1 > MAX_CHAIN_HOPS
                            or any(p in state.kernel._self_ids() for p in parts[1:])):
                        return self._json(400, {"ok": False, "error": {"code": "chain_loop",
                                                                        "message": "invalid or looping device_id path"}})
                    target = requested
                else:
                    return self._json(400, {"ok": False, "error": {"code": "bad_request",
                                                                    "message": "device_id must be a short string"}})
                result = state.kernel.call(tool, target, arguments, agent="paired-controller")
                return self._json(200, result)
            except (ValueError, UnicodeDecodeError) as exc:
                return self._json(400, {"ok": False, "error": {"code": "bad_request", "message": str(exc)}})

    return AgentHandler


def main() -> None:
    parser = argparse.ArgumentParser(description="OmniLink controlled-device agent")
    parser.add_argument("--host", default="127.0.0.1", help="bind address; use --expose to bind 0.0.0.0")
    parser.add_argument("--port", type=int, default=8767)
    parser.add_argument("--expose", action="store_true", help="listen on all interfaces (LAN/VPN only, never public internet)")
    parser.add_argument("--level", choices=["readonly", "supervised", "autonomous"], default="autonomous")
    parser.add_argument("--policy-file", default=None)
    parser.add_argument("--token", default=None, help="shared channel token (else read/generate local pairing secret)")
    args = parser.parse_args()

    host = "0.0.0.0" if args.expose else args.host
    state = AgentState(PolicyLevel(args.level), args.policy_file, args.token, args.expose)
    server = ThreadingHTTPServer((host, args.port), make_handler(state))
    print(f"[omnilink-agent] device_id={state.identity.device_id} listening on {host}:{args.port}", file=sys.stderr)
    print(f"[omnilink-agent] public_key={state.identity.public_key_hex}", file=sys.stderr)
    if not state.channel_token:
        issued = state.pairing.issue("local")
        print(f"[omnilink-agent] FIRST PAIRING PIN: {issued['pin']} (token {issued['pairing_token']})", file=sys.stderr)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()


if __name__ == "__main__":
    main()
