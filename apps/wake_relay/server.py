"""OmniLink always-on Wake Relay (deploy on Raspberry Pi / NAS / router in each target LAN).

Sends Layer-2 Wake-on-LAN magic packets locally and verifies boot via TCP/ICMP probe.
Reach it over Tailscale/WireGuard from anywhere; never expose to the public internet.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from omnilink.capabilities.power import _magic_packet  # noqa: E402
from omnilink.core.errors import constant_time_eq  # noqa: E402

TOKEN = os.environ.get("OMNILINK_RELAY_TOKEN", "")
HOST = os.environ.get("OMNILINK_RELAY_HOST", "127.0.0.1")
PORT = int(os.environ.get("OMNILINK_RELAY_PORT", "8766"))
MAX_BODY_BYTES = 4096


def send_magic_packet(packet: bytes, broadcast: str, port: int) -> None:
    """Send a Layer-2 magic packet on the relay's local segment."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, port))


class RelayHandler(BaseHTTPRequestHandler):
    def _json(self, code: int, payload: dict) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        # Fail closed: a Relay without a configured token must never accept /wake.
        if not TOKEN:
            return False
        return constant_time_eq(self.headers.get("Authorization", ""), f"Bearer {TOKEN}")

    def do_GET(self) -> None:
        if self.path == "/health":
            return self._json(200, {"ok": True, "service": "omnilink-wake-relay", "time": time.time()})
        return self._json(404, {"ok": False, "error": "not_found"})

    def do_POST(self) -> None:
        if not self._authorized():
            return self._json(401, {"ok": False, "error": "unauthorized"})
        if self.path != "/wake":
            return self._json(404, {"ok": False, "error": "not_found"})
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return self._json(400, {"ok": False, "error": "invalid_content_length"})
        if length < 0 or length > MAX_BODY_BYTES:
            return self._json(413, {"ok": False, "error": "payload_too_large"})
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            mac = body["mac"]
            broadcast = body.get("broadcast", "255.255.255.255")
            port = int(body.get("port", 9))
            packet = _magic_packet(mac)
            send_magic_packet(packet, broadcast, port)
            verified = False
            verify_host = body.get("verify_host")
            timeout_ms = int(body.get("verify_timeout_ms", 10000))
            if verify_host:
                deadline = time.monotonic() + timeout_ms / 1000
                while time.monotonic() < deadline:
                    try:
                        with socket.create_connection((verify_host, int(body.get("verify_port", 22))), timeout=0.5):
                            verified = True
                            break
                    except OSError:
                        time.sleep(0.5)
            return self._json(200, {
                "ok": True, "mac": mac, "packet_sent": True,
                "verified_online": verified, "sent_at": time.time(),
            })
        except Exception as exc:
            return self._json(400, {"ok": False, "error": type(exc).__name__, "message": str(exc)})


def main(argv: list[str] | None = None) -> None:
    global HOST, PORT, TOKEN
    parser = argparse.ArgumentParser(description="OmniLink always-on Wake-on-LAN relay")
    parser.add_argument("--host", default=HOST, help="bind address (default: OMNILINK_RELAY_HOST or 127.0.0.1)")
    parser.add_argument("--port", type=int, default=PORT, help="bind port (default: OMNILINK_RELAY_PORT or 8766)")
    parser.add_argument("--token", default=TOKEN, help="Bearer token (default: OMNILINK_RELAY_TOKEN; required for /wake)")
    parser.add_argument("--lang", default=None, help="interface language, e.g. zh-CN, en, ja")
    args = parser.parse_args(argv)
    HOST, PORT, TOKEN = args.host, args.port, args.token
    from omnilink.i18n import init_language, t  # noqa: E402
    init_language(args.lang)
    try:
        server = ThreadingHTTPServer((HOST, PORT), RelayHandler)
    except OSError as exc:
        print(f"[wake-relay] {t('relay.bind_failed', host=HOST, port=PORT, error=exc)}", flush=True)
        raise SystemExit(2) from exc
    print(f"[wake-relay] {t('relay.listening', host=HOST, port=PORT)}", flush=True)
    if not TOKEN:
        print(f"[wake-relay] {t('relay.fail_closed')}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
