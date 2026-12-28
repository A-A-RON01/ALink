"""Streamable HTTP security baseline tests (Bearer, Origin, body limit, concurrency, protocol header)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink import mcp_http
from omnilink.mcp_http import SecurityMiddleware

TOKEN = "test-bearer-token-0123456789abcdef"


class _Inner:
    def __init__(self) -> None:
        self.called = 0

    async def __call__(self, scope, receive, send) -> None:
        self.called += 1
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json")]})
        await send({"type": "http.response.body", "body": b'{"inner":true}'})


def _call(mw: SecurityMiddleware, headers: dict[str, str] | None = None, path: str = "/mcp") -> tuple[int, bytes]:
    sent: dict = {"body": b""}

    async def send(message: dict) -> None:
        if message["type"] == "http.response.start":
            sent["status"] = message["status"]
        elif message["type"] == "http.response.body":
            sent["body"] += message.get("body", b"")

    async def receive() -> dict:
        return {"type": "http.request", "body": b"{}", "more_body": False}

    scope = {
        "type": "http", "method": "POST", "path": path, "headers": [
            (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
        ],
    }
    asyncio.run(mw(scope, receive, send))
    return sent.get("status", 0), sent["body"]


def _mw(inner: _Inner, **kwargs) -> SecurityMiddleware:
    return SecurityMiddleware(inner, lambda: TOKEN, **kwargs)


def test_health_open_and_auth_required():
    inner = _Inner()
    mw = _mw(inner)
    code, body = _call(mw, path="/health")
    assert code == 200 and json.loads(body)["service"] == "omnilink-mcp" and inner.called == 0

    code, _ = _call(mw, {})
    assert code == 401 and inner.called == 0
    code, _ = _call(mw, {"Authorization": "Bearer wrong"})
    assert code == 401 and inner.called == 0
    code, _ = _call(mw, {"Authorization": f"Bearer {TOKEN}"})
    assert code == 200 and inner.called == 1


def test_origin_protocol_and_body_limits():
    inner = _Inner()
    mw = _mw(inner, allowed_origins=["https://ok.example"])
    ok_headers = {"Authorization": f"Bearer {TOKEN}", "Host": "127.0.0.1:8765"}

    # Cross-origin is rejected (DNS rebinding), same-origin and allowlisted origins pass.
    code, _ = _call(mw, ok_headers | {"Origin": "http://evil.example"})
    assert code == 403
    code, _ = _call(mw, ok_headers | {"Origin": "http://127.0.0.1:8765"})
    assert code == 200
    code, _ = _call(mw, ok_headers | {"Origin": "https://ok.example"})
    assert code == 200

    # Protocol version header validation.
    code, _ = _call(mw, ok_headers | {"MCP-Protocol-Version": "1999-01-01"})
    assert code == 400
    code, _ = _call(mw, ok_headers | {"MCP-Protocol-Version": "2026-07-28"})
    assert code == 200

    # 1 MiB body limit via Content-Length.
    code, body = _call(mw, ok_headers | {"Content-Length": str(mcp_http.MAX_BODY_BYTES + 1)})
    assert code == 413 and "1 MiB" in json.loads(body)["error"]["message"]
    code, _ = _call(mw, ok_headers | {"Content-Length": "not-a-number"})
    assert code == 400
    code, _ = _call(mw, ok_headers | {"Content-Length": "-1"})
    assert code == 400
    code, body = _call(mw, ok_headers | {"Transfer-Encoding": "chunked", "Content-Length": "0"})
    assert code == 413 and "chunked" in json.loads(body)["error"]["message"]


def test_concurrency_limit_and_release():
    inner = _Inner()
    mw = _mw(inner, max_concurrent=1)
    headers = {"Authorization": f"Bearer {TOKEN}"}
    code, _ = _call(mw, headers)
    assert code == 200 and mw.semaphore._value == 1  # released after request

    async def _saturate():
        await mw.semaphore.acquire()
        try:
            sent: dict = {"body": b""}

            async def send(message):
                if message["type"] == "http.response.start":
                    sent["status"] = message["status"]
                elif message["type"] == "http.response.body":
                    sent["body"] += message.get("body", b"")

            async def receive():
                return {"type": "http.request", "body": b"", "more_body": False}

            scope = {"type": "http", "method": "POST", "path": "/mcp", "headers": [
                (b"authorization", f"Bearer {TOKEN}".encode()), (b"content-length", b"0")]}
            await mw(scope, receive, send)
            return sent["status"], sent["body"]
        finally:
            mw.semaphore.release()

    status, body = asyncio.run(_saturate())
    assert status == 429 and "max_concurrent" in json.loads(body)["error"]["message"]


def test_http_token_persistence(tmp_path, monkeypatch):
    monkeypatch.setattr(mcp_http, "HTTP_TOKEN_FILE", tmp_path / "http_token")
    monkeypatch.delenv("OMNILINK_MCP_TOKEN", raising=False)
    token = mcp_http.load_or_create_http_token()
    assert len(token) >= 32
    assert (tmp_path / "http_token").read_text(encoding="utf-8").strip() == token
    assert mcp_http.load_or_create_http_token() == token
    assert mcp_http.load_or_create_http_token("explicit") == "explicit"
    monkeypatch.setenv("OMNILINK_MCP_TOKEN", "env-token")
    assert mcp_http.load_or_create_http_token() == "env-token"
