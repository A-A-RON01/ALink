"""Streamable HTTP security baseline for OmniLink MCP (技术方案 §6.2 / MCP §6).

Bearer token (256-bit, rotatable), Origin validation against DNS rebinding,
1 MiB request body limit, concurrency <= 4, protocol version header acceptance.
"""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from starlette.responses import JSONResponse

from .core.errors import constant_time_eq

HTTP_TOKEN_FILE = Path.home() / ".omnilink" / "http_token"
MAX_BODY_BYTES = 1024 * 1024
MAX_CONCURRENT = 4
ALLOWED_PROTOCOLS = {"2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"}


def load_or_create_http_token(explicit: str | None = None) -> str:
    if explicit:
        return explicit
    if os.environ.get("OMNILINK_MCP_TOKEN"):
        return os.environ["OMNILINK_MCP_TOKEN"]
    HTTP_TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    if HTTP_TOKEN_FILE.exists():
        token = HTTP_TOKEN_FILE.read_text(encoding="utf-8").strip()
        if token:
            return token
    token = secrets.token_urlsafe(32)  # 256-bit entropy
    HTTP_TOKEN_FILE.write_text(token, encoding="utf-8")
    try:
        HTTP_TOKEN_FILE.chmod(0o600)
    except OSError:
        pass
    return token


class SecurityMiddleware:
    """Pure ASGI middleware to avoid buffering SSE/Streamable HTTP bodies."""

    def __init__(
        self, app: Any, token_provider: Any, allowed_origins: list[str] | None = None,
        max_body: int = MAX_BODY_BYTES, max_concurrent: int = MAX_CONCURRENT,
    ) -> None:
        self.app = app
        self.token_provider = token_provider
        self.allowed_origins = set(allowed_origins or [])
        self.max_body = max_body
        self.semaphore = asyncio.Semaphore(max_concurrent)

    async def _reject(self, send: Any, code: int, message: str) -> None:
        body = json.dumps({"ok": False, "error": {"code": f"http_{code}", "message": message}}).encode("utf-8")
        await send({"type": "http.response.start", "status": code, "headers": [
            (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
        ]})
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = {k.lower(): v for k, v in scope.get("headers", [])}
        path = scope.get("path", "")
        if path == "/health":
            return await JSONResponse({"ok": True, "service": "omnilink-mcp"})(scope, receive, send)

        token = self.token_provider()
        auth = headers.get(b"authorization", b"").decode("latin-1")
        if not constant_time_eq(auth, f"Bearer {token}"):
            return await self._reject(send, 401, "valid Bearer token required")

        origin = headers.get(b"origin", b"").decode("latin-1")
        if origin:
            host = headers.get(b"host", b"").decode("latin-1")
            same_origin = origin in (f"http://{host}", f"https://{host}")
            if not same_origin and origin not in self.allowed_origins:
                return await self._reject(send, 403, "origin not allowed (DNS rebinding protection)")

        proto = headers.get(b"mcp-protocol-version", b"").decode("latin-1")
        if proto and proto not in ALLOWED_PROTOCOLS:
            return await self._reject(send, 400, f"unsupported MCP-Protocol-Version: {proto}")

        try:
            length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            return await self._reject(send, 400, "invalid Content-Length")
        if length < 0:
            return await self._reject(send, 400, "invalid Content-Length")
        if length > self.max_body:
            return await self._reject(send, 413, "request body exceeds 1 MiB")
        # Chunked requests have no declared length; reject rather than letting an
        # unbounded stream reach the inner ASGI app.
        if "chunked" in headers.get(b"transfer-encoding", b"").decode("latin-1").lower():
            return await self._reject(send, 413, "chunked request bodies are not accepted")

        if self.semaphore.locked():
            return await self._reject(send, 429, "max_concurrent_calls reached")
        await self.semaphore.acquire()
        try:
            await self.app(scope, receive, send)
        finally:
            self.semaphore.release()


def build_http_app(mcp: Any, bearer_token: str | None = None,
                   allowed_origins: list[str] | None = None) -> Any:
    token = load_or_create_http_token(bearer_token)
    app = mcp.streamable_http_app(
        stateless_http=True,
        max_request_body_size=MAX_BODY_BYTES,
        host="127.0.0.1",
    )
    return SecurityMiddleware(app, lambda: load_or_create_http_token(token),
                              allowed_origins=allowed_origins)


def run_http(mcp: Any, host: str = "127.0.0.1", port: int = 8765, bearer_token: str | None = None) -> None:
    import uvicorn
    token = load_or_create_http_token(bearer_token)
    app = build_http_app(mcp, token)
    print(f"[omnilink] Streamable HTTP endpoint: http://{host}:{port}/mcp", file=sys.stderr)
    if host not in ("127.0.0.1", "localhost", "::1"):
        print("[omnilink] WARNING: non-loopback bind; ensure TLS reverse proxy + network ACL", file=sys.stderr)
    print(f"[omnilink] HUMAN HTTP Bearer token (rotatable via {HTTP_TOKEN_FILE}): {token}", file=sys.stderr)
    uvicorn.Server(uvicorn.Config(app, host=host, port=port, log_config=None)).serve()
