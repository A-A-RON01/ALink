"""Third security audit round: information disclosure, input hardening, file bounds."""

from __future__ import annotations

import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from omnilink import agent as agent_mod
from omnilink.agent import AgentState, make_handler, signature_payload
from omnilink.capabilities import clipboard, exec as exec_cap, fs as fs_cap
from omnilink.core.errors import constant_time_eq
from omnilink.core.identity import PinPairing
from omnilink.core.kernel import CapabilityKernel, RPC_AGENT
from omnilink.core.models import PolicyLevel
from omnilink.core.policy import PolicyConfig, PolicyEngine, is_sensitive_path
from omnilink.transport import android_adb, ios_coredev
from omnilink.transport.discovery import safe_device_slug, start_responder


@pytest.fixture
def agent(tmp_path):
    state = AgentState(PolicyLevel.AUTONOMOUS, None, "round3-channel-token-0123456789", expose=True)
    server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(state))
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield state, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()
    thread.join(timeout=2)


def _get(url, headers=None):
    req = urllib.request.Request(url, headers=headers or {})
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _post(url, payload, headers=None):
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), headers=headers or {"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def _signed(state, body=b""):
    import hashlib, hmac, secrets, time
    ts, nonce = str(int(time.time())), secrets.token_urlsafe(12)
    return {"Authorization": f"Bearer {state.channel_token}", "X-OmniLink-Ts": ts, "X-OmniLink-Nonce": nonce,
            "X-OmniLink-Sig": hmac.new(state.channel_token.encode(), signature_payload(ts, nonce, body), hashlib.sha256).hexdigest()}


# ---- Agent /health disclosure ----
def test_health_hides_host_details_without_signature(agent):
    state, url = agent
    public = _get(url + "/health")
    assert public["ok"] and public["device_id"] == state.identity.device_id and public["public_key"]
    assert "host" not in public and "permissions" not in public and "policy" not in public and "capabilities" not in public
    full = _get(url + "/health", headers=_signed(state))
    assert full["host"]["os"] and full["permissions"] and full["policy"] == "autonomous"


# ---- Non-ASCII credentials must yield 401/403, never a 500 ----
def test_agent_authorization_header_with_unicode_is_rejected(agent):
    state, url = agent
    code, body = _post(url + "/rpc", {"tool": "get_device_info", "arguments": {}},
                       headers={"Authorization": "Bearer tökén-with-ünicode", "Content-Type": "application/json"})
    assert code == 401 and body["error"]["code"] == "unauthorized"


def test_signed_request_with_unicode_headers_is_rejected(agent):
    import socket
    state, url = agent
    headers = _signed(state)
    headers["X-OmniLink-Nonce"] = "日本語"
    # urllib refuses non-latin-1 headers on the client side; craft the raw request.
    host, port = url.split("//")[1].split(":")
    raw = "POST /rpc HTTP/1.1\r\nHost: %s:%s\r\nContent-Type: application/json\r\nContent-Length: 2\r\n" % (host, port)
    raw += "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    raw += "\r\n{}"
    with socket.create_connection((host, int(port)), timeout=5) as sock:
        sock.sendall(raw.encode("utf-8"))
        data = sock.recv(4096).decode("utf-8", "replace")
    assert data.startswith("HTTP/1.0 401") or data.startswith("HTTP/1.1 401")


def test_nonce_cache_is_bounded(agent):
    state, _ = agent
    for i in range(agent_mod.MAX_NONCE_CACHE + 10):
        state._remember_nonce(f"1:n{i}", 1.0)
    assert len(state._seen_nonces) <= agent_mod.MAX_NONCE_CACHE


def test_pin_pairing_unicode_pin_is_plain_mismatch():
    pairing = PinPairing()
    issued = pairing.issue("test")
    ok, msg = pairing.verify(issued["pairing_token"], "日本語のPIN")
    assert ok is False and "invalid PIN" in msg
    ok, msg = pairing.verify(issued["pairing_token"], issued["pin"])
    assert ok


def test_pair_endpoint_rejects_non_string_token(agent):
    state, url = agent
    code, body = _post(url + "/pair", {"pairing_token": ["not", "a", "string"], "pin": "000000", "public_key": "ab" * 32})
    assert code == 400 and body["error"]["code"] == "bad_request"


def test_pair_endpoint_unicode_pin_is_forbidden_not_crash(agent):
    state, url = agent
    issued = state.pairing.issue("x")
    code, body = _post(url + "/pair", {"pairing_token": issued["pairing_token"], "pin": "ノンピン", "public_key": "ab" * 32})
    assert code == 403 and body["error"]["code"] == "pairing_failed"


def test_constant_time_eq_tolerates_unicode():
    assert constant_time_eq("abc", "abc") and not constant_time_eq("äbc", "abc") and not constant_time_eq(None, "x")


# ---- RPC-only transfer tools are unreachable for MCP / GUI callers ----
def test_rpc_only_tools_rejected_for_local_callers():
    kernel = CapabilityKernel(policy=PolicyEngine(PolicyConfig(level=PolicyLevel.AUTONOMOUS)))
    for caller in ("mcp-client", "gui", "mcp-batch"):
        res = kernel.call("fs_put", None, {"path": "/tmp/x", "data_base64": "YQ=="}, agent=caller)
        assert res["ok"] is False and res["error"]["code"] == "policy_denied"
    assert kernel.call("fs_fetch", None, {"path": "C:/Windows/win.ini"}, agent=RPC_AGENT)["ok"]


# ---- fs hardening ----
def test_fs_sensitive_paths_denied_even_without_sandbox(tmp_path):
    kernel = CapabilityKernel(policy=PolicyEngine(PolicyConfig(level=PolicyLevel.AUTONOMOUS)))
    home = Path.home()
    for candidate in (home / ".ssh" / "id_ed25519", home / ".bashrc", home / ".omnilink" / "approval_token"):
        assert is_sensitive_path(candidate)
        res = kernel.call("fs_read", None, {"path": str(candidate)})
        assert res["ok"] is False and res["error"]["code"] == "policy_denied"
        res = kernel.call("fs_write", None, {"path": str(candidate), "content": "x"})
        assert res["ok"] is False and res["error"]["code"] == "policy_denied"
    # Ordinary files stay readable
    probe = tmp_path / "note.txt"
    probe.write_text("hello", encoding="utf-8")
    assert kernel.call("fs_read", None, {"path": str(probe)})["text"] == "hello"


def test_fs_read_is_bounded_and_validates_encoding(tmp_path):
    big = tmp_path / "big.bin"
    big.write_bytes(b"\xff" * (3 * 1024 * 1024))
    res = fs_cap.fs_read(str(big), max_bytes=100)
    assert res["ok"] and res["encoding"] == "base64" and len(res["base64"]) == 136  # 100 bytes -> 136 b64 chars
    probe = tmp_path / "x.txt"
    res = fs_cap.fs_read(str(probe), encoding="no-such-codec")
    assert res["ok"] is False and res["error"]["code"] == "invalid_encoding"
    probe.write_text("ok", encoding="utf-8")
    assert fs_cap.fs_read(str(probe), max_bytes=10**9)["text"] == "ok"  # cap applied silently

def test_fs_write_is_atomic_and_preserves_old_content_on_failure(tmp_path):
    target = tmp_path / "cfg.ini"
    target.write_text("old", encoding="utf-8")
    res = fs_cap.fs_write(str(target), "new", create_backup=True)
    assert res["ok"] and target.read_text(encoding="utf-8") == "new" and res["backup"].endswith(".bak")
    bad = fs_cap.fs_write(str(tmp_path / "dir"), "x", encoding="nope")
    assert bad["ok"] is False and bad["error"]["code"] == "invalid_encoding"
    assert not list(tmp_path.glob(".omnilink-*"))  # no temp files left behind


def test_fs_put_verifies_checksum(tmp_path):
    import base64
    good = fs_cap.fs_put(str(tmp_path / "a.bin"), base64.b64encode(b"payload").decode(), "sha256-of-nothing")
    assert good["ok"] is False and good["error"]["code"] == "checksum_mismatch"
    import hashlib
    ok = fs_cap.fs_put(str(tmp_path / "a.bin"), base64.b64encode(b"payload").decode(), hashlib.sha256(b"payload").hexdigest())
    assert ok["ok"] and (tmp_path / "a.bin").read_bytes() == b"payload"
    assert fs_cap.fs_put("not-base64!!", "x", None)["ok"] is False


def test_fs_fetch_refuses_oversized_files(tmp_path):
    big = tmp_path / "big.bin"
    big.write_bytes(b"x" * 2048)
    res = fs_cap.fs_fetch(str(big), max_bytes=1024)
    assert res["ok"] is False and res["error"]["code"] == "file_too_large"


# ---- exec output decoding ----
def test_exec_decodes_locale_output(monkeypatch):
    gbk = "中文输出".encode("gbk")
    monkeypatch.setenv("OMNILINK_OUTPUT_ENCODING", "")
    monkeypatch.setattr(exec_cap.locale, "getpreferredencoding", lambda do_setlocale=False: "gbk")
    assert exec_cap._decode_output(gbk) == "中文输出"
    assert exec_cap._decode_output("utf8 中文".encode("utf-8")) == "utf8 中文"
    assert exec_cap._decode_output(b"\xff\xfe") != ""  # never raises
    monkeypatch.setenv("OMNILINK_OUTPUT_ENCODING", "ascii")
    assert exec_cap._decode_output("abc".encode()) == "abc"


# ---- Android adb hardening ----
def test_adb_type_text_quotes_shell_metacharacters():
    sent = []
    class FakeCompleted:
        returncode, stdout, stderr = 0, "", ""
    def fake_run(serial, args, timeout=20, binary=False):
        sent.append(args)
        return FakeCompleted()
    import types
    monkey = types.SimpleNamespace()
    dev = types.SimpleNamespace(metadata={}, address="127.0.0.1")
    import omnilink.transport.android_adb as adb
    original = adb.adb_run
    adb.adb_run = fake_run
    try:
        res = adb.execute_adb_tool(dev, "type_text", {"text": "a; reboot"})
        assert res["ok"] and sent[-1] == ["shell", "input text 'a;%sreboot'"]
        assert adb.execute_adb_tool(dev, "type_text", {"text": "line1\nline2"})["error"]["code"] == "invalid_arguments"
        assert adb.execute_adb_tool(dev, "type_text", {"text": "x" * 2001})["error"]["code"] == "invalid_arguments"
    finally:
        adb.adb_run = original


def test_adb_rejects_option_like_serials():
    assert android_adb.safe_serial("ABC123") == "ABC123"
    assert android_adb.safe_serial("192.168.1.5:5555") == "192.168.1.5:5555"
    for bad in ("--force", "-s", "a b", "", None):
        assert android_adb.safe_serial(bad) is None


def test_quote_remote_round_trip():
    assert android_adb.quote_remote("it's") == "'it'\\''s'"


def test_discovery_slug_sanitizes_external_serials():
    assert safe_device_slug("serial/../x:1") == "serial-..-x-1"
    assert safe_device_slug("--evil") == "evil"


# ---- iOS screenshot writes only into a private temp dir ----
def test_ios_capture_ignores_caller_output_path(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ios_coredev, "_which", lambda *names: "idevicescreenshot")
    from PIL import Image
    def fake_run(cmd, timeout=20, binary=False):
        calls.append(cmd)
        Image.new("RGB", (4, 3)).save(cmd[-1])
        return type("R", (), {"returncode": 0, "stdout": "", "stderr": ""})()
    monkeypatch.setattr(ios_coredev, "_run", fake_run)
    evil = tmp_path / "evil.png"
    res = ios_coredev.execute_coredev_tool(None, "capture_screen", {"output": str(evil)})
    assert res["ok"] and res["viewport"]["width"] == 4
    assert not evil.exists() and not Path(calls[0][-1]).exists()  # temp copy removed


# ---- Responder opt-out ----
def test_discovery_responder_can_be_disabled(monkeypatch):
    monkeypatch.setenv("OMNILINK_DISCOVERABLE", "0")
    assert start_responder() is False


# ---- Clipboard robustness ----
def test_clipboard_image_rejects_invalid_base64():
    res = clipboard.set_clipboard_image("not base64 !!!")
    assert res["ok"] is False and res["error"]["code"] == "invalid_image"
