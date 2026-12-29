"""Ed25519 device identity and one-time PIN pairing (技术方案 §7)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .models import utc_now

IDENTITY_DIR = Path.home() / ".omnilink"


class DeviceIdentity:
    def __init__(self, path: str | Path | None = None) -> None:
        self.path = Path(path) if path else IDENTITY_DIR / "identity.pem"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        if self.path.exists():
            self._private = serialization.load_pem_private_key(self.path.read_bytes(), password=None)
        else:
            self._private = Ed25519PrivateKey.generate()
            self.path.write_bytes(self._private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ))
            try:
                self.path.chmod(0o600)
            except OSError:
                pass
        self._public: Ed25519PublicKey = self._private.public_key()
        self.public_key_hex = self._public.public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        ).hex()
        self.device_id = "dev-" + hashlib.sha256(self.public_key_hex.encode("ascii")).hexdigest()[:12]

    def sign(self, data: bytes) -> str:
        return self._private.sign(data).hex()

    @staticmethod
    def verify(public_key_hex: str, data: bytes, signature_hex: str) -> bool:
        try:
            key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
            key.verify(bytes.fromhex(signature_hex), data)
            return True
        except Exception:
            return False

    def pairing_payload(self) -> dict[str, Any]:
        return {
            "device_id": self.device_id,
            "public_key": self.public_key_hex,
            "created_at": utc_now(),
        }


class PinPairing:
    """Short-lived one-time 6-digit PIN bound to a pairing secret."""

    def __init__(self, secret: str | None = None, ttl_sec: int = 300, max_attempts: int = 5) -> None:
        self.secret = secret or secrets.token_urlsafe(32)
        self.ttl_sec = ttl_sec
        self.max_attempts = max_attempts
        self._pins: dict[str, tuple[str, float]] = {}
        self._attempts: dict[str, int] = {}

    def issue(self, peer_hint: str = "") -> dict[str, Any]:
        now = time.time()
        for token, (_, expires) in list(self._pins.items()):
            if expires <= now:
                self._pins.pop(token, None)
                self._attempts.pop(token, None)
        pin = f"{secrets.randbelow(1000000):06d}"
        token = secrets.token_urlsafe(24)
        expires = time.time() + self.ttl_sec
        self._pins[token] = (pin, expires)
        self._attempts.pop(token, None)
        return {"pin": pin, "pairing_token": token, "expires_at": expires, "peer_hint": peer_hint}

    def verify(self, pairing_token: str, pin: str, device_public_key: str = "") -> tuple[bool, str]:
        if not isinstance(pairing_token, str) or not isinstance(pin, str):
            return False, "pairing_token and pin must be strings"
        item = self._pins.get(pairing_token)
        if not item:
            return False, "unknown or already-used pairing_token"
        expected, expires = item
        if time.time() > expires:
            self._pins.pop(pairing_token, None)
            self._attempts.pop(pairing_token, None)
            return False, "pairing expired"
        if self._attempts.get(pairing_token, 0) >= self.max_attempts:
            self._pins.pop(pairing_token, None)
            self._attempts.pop(pairing_token, None)
            return False, "too many failed PIN attempts; pairing invalidated"
        # Compare raw bytes: compare_digest rejects non-ASCII str with TypeError,
        # which an attacker could trigger by sending a Unicode PIN.
        if not hmac.compare_digest(expected.encode("utf-8"), pin.encode("utf-8")):
            attempts = self._attempts.get(pairing_token, 0) + 1
            self._attempts[pairing_token] = attempts
            if attempts >= self.max_attempts:
                self._pins.pop(pairing_token, None)
                self._attempts.pop(pairing_token, None)
                return False, "too many failed PIN attempts; pairing invalidated"
            return False, f"invalid PIN ({attempts}/{self.max_attempts} attempts)"
        self._pins.pop(pairing_token, None)
        self._attempts.pop(pairing_token, None)
        return True, "paired"

    @staticmethod
    def derive_channel_key(pairing_token: str, shared_secret: str) -> str:
        return hmac.new(shared_secret.encode(), pairing_token.encode(), hashlib.sha256).hexdigest()
