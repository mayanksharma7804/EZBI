"""API key for the extension, and short-lived single-use tokens for the VNC stream.

Why both: the REST API is called from the extension's service worker, which can send an
`Authorization` header. A browser WebSocket cannot set headers, so the viewer gets a stream
token (HMAC, 60 s, single use) in the URL instead; a leaked token is useless after one connect.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from pathlib import Path


def load_or_create_api_key(path: Path) -> str:
    if path.exists():
        return path.read_text(encoding="utf-8").strip()
    path.parent.mkdir(parents=True, exist_ok=True)
    key = secrets.token_urlsafe(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(key + "\n")
    return key


def check_bearer(header: str | None, api_key: str) -> bool:
    if not header or not header.startswith("Bearer "):
        return False
    return hmac.compare_digest(header[7:].strip().encode(), api_key.encode())


class StreamTokens:
    def __init__(self, ttl_s: int = 60, secret: bytes | None = None) -> None:
        self.ttl_s = ttl_s
        self._secret = secret or secrets.token_bytes(32)
        self._used: dict[str, float] = {}  # nonce -> expiry

    def _mac(self, payload: str) -> str:
        return hmac.new(self._secret, payload.encode(), hashlib.sha256).hexdigest()[:32]

    def issue(self, session_id: str, now: float | None = None) -> str:
        exp = int((now or time.time()) + self.ttl_s)
        nonce = secrets.token_hex(8)
        payload = f"{session_id}.{exp}.{nonce}"
        return f"{exp}.{nonce}.{self._mac(payload)}"

    def redeem(self, session_id: str, token: str, now: float | None = None) -> bool:
        """Valid, unexpired, for this session, and never redeemed before."""
        now = now or time.time()
        self._used = {n: e for n, e in self._used.items() if e > now}
        try:
            exp_s, nonce, mac = token.split(".")
            exp = int(exp_s)
        except ValueError:
            return False
        if exp < now or nonce in self._used:
            return False
        if not hmac.compare_digest(mac, self._mac(f"{session_id}.{exp}.{nonce}")):
            return False
        self._used[nonce] = exp
        return True
