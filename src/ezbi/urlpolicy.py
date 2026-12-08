"""Which URLs may be opened in a sandbox.

The URL is passed to the sandbox as one argv element (never through a shell), and the sandbox
re-checks the scheme. This module is the first gate: http(s) only, a real host, bounded length,
and a canonical re-serialisation so odd encodings do not reach Chromium's command line.
"""

from __future__ import annotations

from urllib.parse import urlsplit, urlunsplit

MAX_URL_LEN = 4096


class BadURL(ValueError):
    pass


def normalise(url: str) -> str:
    url = url.strip()
    if not url or len(url) > MAX_URL_LEN:
        raise BadURL("empty or too long")
    if any(ord(c) < 0x21 or ord(c) == 0x7F for c in url):
        raise BadURL("control characters or spaces")
    parts = urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise BadURL("only http and https URLs can be isolated")
    if not parts.hostname:
        raise BadURL("missing host")
    if parts.username or parts.password:
        # user:pass@host is a classic phishing disguise (https://bank.com@evil.example)
        raise BadURL("credentials in URL are not allowed")
    host = parts.hostname.encode("idna").decode("ascii") if not parts.hostname.isascii() else parts.hostname
    netloc = host if parts.port is None else f"{host}:{parts.port}"
    if ":" in host:  # IPv6 literal
        netloc = f"[{host}]" if parts.port is None else f"[{host}]:{parts.port}"
    return urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, parts.fragment))
