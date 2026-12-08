"""Settings, read once from EZBI_* environment variables."""

from __future__ import annotations

import ipaddress
import os
from dataclasses import dataclass, field
from pathlib import Path


def _env(name: str, default: str) -> str:
    return os.environ.get(name, default)


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


def _list(name: str, default: str) -> list[str]:
    return [x.strip() for x in os.environ.get(name, default).split(",") if x.strip()]


@dataclass(frozen=True)
class Settings:
    home: Path = field(default_factory=lambda: Path(_env("EZBI_HOME", "/data")))
    sandbox_image: str = field(default_factory=lambda: _env("EZBI_SANDBOX_IMAGE", "ezbi-sandbox:latest"))
    # auto = gvisor when the runsc runtime is installed, else hardened. legacy = v1's flags (eval only).
    profile: str = field(default_factory=lambda: _env("EZBI_PROFILE", "auto"))
    seccomp_path: Path = field(
        default_factory=lambda: Path(_env("EZBI_SECCOMP", "/etc/ezbi/seccomp/chromium.json"))
    )
    apparmor_profile: str = field(default_factory=lambda: _env("EZBI_APPARMOR_PROFILE", "ezbi-sandbox"))
    gateway_container: str = field(default_factory=lambda: _env("EZBI_GATEWAY_CONTAINER", "ezbi-gateway"))
    egress_container: str = field(default_factory=lambda: _env("EZBI_EGRESS_CONTAINER", "ezbi-egress"))
    front_network: str = field(default_factory=lambda: _env("EZBI_FRONT_NETWORK", "ezbi-front"))
    session_pool: ipaddress.IPv4Network = field(
        default_factory=lambda: ipaddress.IPv4Network(_env("EZBI_SESSION_POOL", "10.231.0.0/16"))
    )

    max_sessions: int = field(default_factory=lambda: _int("EZBI_MAX_SESSIONS", 4))
    pool_size: int = field(default_factory=lambda: _int("EZBI_POOL_SIZE", 1))
    idle_timeout_s: int = field(default_factory=lambda: _int("EZBI_IDLE_TIMEOUT", 900))
    max_lifetime_s: int = field(default_factory=lambda: _int("EZBI_MAX_LIFETIME", 3600))
    disconnect_grace_s: int = field(default_factory=lambda: _int("EZBI_DISCONNECT_GRACE", 30))
    claim_timeout_s: int = field(default_factory=lambda: _int("EZBI_CLAIM_TIMEOUT", 60))
    creates_per_minute: int = field(default_factory=lambda: _int("EZBI_CREATES_PER_MINUTE", 12))

    default_width: int = field(default_factory=lambda: _int("EZBI_WIDTH", 1280))
    default_height: int = field(default_factory=lambda: _int("EZBI_HEIGHT", 800))
    memory: str = field(default_factory=lambda: _env("EZBI_SANDBOX_MEMORY", "1g"))
    cpus: float = field(default_factory=lambda: float(_env("EZBI_SANDBOX_CPUS", "4")))
    pids: int = field(default_factory=lambda: _int("EZBI_SANDBOX_PIDS", 512))

    # Threat-feed downloads (URLhaus, OpenPhish) and RDAP domain-age lookups from the gateway.
    risk_lookups: bool = field(default_factory=lambda: _env("EZBI_RISK_LOOKUPS", "1") == "1")

    port: int = field(default_factory=lambda: _int("EZBI_PORT", 8000))
    # Host header allowlist: blocks DNS-rebinding pages from talking to the local API.
    allowed_hosts: list[str] = field(
        default_factory=lambda: _list("EZBI_ALLOWED_HOSTS", "localhost:8000,127.0.0.1:8000")
    )
    # WebSocket Origin allowlist (prefix match). Default: any Chrome extension.
    allowed_origins: list[str] = field(
        default_factory=lambda: _list("EZBI_ALLOWED_ORIGINS", "chrome-extension://")
    )

    @property
    def api_key_path(self) -> Path:
        return self.home / "api_key"

    @property
    def audit_path(self) -> Path:
        return self.home / "audit.jsonl"
