"""Egress proxy: the sandbox's only way out.

Each sandbox sits on its own `internal` Docker network with no route anywhere. Chromium is
started with `--proxy-server` pointing here, so every HTTP(S) request arrives as either
`CONNECT host:port` or an absolute-form `GET http://host/...`. For each one the proxy:

1. allows only the configured ports (80, 443 by default);
2. resolves the name itself and refuses if ANY address is not globally routable
   (private, loopback, link-local such as 169.254.169.254 cloud metadata, CGNAT, multicast,
   reserved, IPv4-mapped forms of those), so a page cannot reach the LAN, the host, other
   sandboxes or the EZBI gateway;
3. connects to the address it vetted (not a second lookup), which defeats DNS rebinding;
4. logs one JSON line per connection to stdout (the gateway reads it with `docker logs`).

It never sees HTTPS content: CONNECT is a blind byte pipe, so there is no TLS interception.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import socket
import sys
import time
from collections import defaultdict
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass, field

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address
Resolver = Callable[[str, int], Awaitable[list[str]]]

MAX_HEAD = 16 * 1024
HOP_BY_HOP = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
}


@dataclass
class Policy:
    ports: frozenset[int] = frozenset({80, 443})
    # Explicit exceptions (used by the evaluation harness for its own test server).
    allow_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    max_conns_per_source: int = 128
    connect_timeout_s: float = 10.0
    idle_timeout_s: float = 300.0

    def ip_allowed(self, ip: IPAddress) -> bool:
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        if any(ip in net for net in self.allow_nets):
            return True
        return ip.is_global and not ip.is_multicast

    @classmethod
    def from_env(cls) -> Policy:
        ports = os.environ.get("EZBI_EGRESS_PORTS", "80,443")
        allow = os.environ.get("EZBI_EGRESS_ALLOW", "")
        return cls(
            ports=frozenset(int(p) for p in ports.split(",") if p.strip()),
            allow_nets=tuple(ipaddress.ip_network(n.strip()) for n in allow.split(",") if n.strip()),
        )


@dataclass
class Decision:
    allowed: bool
    reason: str
    ip: str | None = None
    resolved: list[str] = field(default_factory=list)


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    out: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in out:
            out.append(addr)
    return out


async def decide(host: str, port: int, policy: Policy, resolve: Resolver = system_resolver) -> Decision:
    if port not in policy.ports:
        return Decision(False, "port_not_allowed")
    host = host.strip("[]").rstrip(".").lower()
    if not host:
        return Decision(False, "empty_host")
    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is None and _looks_numeric(host):
        # 2130706433, 0x7f.1, 127.1: inet_aton shorthands that resolvers turn into IPs
        return Decision(False, "numeric_host_shorthand")
    if literal is not None:
        addrs = [str(literal)]
    else:
        try:
            addrs = await resolve(host, port)
        except (OSError, UnicodeError):
            return Decision(False, "dns_failure")
        if not addrs:
            return Decision(False, "dns_failure")
    for a in addrs:
        if not policy.ip_allowed(ipaddress.ip_address(a.split("%")[0])):
            return Decision(False, "non_public_address", ip=a, resolved=addrs)
    return Decision(True, "ok", ip=addrs[0], resolved=addrs)


def connect_order(addrs: list[str]) -> list[str]:
    """IPv4 first: hosts and containers often have no IPv6 route even when DNS returns AAAA."""
    return sorted(addrs, key=lambda a: ":" in a)


def _looks_numeric(host: str) -> bool:
    labels = host.split(".")
    return all(lbl and (lbl.isdigit() or lbl.lower().startswith("0x")) for lbl in labels)


def parse_head(head: bytes) -> tuple[str, str, str, list[tuple[str, str]]]:
    lines = head.decode("latin-1").split("\r\n")
    method, target, version = lines[0].split(" ", 2)
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, _, value = line.partition(":")
        headers.append((name.strip(), value.strip()))
    return method.upper(), target, version, headers


def split_hostport(authority: str, default_port: int) -> tuple[str, int]:
    if authority.startswith("["):
        host, _, rest = authority[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") else default_port
        return host, port
    if authority.count(":") == 1:
        host, port_s = authority.split(":")
        return host, int(port_s)
    return authority, default_port


def rewrite_absolute(
    method: str, target: str, version: str, headers: Iterable[tuple[str, str]]
) -> tuple[str, int, bytes]:
    """absolute-form `GET http://h:p/x` -> (host, port, origin-form request head)."""
    if not target.lower().startswith("http://"):
        raise ValueError("only http:// absolute-form is proxied without CONNECT")
    rest = target[7:]
    authority, slash, path = rest.partition("/")
    host, port = split_hostport(authority, 80)
    lines = [f"{method} /{path if slash else ''} {version}"]
    for name, value in headers:
        if name.lower() not in HOP_BY_HOP:
            lines.append(f"{name}: {value}")
    lines.append("Connection: close")
    return host, port, ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")


class EgressProxy:
    def __init__(self, policy: Policy, resolve: Resolver = system_resolver, log=None) -> None:
        self.policy = policy
        self.resolve = resolve
        self.log = log or self._stdout_log
        self.active: dict[str, int] = defaultdict(int)

    @staticmethod
    def _stdout_log(event: dict) -> None:
        sys.stdout.write(json.dumps(event, separators=(",", ":")) + "\n")
        sys.stdout.flush()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        src = peer[0] if peer else "?"
        t0 = time.time()
        event: dict = {"ts": round(t0, 3), "src": src, "kind": "egress"}
        self.active[src] += 1
        try:
            if self.active[src] > self.policy.max_conns_per_source:
                event.update(decision="deny", reason="too_many_connections")
                await self._reply(writer, 429, "Too Many Connections")
                return
            try:
                head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=30)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError):
                event.update(decision="deny", reason="bad_request")
                return
            if len(head) > MAX_HEAD:
                event.update(decision="deny", reason="head_too_large")
                await self._reply(writer, 431, "Request Header Fields Too Large")
                return
            try:
                method, target, version, headers = parse_head(head)
                if method == "CONNECT":
                    host, port = split_hostport(target, 443)
                    payload = b""
                else:
                    host, port, payload = rewrite_absolute(method, target, version, headers)
            except (ValueError, IndexError):
                event.update(decision="deny", reason="bad_request")
                await self._reply(writer, 400, "Bad Request")
                return
            event.update(method=method, host=host, port=port)

            d = await decide(host, port, self.policy, self.resolve)
            event.update(ip=d.ip, reason=d.reason)
            if not d.allowed:
                event["decision"] = "deny"
                await self._reply(writer, 403, "Forbidden by EZBI egress policy")
                return
            conn = await self._connect_any(connect_order(d.resolved), port)
            if conn is None:
                event.update(decision="error", reason="connect_failed")
                await self._reply(writer, 502, "Bad Gateway")
                return
            up_r, up_w, event["ip"] = conn
            event["decision"] = "allow"
            if method == "CONNECT":
                writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                await writer.drain()
            else:
                up_w.write(payload)
                await up_w.drain()
            up, down = await asyncio.gather(
                self._pipe(reader, up_w), self._pipe(up_r, writer), return_exceptions=True
            )
            event.update(
                bytes_up=up if isinstance(up, int) else 0,
                bytes_down=down if isinstance(down, int) else 0,
            )
        finally:
            self.active[src] -= 1
            event["dur_ms"] = int((time.time() - t0) * 1000)
            self.log(event)
            with contextlib.suppress(Exception):
                writer.close()

    async def _connect_any(self, addrs: list[str], port: int):
        """Try each vetted address in turn (all of them passed the policy check)."""
        per_try = max(2.0, self.policy.connect_timeout_s / max(1, len(addrs)))
        for ip in addrs:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout=per_try)
                return r, w, ip
            except (OSError, TimeoutError):
                continue
        return None

    async def _pipe(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> int:
        n = 0
        try:
            while True:
                chunk = await asyncio.wait_for(r.read(65536), timeout=self.policy.idle_timeout_s)
                if not chunk:
                    break
                n += len(chunk)
                w.write(chunk)
                await w.drain()
        except (OSError, TimeoutError, asyncio.CancelledError):
            pass
        finally:
            with contextlib.suppress(Exception):
                if w.can_write_eof():
                    w.write_eof()
        return n

    @staticmethod
    async def _reply(writer: asyncio.StreamWriter, code: int, text: str) -> None:
        body = text.encode()
        writer.write(
            f"HTTP/1.1 {code} {text}\r\nContent-Type: text/plain\r\nContent-Length: {len(body)}\r\n"
            f"Connection: close\r\n\r\n".encode()
            + body
        )
        with contextlib.suppress(Exception):
            await writer.drain()


async def serve(host: str = "0.0.0.0", port: int = 3128) -> None:  # noqa: S104 (listens on session networks by design)
    proxy = EgressProxy(Policy.from_env())
    server = await asyncio.start_server(proxy.handle, host, port, limit=MAX_HEAD)
    proxy.log(
        {
            "ts": round(time.time(), 3),
            "kind": "egress_start",
            "port": port,
            "ports": sorted(proxy.policy.ports),
            "allow_nets": [str(n) for n in proxy.policy.allow_nets],
        }
    )
    async with server:
        await server.serve_forever()
