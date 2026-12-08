"""Sandbox lifecycle on Docker: one network + one container per session, destroyed afterwards.

Per-session network layout (a /29 carved from EZBI_SESSION_POOL, `internal`, no host IP):

    .1  reserved by Docker IPAM (no address is assigned to the bridge: inhibit_ipv4)
    .2  EZBI gateway  -> connects to the sandbox's VNC port; its API does NOT listen here
    .3  egress proxy  -> the sandbox's only route out (HTTP/HTTPS, public addresses only)
    .4  the sandbox   -> Chromium + Xvfb + x11vnc (VNC accepted from .2 only)

Sandboxes never share a network, so one sandbox cannot reach another.
All Docker calls here are blocking; the API layer runs them in a thread.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import secrets
import socket
import time
from dataclasses import dataclass, field

import docker
from docker.errors import APIError, NotFound
from requests.exceptions import RequestException

from ezbi.config import Settings
from ezbi.hardening import Profile, effective_cpus, host_config_kwargs, profile, resolve_profile

log = logging.getLogger("ezbi.sandbox")

LABEL = "ezbi"
LABEL_SESSION = "ezbi.session"
LABEL_ROLE = "ezbi.role"


@dataclass
class Session:
    id: str
    profile: str
    network: str
    subnet: str
    gateway_ip: str
    egress_ip: str
    sandbox_ip: str
    container_id: str
    width: int
    height: int
    created: float
    ready_ms: int
    state: str = "warm"  # warm -> active -> closed
    url: str | None = None
    claimed_at: float | None = None
    last_input: float = field(default_factory=time.time)
    viewers: int = 0
    ever_viewed: bool = False
    last_viewer_left: float | None = None
    closed_at: float | None = None
    close_reason: str | None = None
    risk: dict | None = None

    def public(self) -> dict:
        return {
            "id": self.id,
            "state": self.state,
            "profile": self.profile,
            "url": self.url,
            "size": f"{self.width}x{self.height}",
            "created": self.created,
            "claimed_at": self.claimed_at,
            "ready_ms": self.ready_ms,
            "viewers": self.viewers,
        }


class SandboxError(RuntimeError):
    pass


MAGIC = [
    ("4d5a", "Windows executable (PE)"),
    ("7f454c46", "Linux executable (ELF)"),
    ("cafebabe", "Java class / Mach-O universal"),
    ("cffaedfe", "macOS executable (Mach-O)"),
    ("25504446", "PDF document"),
    ("d0cf11e0a1b11ae1", "legacy Office document (OLE), may contain macros"),
    ("504b0304", "ZIP archive (also .docx/.xlsx/.apk/.jar)"),
    ("526172211a07", "RAR archive"),
    ("377abcaf271c", "7-Zip archive"),
    ("1f8b", "gzip archive"),
    ("4c0000000114020000", "Windows shortcut (.lnk)"),
]


def file_type(magic_hex: str, name: str) -> str:
    for prefix, label in MAGIC:
        if magic_hex.startswith(prefix):
            return label
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    if ext in {"js", "vbs", "ps1", "bat", "cmd", "hta", "wsf", "scr", "iso", "img"}:
        return f"script/disk image (.{ext})"
    return "unknown"


class SandboxManager:
    def __init__(self, settings: Settings, client: docker.DockerClient | None = None) -> None:
        self.s = settings
        self.client = client or docker.from_env()
        self.api = self.client.api
        info = self.client.info()
        runtimes = info.get("Runtimes", {})
        self.profile_name = resolve_profile(settings.profile, "runsc" in runtimes)
        self.profile: Profile = profile(self.profile_name)
        # On AppArmor hosts, runc sandboxes use sandbox/apparmor/ezbi-sandbox (loaded by setup_host.sh)
        self.cpus = effective_cpus(settings.cpus, info.get("NCPU"))
        apparmor_on = any("apparmor" in o for o in info.get("SecurityOptions", []))
        self.apparmor = settings.apparmor_profile if apparmor_on and settings.apparmor_profile else None
        self._subnets = settings.session_pool.subnets(new_prefix=29)
        self._used: set[str] = set()

    # ---------- startup / shutdown ----------

    def reap_orphans(self) -> int:
        """Remove sandboxes and session networks left behind by a crash or restart."""
        n = 0
        for c in self.api.containers(all=True, filters={"label": f"{LABEL_ROLE}=sandbox"}):
            self._quiet(self.api.remove_container, c["Id"], force=True)
            n += 1
        for net in self.api.networks(filters={"label": LABEL_SESSION}):
            self._remove_network(net["Name"])
        return n

    def check_image(self) -> None:
        try:
            self.api.inspect_image(self.s.sandbox_image)
        except NotFound as e:
            raise SandboxError(
                f"sandbox image {self.s.sandbox_image} not found; build it with scripts/ezbi.sh build"
            ) from e

    # ---------- create / open / destroy ----------

    def create(self, width: int, height: int, prewarm: bool = True) -> Session:
        """prewarm=True (warm pool): start Chromium now and return once it is up, so opening a
        link later is a ~1 s hand-off. prewarm=False (cold path): Chromium starts with the URL."""
        sid = secrets.token_hex(8)
        subnet = self._alloc_subnet()
        hosts = list(subnet.hosts())  # .1 .. .6
        gw_ip, eg_ip, sbx_ip = str(hosts[1]), str(hosts[2]), str(hosts[3])
        net_name = f"ezbi-s-{sid}"
        t0 = time.monotonic()
        p = self.profile
        try:
            options = {"com.docker.network.bridge.name": f"ezbi{sid[:10]}"}
            if p.internal_network:
                options["com.docker.network.bridge.inhibit_ipv4"] = "true"
            ipam = docker.types.IPAMConfig(
                pool_configs=[docker.types.IPAMPool(subnet=str(subnet), gateway=str(hosts[0]))]
            )
            self.api.create_network(
                net_name,
                driver="bridge",
                internal=p.internal_network,
                ipam=ipam,
                options=options,
                labels={LABEL: "1", LABEL_SESSION: sid},
            )
            self.api.connect_container_to_network(self.s.gateway_container, net_name, ipv4_address=gw_ip)
            if p.use_proxy:
                self.api.connect_container_to_network(self.s.egress_container, net_name, ipv4_address=eg_ip)

            env = {
                "EZBI_WIDTH": str(width),
                "EZBI_HEIGHT": str(height),
                "EZBI_VIEWER_IP": gw_ip,
                "EZBI_PROXY": f"http://{eg_ip}:3128" if p.use_proxy else "direct://",
                "EZBI_CHROMIUM_FLAGS": p.chromium_flags,
                "EZBI_PREWARM": "1" if prewarm else "0",
            }
            hc = self.api.create_host_config(
                **host_config_kwargs(
                    p,
                    seccomp_path=self.s.seccomp_path,
                    memory=self.s.memory,
                    cpus=self.cpus,
                    pids=self.s.pids,
                    apparmor=self.apparmor,
                )
            )
            nc = self.api.create_networking_config(
                {net_name: self.api.create_endpoint_config(ipv4_address=sbx_ip)}
            )
            c = self.api.create_container(
                self.s.sandbox_image,
                name=f"ezbi-sbx-{sid}",
                hostname="sandbox",
                environment=env,
                host_config=hc,
                networking_config=nc,
                labels={LABEL: "1", LABEL_SESSION: sid, LABEL_ROLE: "sandbox", "ezbi.profile": p.name},
            )
            self.api.start(c["Id"])
            self._wait_vnc(sbx_ip, timeout_s=30)
            if prewarm:
                self._wait_browser(c["Id"], timeout_s=60)
        except Exception as e:
            self._teardown(sid, net_name, f"ezbi-sbx-{sid}")
            self._used.discard(str(subnet))
            if isinstance(e, SandboxError):
                raise
            # Docker refusals (limits, missing runtime, ...) become a clear 503, not a 500
            msg = getattr(e, "explanation", None) or str(e)
            raise SandboxError(f"could not create the sandbox: {msg}") from e
        ready_ms = int((time.monotonic() - t0) * 1000)
        return Session(
            id=sid,
            profile=p.name,
            network=net_name,
            subnet=str(subnet),
            gateway_ip=gw_ip,
            egress_ip=eg_ip,
            sandbox_ip=sbx_ip,
            container_id=c["Id"],
            width=width,
            height=height,
            created=time.time(),
            ready_ms=ready_ms,
        )

    def open(self, sess: Session, url: str) -> None:
        """Start Chromium on `url`. The URL is one argv element: no shell ever parses it."""
        ex = self.api.exec_create(sess.container_id, ["/opt/ezbi/open-url.sh", url], user="browser")
        self.api.exec_start(ex["Id"], detach=True)
        sess.url = url
        sess.state = "active"
        sess.claimed_at = time.time()
        sess.last_input = sess.claimed_at

    def destroy(self, sess: Session, reason: str) -> None:
        sess.state = "closed"
        sess.closed_at = time.time()
        sess.close_reason = reason
        self._teardown(sess.id, sess.network, sess.container_id)
        self._used.discard(sess.subnet)

    # ---------- reports ----------

    def egress_events(self, sess: Session) -> list[dict]:
        """Egress decisions for this sandbox's address during its lifetime."""
        if not self.profile.use_proxy:
            return []
        since = int(sess.created) - 1
        until = int(sess.closed_at or time.time()) + 1
        try:
            raw = self.api.logs(self.s.egress_container, stdout=True, stderr=False, since=since, until=until)
        except APIError:
            return []
        out = []
        for line in raw.decode("utf-8", "replace").splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if ev.get("src") == sess.sandbox_ip and sess.created - 1 <= ev.get("ts", 0) <= until:
                out.append(ev)
        return out

    def downloads(self, sess: Session) -> list[dict]:
        """Files the page downloaded. They stay in the sandbox's tmpfs and are destroyed with it;
        only metadata leaves: name, size, SHA-256 and the type read from the first bytes."""
        script = (
            "cd /home/browser/Downloads 2>/dev/null || exit 0; "
            'for f in *; do [ -f "$f" ] || continue; '
            's=$(stat -c %s -- "$f"); h=$(sha256sum -- "$f" | cut -d" " -f1); '
            'm=$(head -c 8 -- "$f" | od -An -tx1 | tr -d " \\n"); '
            'printf "%s\\t%s\\t%s\\t%s\\n" "$h" "$s" "$m" "$f"; done'
        )
        try:
            ex = self.api.exec_create(sess.container_id, ["sh", "-c", script], user="browser")
            raw = self.api.exec_start(ex["Id"]).decode("utf-8", "replace")
        except APIError:
            return []
        out = []
        for line in raw.splitlines():
            parts = line.split("\t", 3)
            if len(parts) != 4:
                continue
            sha, size, magic, name = parts
            out.append(
                {
                    "name": name[:200],
                    "size": int(size) if size.isdigit() else None,
                    "sha256": sha,
                    "type": file_type(magic, name),
                    "complete": not name.endswith(".crdownload"),
                }
            )
        return out

    def stats(self, sess: Session) -> dict:
        st = self.api.stats(sess.container_id, stream=False)
        mem = st.get("memory_stats", {})
        return {"memory_bytes": mem.get("usage"), "pids": st.get("pids_stats", {}).get("current")}

    # ---------- internals ----------

    def _alloc_subnet(self) -> ipaddress.IPv4Network:
        taken = set(self._used)
        for net in self.api.networks():
            for cfg in (net.get("IPAM") or {}).get("Config") or []:
                if cfg.get("Subnet"):
                    taken.add(cfg["Subnet"])
        for _ in range(4096):
            try:
                cand = next(self._subnets)
            except StopIteration:
                self._subnets = self.s.session_pool.subnets(new_prefix=29)
                cand = next(self._subnets)
            if str(cand) not in taken:
                self._used.add(str(cand))
                return cand
        raise SandboxError("no free session subnet")

    @staticmethod
    def _wait_vnc(ip: str, timeout_s: float) -> None:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((ip, 5900), timeout=1) as s:
                    s.settimeout(2)
                    if s.recv(12).startswith(b"RFB "):
                        return
            except OSError:
                pass
            time.sleep(0.05)
        raise SandboxError(f"sandbox VNC at {ip} not ready after {timeout_s}s")

    def _wait_browser(self, container_id: str, timeout_s: float) -> None:
        """A renderer process exists once Chromium has finished starting up."""
        deadline = time.monotonic() + timeout_s
        # '[-]' so the pattern does not match this probe's own command line
        probe = ["sh", "-c", "ps -eo args | grep -q -- '[-]-type=renderer'"]
        while time.monotonic() < deadline:
            ex = self.api.exec_create(container_id, probe, user="browser")
            self.api.exec_start(ex["Id"])
            if self.api.exec_inspect(ex["Id"]).get("ExitCode") == 0:
                return
            time.sleep(0.3)
        raise SandboxError(f"pre-warmed Chromium not up after {timeout_s}s")

    def _teardown(self, sid: str, net_name: str, container: str) -> None:
        self._quiet(self.api.remove_container, container, force=True)
        self._remove_network(net_name)

    def _remove_network(self, net_name: str) -> None:
        try:
            info = self.api.inspect_network(net_name)
        except NotFound:
            return
        for cid in info.get("Containers") or {}:
            self._quiet(self.api.disconnect_container_from_network, cid, net_name, force=True)
        for name in (self.s.gateway_container, self.s.egress_container):
            self._quiet(self.api.disconnect_container_from_network, name, net_name, force=True)
        self._quiet(self.api.remove_network, net_name)

    @staticmethod
    def _quiet(fn, *args, **kwargs) -> None:
        try:
            fn(*args, **kwargs)
        except (NotFound, APIError, RequestException) as e:  # incl. the daemon going away at shutdown
            log.debug("ignored docker error: %s", e)
