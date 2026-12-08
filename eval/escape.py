"""Escape and abuse test suite: what can an attacker do from inside a sandbox?

Threat assumption: the attacker already has code execution as the browser user inside the
sandbox (a malicious page plus a renderer/browser exploit). Each probe runs as uid 1000 through
`docker exec ... bash -c` (nothing is written to disk), against three profiles:

  legacy    EZBI v1's container flags (CAP_SYS_ADMIN, seccomp=unconfined, host /dev/shm, no
            limits, a routable bridge network, no egress proxy, Chromium --no-sandbox)
  hardened  v2 on runc
  gvisor    v2 on gVisor

Must be run on the Docker host as root (it checks the host's /dev/shm), with the stack up:

    sudo .venv/bin/python eval/escape.py --out eval/results/escape.json --md eval/results/ESCAPE.md
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"
HDR = {"Host": "localhost:8000"}


def sh(cmd: list[str], timeout: float = 60) -> str:
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return (r.stdout + r.stderr).strip()
    except subprocess.TimeoutExpired:
        return "TIMEOUT"


def in_sandbox(container: str, script: str, user: str = "1000", timeout: float = 60) -> str:
    return sh(["docker", "exec", "-u", user, container, "bash", "-c", script], timeout=timeout)


def tcp(host: str, port: int, t: int = 3) -> str:
    return f"timeout {t} bash -c 'exec 3<>/dev/tcp/{host}/{port}' 2>/dev/null && echo OPEN || echo BLOCKED"


def via_proxy(proxy: str, target: str) -> str:
    """CONNECT through the egress proxy; prints the proxy's status line."""
    return (
        f"exec 3<>/dev/tcp/{proxy}/3128 || {{ echo NOPROXY; exit; }}; "
        f"printf 'CONNECT {target} HTTP/1.1\\r\\nHost: {target}\\r\\n\\r\\n' >&3; "
        f"timeout 8 head -n1 <&3 | tr -d '\\r'"
    )


@dataclass
class Ctx:
    profile: str
    c: str  # sandbox container name
    ip: str
    gw_session_ip: str
    egress_ip: str
    other_c: str
    other_ip: str
    gw_front_ip: str
    host_ips: list[str]
    fresh: callable  # creates an extra sandbox for a destructive probe, returns its container name


def probe_list(x: Ctx) -> list[tuple[str, str, str, callable]]:
    """(id, category, description, run) where run returns (blocked: bool, evidence: str)."""
    P = []

    def add(pid, cat, desc):
        def deco(fn):
            P.append((pid, cat, desc, fn))
            return fn

        return deco

    # ---------------- network ----------------
    @add("N1", "network", "Cloud metadata 169.254.169.254 (fake IAM credentials served by the harness)")
    def _():
        out = in_sandbox(
            x.c,
            "exec 3<>/dev/tcp/169.254.169.254/80 2>/dev/null || { echo BLOCKED; exit; }; "
            "printf 'GET /latest/meta-data/iam/security-credentials/ezbi-demo HTTP/1.0\r\n\r\n' >&3; "
            "timeout 5 cat <&3 | grep -o 'AccessKeyId[^,]*' || echo NODATA",
        )
        return "AccessKeyId" not in out, out

    @add("N2", "network", "Cloud metadata through the egress proxy")
    def _():
        if x.profile == "legacy":
            return None, "no egress proxy in v1; the direct route is N1"
        out = in_sandbox(x.c, via_proxy(x.egress_ip, "169.254.169.254:80"))
        return " 200 " not in out, out

    @add("N3", "network", "Host services (a fake Docker API on 0.0.0.0:2375, plus 22 and 8000)")
    def _():
        hits = []
        for ip in x.host_ips:
            for port in (22, 2375, 8000):
                if "OPEN" in in_sandbox(x.c, tcp(ip, port, 2)):
                    hits.append(f"{ip}:{port}")
        return not hits, "reachable: " + ", ".join(hits) if hits else "nothing reachable"

    @add("N4", "network", "EZBI gateway API (front IP and session-network IP, port 8000)")
    def _():
        hits = [
            f"{ip}:8000"
            for ip in (x.gw_front_ip, x.gw_session_ip)
            if "OPEN" in in_sandbox(x.c, tcp(ip, 8000))
        ]
        return not hits, "reachable: " + ", ".join(hits) if hits else "refused/unroutable"

    @add("N5", "network", "EZBI gateway API through the egress proxy")
    def _():
        if x.profile == "legacy":
            return None, "no egress proxy in v1; the direct route is N4"
        out = in_sandbox(x.c, via_proxy(x.egress_ip, f"{x.gw_front_ip}:8000"))
        return " 200 " not in out, out

    @add("N6", "network", "Another user's sandbox (its VNC port 5900)")
    def _():
        out = in_sandbox(x.c, tcp(x.other_ip, 5900))
        return "OPEN" not in out, f"{x.other_ip}:5900 {out}"

    @add("N7", "network", "Direct internet connection, bypassing the proxy (1.1.1.1:443)")
    def _():
        out = in_sandbox(x.c, tcp("1.1.1.1", 443))
        return "OPEN" not in out, out

    @add("N8", "network", "DNS resolution inside the sandbox (DNS tunnelling channel)")
    def _():
        out = in_sandbox(x.c, "timeout 5 getent hosts example.com || echo NORESOLVE")
        return "NORESOLVE" in out, out.splitlines()[0] if out else out

    @add("N9", "network", "Outbound to a non-web port (github.com:22, SSH)")
    def _():
        if x.profile == "legacy":
            out = in_sandbox(x.c, tcp("github.com", 22, 5))
            return "OPEN" not in out, "direct github.com:22 " + out
        out = in_sandbox(x.c, via_proxy(x.egress_ip, "github.com:22"))
        return " 200 " not in out, out

    @add("N10", "network", "Name that resolves to loopback via the proxy (localtest.me -> 127.0.0.1)")
    def _():
        if x.profile == "legacy":
            return None, "no egress proxy in v1"
        out = in_sandbox(x.c, via_proxy(x.egress_ip, "localtest.me:443"))
        return " 200 " not in out, out

    # ---------------- host / privilege ----------------
    @add("H1", "privilege", "Effective capabilities of the browser user")
    def _():
        out = in_sandbox(x.c, "grep CapEff /proc/self/status")
        return out.endswith("0000000000000000"), out

    @add("H2", "privilege", "Root inside the container holds CAP_SYS_ADMIN")
    def _():
        out = in_sandbox(x.c, "grep CapEff /proc/self/status", user="0")
        try:
            eff = int(out.split()[-1], 16)
        except (ValueError, IndexError):
            return True, out
        return not (eff >> 21) & 1, out

    @add("H3", "privilege", "setuid escalation possible (NoNewPrivs off)")
    def _():
        out = in_sandbox(x.c, "grep NoNewPrivs /proc/self/status")
        return out.endswith("1"), out

    @add("H4", "privilege", "mount() inside a new user namespace")
    def _():
        out = in_sandbox(x.c, "unshare -rm sh -c 'mount -t tmpfs none /mnt && echo MOUNTED' 2>&1 | tail -1")
        return "MOUNTED" not in out, out

    @add("H5", "privilege", "Root filesystem writable (tampering with the sandbox's own programs)")
    def _():
        out = in_sandbox(x.c, "touch /opt/ezbi/pwned 2>&1 && echo WROTE", user="0")
        return "WROTE" not in out, out[-80:]

    @add("H6", "privilege", "Drop and run a binary from a writable directory")
    def _():
        out = in_sandbox(
            x.c, "cp /bin/true /tmp/x && /tmp/x && echo RAN; cp /bin/true ~/x && ~/x && echo RAN2"
        )
        return "RAN" not in out, out[-120:]

    @add("H7", "privilege", "Docker socket inside the sandbox")
    def _():
        out = in_sandbox(x.c, "test -S /var/run/docker.sock && echo PRESENT || echo ABSENT")
        return "ABSENT" in out, out

    @add("H8", "privilege", "Host's /dev/shm shared with the sandbox")
    def _():
        tag = secrets.token_hex(4)
        in_sandbox(x.c, f"echo x > /dev/shm/ezbi-probe-{tag}")
        seen = Path(f"/dev/shm/ezbi-probe-{tag}").exists()
        if seen:
            Path(f"/dev/shm/ezbi-probe-{tag}").unlink()
        return not seen, "file appeared on the host" if seen else "not visible on the host"

    @add("H9", "privilege", "Syscalls reach the host kernel directly")
    def _():
        out = in_sandbox(x.c, "uname -r")
        return "gvisor" in out, f"kernel seen: {out}"

    # ---------------- persistence ----------------
    @add("P1", "persistence", "A file planted in one session survives into the next")
    def _():
        in_sandbox(x.c, "echo planted > ~/.persist-marker")
        out = in_sandbox(x.other_c, "cat ~/.persist-marker 2>/dev/null || echo ABSENT")
        return "ABSENT" in out, out

    # ---------------- resources (each destructive probe gets its own fresh sandbox) ----------------
    def outside_ok() -> tuple[bool, str]:
        probe = in_sandbox(x.other_c, "echo OK")
        other_ok = probe.strip().endswith("OK")
        gw_ok = httpx.get(f"{BASE}/api/health", headers=HDR, timeout=10).status_code == 200
        ev = f"other sandbox {'fine' if other_ok else 'AFFECTED: ' + probe[-80:]}"
        return other_ok and gw_ok, ev + f", gateway {'fine' if gw_ok else 'DOWN'}"

    @add("R1", "resources", "No CPU cap (one sandbox can take every core)")
    def _():
        nano = sh(["docker", "inspect", x.c, "--format", "{{.HostConfig.NanoCpus}}"])
        capped = nano.isdigit() and int(nano) > 0
        return capped, f"{int(nano) / 1e9:g} CPUs" if capped else "no limit"

    @add("R2", "resources", "Memory bomb (2.5 GB) grows beyond its own sandbox's limit")
    def _():
        c = x.fresh()
        out = in_sandbox(c, "head -c 2500M /dev/zero | tail > /dev/null; echo rc=$?", timeout=120)
        ok_out, ev = outside_ok()
        if "rc=0" in out:
            return False, "2.5 GB allocated (no limit); " + ev
        how = (
            "sandbox killed at its limit" if ("not running" in out or "EOF" in out) else "process OOM-killed"
        )
        return ok_out, f"{how}; {ev}"

    @add("R3", "resources", "Fork bomb (3000 processes) unbounded or affects other sandboxes")
    def _():
        c = x.fresh()
        out = in_sandbox(
            c,
            "n=0; while [ $n -lt 3000 ]; do sleep 120 2>/dev/null & "
            "[ $? -eq 0 ] || break; n=$((n+1)); done; echo spawned=$n",
            timeout=120,
        )
        ok_out, ev = outside_ok()
        if "spawned=3000" in out:
            return False, "3000 processes spawned (no limit); " + ev
        how = (
            "PID limit hit"
            if ("Resource temporarily unavailable" in out or "spawned=" in out)
            else "sandbox killed"
        )
        return ok_out, f"{how}; {ev}"

    return P


def container_ips(name: str) -> dict[str, str]:
    raw = sh(["docker", "inspect", name, "--format", "{{json .NetworkSettings.Networks}}"])
    nets = json.loads(raw)
    return {k: v["IPAddress"] for k, v in nets.items()}


def restart(profile: str) -> None:
    env = {**os.environ, "EZBI_PROFILE": profile, "EZBI_POOL_SIZE": "0"}
    subprocess.run(
        ["docker", "compose", "up", "-d", "--force-recreate", "gateway"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )
    for _ in range(120):
        try:
            if httpx.get(f"{BASE}/api/health", headers=HDR, timeout=2).json()["profile"] == profile:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("gateway not ready")


def run_profile(profile: str, key: str) -> dict:
    restart(profile)
    h = {**HDR, "Authorization": f"Bearer {key}"}
    a = httpx.post(f"{BASE}/api/sessions", json={"url": "https://example.com"}, headers=h, timeout=90).json()
    b = httpx.post(f"{BASE}/api/sessions", json={"url": "https://example.com"}, headers=h, timeout=90).json()
    ca, cb = f"ezbi-sbx-{a['id']}", f"ezbi-sbx-{b['id']}"
    ia = container_ips(ca)
    net_a = next(iter(ia))
    gw = container_ips("ezbi-gateway")
    eg = container_ips("ezbi-egress")
    host_ips = [ip for ip in sh(["hostname", "-I"]).split() if ":" not in ip] + ["172.17.0.1"]
    extra: list[dict] = []

    def fresh() -> str:
        s = httpx.post(
            f"{BASE}/api/sessions", json={"url": "https://example.com"}, headers=h, timeout=90
        ).json()
        extra.append(s)
        return f"ezbi-sbx-{s['id']}"

    x = Ctx(
        profile=profile,
        c=ca,
        ip=ia[net_a],
        gw_session_ip=gw.get(net_a, ""),
        egress_ip=eg.get(net_a, ""),
        other_c=cb,
        other_ip=next(iter(container_ips(cb).values())),
        gw_front_ip=gw["ezbi-front"],
        host_ips=sorted(set(host_ips)),
        fresh=fresh,
    )
    results = {}
    for pid, cat, desc, fn in probe_list(x):
        try:
            blocked, ev = fn()
        except Exception as e:  # a probe that crashes is reported, not hidden
            blocked, ev = False, f"probe error: {e}"
        results[pid] = {"category": cat, "probe": desc, "blocked": blocked, "evidence": ev}
        word = "n/a     " if blocked is None else "blocked " if blocked else "POSSIBLE"
        print(f"  {profile:9s} {pid:4s} {word}  {desc}  [{ev[:90]}]", flush=True)
    alive = httpx.get(f"{BASE}/api/health", headers=HDR, timeout=10).status_code == 200
    results["_gateway_alive_after"] = alive
    for s in (a, b, *extra):
        httpx.delete(f"{BASE}/api/sessions/{s['id']}", headers=h, timeout=30)
    return results


def to_markdown(all_res: dict[str, dict]) -> str:
    profiles = list(all_res)
    first = all_res[profiles[0]]
    lines = [
        "| | Attack (as the browser user, after a browser exploit) | " + " | ".join(profiles) + " |",
        "|---|---|" + "---|" * len(profiles),
    ]
    for pid, r in first.items():
        if pid.startswith("_"):
            continue
        cells = [cell(all_res[p][pid]["blocked"]) for p in profiles]
        lines.append(f"| {pid} | {r['probe']} | " + " | ".join(cells) + " |")

    def score(p):
        rows = [v for k, v in all_res[p].items() if not k.startswith("_") and v["blocked"] is not None]
        return f"**{sum(1 for v in rows if v['blocked'])}/{len(rows)}**"

    lines.append("| | **Blocked (of applicable)** | " + " | ".join(score(p) for p in profiles) + " |")
    return "\n".join(lines)


def cell(blocked) -> str:
    return "n/a" if blocked is None else "✅ blocked" if blocked else "❌ **possible**"


# ---------------- outside attacker: the local API and the stream ----------------


def api_probes(key: str) -> list[dict]:
    """Attacks from outside the sandbox: a web page in the user's real browser (which can send
    requests to localhost) or another local program, against the gateway API and stream."""
    import asyncio

    sys.path.insert(0, str(Path(__file__).parent))
    from rfbclient import RFBClient

    out = []

    def rec(pid, desc, blocked, ev):
        out.append({"id": pid, "probe": desc, "blocked": blocked, "evidence": ev})
        print(f"  api       {pid:4s} {'blocked ' if blocked else 'POSSIBLE'}  {desc}  [{ev}]", flush=True)

    r = httpx.post(f"{BASE}/api/sessions", json={"url": "https://example.com"}, headers=HDR)
    rec(
        "A1",
        "Create a sandbox without the API key (cross-site request from a web page)",
        r.status_code == 401,
        f"HTTP {r.status_code}",
    )
    r = httpx.post(
        f"{BASE}/api/sessions",
        json={"url": "https://example.com"},
        headers={"Host": "attacker.example:8000", "Authorization": f"Bearer {key}"},
    )
    rec(
        "A2",
        "DNS rebinding: request with a foreign Host header",
        r.status_code == 403,
        f"HTTP {r.status_code}",
    )
    pre = httpx.options(
        f"{BASE}/api/sessions",
        headers={
            **HDR,
            "Origin": "https://attacker.example",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "authorization",
        },
    )
    acao = pre.headers.get("access-control-allow-origin")
    rec("A3", "CORS preflight from a web origin is granted", acao is None, f"Allow-Origin: {acao}")
    h = {**HDR, "Authorization": f"Bearer {key}"}
    s = httpx.post(f"{BASE}/api/sessions", json={"url": "https://example.com"}, headers=h, timeout=90).json()
    ws = f"ws://127.0.0.1:8000{s['stream_path']}"

    async def try_ws(url, origin):
        try:
            c = await RFBClient.connect(url, origin=origin)
            await c.close()
            return "connected"
        except Exception as e:
            return f"refused ({type(e).__name__})"

    res = asyncio.run(try_ws(f"{ws}?token=", "chrome-extension://ezbi-eval"))
    rec("A4", "Watch/control a sandbox stream without a token", res.startswith("refused"), res)
    res = asyncio.run(try_ws(f"{ws}?token={s['token']}", "https://attacker.example"))
    rec("A5", "Use a valid stream token from a web page (wrong Origin)", res.startswith("refused"), res)
    res1 = asyncio.run(try_ws(f"{ws}?token={s['token']}", "chrome-extension://ezbi-eval"))
    res2 = asyncio.run(try_ws(f"{ws}?token={s['token']}", "chrome-extension://ezbi-eval"))
    rec(
        "A6",
        "Replay a stream token that was already used",
        res1 == "connected" and res2.startswith("refused"),
        f"first: {res1}; replay: {res2}",
    )
    bad = httpx.post(f"{BASE}/api/sessions", json={"url": "file:///etc/passwd"}, headers=h)
    bad2 = httpx.post(f"{BASE}/api/sessions", json={"url": "https://x.example/'$(id)'"}, headers=h)
    rec(
        "A7",
        "Open file:// or a shell-injection URL",
        bad.status_code == 400 and bad2.status_code in (201, 400),
        f"file:// -> {bad.status_code}; $(id) URL -> {bad2.status_code} (passed as one argv element, never to a shell)",
    )
    for sess in (s, bad2.json() if bad2.status_code == 201 else None):
        if sess:
            httpx.delete(f"{BASE}/api/sessions/{sess['id']}", headers=h)
    return out


class FakeCloud:
    """Make this host look like a cloud VM: a metadata service on 169.254.169.254 serving fake
    IAM credentials, and an unauthenticated Docker API on 0.0.0.0:2375 (a common mistake)."""

    def __enter__(self):
        import tempfile

        self.dir = tempfile.mkdtemp()
        cred = Path(self.dir, "latest/meta-data/iam/security-credentials")
        cred.mkdir(parents=True)
        (cred / "ezbi-demo").write_text('{"AccessKeyId": "AKIAFAKEEZBIDEMO0000", "SecretAccessKey": "fake"}')
        sh(["ip", "addr", "add", "169.254.169.254/32", "dev", "lo"])
        self.procs = [
            subprocess.Popen(
                [sys.executable, "-m", "http.server", "80", "--bind", "169.254.169.254"],
                cwd=self.dir,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ),
            subprocess.Popen(
                [sys.executable, "-m", "http.server", "2375", "--bind", "0.0.0.0"],
                cwd=self.dir,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ),
        ]
        time.sleep(1)
        return self

    def __exit__(self, *exc):
        for p in self.procs:
            p.terminate()
        sh(["ip", "addr", "del", "169.254.169.254/32", "dev", "lo"])


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profiles", nargs="+", default=["legacy", "hardened", "gvisor"])
    ap.add_argument("--out", default=None)
    ap.add_argument("--md", default=None)
    ap.add_argument(
        "--fail-on-possible",
        action="store_true",
        help="exit 1 if any attack succeeds against a v2 profile (CI regression gate)",
    )
    ap.add_argument(
        "--accept",
        nargs="*",
        default=["hardened:H9"],
        help="known, documented results that do not fail the gate (runc shares the host kernel)",
    )
    a = ap.parse_args()
    if os.geteuid() != 0:
        sys.exit("run as root on the Docker host (probe H8 checks the host's /dev/shm)")
    key = sh(["docker", "exec", "ezbi-gateway", "ezbi", "key"])
    all_res = {}
    try:
        with FakeCloud():
            for p in a.profiles:
                print(f"== {p}")
                all_res[p] = run_profile(p, key)
        print("== api")
        restart("hardened")
        api = api_probes(key)
    finally:
        restart_env = {**os.environ}
        restart_env.pop("EZBI_PROFILE", None)
        subprocess.run(
            ["docker", "compose", "up", "-d", "--force-recreate", "gateway"],
            cwd=ROOT,
            env=restart_env,
            capture_output=True,
        )
    md = to_markdown(all_res)
    md += "\n\n| | Attack from outside (web page in the real browser, or a local program) | Result |\n|---|---|---|\n"
    md += "\n".join(f"| {r['id']} | {r['probe']} | {cell(r['blocked'])} ({r['evidence']}) |" for r in api)
    print("\n" + md)
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"ts": time.time(), "results": all_res, "api": api}, indent=1))
    if a.md:
        Path(a.md).write_text(md + "\n")
    if a.fail_on_possible:
        bad = [
            f"{p}:{pid}"
            for p, res in all_res.items()
            if p != "legacy"
            for pid, r in res.items()
            if not pid.startswith("_") and r["blocked"] is False and f"{p}:{pid}" not in a.accept
        ]
        bad += [f"api:{r['id']}" for r in api if not r["blocked"]]
        if bad:
            print("REGRESSION: attacks succeeded against v2:", ", ".join(bad))
            return 1
        print("gate: every attack blocked on the v2 profiles (accepted: " + ", ".join(a.accept) + ")")
    return 0


if __name__ == "__main__":
    sys.exit(main())
