"""End-to-end smoke test against a running gateway (scripts/ezbi.sh up).

Opens a URL in a sandbox through the real API, streams it over the real WebSocket relay,
saves a screenshot, checks the egress report and closes the session.

    python eval/smoke.py https://example.com --out docs/img/smoke.png
"""

from __future__ import annotations

import argparse
import asyncio
import os
import subprocess
import sys
import time
import traceback
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from rfbclient import RFBClient, png  # noqa: E402

BASE = "http://127.0.0.1:8000"
HDR = {"Host": "localhost:8000"}


def api_key() -> str:
    return subprocess.check_output(["docker", "exec", "ezbi-gateway", "ezbi", "key"], text=True).strip()


async def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("url", nargs="?", default="https://example.com")
    ap.add_argument("--out", default=None)
    ap.add_argument("--wait", type=float, default=6.0, help="seconds to let the page load")
    ap.add_argument(
        "--timeout", type=float, default=30.0, help="extra seconds to wait for the page to appear"
    )
    a = ap.parse_args()
    key = api_key()
    h = {**HDR, "Authorization": f"Bearer {key}"}
    async with httpx.AsyncClient(base_url=BASE, headers=h, timeout=60) as c:
        print("health:", (await c.get("/api/health")).json())
        t0 = time.monotonic()
        r = await c.post("/api/sessions", json={"url": a.url, "source": "smoke"})
        if r.status_code != 201:
            msg = f"FAIL: POST /api/sessions -> HTTP {r.status_code}: {r.text[:500]}"
            print(msg)
            annotate("smoke", msg)
            diagnostics(None)
            return 1
        s = r.json()
        global SESSION_ID
        SESSION_ID = s["id"]
        print(
            f"session {s['id']} cold={s['cold_start']} ready_ms={s['ready_ms']} "
            f"api_ms={int((time.monotonic() - t0) * 1000)} profile={s['profile']}"
        )
        ws_url = f"ws://127.0.0.1:8000{s['stream_path']}?token={s['token']}"
        rfb = await RFBClient.connect(ws_url)
        print(f"rfb: {rfb.width}x{rfb.height} name={rfb.name!r}")
        await asyncio.sleep(a.wait)
        rgb = await rfb.screenshot()
        deadline = time.monotonic() + a.timeout
        while not has_content(rgb, rfb.width) and time.monotonic() < deadline:
            await asyncio.sleep(1)
            rgb = await rfb.screenshot()
        if not has_content(rgb, rfb.width):
            msg = f"FAIL: the page never appeared in the sandbox ({a.wait + a.timeout:.0f} s)"
            print(msg)
            annotate("smoke", msg)
            diagnostics(s["id"])
            failed = True
        else:
            failed = False
        nonwhite = sum(1 for i in range(0, len(rgb), 3) if rgb[i : i + 3] != b"\xff\xff\xff")
        black = sum(1 for i in range(0, len(rgb), 3) if rgb[i : i + 3] == b"\x00\x00\x00")
        total = rfb.width * rfb.height
        print(f"frame: {nonwhite / total:.1%} non-white, {black / total:.1%} black")
        if a.out:
            Path(a.out).parent.mkdir(parents=True, exist_ok=True)
            Path(a.out).write_bytes(png(rgb, rfb.width, rfb.height))
            print("saved", a.out)
        # replaying the same stream token must fail
        try:
            again = await RFBClient.connect(ws_url)
            await again.close()
            print("FAIL: stream token accepted twice")
            return 1
        except Exception:
            print("token replay refused: ok")
        await rfb.close()
        rep = (await c.get(f"/api/sessions/{s['id']}/report")).json()
        print("hosts contacted:", rep["hosts_contacted"][:8])
        print("blocked:", rep["blocked"][:8])
        d = await c.delete(f"/api/sessions/{s['id']}")
        print("closed:", d.status_code)
        bad = await httpx.AsyncClient(base_url=BASE, headers=HDR).post("/api/sessions", json={"url": a.url})
        print("no api key ->", bad.status_code)
        evil = await httpx.AsyncClient(base_url=BASE, headers={"Host": "evil.example:8000"}).get(
            "/api/health"
        )
        print("rebinding host ->", evil.status_code)
        if bad.status_code != 401 or evil.status_code != 403:
            failed = True
    return 1 if failed else 0


SESSION_ID: str | None = None


def annotate(title: str, text: str) -> None:
    """On GitHub Actions, also publish text as an error annotation: annotations of a public
    repository can be read without signing in, unlike job logs."""
    if os.environ.get("GITHUB_ACTIONS") != "true":
        return
    body = text[-3500:].replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
    print(f"::error title={title}::{body}")


def diagnostics(session_id: str | None) -> None:
    """Print what a CI log needs to explain a failure: containers, gateway log, the sandbox's
    Chromium log and processes."""

    def run(title: str, *cmd: str) -> None:
        r = subprocess.run(list(cmd), capture_output=True, text=True)
        out = (r.stdout + r.stderr)[-3000:]
        print(f"--- $ {' '.join(cmd)}")
        print(out)
        annotate(title, out)

    run("containers", "docker", "ps", "-a", "--format", '{{.Names}} {{.Status}} {{.Label "ezbi.profile"}}')
    run("gateway log", "docker", "logs", "--tail", "40", "ezbi-gateway")
    run("egress log", "docker", "logs", "--tail", "15", "ezbi-egress")
    if session_id:
        c = f"ezbi-sbx-{session_id}"
        run("sandbox processes", "docker", "exec", c, "sh", "-c", "ps -eo pid,rss,args | cut -c1-150")
        run(
            "chromium log",
            "docker",
            "exec",
            c,
            "sh",
            "-c",
            "grep -v -i -e dbus -e inotify /tmp/chromium.log | tail -40",
        )
        run("sandbox container log", "docker", "logs", "--tail", "20", c)


def entry() -> int:
    try:
        return asyncio.run(main())
    except Exception:
        tb = traceback.format_exc()
        print(tb)
        annotate("smoke exception", tb)
        diagnostics(SESSION_ID)
        return 1


def has_content(rgb: bytes, width: int, toolbar_px: int = 100) -> bool:
    """The page area shows real content: varied colours, and not the dark pre-warm window."""
    area = rgb[toolbar_px * width * 3 :]
    samples = [area[i : i + 3] for i in range(0, len(area) - 3, 3 * 37)]
    colours = set(samples)
    return len(colours) > 12 and max(colours, key=samples.count) != b"\x11\x18\x27"


if __name__ == "__main__":
    sys.exit(entry())
