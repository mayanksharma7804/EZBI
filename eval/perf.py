"""Performance of opening a link, measured from the user's side, per hardening profile.

For each run: POST /api/sessions (API latency), connect the stream, then poll full frames until
the page area (below Chromium's toolbar) shows real content. "Time to content" is from the POST
to that frame: what a user waits for. Warm runs take a pooled sandbox; cold runs (pool size 0)
include creating the network and container.

Also records per-sandbox memory (docker stats) once the page is up.

    python eval/perf.py --profiles gvisor hardened --runs 5 --out eval/results/perf.json
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import statistics
import subprocess
import sys
import time
from pathlib import Path

import httpx

sys.path.insert(0, str(Path(__file__).parent))
from rfbclient import RFBClient  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
BASE = "http://127.0.0.1:8000"
HDR = {"Host": "localhost:8000"}
TOOLBAR_PX = 100


def restart_stack(profile: str, pool: int) -> None:
    env = {**os.environ, "EZBI_PROFILE": profile, "EZBI_POOL_SIZE": str(pool)}
    subprocess.run(
        ["docker", "compose", "up", "-d", "--force-recreate", "gateway"],
        cwd=ROOT,
        env=env,
        check=True,
        capture_output=True,
    )
    for _ in range(120):
        try:
            h = httpx.get(f"{BASE}/api/health", headers=HDR, timeout=2).json()
            if profile in ("auto", h["profile"]) and h["warm"] >= pool:
                return
        except Exception:
            pass
        time.sleep(0.5)
    raise RuntimeError("gateway did not become ready")


def has_content(rgb: bytes, width: int, height: int) -> bool:
    start = TOOLBAR_PX * width * 3
    area = rgb[start:]
    step = 3 * 37  # sample every 37th pixel
    samples = [area[i : i + 3] for i in range(0, len(area) - 3, step)]
    colours = set(samples)
    dominant = max(colours, key=samples.count)
    # the pre-warmed browser's placeholder app window is dark (#111827): not the page
    return len(colours) > 12 and dominant != b"\x11\x18\x27"


async def one_run(c: httpx.AsyncClient, url: str) -> dict:
    t0 = time.monotonic()
    r = await c.post("/api/sessions", json={"url": url, "source": "perf"})
    r.raise_for_status()
    s = r.json()
    api_ms = (time.monotonic() - t0) * 1000
    rfb = await RFBClient.connect(f"ws://127.0.0.1:8000{s['stream_path']}?token={s['token']}")
    content_ms = None
    while time.monotonic() - t0 < 60:
        rgb = await rfb.screenshot()
        if has_content(rgb, rfb.width, rfb.height):
            content_ms = (time.monotonic() - t0) * 1000
            break
        await asyncio.sleep(0.2)
    stats = subprocess.run(
        ["docker", "stats", "--no-stream", "--format", "{{.MemUsage}}", f"ezbi-sbx-{s['id']}"],
        capture_output=True,
        text=True,
    ).stdout.strip()
    await rfb.close()
    await c.delete(f"/api/sessions/{s['id']}")
    return {
        "cold": s["cold_start"],
        "ready_ms": s["ready_ms"],
        "api_ms": round(api_ms),
        "content_ms": round(content_ms) if content_ms else None,
        "mem": stats.split(" / ")[0],
    }


def summary(vals: list[float]) -> dict:
    vals = [v for v in vals if v is not None]
    if not vals:
        return {}
    return {
        "median": round(statistics.median(vals)),
        "min": round(min(vals)),
        "max": round(max(vals)),
        "n": len(vals),
    }


async def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--profiles", nargs="+", default=["gvisor", "hardened"])
    ap.add_argument("--runs", type=int, default=5)
    ap.add_argument("--url", default="https://example.com")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    key = subprocess.check_output(["docker", "exec", "ezbi-gateway", "ezbi", "key"], text=True).strip()
    results = {}
    for profile in a.profiles:
        for mode, pool in (("warm", 1), ("cold", 0)):
            restart_stack(profile, pool)
            runs = []
            async with httpx.AsyncClient(
                base_url=BASE, timeout=90, headers={**HDR, "Authorization": f"Bearer {key}"}
            ) as c:
                for i in range(a.runs):
                    if pool:  # let the pool refill before each warm run
                        for _ in range(120):
                            if (await c.get("/api/health")).json()["warm"] >= 1:
                                break
                            await asyncio.sleep(0.5)
                    r = await one_run(c, a.url)
                    runs.append(r)
                    print(profile, mode, i, r, flush=True)
            results[f"{profile}/{mode}"] = {
                "api_ms": summary([r["api_ms"] for r in runs]),
                "content_ms": summary([r["content_ms"] for r in runs]),
                "ready_ms": summary([r["ready_ms"] for r in runs]),
                "mem": [r["mem"] for r in runs],
                "runs": runs,
            }
    restart_stack("auto", 1)
    for k, v in results.items():
        print(f"{k:16s} api {v['api_ms']}  content {v['content_ms']}")
    if a.out:
        Path(a.out).parent.mkdir(parents=True, exist_ok=True)
        Path(a.out).write_text(json.dumps({"url": a.url, "results": results}, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
