"""End-to-end test of the Chrome extension against a running gateway, in real Chromium.

1. Loads the unpacked extension (fixed ID from the manifest key) and stores the API key.
2. Opens a link from the popup -> a viewer tab must open and the VNC stream must connect.
3. Loads a fake "mail.google.com" page (served by Playwright) with an outside link; a click must
   be cancelled in the page and opened in a sandbox instead. Shift+click must not be intercepted.
4. Closing the viewer tab must destroy the sandbox on the gateway.

    python eval/extension_e2e.py --shots docs/img
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
from pathlib import Path

import httpx
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
EXT = ROOT / "extension"
EXT_ID = "kfnjikpjddmecppiimmaihfjebkloeco"
HDR = {"Host": "localhost:8000"}

FAKE_MAIL = """<!doctype html><title>Inbox</title>
<h1>Inbox</h1>
<p>Your parcel is held. <a id="bad" href="https://www.google.com/url?q=https://example.com/track&sa=D">Track it here</a></p>
<p><a id="inside" href="https://mail.google.com/mail/u/0/#inbox">Back to inbox</a></p>
"""


def active_sessions(key: str) -> list[dict]:
    r = httpx.get("http://127.0.0.1:8000/api/sessions", headers={**HDR, "Authorization": f"Bearer {key}"})
    return r.json()["active"]


PUMP = None  # a page whose wait_for_timeout lets Playwright process events (time.sleep does not)


def wait_for(pred, timeout=60, step=0.25):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        if PUMP is not None:
            PUMP.wait_for_timeout(int(step * 1000))
        else:
            time.sleep(step)
    return None


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shots", default=None, help="directory for screenshots")
    a = ap.parse_args()
    key = subprocess.check_output(["docker", "exec", "ezbi-gateway", "ezbi", "key"], text=True).strip()
    failures = []

    def check(name, ok, detail=""):
        print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail else ""))
        if not ok:
            failures.append(name)

    with sync_playwright() as p:
        ctx = p.chromium.launch_persistent_context(
            "",
            channel="chromium",
            headless=True,
            viewport={"width": 1400, "height": 900},
            args=[f"--disable-extensions-except={EXT}", f"--load-extension={EXT}"],
        )
        sw = ctx.service_workers[0] if ctx.service_workers else ctx.wait_for_event("serviceworker")
        check("extension has the pinned ID", EXT_ID in sw.url, sw.url)
        sw.evaluate("k => chrome.storage.local.set({apiKey: k, gateway: 'http://localhost:8000'})", key)

        # --- 1. open from the popup ---
        global PUMP
        popup = ctx.new_page()
        PUMP = popup
        popup.goto(f"chrome-extension://{EXT_ID}/src/popup.html")
        popup.wait_for_timeout(800)
        check(
            "popup shows gateway connected",
            "connected" in popup.inner_text("#status"),
            popup.inner_text("#status"),
        )
        before = len(ctx.pages)
        popup.evaluate("chrome.runtime.sendMessage({type: 'ezbi:isolate', url: 'https://example.com'})")
        viewer = wait_for(lambda: next((pg for pg in ctx.pages if "viewer.html" in pg.url), None), 30)
        check("viewer tab opened", viewer is not None and len(ctx.pages) > before)
        if viewer:
            viewer.wait_for_selector("#screen canvas", timeout=30000)
            ok = wait_for(lambda: viewer.evaluate("document.getElementById('overlay').hidden"), 30)
            check("stream connected (overlay hidden)", bool(ok))
            check(
                "badge names the profile",
                "Isolated" in viewer.inner_text("#badge"),
                viewer.inner_text("#badge"),
            )
            viewer.wait_for_timeout(7000)  # let the page paint
            if a.shots:
                viewer.screenshot(path=str(Path(a.shots) / "viewer.png"))
            viewer.click("#activityBtn")
            viewer.wait_for_timeout(1500)
            check("activity panel lists example.com", "example.com" in viewer.inner_text("#activity"))
            if a.shots:
                viewer.screenshot(path=str(Path(a.shots) / "viewer-activity.png"))
            n_before = len(active_sessions(key))
            viewer.close()
            gone = wait_for(lambda: len(active_sessions(key)) < n_before, 15)
            check("closing the viewer tab destroys the sandbox", bool(gone))

        # --- 1b. link check and download quarantine ---
        def open_from_popup(url):
            seen = {id(pg) for pg in ctx.pages}
            popup.evaluate("u => chrome.runtime.sendMessage({type: 'ezbi:isolate', url: u})", url)
            return wait_for(
                lambda: next(
                    (pg for pg in ctx.pages if "viewer.html" in pg.url and id(pg) not in seen), None
                ),
                30,
            )

        v = open_from_popup("http://paypal-login.example.com/verify")
        if v:
            chip = wait_for(
                lambda: v.inner_text("#risk") if "Checking" not in v.inner_text("#risk") else None, 40
            )
            check("look-alike link is flagged", chip in ("Suspicious", "Dangerous"), str(chip))
            v.close()
        dl_url = "https://github.com/novnc/noVNC/archive/refs/tags/v1.6.0.tar.gz"
        v = open_from_popup(dl_url)
        if v:
            sid = v.url.split("#", 1)[1]
            h = {**HDR, "Authorization": f"Bearer {key}"}
            files = wait_for(
                lambda: [
                    f
                    for f in httpx.get(
                        f"http://127.0.0.1:8000/api/sessions/{sid}/downloads", headers=h
                    ).json()["files"]
                    if f["complete"]
                ],
                60,
                1.0,
            )
            ok = bool(files) and files[0]["type"].startswith("gzip")
            check("download is quarantined and fingerprinted", ok, str(files)[:160])
            on_host = subprocess.run(
                [
                    "bash",
                    "-c",
                    "find / -xdev -name 'noVNC-1.6.0*.tar.gz' 2>/dev/null | grep -v ezbi-dl-check | head -1",
                ],
                capture_output=True,
                text=True,
            ).stdout.strip()
            check("the downloaded file is not on the host filesystem", not on_host, on_host or "not found")
            v.click("#activityBtn")
            v.wait_for_timeout(1500)
            check(
                "viewer lists the download with a hash lookup link", "VirusTotal" in v.inner_text("#activity")
            )
            if a.shots:
                v.screenshot(path=str(Path(a.shots) / "viewer-download.png"))
            v.close()

        # --- 2. webmail interception ---
        ctx.route(
            "https://mail.google.com/**",
            lambda route: route.fulfill(status=200, content_type="text/html", body=FAKE_MAIL),
        )
        mail = ctx.new_page()
        mail.goto("https://mail.google.com/mail/u/0/")
        mail.wait_for_timeout(500)
        pages_before = len(ctx.pages)
        seen = {id(pg) for pg in ctx.pages}
        mail.click("#bad")
        viewer2 = wait_for(
            lambda: next((pg for pg in ctx.pages if "viewer.html" in pg.url and id(pg) not in seen), None), 30
        )
        check("outside link in webmail opened in sandbox", viewer2 is not None)
        check("webmail page did not navigate", mail.url.startswith("https://mail.google.com/"), mail.url)
        sess = active_sessions(key)
        check(
            "gateway received the unwrapped target",
            any(s["url"].startswith("https://example.com/track") for s in sess),
            str([s["url"] for s in sess]),
        )
        if viewer2:
            viewer2.close()
            wait_for(lambda: not active_sessions(key), 20)
        mail.click("#inside")
        mail.wait_for_timeout(500)
        check("same-site link not intercepted", len([pg for pg in ctx.pages if "viewer.html" in pg.url]) == 0)
        n_pages = len(ctx.pages)
        mail.click("#bad", modifiers=["Shift"])
        mail.wait_for_timeout(1500)
        check(
            "shift+click bypasses EZBI",
            not any("viewer.html" in pg.url for pg in ctx.pages),
            f"pages {pages_before}->{n_pages}",
        )
        ctx.close()
    wait_for(lambda: not active_sessions(key), 20)
    print(f"\n{'ALL PASSED' if not failures else 'FAILED: ' + ', '.join(failures)}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
