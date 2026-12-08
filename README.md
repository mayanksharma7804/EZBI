# EZBI: open untrusted links in a disposable, hardened browser

[![CI](https://github.com/mayanksharma7804/EZBI/actions/workflows/ci.yml/badge.svg)](https://github.com/mayanksharma7804/EZBI/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.11%2B-3776AB?logo=python&logoColor=white)
![gVisor](https://img.shields.io/badge/sandbox-gVisor-4285F4)
![License](https://img.shields.io/badge/license-MIT-blue)

Right-click a link, or click it in Gmail, Outlook or WhatsApp Web, and it opens in a **throwaway
Chromium inside a hardened container**. You see and use the page as pixels. Close the tab and
the container, its cookies, its memory and anything it downloaded are destroyed.

![EZBI viewer: example.com running in a gVisor sandbox, with the Activity panel listing the hosts the page contacted](docs/img/viewer-activity.png)

## Why

Phishing and drive-by pages arrive as links: a "delivery failed" SMS, a KYC update mail, a job
offer, a file share in a group chat. Opening one in your real browser runs its code next to your
logged-in sessions. Remote browser isolation fixes that, but it is sold to enterprises, and the
usual open-source "Chrome in Docker" recipe (`--no-sandbox`, `CAP_SYS_ADMIN`,
`seccomp=unconfined`) gives an attacker more to work with, not less. **v1 of this project used
exactly that recipe.** v2 is rebuilt around a [threat model](docs/DESIGN.md), and every claim is
tested.

## Results

**Escape and abuse suite** ([`eval/escape.py`](eval/escape.py)). This assumes the attacker
already has code execution inside the sandbox (a malicious page plus a browser exploit). The
harness makes the host look like a cloud VM: a metadata service on 169.254.169.254 serves fake
IAM credentials, and an unauthenticated Docker API listens on 0.0.0.0:2375.

| Attacks blocked | v1 flags | v2 hardened (runc) | v2 gVisor (default) |
|---|---:|---:|---:|
| From inside the sandbox (network, privilege, resources, persistence) | **5 / 20** | **22 / 23** | **23 / 23** |
| From outside (web page in the real browser, local program) | n/a | **7 / 7** | **7 / 7** |

With v1's flags, the attacker reads the cloud credentials, reaches the host's Docker API, holds
`CAP_SYS_ADMIN` as container root, shares the host's `/dev/shm`, and can fork-bomb and
memory-bomb the host. The one result runc does not block is H9: syscalls reach the host kernel
directly, which is why gVisor is the default. Full table with evidence:
[`eval/results/ESCAPE.md`](eval/results/ESCAPE.md).

**Speed** ([`eval/perf.py`](eval/perf.py)). Time from the API call until the page is visible,
measured from the viewer side ([raw data](eval/results/perf.json)). Median of 5 runs, i5-1235U laptop, WSL2:

| | API response | Page visible (warm pool) | Page visible (cold) | RAM per sandbox |
|---|---:|---:|---:|---:|
| gVisor | 94 ms | **3.4 s** | 7.5 s | ~285 MB |
| runc (hardened) | 121 ms | **0.9 s** | 1.5 s | ~225 MB |

gVisor's user-space kernel costs about 2.5 s per page here. That is the price of H9; set
`EZBI_PROFILE=hardened` to trade it for speed.

**Extension end-to-end** ([`eval/extension_e2e.py`](eval/extension_e2e.py)): 16 / 16 checks in
real Chromium. These cover webmail interception (Google redirect unwrapped, Shift+click bypass),
the stream connecting, a look-alike PayPal link flagged *Suspicious*, a real download
quarantined with the correct SHA-256 and absent from the host, and the sandbox destroyed when
the tab closes.

## How it works

```
Chrome extension ──API key──▶ gateway (127.0.0.1:8000) ──Docker──▶ one network + one sandbox per session
   viewer tab ◀──WebSocket, 1-use token── VNC relay ◀────────────── Chromium on Xvnc (.4)
                                                                     │ its only route out
                                   egress proxy (.3) ◀───────────────┘ public IPs, ports 80/443
```

* **Sandbox.** Debian + Chromium + TigerVNC `Xvnc`. Runs as a non-root user with a read-only
  root filesystem, `noexec` tmpfs, every capability dropped, `no-new-privileges`, CPU, memory
  and PID limits, and the gVisor runtime. **Chromium's own sandbox stays on.** A seccomp profile
  derived from Docker's default adds only `clone`, `unshare` and `chroot`; on Ubuntu hosts an
  AppArmor profile adds only `userns`.
* **Network.** Each session gets its own `internal` Docker network with no host address. The
  only peers are the gateway, which reads VNC, and the egress proxy. There is no DNS inside the
  sandbox.
* **Egress proxy.** It resolves names itself and refuses private, loopback, link-local
  (metadata), CGNAT and reserved addresses. It connects to the IP it checked, which defeats DNS
  rebinding, and logs every destination. It never decrypts TLS.
* **Gateway.** Checks the API key and a Host-header allowlist, which blocks DNS rebinding. Its
  API is unreachable from sandboxes. Stream tokens are HMAC, single-use and valid for 60 s, and
  the stream only accepts the extension's Origin. The relay parses RFB to drop clipboard
  messages and to measure real idle time. It also runs a warm pool with a pre-warmed browser,
  and a reaper.
* **Extension (MV3).** Adds a context menu and intercepts outside links in webmail and chat
  apps. The viewer tab shows a link-check chip (URLhaus, OpenPhish, domain age, look-alike
  signals), the hosts the page contacted and what was blocked, and quarantined downloads with a
  VirusTotal hash lookup.

Design decisions, trade-offs and known limitations: **[docs/DESIGN.md](docs/DESIGN.md)**.

## Run it

Linux, or Windows with WSL2:

```bash
sudo bash scripts/setup_host.sh   # Docker Engine + gVisor (+ AppArmor profile on Ubuntu), once
bash scripts/ezbi.sh up           # builds the images, starts gateway + egress, prints the API key
```

On Windows, after the one-time setup inside WSL, start and stop it from PowerShell (this keeps
WSL from going idle while EZBI runs):

```powershell
powershell -ExecutionPolicy Bypass -File scripts\windows\start-ezbi.ps1
powershell -ExecutionPolicy Bypass -File scripts\windows\stop-ezbi.ps1
```

Then load `extension/` in Chrome (`chrome://extensions` → Developer mode → Load unpacked) and
paste the API key into the options page.

```bash
python eval/smoke.py https://example.com            # API + stream + token checks
sudo python eval/escape.py --md eval/results/ESCAPE.md   # escape suite (~10 min)
python eval/perf.py --runs 5                        # latency per profile
pytest -q                                           # unit tests
```

## Repository

```
sandbox/      Dockerfile, start/open-url scripts, Chromium policy, seccomp + AppArmor profiles
src/ezbi/     api.py (gateway), sandbox.py (Docker lifecycle), egress.py, rfb.py, risk.py, auth.py
extension/    MV3 extension: service worker, webmail interception, viewer (vendored noVNC 1.6.0)
eval/         smoke, escape suite, perf benchmark, extension e2e; results/
tests/        unit tests (egress policy, URL policy, tokens, RFB parser, lifecycle, risk)
docs/         DESIGN.md (threat model), screenshots
```

v1 (March 2026) is preserved on the
[`v1-original`](https://github.com/mayanksharma7804/EZBI/tree/v1-original) branch.

## License

MIT. noVNC (vendored, unmodified) is MPL-2.0.
