# EZBI: Ephemeral Zero-Trust Browser Isolation

Open a link you don't trust in a **throwaway Chromium that runs in a hardened container**, and see
only its pixels. When you close the tab, the container and everything the page did are destroyed.

> **Status: v2 rewrite in progress.** v1 (the March 2026 prototype) is kept on the
> [`v1-original`](https://github.com/mayanksharma7804/EZBI/tree/v1-original) branch. It did not
> build, and its sandbox ran with `CAP_SYS_ADMIN`, `seccomp=unconfined` and `--no-sandbox`.
> v2 rebuilds it around a threat model, with measured results. See the progress list below.

![A sandboxed Chromium (gVisor) showing example.com, captured through the EZBI stream relay](docs/img/smoke-example.png)

## How it works

```
Chrome extension ──HTTPS-less localhost API (API key)──▶ gateway ──docker──▶ per-session sandbox
      ▲                                                     │                 (Chromium on Xvnc)
      └──────── noVNC viewer ◀── WebSocket (1-use token) ───┘◀── VNC ──────────────┘
                                                                                 │ only route out
                                                         egress proxy ◀──────────┘
                                                         (public IPs only, ports 80/443)
```

* **Every session gets its own Docker network** (`internal`, no host address on the bridge),
  shared only by the gateway (.2), the egress proxy (.3) and the sandbox (.4). Sandboxes cannot
  see each other, the LAN, the host or cloud metadata.
* **The sandbox** (`sandbox/`) is Debian + Chromium + TigerVNC's `Xvnc`. It runs as a non-root
  user, with a read-only root filesystem, every capability dropped, `no-new-privileges`,
  memory/CPU/PID limits and, when installed, the **gVisor** (`runsc`) user-space kernel.
  **Chromium keeps its own sandbox.** A seccomp profile built from Docker's default profile
  ([`sandbox/seccomp/build_profile.py`](sandbox/seccomp/build_profile.py)) adds only
  `clone`/`unshare`/`chroot`.
* **The egress proxy** (`src/ezbi/egress.py`) resolves every destination itself. It refuses
  any host that resolves to a private, loopback, link-local (169.254.169.254), CGNAT or reserved
  address, and connects only to the address it checked, so DNS rebinding does not work.
* **The gateway** (`src/ezbi/api.py`) checks the API key, refuses Host headers that are not
  localhost (DNS-rebinding defence) and requests that come from sandbox networks, issues
  single-use 60-second stream tokens, and relays VNC. While relaying it drops clipboard messages
  and recognises real keyboard and mouse input, which drives the idle timeout. A warm pool keeps
  one sandbox ready, so opening a link takes about 50 ms of API time.

## Quick start (Linux, or Windows with WSL2)

```bash
sudo bash scripts/setup_host.sh     # Docker Engine + gVisor (once)
bash scripts/ezbi.sh up             # builds images, starts gateway + egress, prints the API key
python eval/smoke.py https://example.com --wait 15 --out shot.png   # end-to-end check
```

## Progress

- [x] Sandbox image that works: Chromium sandbox on, cap-drop ALL, read-only, gVisor
- [x] Per-session internal networks, egress proxy with SSRF/rebinding protection
- [x] Gateway: API key, Host allowlist, stream tokens, RFB-aware relay, reaper, warm pool
- [x] Unit tests (51) and an end-to-end smoke test
- [ ] Chrome extension (MV3): context menu, link interception for webmail, viewer tab
- [ ] Link risk signals (URLhaus, OpenPhish, domain age) and download inspection
- [ ] Escape and abuse test suite: v1 flags vs hardened vs gVisor, plus performance numbers
- [ ] CI, design doc, demo

## License

MIT
