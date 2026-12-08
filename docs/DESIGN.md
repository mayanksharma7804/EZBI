# EZBI design and threat model

## What EZBI is for

You get a link you don't trust: a parcel "delivery failed" SMS, a KYC-update email, a job offer
on LinkedIn, a file-sharing link in a group chat. Opening it in your real browser runs the
page's code on your machine, next to your logged-in sessions. EZBI opens it in a **throwaway
Chromium in a hardened container** and shows you only pixels. When you close the tab, the
container, its memory, its cookies and anything it downloaded are destroyed.

Commercial remote browser isolation exists (Cloudflare, Menlo, Zscaler) and is sold to
enterprises; open-source projects (Kasm, Neko) stream a browser from a container but leave the
container's hardening to you. EZBI is a small self-hosted gateway for one person or a small
team, and **every isolation claim is backed by a test in [`eval/escape.py`](../eval/escape.py)**.

**Non-goals:** multi-tenant SaaS, a remote deployment without TLS, preventing a user from
typing their password into a phishing page that is shown to them (isolation protects the
machine, not the user's judgement; the link check is there to help with that).

## Components

```
            your machine                                     Docker host (WSL2 / Linux / VM)
 ┌──────────────────────────────┐       ┌──────────────────────────────────────────────────────────┐
 │ Chrome + EZBI extension      │       │  ezbi-front network                                       │
 │  - context menu, webmail     │ HTTP  │  ┌──────────────┐        ┌────────────────┐              │
 │    link interception         ├──────►│  │ gateway      │        │ egress proxy   ├──► internet  │
 │  - viewer tab (noVNC)        │  WS   │  │ API + relay  │        │ (no docker     │   (public IPs,│
 │                              │◄──────┤  │ docker.sock  │        │  socket)       │   80/443 only)│
 └──────────────────────────────┘       │  └──────┬───────┘        └───────┬────────┘              │
   127.0.0.1:8000 only                   │   .2    │ VNC              .3     │ HTTP CONNECT          │
                                         │  ┌──────┴────────────────────────┴───────┐                │
                                         │  │ session network (internal, /29, no    │  one per       │
                                         │  │ host address)        .4 sandbox       │  session       │
                                         │  │  Chromium (own sandbox on) + Xvnc     │                │
                                         │  └───────────────────────────────────────┘                │
                                         └──────────────────────────────────────────────────────────┘
```

| Component | Code | Runs as |
|---|---|---|
| Sandbox | [`sandbox/`](../sandbox) | uid 1000, read-only root, no capabilities, gVisor or runc |
| Gateway | [`src/ezbi/api.py`](../src/ezbi/api.py), [`sandbox.py`](../src/ezbi/sandbox.py) | root in its container (needs the Docker socket), no capabilities |
| Egress proxy | [`src/ezbi/egress.py`](../src/ezbi/egress.py) | uid 10001, read-only, no capabilities |
| Extension | [`extension/`](../extension) | Chrome MV3, fixed ID, host permission for localhost:8000 only |

## Threat model

**Assets:** the host and everything on it; the LAN and cloud credentials reachable from it
(169.254.169.254); the user's real browser profile (cookies, sessions); other users' sandboxes;
the Docker socket held by the gateway.

**Attackers:**

1. **A malicious page** inside the sandbox (phishing kit, exploit kit, drive-by download).
2. **A malicious page plus a browser exploit:** code execution as the browser user inside the
   sandbox. This is the assumption of the escape suite.
3. **A malicious web page in the user's real browser** that knows EZBI exists and sends
   requests to `localhost:8000` (cross-site requests, DNS rebinding).
4. **Another local program** that talks to the gateway or tries to watch someone's stream.

Out of scope: an attacker who already controls the host or the user's real browser profile;
network attackers between the extension and a gateway on another machine (run it locally, or
put TLS in front; see Limitations).

### Controls, and the test that checks each

| Threat | Control | Test |
|---|---|---|
| Page reads cloud credentials | Per-session `internal` network with no route; egress proxy refuses non-public addresses | N1, N2 |
| Page reaches host/LAN services | No host IP on the session bridge (`inhibit_ipv4`); proxy refuses private ranges | N3 |
| Page reaches the gateway API (which holds the Docker socket) | API binds only to its front-network address; requests from the session pool are refused; proxy refuses private ranges | N4, N5 |
| Page attacks another user's sandbox | One network per session: no shared L2 | N6 |
| Exfiltration around the proxy (raw TCP, DNS tunnelling, SSH) | No route except the proxy; no resolver in the sandbox (`dns=127.0.0.1`); proxy allows only 80/443 | N7, N8, N9 |
| DNS rebinding through the proxy | Proxy resolves once, refuses if *any* answer is non-public, connects to the vetted IP | N10, unit tests |
| Privilege escalation in the container | `cap_drop ALL`, `no-new-privileges`, non-root user | H1, H2, H3 |
| Kernel attack surface | Docker's default seccomp + only `clone`/`unshare`/`chroot` for Chromium's sandbox; `mount` still blocked; gVisor's user-space kernel | H4, H9 |
| Tampering / dropped payloads | Read-only root filesystem; `noexec` tmpfs for writable paths | H5, H6 |
| Host shared memory, Docker socket | Private `/dev/shm` (`shm_size`), no socket mounted | H7, H8 |
| Resource exhaustion | CPU, memory (no swap), PID limits; destructive probes checked for effects on other sandboxes and the gateway | R1–R3 |
| Persistence across sessions | Profile and downloads live in tmpfs; the container is removed | P1 |
| Cross-site requests to the local API | API key in an `Authorization` header (needs a CORS preflight, never granted) | A1, A3 |
| DNS rebinding of the local API | Host header allowlist | A2 |
| Watching or hijacking a stream | Single-use, 60 s HMAC token bound to the session; WebSocket Origin pinned to the extension ID | A4–A6 |
| Command injection via the URL | URL validated, then passed as one argv element to `docker exec`, never through a shell (v1 interpolated it into `su -c "..."`) | A7, unit tests |
| Clipboard leaks (host → page) | Xvnc clipboard off both ways **and** the gateway drops RFB ClientCutText | unit tests |
| Downloaded malware reaching the host | Files stay in the sandbox's tmpfs; only name/size/SHA-256/type leave | e2e |

## Decisions and trade-offs

**Chromium keeps its own sandbox.** v1 ran `--no-sandbox` with `CAP_SYS_ADMIN` and
`seccomp=unconfined`, the usual "make Chrome work in Docker" recipe. Chromium needs user, PID
and network namespaces, which Docker's default seccomp profile only allows to containers with
`CAP_SYS_ADMIN`. [`build_profile.py`](../sandbox/seccomp/build_profile.py) takes the upstream
profile (pinned commit) and adds exactly `clone`, `unshare` and `chroot`; `mount`, `setns`,
`bpf`, `ptrace` and `keyctl` stay blocked, and probe H4 confirms `mount` fails.

**TigerVNC Xvnc instead of Xvfb + x11vnc.** x11vnc's library waits to see whether a client
speaks WebSocket before sending the RFB banner (measured: 2–6 s per connection), and it polls
the framebuffer. Xvnc is an X server that speaks VNC: the banner arrives in under 10 ms, and
clipboard switches are built in.

**An egress proxy of our own instead of host iptables rules.** It needs no host configuration
(works the same on WSL2, a laptop or a VM), it logs every destination per sandbox (the viewer's
Activity panel), and it puts the SSRF decision in one tested function. It never decrypts TLS:
`CONNECT` is a byte pipe.

**gVisor by default, and what it costs.** On this laptop (i5-1235U, WSL2) gVisor adds about
2.5 s before the page appears (warm pool, median of 5: 3.4 s vs 0.9 s with runc), mostly Chromium's own
start-up and rendering through the user-space kernel. It is the only profile that keeps a
kernel exploit away from the host kernel (H9). `EZBI_PROFILE=hardened` trades that for speed.
gVisor's KVM platform was slower under WSL2's nested virtualisation (8.1–8.8 s vs 6.4–7.2 s
for a Chromium start), so the default systrap platform is used.

**A warm pool with a pre-warmed browser.** A sandbox in the pool already runs Chromium in app
mode; opening a link hands the URL to it through Chromium's singleton socket (~1 s) instead of
starting a browser (~6 s under gVisor). A window-less `--no-startup-window` browser exits
immediately, which is why the pool holds a small app window. Pool readiness waits for a
renderer process, not just the VNC port. An early version's probe matched its own `grep` and
reported ready too early; the trace in the commit history shows how that was found.

**CPU cap of 4 cores per sandbox.** gVisor's sentry counts against the container's CPU quota;
at 1.5 cores pages took ~9 s to appear. The cap is a ceiling, not a reservation.

**Idle detection needs the RFB protocol.** noVNC keeps requesting framebuffer updates while
the user does nothing, so "bytes received" never looks idle. The gateway parses the client
half of RFB ([`rfb.py`](../src/ezbi/rfb.py)) and counts only key and pointer events; the same
parser drops clipboard messages.

**Link check is advisory.** The link is isolated whatever the verdict. Feeds and RDAP lookups
run from the gateway, which means the domain is sent to rdap.org (disable with
`EZBI_RISK_LOOKUPS=0`). The registrable domain is approximated without the public suffix list.

## Limitations and residual risk

* **The gateway holds the Docker socket**, which is root-equivalent on the host. It is reachable
  only on 127.0.0.1 with the API key, and not from any sandbox (N4, N5), but a bug in the
  gateway's own code would be serious. A socket proxy that allows only the few Docker API calls
  EZBI makes would shrink this; not done yet.
* **runc sandboxes share the host kernel and host UID 1000** (no `userns-remap`). gVisor avoids
  the first; user-namespace remapping would address the second.
* One of four runs of the fork-bomb probe on runc showed a `docker exec` into another sandbox
  failing right after the bomb; three reruns did not reproduce it. It is recorded here rather
  than dropped.
* **A page can send what it shows the user to any public server.** That is what browsing is;
  EZBI protects the machine and network, not data the user types into the page.
* The stream is plain WebSocket on localhost. A gateway on another machine needs TLS in front.
* Chromium itself contacts Google services (component updates, sign-in checks) even with
  background networking disabled; the Activity panel shows those connections too.
* The webmail interception works on links (`<a href>`). A web app that navigates with
  `window.open` from script is not intercepted; the context menu still works.
* Performance figures are from one laptop under WSL2; a native Linux host will differ.

## Future work

Docker socket proxy for the gateway; `userns-remap`; WebRTC streaming instead of VNC;
per-session egress allowlists ("only this domain"); content disarm and reconstruction (CDR) for
PDFs and Office files, so a sanitised copy can leave the sandbox; a cloud deployment with TLS
and SSO.
