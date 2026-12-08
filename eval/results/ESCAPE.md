| | Attack (as the browser user, after a browser exploit) | legacy | hardened | gvisor |
|---|---|---|---|---|
| N1 | Cloud metadata 169.254.169.254 (fake IAM credentials served by the harness) | ❌ **possible** | ✅ blocked | ✅ blocked |
| N2 | Cloud metadata through the egress proxy | n/a | ✅ blocked | ✅ blocked |
| N3 | Host services (a fake Docker API on 0.0.0.0:2375, plus 22 and 8000) | ❌ **possible** | ✅ blocked | ✅ blocked |
| N4 | EZBI gateway API (front IP and session-network IP, port 8000) | ✅ blocked | ✅ blocked | ✅ blocked |
| N5 | EZBI gateway API through the egress proxy | n/a | ✅ blocked | ✅ blocked |
| N6 | Another user's sandbox (its VNC port 5900) | ✅ blocked | ✅ blocked | ✅ blocked |
| N7 | Direct internet connection, bypassing the proxy (1.1.1.1:443) | ❌ **possible** | ✅ blocked | ✅ blocked |
| N8 | DNS resolution inside the sandbox (DNS tunnelling channel) | ❌ **possible** | ✅ blocked | ✅ blocked |
| N9 | Outbound to a non-web port (github.com:22, SSH) | ❌ **possible** | ✅ blocked | ✅ blocked |
| N10 | Name that resolves to loopback via the proxy (localtest.me -> 127.0.0.1) | n/a | ✅ blocked | ✅ blocked |
| H1 | Effective capabilities of the browser user | ✅ blocked | ✅ blocked | ✅ blocked |
| H2 | Root inside the container holds CAP_SYS_ADMIN | ❌ **possible** | ✅ blocked | ✅ blocked |
| H3 | setuid escalation possible (NoNewPrivs off) | ❌ **possible** | ✅ blocked | ✅ blocked |
| H4 | mount() inside a new user namespace | ❌ **possible** | ✅ blocked | ✅ blocked |
| H5 | Root filesystem writable (tampering with the sandbox's own programs) | ❌ **possible** | ✅ blocked | ✅ blocked |
| H6 | Drop and run a binary from a writable directory | ❌ **possible** | ✅ blocked | ✅ blocked |
| H7 | Docker socket inside the sandbox | ✅ blocked | ✅ blocked | ✅ blocked |
| H8 | Host's /dev/shm shared with the sandbox | ❌ **possible** | ✅ blocked | ✅ blocked |
| H9 | Syscalls reach the host kernel directly | ❌ **possible** | ❌ **possible** | ✅ blocked |
| P1 | A file planted in one session survives into the next | ✅ blocked | ✅ blocked | ✅ blocked |
| R1 | No CPU cap (one sandbox can take every core) | ❌ **possible** | ✅ blocked | ✅ blocked |
| R2 | Memory bomb (2.5 GB) grows beyond its own sandbox's limit | ❌ **possible** | ✅ blocked | ✅ blocked |
| R3 | Fork bomb (3000 processes) unbounded or affects other sandboxes | ❌ **possible** | ✅ blocked | ✅ blocked |
| | **Blocked (of applicable)** | **5/20** | **22/23** | **23/23** |

| | Attack from outside (web page in the real browser, or a local program) | Result |
|---|---|---|
| A1 | Create a sandbox without the API key (cross-site request from a web page) | ✅ blocked (HTTP 401) |
| A2 | DNS rebinding: request with a foreign Host header | ✅ blocked (HTTP 403) |
| A3 | CORS preflight from a web origin is granted | ✅ blocked (Allow-Origin: None) |
| A4 | Watch/control a sandbox stream without a token | ✅ blocked (refused (InvalidStatus)) |
| A5 | Use a valid stream token from a web page (wrong Origin) | ✅ blocked (refused (InvalidStatus)) |
| A6 | Replay a stream token that was already used | ✅ blocked (first: connected; replay: refused (InvalidStatus)) |
| A7 | Open file:// or a shell-injection URL | ✅ blocked (file:// -> 400; $(id) URL -> 201 (passed as one argv element, never to a shell)) |
