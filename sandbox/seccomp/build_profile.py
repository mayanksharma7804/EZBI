"""Build sandbox/seccomp/chromium.json from Docker's default seccomp profile.

Docker's default profile only allows `clone` with namespace flags, `unshare` and `chroot` to
containers that hold CAP_SYS_ADMIN / CAP_SYS_CHROOT. EZBI drops every capability, so Chromium
cannot build its own sandbox (user + PID + network namespaces, then chroot) and refuses to start.

The usual workaround is `--no-sandbox` or `seccomp=unconfined` (what EZBI v1 did). Instead this
script takes the upstream profile unchanged and adds exactly one rule: allow `clone`, `unshare`
and `chroot` without the capability condition. `mount`, `setns`, `clone3`, `bpf`, `ptrace`,
keyctl, etc. stay blocked exactly as upstream has them.

Usage: python sandbox/seccomp/build_profile.py path/to/moby-default.json
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

# moby/profiles at commit a0fa70805f742f7da15b367770d802ea2a86c68b (seccomp/default.json)
UPSTREAM = (
    "https://raw.githubusercontent.com/moby/profiles/"
    "a0fa70805f742f7da15b367770d802ea2a86c68b/seccomp/default.json"
)
EXTRA = ["chroot", "clone", "unshare"]


def build(upstream: dict) -> dict:
    profile = json.loads(json.dumps(upstream))  # deep copy
    profile["syscalls"].append(
        {
            "names": EXTRA,
            "action": "SCMP_ACT_ALLOW",
            "comment": "EZBI: let Chromium create its user/pid/net namespace sandbox without CAP_SYS_ADMIN",
        }
    )
    return profile


def main() -> None:
    src = Path(sys.argv[1])
    raw = src.read_bytes()
    out = Path(__file__).with_name("chromium.json")
    out.write_text(json.dumps(build(json.loads(raw)), indent=1) + "\n", encoding="utf-8")
    print(f"upstream sha256 {hashlib.sha256(raw).hexdigest()} -> {out}")


if __name__ == "__main__":
    main()
