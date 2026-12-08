"""Container settings per hardening profile.

legacy    EZBI v1's flags, kept only so the evaluation can measure what v2 fixed:
          CAP_SYS_ADMIN, seccomp unconfined, host /dev/shm, no limits, a normal (routable)
          network and no egress proxy, Chromium with --no-sandbox.
hardened  runc with: every capability dropped, no-new-privileges, Docker's default seccomp
          plus only clone/unshare/chroot (so Chromium's own sandbox works), read-only root
          filesystem, tmpfs for writable paths, memory/CPU/PID limits, non-root user.
gvisor    hardened + the runsc runtime: the sandbox's syscalls are served by gVisor's
          user-space kernel, so a kernel exploit lands in gVisor rather than the host kernel.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

PROFILES = ("legacy", "hardened", "gvisor")


@dataclass(frozen=True)
class Profile:
    name: str
    runtime: str | None
    internal_network: bool
    use_proxy: bool
    chromium_flags: str


def effective_cpus(requested: float, host_cpus: int | None) -> float:
    """Docker refuses a CPU limit above the host's CPU count (a 2-CPU CI runner rejected the
    default of 4), so the cap is min(requested, host CPUs)."""
    if host_cpus and host_cpus > 0:
        return min(requested, float(host_cpus))
    return requested


def resolve_profile(requested: str, runsc_available: bool) -> str:
    if requested == "auto":
        return "gvisor" if runsc_available else "hardened"
    if requested not in PROFILES:
        raise ValueError(f"unknown profile {requested!r}; choose auto, {', '.join(PROFILES)}")
    if requested == "gvisor" and not runsc_available:
        raise RuntimeError("profile gvisor needs the runsc runtime (scripts/setup_host.sh)")
    return requested


def profile(name: str) -> Profile:
    if name == "legacy":
        return Profile("legacy", None, internal_network=False, use_proxy=False, chromium_flags="--no-sandbox")
    if name == "hardened":
        return Profile("hardened", None, internal_network=True, use_proxy=True, chromium_flags="")
    if name == "gvisor":
        return Profile("gvisor", "runsc", internal_network=True, use_proxy=True, chromium_flags="")
    raise ValueError(name)


def host_config_kwargs(
    p: Profile, *, seccomp_path: Path, memory: str, cpus: float, pids: int, apparmor: str | None = None
) -> dict:
    """Keyword arguments for docker's APIClient.create_host_config()."""
    if p.name == "legacy":
        return {
            "cap_add": ["SYS_ADMIN"],
            "security_opt": ["seccomp=unconfined"],
            "binds": {"/dev/shm": {"bind": "/dev/shm", "mode": "rw"}},
        }
    seccomp = json.dumps(json.loads(seccomp_path.read_text(encoding="utf-8")))
    kw: dict = {
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true", f"seccomp={seccomp}"],
        "read_only": True,
        "tmpfs": {
            "/tmp": "rw,nosuid,nodev,noexec,size=128m",
            "/home/browser": "rw,nosuid,nodev,noexec,size=768m,uid=1000,gid=1000",
        },
        "mem_limit": memory,
        "memswap_limit": memory,  # no swap on top of the memory limit
        "nano_cpus": int(cpus * 1e9),
        "pids_limit": pids,
        "shm_size": "256m",
        "dns": ["127.0.0.1"],  # nothing listens there: the sandbox has no resolver of its own
        "init": False,
    }
    if p.runtime:
        kw["runtime"] = p.runtime
    elif apparmor:
        # runc on an AppArmor host: Docker's default profile plus `userns` (sandbox/apparmor/)
        kw["security_opt"].append(f"apparmor={apparmor}")
    return kw
