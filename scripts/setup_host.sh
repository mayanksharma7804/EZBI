#!/usr/bin/env bash
# One-time host setup for EZBI on Ubuntu 22.04/24.04 (native, WSL2, or an EC2 VM).
# Installs Docker Engine from Docker's apt repo and gVisor (runsc) from gVisor's apt repo,
# then registers runsc as a Docker runtime. Run as root: sudo bash scripts/setup_host.sh
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "run as root (sudo bash $0)" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
arch="$(dpkg --print-architecture)"
codename="$(. /etc/os-release && echo "$VERSION_CODENAME")"

apt-get update -q
apt-get install -y -q ca-certificates curl gnupg python3-venv python3-pip

install -m 0755 -d /etc/apt/keyrings

# Docker Engine
if ! command -v docker >/dev/null; then
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  echo "deb [arch=$arch signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $codename stable" \
    > /etc/apt/sources.list.d/docker.list
  apt-get update -q
  apt-get install -y -q docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
fi

# gVisor (runsc): a user-space kernel, so a sandbox escape lands in gVisor, not the host kernel
if ! command -v runsc >/dev/null; then
  curl -fsSL https://gvisor.dev/archive.key | gpg --dearmor --yes -o /usr/share/keyrings/gvisor-archive-keyring.gpg
  echo "deb [arch=$arch signed-by=/usr/share/keyrings/gvisor-archive-keyring.gpg] https://storage.googleapis.com/gvisor/releases release main" \
    > /etc/apt/sources.list.d/gvisor.list
  apt-get update -q
  apt-get install -y -q runsc
fi
runsc install            # adds the "runsc" runtime to /etc/docker/daemon.json
systemctl restart docker

# AppArmor hosts (Ubuntu 23.10+ restricts unprivileged user namespaces): load the sandbox
# profile that allows exactly that, so Chromium's own sandbox works on runc.
if [[ "$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null)" == "Y" ]] && command -v apparmor_parser >/dev/null; then
  apparmor_parser -r -W "$(dirname "$0")/../sandbox/apparmor/ezbi-sandbox"
  echo "AppArmor profile ezbi-sandbox loaded"
fi

# Let the invoking user run docker without sudo
if [[ -n "${SUDO_USER:-}" ]]; then
  usermod -aG docker "$SUDO_USER"
fi

docker version --format 'docker {{.Server.Version}}'
runsc --version | head -1
docker info --format '{{json .Runtimes}}' | grep -q runsc && echo "runsc runtime registered"
