#!/bin/sh
# PID 1 (under tini): TigerVNC's Xvnc, an X server that is also the VNC server.
# Chromium is started later by open-url.sh when the gateway hands this sandbox a URL, so idle
# sandboxes can wait in a warm pool.
#
# Only the gateway can reach port 5900: the sandbox is alone on a per-session internal network
# with the gateway and the egress proxy (docs/DESIGN.md). Clipboard is off in both directions.
set -eu

W="${EZBI_WIDTH:-1280}"
H="${EZBI_HEIGHT:-800}"

exec Xvnc :0 \
  -geometry "${W}x${H}" -depth 24 \
  -rfbport 5900 -UseIPv6=0 -nolisten tcp \
  -SecurityTypes None -AlwaysShared \
  -AcceptCutText=0 -SendCutText=0 -SetPrimary=0 -SendPrimary=0 \
  -AcceptSetDesktopSize=1 \
  -FrameRate=30 \
  -Log '*:stderr:30'
