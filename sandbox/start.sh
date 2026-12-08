#!/bin/sh
# PID 2 (tini is PID 1): TigerVNC's Xvnc, an X server that is also the VNC server, plus a
# pre-warmed Chromium with no window. open-url.sh later hands it the URL to open.
#
# Only the gateway can reach port 5900: the sandbox is alone on a per-session internal network
# with the gateway and the egress proxy (docs/DESIGN.md). Clipboard is off in both directions.
set -eu
. /opt/ezbi/chromium.sh

W="${EZBI_WIDTH:-1280}"
H="${EZBI_HEIGHT:-800}"

Xvnc :0 \
  -geometry "${W}x${H}" -depth 24 \
  -rfbport 5900 -UseIPv6=0 -nolisten tcp \
  -SecurityTypes None -AlwaysShared \
  -AcceptCutText=0 -SendCutText=0 -SetPrimary=0 -SendPrimary=0 \
  -AcceptSetDesktopSize=1 \
  -FrameRate=30 \
  -Log '*:stderr:0' &
XVNC=$!

i=0
while [ ! -S /tmp/.X11-unix/X0 ] && [ "$i" -lt 200 ]; do
  sleep 0.05
  i=$((i + 1))
done

if [ "${EZBI_PREWARM:-1}" = "1" ]; then
  # A window-less Chromium (--no-startup-window) exits at once, so the pre-warmed browser holds
  # one small app window. The link opens in a normal window on top of it; the app window is
  # only seen if the user closes that window.
  ezbi_chromium "--app=data:text/html,<title>EZBI</title><body style='background:%23111827;color:%23e5e7eb;font:16px sans-serif;display:grid;place-items:center;height:95vh'>This sandbox's browser window was closed. Close the EZBI tab to destroy the sandbox.</body>" \
    >/tmp/chromium.log 2>&1 &
fi

# The sandbox lives as long as the display does.
wait "$XVNC"
