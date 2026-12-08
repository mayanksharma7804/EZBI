#!/bin/sh
# Called by the gateway with `docker exec <sandbox> /opt/ezbi/open-url.sh <url>`.
# The URL arrives as a single argv element (no shell parses it), and is checked again here.
set -eu

url="${1:?usage: open-url.sh <url>}"
case "$url" in
  http://* | https://*) ;;
  *) echo "refusing non-http(s) url" >&2; exit 2 ;;
esac

W="${EZBI_WIDTH:-1280}"
H="${EZBI_HEIGHT:-800}"
PROXY="${EZBI_PROXY:?EZBI_PROXY is required}"

# EZBI_CHROMIUM_FLAGS lets the gateway add flags per hardening profile (for example
# --no-sandbox only when the profile's runtime cannot run Chromium's own sandbox).
# shellcheck disable=SC2086
exec chromium \
  --user-data-dir=/home/browser/profile \
  --proxy-server="$PROXY" \
  --proxy-bypass-list='<-loopback>' \
  --no-first-run --no-default-browser-check \
  --disable-sync --disable-component-update --disable-background-networking \
  --disable-features=Translate,MediaRouter,OptimizationHints,DialMediaRouteProvider \
  --disable-gpu --password-store=basic \
  --window-position=0,0 --window-size="$W,$H" --force-device-scale-factor=1 \
  ${EZBI_CHROMIUM_FLAGS:-} \
  "$url" >/tmp/chromium.log 2>&1
