#!/bin/sh
# Runs Chromium with EZBI's flags. Sourced by start.sh (pre-warm) and open-url.sh.
# If a Chromium is already running for this profile, a second invocation hands the URL to it
# through Chromium's singleton socket and exits at once; that is how a pre-warmed sandbox opens
# a link without paying Chromium's start-up time (about 6 s under gVisor).

ezbi_chromium() {
  # shellcheck disable=SC2086
  chromium \
    --user-data-dir=/home/browser/profile \
    --proxy-server="${EZBI_PROXY:?EZBI_PROXY is required}" \
    --proxy-bypass-list='<-loopback>' \
    --no-first-run --no-default-browser-check \
    --disable-sync --disable-component-update --disable-background-networking \
    --disable-features=Translate,MediaRouter,OptimizationHints,DialMediaRouteProvider \
    --disable-gpu --password-store=basic \
    --window-position=0,0 --window-size="${EZBI_WIDTH:-1280},${EZBI_HEIGHT:-800}" \
    --force-device-scale-factor=1 \
    ${EZBI_CHROMIUM_FLAGS:-} \
    "$@"
}
