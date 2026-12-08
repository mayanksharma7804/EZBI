#!/bin/sh
# Called by the gateway with `docker exec <sandbox> /opt/ezbi/open-url.sh <url>`.
# The URL arrives as a single argv element (no shell parses it), and is checked again here.
set -eu
. /opt/ezbi/chromium.sh

url="${1:?usage: open-url.sh <url>}"
case "$url" in
  http://* | https://*) ;;
  *) echo "refusing non-http(s) url" >&2; exit 2 ;;
esac

# With a pre-warmed Chromium this returns within a second (singleton hand-off);
# otherwise it is the browser itself.
ezbi_chromium --new-window "$url" >>/tmp/chromium.log 2>&1
