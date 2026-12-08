# EZBI sandbox: one disposable Chromium on TigerVNC's Xvnc (an X server that speaks VNC).
# Only the EZBI gateway can reach the VNC port (per-session internal network, see docs/DESIGN.md).
# Deliberately small: no curl, no python, no compilers, no sudo.
FROM debian:trixie-slim

ARG DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      chromium \
      tigervnc-standalone-server \
      tini \
      fontconfig fonts-liberation fonts-dejavu-core fonts-noto-core fonts-noto-color-emoji fonts-wqy-microhei \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc /usr/share/man \
 && useradd --uid 1000 --create-home --shell /usr/sbin/nologin browser

# Managed policy: no password manager, no sync, downloads land in the session's tmpfs, file:// blocked.
COPY policies/ezbi.json /etc/chromium/policies/managed/ezbi.json
COPY --chmod=0755 start.sh open-url.sh chromium.sh /opt/ezbi/

USER browser
WORKDIR /home/browser
ENV HOME=/home/browser DISPLAY=:0

EXPOSE 5900
ENTRYPOINT ["/usr/bin/tini", "--", "/opt/ezbi/start.sh"]

LABEL org.opencontainers.image.title="ezbi-sandbox" \
      org.opencontainers.image.source="https://github.com/mayanksharma7804/EZBI"
