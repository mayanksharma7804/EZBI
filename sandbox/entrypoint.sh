#!/bin/bash

# EZBI Sandbox Entrypoint Script

# Log function
log() {
    echo "[$(date +'%Y-%m-%d %H:%M:%S')] $1"
}

log "EZBI Sandbox starting..."

# Get configuration from environment
CONTAINER_DOMAIN=${CONTAINER_DOMAIN:-"example.com"}
CONTAINER_URL=${CONTAINER_URL:-"https://example.com"}
CONTAINER_TIMEOUT=${CONTAINER_TIMEOUT:-3600}

log "Domain: $CONTAINER_DOMAIN"
log "URL: $CONTAINER_URL"
log "Timeout: $CONTAINER_TIMEOUT seconds"

# Start X virtual framebuffer
export DISPLAY=:99
Xvfb :99 -screen 0 1920x1080x24 &
XVFB_PID=$!
log "Xvfb started (PID: $XVFB_PID)"

# Wait for X display
sleep 2

# Start VNC server
su - browser -c "vncserver -geometry 1920x1080 -depth 24 -pixelformat rgb888" &
VNC_PID=$!
log "VNC Server started (PID: $VNC_PID)"

# Wait for VNC to start
sleep 3

# Start noVNC proxy
python3 /opt/novnc/utils/novnc_proxy.py \
    --vnc localhost:5900 \
    --listen 6080 \
    --no-ssl \
    &
NOVNC_PID=$!
log "noVNC started (PID: $NOVNC_PID)"

# Start Chromium in the X session
export DISPLAY=:99
su - browser -c "chromium-browser --no-sandbox --disable-gpu --remote-debugging-port=9222 '$CONTAINER_URL'" &
CHROMIUM_PID=$!
log "Chromium started (PID: $CHROMIUM_PID)"

# Setup timeout
log "Container will expire in $CONTAINER_TIMEOUT seconds"
sleep "$CONTAINER_TIMEOUT"

log "Container timeout reached, shutting down..."

# Cleanup
kill $CHROMIUM_PID 2>/dev/null || true
kill $NOVNC_PID 2>/dev/null || true
kill $VNC_PID 2>/dev/null || true
kill $XVFB_PID 2>/dev/null || true

log "EZBI Sandbox shut down gracefully"
exit 0
