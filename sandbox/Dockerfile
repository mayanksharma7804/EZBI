# EZBI Sandbox Container
# Runs headless Chromium with NoVNC for remote access

FROM ubuntu:22.04

# Avoid interactive prompts
ENV DEBIAN_FRONTEND=noninteractive

# Install base dependencies
RUN apt-get update && apt-get install -y \
    curl \
    wget \
    git \
    supervisor \
    x11-server-utils \
    xvfb \
    vim \
    net-tools \
    unzip \
    python3-pip \
    xserver-xvfb \
    xfce4 \
    xfce4-terminal \
    firefox \
    chromium-browser \
    gnupg \
    libxss1 \
    && rm -rf /var/lib/apt/lists/*

# Install noVNC and dependencies
RUN mkdir -p /opt/novnc && cd /opt/novnc && \
    wget https://github.com/novnc/noVNC/archive/refs/tags/v1.4.0.tar.gz && \
    tar -xzf v1.4.0.tar.gz && \
    mv noVNC-1.4.0/* . && \
    rm -rf noVNC-1.4.0 v1.4.0.tar.gz && \
    chown -R root:root /opt/novnc

# Install TightVNCServer
RUN apt-get update && apt-get install -y \
    tightvncserver \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -m -s /bin/bash browser && \
    mkdir -p /home/browser/.vnc && \
    chown browser:browser /home/browser/.vnc

# Configure VNC
RUN echo "browser" | vncpasswd -f > /home/browser/.vnc/passwd && \
    chmod 600 /home/browser/.vnc/passwd && \
    chown browser:browser /home/browser/.vnc/passwd

# Create supervisor config
RUN mkdir -p /etc/supervisor/conf.d

COPY sandbox/supervisor.conf /etc/supervisor/conf.d/xvfb.conf
COPY sandbox/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

# Expose VNC and noVNC ports
EXPOSE 5900 6080

# Start services
ENTRYPOINT ["/entrypoint.sh"]
CMD ["supervisord", "-c", "/etc/supervisor/supervisord.conf"]

# Labels
LABEL ezbi=true
LABEL version="0.1.0"
LABEL description="EZBI Sandbox Container with Chromium and noVNC"
