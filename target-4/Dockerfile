FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated FIDS display system with outdated RDP and web interface"

RUN apk add --no-cache busybox-extras python3 bash

# Weak credentials
RUN echo "root:fids2020" | chpasswd

# Fake FIDS web management
RUN mkdir -p /var/www/fids && \
    echo '<!DOCTYPE html><html><head><title>FIDS-CTL-01 — Flight Display Controller</title></head><body style="font-family:monospace;background:#000;color:#0f0;padding:2em;"><h1>FIDS Controller — Terminal A</h1><p>Firmware: v3.2.1 (2018-06-20)</p><p>Status: ACTIVE — 24 displays connected</p><p>⚠️ Admin password: fids2020 (default)</p><p>RDP Port: 3389 (open to LAN)</p></body></html>' > /var/www/fids/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 3389 23
ENTRYPOINT ["/entrypoint.sh"]
