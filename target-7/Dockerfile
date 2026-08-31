FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated HVAC controller for terminal climate control"

RUN apk add --no-cache python3 busybox-extras bash

RUN echo "root:hvac2019" | chpasswd

# BACnet simulator on 47808 + Telnet + HTTP
RUN mkdir -p /var/www/hvac && \
    echo '<!DOCTYPE html><html><head><title>HVAC-T2 Climate Controller</title></head><body style="font-family:monospace;background:#0a1a0a;color:#0f0;padding:2em;"><h1>HVAC-T2 — Terminal 2 Climate Controller</h1><p>Model: Honeywell WEB-600 (Simulated)</p><p>Firmware: v4.1.2 (2019-08-22)</p><p>Protocol: BACnet/IP port 47808 (unauthenticated)</p><p>⚠️ Default password: hvac2019</p><p>⚠️ BACnet commands accepted without authentication</p></body></html>' > /var/www/hvac/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 23 47808/udp
ENTRYPOINT ["/entrypoint.sh"]
