FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated passenger WiFi gateway with DNS and open admin"

RUN apk add --no-cache dnsmasq python3 busybox-extras dropbear bash

RUN echo "root:wifi@admin" | chpasswd

# DNSmasq (captive portal / rogue DNS vector)
RUN echo "no-resolv" > /etc/dnsmasq.conf && \
    echo "server=8.8.8.8" >> /etc/dnsmasq.conf && \
    echo "listen-address=0.0.0.0" >> /etc/dnsmasq.conf

RUN mkdir -p /var/www/wifi && \
    echo '<!DOCTYPE html><html><head><title>WiFi-GW-PAX Gateway</title></head><body style="font-family:monospace;background:#0a0a2a;color:#0ff;padding:2em;"><h1>WiFi-GW-PAX — Passenger WiFi Gateway</h1><p>Model: Aruba IAP-315 (Simulated)</p><p>Firmware: v6.5.1.0 (2018-03-10)</p><p>Clients connected: 847</p><p>⚠️ SSH with default root password</p><p>⚠️ DNS service exposed (potential DNS hijacking)</p><p>⚠️ Admin panel over HTTP (no TLS)</p></body></html>' > /var/www/wifi/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 53/udp 80
ENTRYPOINT ["/entrypoint.sh"]
