FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated Access Control Panel with MQTT and weak web UI"

RUN apk add --no-cache mosquitto python3 busybox-extras bash

# Mosquitto with NO authentication (critical vuln)
RUN mkdir -p /etc/mosquitto && \
    echo "listener 1883" > /etc/mosquitto/mosquitto.conf && \
    echo "allow_anonymous true" >> /etc/mosquitto/mosquitto.conf && \
    echo "persistence false" >> /etc/mosquitto/mosquitto.conf

# Weak credentials + fake admin page
RUN echo "root:access123" | chpasswd
RUN mkdir -p /var/www/access && \
    echo '<!DOCTYPE html><html><head><title>ACS-200 Access Control</title></head><body style="font-family:monospace;background:#1a0a0a;color:#f44;padding:2em;"><h1>ACS-200 — Boarding Gate Access Controller</h1><p>Firmware: v1.8.0 (2017-11-03)</p><p>Status: ARMED — Zone C Gates 10-18</p><p>⚠️ MQTT Broker: Open (no auth)</p><p>⚠️ Default web login: admin / access123</p></body></html>' > /var/www/access/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 1883 23
ENTRYPOINT ["/entrypoint.sh"]
