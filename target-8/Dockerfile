FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated fire alarm control panel"

RUN apk add --no-cache python3 busybox-extras net-snmp net-snmp-tools bash

RUN echo "root:fire1234" | chpasswd

# SNMPv1 with public community
RUN mkdir -p /etc/snmp && \
    echo 'rocommunity public' > /etc/snmp/snmpd.conf && \
    echo 'syslocation "Terminal 1 Fire Alarm Panel"' >> /etc/snmp/snmpd.conf && \
    echo 'sysname "FIRE-T1-MAIN"' >> /etc/snmp/snmpd.conf

RUN mkdir -p /var/www/fire && \
    echo '<!DOCTYPE html><html><head><title>FIRE-T1 Alarm Panel</title></head><body style="font-family:monospace;background:#1a0000;color:#f00;padding:2em;"><h1>FIRE-T1 — Fire Alarm Control Panel</h1><p>Model: Simplex 4100ES (Simulated)</p><p>Firmware: v7.3 (2015-12-01)</p><p>Status: NORMAL — 342 detectors online</p><p>⚠️ Telnet management enabled</p><p>⚠️ SNMPv1 with default community</p><p>⚠️ Web interface on HTTP (no TLS)</p></body></html>' > /var/www/fire/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 23 161/udp
ENTRYPOINT ["/entrypoint.sh"]
