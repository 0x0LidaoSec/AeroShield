FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated runway lighting SCADA controller"

RUN apk add --no-cache python3 busybox-extras net-snmp net-snmp-tools bash

RUN echo "root:scada" | chpasswd

# SNMPv1 with write access (critical)
RUN mkdir -p /etc/snmp && \
    echo 'rwcommunity public' > /etc/snmp/snmpd.conf && \
    echo 'syslocation "Runway 27L Lighting Panel"' >> /etc/snmp/snmpd.conf && \
    echo 'syscontact "ops@airport-infra.local"' >> /etc/snmp/snmpd.conf && \
    echo 'sysname "RWY-LIGHT-27L"' >> /etc/snmp/snmpd.conf

RUN mkdir -p /var/www/scada && \
    echo '<!DOCTYPE html><html><head><title>RWY-LIGHT-27L SCADA</title></head><body style="font-family:monospace;background:#0a0a1a;color:#ff0;padding:2em;"><h1>Runway 27L — Lighting SCADA Controller</h1><p>Firmware: ICS-CTRL v2.0.4 (2016-02-14)</p><p>Protocol: Modbus/TCP + SNMPv1 (RW)</p><p>⚠️ SNMP community "public" has WRITE access</p><p>⚠️ Modbus port 502 exposed without authentication</p></body></html>' > /var/www/scada/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 80 161/udp 502 23
ENTRYPOINT ["/entrypoint.sh"]
