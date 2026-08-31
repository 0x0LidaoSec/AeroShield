# ==============================================================
# AeroShield — Vulnerable Target Container
# Simulates a connected airport security device (IoT/OT)
# with intentionally weak services for audit demonstration.
#
# ⚠️  FOR DEMONSTRATION PURPOSES ONLY — DO NOT USE IN PRODUCTION
# ==============================================================

FROM alpine:3.19

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated vulnerable airport security device"

# Install intentionally vulnerable services:
# - busybox-extras: provides telnetd (Telnet daemon, no encryption)
# - net-snmp: SNMP v1 agent (community string "public", no auth)
# - darkhttpd: minimal HTTP server (simulates legacy web management)
# - openrc: service management
RUN apk add --no-cache \
    busybox-extras \
    net-snmp \
    net-snmp-tools \
    darkhttpd \
    bash

# Create a weak user account (admin/admin — deliberately insecure)
RUN echo "admin:admin" | chpasswd 2>/dev/null || \
    (adduser -D admin && echo "admin:admin" | chpasswd)

# SNMP configuration — community string "public", SNMPv1 only
RUN mkdir -p /etc/snmp && \
    echo 'rocommunity public' > /etc/snmp/snmpd.conf && \
    echo 'syslocation "Airport Terminal Gate 7"' >> /etc/snmp/snmpd.conf && \
    echo 'syscontact "admin@airport-security.local"' >> /etc/snmp/snmpd.conf && \
    echo 'sysname "SecGate-T7-001"' >> /etc/snmp/snmpd.conf

# Create a fake management web page
RUN mkdir -p /var/www && \
    echo '<!DOCTYPE html><html><head><title>SecGate-T7-001 Management</title></head>' > /var/www/index.html && \
    echo '<body style="font-family:monospace;background:#1a1a2e;color:#0f0;padding:2em;">' >> /var/www/index.html && \
    echo '<h1>SecGate-T7-001 — Airport Security Gate</h1>' >> /var/www/index.html && \
    echo '<p>Firmware: v2.1.3 (2019-04-12)</p>' >> /var/www/index.html && \
    echo '<p>Status: OPERATIONAL</p>' >> /var/www/index.html && \
    echo '<p>⚠️ Default credentials active — admin/admin</p>' >> /var/www/index.html && \
    echo '<hr/><p><em>Management Console v1.0 — UNAUTHORIZED ACCESS PROHIBITED</em></p>' >> /var/www/index.html && \
    echo '</body></html>' >> /var/www/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# Expose vulnerable services
EXPOSE 23 80 161/udp

ENTRYPOINT ["/entrypoint.sh"]
