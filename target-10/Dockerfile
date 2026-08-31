FROM alpine:3.19
LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Simulated fuel management SCADA system"

RUN apk add --no-cache python3 busybox-extras vsftpd net-snmp net-snmp-tools bash

RUN echo "root:fuel2020" | chpasswd

# FTP anonymous + weak creds
RUN echo "anonymous_enable=YES" > /etc/vsftpd/vsftpd.conf && \
    echo "local_enable=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "write_enable=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "anon_root=/srv/ftp" >> /etc/vsftpd/vsftpd.conf && \
    echo "anon_upload_enable=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "listen=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "seccomp_sandbox=NO" >> /etc/vsftpd/vsftpd.conf && \
    echo "background=YES" >> /etc/vsftpd/vsftpd.conf

# Fake fuel config files
RUN mkdir -p /srv/ftp && \
    echo "TANK_A=87500L; TANK_B=62100L; ALARM_LOW=10000L; MASTER_PIN=0000;" > /srv/ftp/fuel_config.dat && \
    echo "PUMP_1=ON; PUMP_2=STANDBY; FLOW_RATE=450L/min;" > /srv/ftp/pump_status.dat && \
    chown -R ftp:ftp /srv/ftp

# SNMPv1 RW
RUN mkdir -p /etc/snmp && \
    echo 'rwcommunity public' > /etc/snmp/snmpd.conf && \
    echo 'syslocation "Fuel Farm — Depot 3"' >> /etc/snmp/snmpd.conf && \
    echo 'sysname "FUEL-SCADA-03"' >> /etc/snmp/snmpd.conf

RUN mkdir -p /var/www/fuel && \
    echo '<!DOCTYPE html><html><head><title>FUEL-SCADA-03</title></head><body style="font-family:monospace;background:#1a1a00;color:#ff0;padding:2em;"><h1>FUEL-SCADA-03 — Fuel Management System</h1><p>Model: Veeder-Root TLS-450 (Simulated)</p><p>Firmware: v3.8.2 (2017-05-18)</p><p>⚠️ FTP anonymous with WRITE access (upload malicious firmware)</p><p>⚠️ SNMPv1 community "public" has WRITE access</p><p>⚠️ Telnet enabled for maintenance</p><p>⚠️ Tank level data accessible without authentication</p></body></html>' > /var/www/fuel/index.html

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 21 23 80 161/udp
ENTRYPOINT ["/entrypoint.sh"]
