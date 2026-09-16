FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive

# Install target services: Telnet, SNMP, Redis, OpenSSH
RUN apt-get update && apt-get install -y \
    openbsd-inetd \
    telnetd \
    snmpd \
    redis-server \
    wget \
    net-tools \
    && rm -rf /var/lib/apt/lists/*

# ----------------------------------------------------
# 1. SNMPv1 Public Community (CVE-2002-0012/0013)
# ----------------------------------------------------
RUN echo "rocommunity public" > /etc/snmp/snmpd.conf \
    && echo "sysLocation Server Room" >> /etc/snmp/snmpd.conf \
    && echo "sysContact admin@aeroshield.local" >> /etc/snmp/snmpd.conf \
    && sed -i 's/agentaddress  127.0.0.1/agentaddress  0.0.0.0/g' /etc/snmp/snmpd.conf

# ----------------------------------------------------
# 2. Telnet Cleartext & Default Credentials
# ----------------------------------------------------
RUN echo "telnet stream tcp nowait root /usr/sbin/tcpd /usr/sbin/in.telnetd" >> /etc/inetd.conf
RUN echo "root:admin123" | chpasswd
RUN useradd -m -s /bin/bash admin && echo "admin:admin" | chpasswd

# ----------------------------------------------------
# 3. Redis Unauthorized Access & RCE (CVE-2022-0543)
# ----------------------------------------------------
# Vulnerable Debian/Ubuntu package configuration
# Bind to all interfaces, disable protected mode
RUN sed -i 's/bind 127.0.0.1 ::1/bind 0.0.0.0/' /etc/redis/redis.conf \
    && sed -i 's/protected-mode yes/protected-mode no/' /etc/redis/redis.conf

# Create an entrypoint script
RUN echo '#!/bin/bash\n\
service snmpd start\n\
/etc/init.d/openbsd-inetd start\n\
service redis-server start\n\
tail -f /dev/null' > /entrypoint.sh \
    && chmod +x /entrypoint.sh

EXPOSE 23 161/udp 6379

ENTRYPOINT ["/entrypoint.sh"]
