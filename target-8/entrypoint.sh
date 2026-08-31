#!/bin/sh
echo "[Target-8] Starting Fire Alarm Panel..."
snmpd -f -Lo -C -c /etc/snmp/snmpd.conf &
busybox telnetd -l /bin/sh -p 23
cd /var/www/fire && python3 -m http.server 80 &
echo "[Target-8] Services started."
tail -f /dev/null
