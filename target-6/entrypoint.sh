#!/bin/sh
echo "[Target-6] Starting Runway Lighting SCADA..."
snmpd -f -Lo -C -c /etc/snmp/snmpd.conf &
busybox telnetd -l /bin/sh -p 23
# Fake Modbus/TCP listener
while true; do echo "MODBUS" | nc -l -p 502 -q 1 2>/dev/null; done &
cd /var/www/scada && python3 -m http.server 80 &
echo "[Target-6] Services started."
tail -f /dev/null
