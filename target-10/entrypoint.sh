#!/bin/sh
echo "[Target-10] Starting Fuel Management SCADA..."
snmpd -f -Lo -C -c /etc/snmp/snmpd.conf &
vsftpd /etc/vsftpd/vsftpd.conf
busybox telnetd -l /bin/sh -p 23
cd /var/www/fuel && python3 -m http.server 80 &
echo "[Target-10] Services started."
tail -f /dev/null
