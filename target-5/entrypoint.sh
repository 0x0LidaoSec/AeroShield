#!/bin/sh
echo "[Target-5] Starting Access Control Panel..."
mosquitto -c /etc/mosquitto/mosquitto.conf -d
busybox telnetd -l /bin/sh -p 23
cd /var/www/access && python3 -m http.server 80 &
echo "[Target-5] Services started."
tail -f /dev/null
