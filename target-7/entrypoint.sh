#!/bin/sh
echo "[Target-7] Starting HVAC Controller..."
busybox telnetd -l /bin/sh -p 23
# Fake BACnet/IP listener on UDP 47808
(while true; do nc -u -l -p 47808 -e /bin/cat 2>/dev/null; done) &
cd /var/www/hvac && python3 -m http.server 80 &
echo "[Target-7] Services started."
tail -f /dev/null
