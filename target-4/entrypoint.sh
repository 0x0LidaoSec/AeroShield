#!/bin/sh
echo "[Target-4] Starting FIDS Display Controller..."
# Telnet with default creds
busybox telnetd -l /bin/sh -p 23
# Fake RDP listener on 3389
while true; do echo "RDP_NEGOTIATE" | nc -l -p 3389 -q 1 2>/dev/null; done &
# HTTP management
cd /var/www/fids && python3 -m http.server 80 &
echo "[Target-4] Services started."
tail -f /dev/null
