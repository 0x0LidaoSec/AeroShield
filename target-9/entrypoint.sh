#!/bin/sh
echo "[Target-9] Starting Passenger WiFi Gateway..."
dnsmasq --no-daemon &
dropbear -R -B -p 22
cd /var/www/wifi && python3 -m http.server 80 &
echo "[Target-9] Services started."
tail -f /dev/null
