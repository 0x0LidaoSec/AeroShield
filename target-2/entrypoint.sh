#!/bin/sh

echo "[Target-2] Starting simulated IP Camera services..."

# Start Dropbear SSH server in background (-R generates hostkeys if needed, -B allows blank passwords but we set admin)
dropbear -R -B -p 22

# Fake RTSP server (just a netcat listener to show port open on 554)
nc -l -p 554 -e /bin/cat &

# Start fake camera web interface on port 80
cd /var/www/camera && python3 -m http.server 80 &

echo "[Target-2] Services started. Keeping container alive..."
tail -f /dev/null
