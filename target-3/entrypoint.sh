#!/bin/sh

echo "[Target-3] Starting simulated BHS PLC services..."

# Start vsftpd
vsftpd /etc/vsftpd/vsftpd.conf

# Fake Modbus/TCP listener on port 502 (just a netcat listener to show port open)
nc -l -p 502 -e /bin/cat &

echo "[Target-3] Services started. Keeping container alive..."
tail -f /dev/null
