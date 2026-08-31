# ==============================================================
# AeroShield — Simulated Target 2 (IP Camera)
# ==============================================================

FROM alpine:3.19

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"

# Install vulnerable/old services
# - dropbear: Lightweight SSH server
# - python3: For fake camera HTTP interface
RUN apk add --no-cache \
    dropbear \
    python3 \
    busybox-extras

# Configure Dropbear with weak root password (admin/admin)
RUN echo "root:admin" | chpasswd

# Fake camera web interface
RUN mkdir -p /var/www/camera && \
    echo '<!DOCTYPE html><html><head><title>Axis M3045-V Network Camera</title></head><body><h1>Axis M3045-V Network Camera</h1><p>Firmware Version: 6.50.1.1 (Vulnerable)</p><p>Video Stream: rtsp://172.28.0.11:554/axis-media/media.amp</p></body></html>' > /var/www/camera/index.html

# Copy entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 22 80 554

ENTRYPOINT ["/entrypoint.sh"]
