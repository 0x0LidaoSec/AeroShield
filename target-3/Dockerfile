# ==============================================================
# AeroShield — Simulated Target 3 (BHS PLC)
# ==============================================================

FROM alpine:3.19

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"

# Install vulnerable/old services
# - vsftpd: FTP server (we'll allow anonymous)
# - python3: For fake Modbus/TCP listener
RUN apk add --no-cache \
    vsftpd \
    python3 \
    busybox-extras

# Configure vsftpd for anonymous access
RUN echo "anonymous_enable=YES" > /etc/vsftpd/vsftpd.conf && \
    echo "local_enable=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "write_enable=NO" >> /etc/vsftpd/vsftpd.conf && \
    echo "anon_root=/srv/ftp" >> /etc/vsftpd/vsftpd.conf && \
    echo "listen=YES" >> /etc/vsftpd/vsftpd.conf && \
    echo "seccomp_sandbox=NO" >> /etc/vsftpd/vsftpd.conf && \
    echo "background=YES" >> /etc/vsftpd/vsftpd.conf

# Add fake PLC config files to FTP
RUN mkdir -p /srv/ftp && \
    echo "PLC_MODE=RUN; IP=172.28.0.12; MASTER_PWD=1234;" > /srv/ftp/plc_config.txt && \
    chown -R ftp:ftp /srv/ftp

# Copy entrypoint
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

EXPOSE 21 502

ENTRYPOINT ["/entrypoint.sh"]
