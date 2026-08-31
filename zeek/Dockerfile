# ==============================================================
# AeroShield — Zeek Network Analyzer
# Uses the official pre-built Zeek image for fast startup.
# Runs in network_mode: host to capture Docker bridge traffic.
# ==============================================================

FROM zeek/zeek:latest

LABEL maintainer="UNDERTAKER — CNISAI/AVSEC 2026"
LABEL description="Zeek network analyzer — host mode for full traffic capture"

# Install iproute2 for interface auto-detection
RUN apt-get update && \
    apt-get install -y --no-install-recommends iproute2 bash && \
    rm -rf /var/lib/apt/lists/*

# Zeek logs output directory
RUN mkdir -p /var/log/zeek

# Copy local configuration and smart entrypoint
COPY local.zeek /usr/local/zeek/share/zeek/site/local.zeek
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

WORKDIR /var/log/zeek

ENTRYPOINT ["/entrypoint.sh"]
