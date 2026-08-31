#!/bin/bash
# ==============================================================
# AeroShield — Zeek Entrypoint
# Auto-detects the Docker bridge interface for aeroshield-net
# and launches Zeek in live capture mode.
# ==============================================================

set -e

ZEEK_TARGET_SUBNET="${ZEEK_TARGET_SUBNET:-172.28.0.0/24}"
LOG_DIR="/var/log/zeek"
ZEEK_BIN=$(command -v zeek || echo "/opt/zeek/bin/zeek")

echo "======================================================"
echo " AeroShield — Zeek Network Sensor"
echo " Target subnet: ${ZEEK_TARGET_SUBNET}"
echo "======================================================"

# ── Auto-detect the bridge interface for our subnet ──────────
# Look for the interface that has an IP in the 172.28.0.x range
# (Docker bridge for aeroshield-net will appear as br-XXXXXXXX on host)
detect_interface() {
    local prefix
    prefix=$(echo "${ZEEK_TARGET_SUBNET}" | cut -d. -f1-3)   # e.g. 172.28.0

    local iface
    iface=$(ip -o -4 addr list \
        | awk '{print $2, $4}' \
        | grep "^${prefix}\|${prefix}" \
        | awk '{print $1}' \
        | head -n1)

    # If not found by IP, try to find the br- interface with that route
    if [ -z "$iface" ]; then
        iface=$(ip route \
            | grep "${ZEEK_TARGET_SUBNET}" \
            | awk '{print $3}' \
            | head -n1)
    fi

    # Fallback: try to find any br- interface
    if [ -z "$iface" ]; then
        iface=$(ip link show \
            | grep -E '^[0-9]+: br-' \
            | awk -F': ' '{print $2}' \
            | head -n1)
    fi

    echo "${iface}"
}

echo "[*] Scanning host interfaces for subnet ${ZEEK_TARGET_SUBNET}..."
ip -o -4 addr list | awk '{print $2, $4}'

IFACE=$(detect_interface)

if [ -z "$IFACE" ]; then
    echo "[!] Could not auto-detect bridge interface."
    echo "[!] Available interfaces:"
    ip link show
    echo "[!] Falling back to eth0"
    IFACE="eth0"
fi

echo "[+] Zeek will capture on interface: ${IFACE}"
echo "[+] Writing logs to: ${LOG_DIR}"

# ── Prepare log directory ─────────────────────────────────────
mkdir -p "${LOG_DIR}"
cd "${LOG_DIR}"

# ── Launch Zeek ───────────────────────────────────────────────
# -i IFACE  : capture on the detected interface
# -C        : ignore invalid checksums (normal in Docker/virtual nets)
# local     : load our local.zeek config (scan detection, JSON output)
echo "[+] Starting Zeek..."
exec "${ZEEK_BIN}" -i "${IFACE}" -C local
