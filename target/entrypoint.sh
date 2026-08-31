#!/bin/bash
# ==============================================================
# AeroShield — Vulnerable Target Entrypoint
# Starts all intentionally weak services.
# ==============================================================

set -e

echo "[AeroShield Target] Starting vulnerable services..."

# 1. Telnet daemon — no encryption, allows admin/admin login
echo "[+] Starting Telnet daemon on port 23..."
telnetd -F -l /bin/sh &

# 2. SNMP daemon — v1 only, community string "public"
echo "[+] Starting SNMP daemon on port 161 (UDP)..."
snmpd -f -Lo -C -c /etc/snmp/snmpd.conf &

# 3. HTTP server — simulates legacy management interface
echo "[+] Starting HTTP server on port 80..."
darkhttpd /var/www --port 80 --daemon

echo "[AeroShield Target] All services started."
echo "[AeroShield Target] Device identity: SecGate-T7-001"
echo "[AeroShield Target] Vulnerable services: Telnet(23), HTTP(80), SNMP(161/udp)"

# Keep container alive
tail -f /dev/null
