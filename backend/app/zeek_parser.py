"""
AeroShield — Zeek Log Parser (Enhanced)
=========================================
Reads and parses Zeek JSON logs (notice.log, conn.log)
from the shared Docker volume.

In host-network mode, Zeek captures all traffic on the Docker
bridge interface, so connections and alerts are real.
"""

import json
import logging
import os
from pathlib import Path
from datetime import datetime, timezone

logger = logging.getLogger("aeroshield.zeek_parser")

ZEEK_LOG_DIR = Path(os.getenv("ZEEK_LOG_DIR", "/var/log/zeek"))

# Map Zeek notice types to severity levels for the UI
SEVERITY_MAP = {
    "Scan::Port_Scan":                   "CRITICAL",
    "Scan::Address_Scan":                "CRITICAL",
    "AeroShield::Telnet_Detected":       "CRITICAL",
    "AeroShield::FTP_Anon_Detected":     "CRITICAL",
    "AeroShield::Modbus_Detected":       "CRITICAL",
    "AeroShield::MQTT_Detected":         "HIGH",
    "AeroShield::BACnet_Detected":       "HIGH",
    "AeroShield::SNMP_Write_Detected":   "HIGH",
    "SSH::Password_Guessing":            "HIGH",
    "FTP::Bruteforcing":                 "MEDIUM",
    "Traceroute::Detected":              "LOW",
}

def _ts_to_iso(ts) -> str:
    """Convert Zeek float timestamp to ISO-8601 string."""
    try:
        return datetime.fromtimestamp(float(ts), tz=timezone.utc).isoformat()
    except Exception:
        return str(ts)


def _get_severity(note: str) -> str:
    """Return severity label for a Zeek notice type."""
    for pattern, sev in SEVERITY_MAP.items():
        if pattern in note:
            return sev
    return "MEDIUM"


def get_network_status(limit: int = 100) -> dict:
    """
    Parse Zeek logs and return the network status and latest anomalies.
    """
    status = {
        "is_active": False,
        "total_connections": 0,
        "total_anomalies": 0,
        "anomalies": [],
        "recent_connections": [],
        "protocols_seen": [],
    }

    if not ZEEK_LOG_DIR.exists():
        logger.warning(f"Zeek log directory {ZEEK_LOG_DIR} not found.")
        return status

    status["is_active"] = True

    # ── 1. Parse notice.log for anomalies ────────────────────────
    notice_file = ZEEK_LOG_DIR / "notice.log"
    if notice_file.exists():
        try:
            with open(notice_file, "r") as f:
                lines = [l for l in f.readlines() if l.strip() and not l.startswith("#")]

            status["total_anomalies"] = len(lines)

            for line in reversed(lines):
                try:
                    data = json.loads(line)
                    note = data.get("note", "Unknown")
                    anomaly = {
                        "ts":       _ts_to_iso(data.get("ts")),
                        "src_ip":   data.get("id.orig_h", data.get("src")),
                        "dst_ip":   data.get("id.resp_h", data.get("dst")),
                        "note":     note,
                        "msg":      data.get("msg", ""),
                        "sub":      data.get("sub", ""),
                        "severity": _get_severity(note),
                    }
                    status["anomalies"].append(anomaly)
                    if len(status["anomalies"]) >= limit:
                        break
                except json.JSONDecodeError:
                    continue
        except Exception as e:
            logger.error(f"Error reading notice.log: {e}")

    # ── 2. Parse conn.log for general traffic ─────────────────────
    conn_file = ZEEK_LOG_DIR / "conn.log"
    if conn_file.exists():
        try:
            with open(conn_file, "r") as f:
                lines = [l for l in f.readlines() if l.strip() and not l.startswith("#")]

            status["total_connections"] = len(lines)

            protocols_seen = set()
            for line in reversed(lines[-limit:]):
                try:
                    data = json.loads(line)
                    svc = data.get("service", "")
                    if svc:
                        protocols_seen.add(svc)

                    conn = {
                        "ts":       _ts_to_iso(data.get("ts")),
                        "src_ip":   data.get("id.orig_h"),
                        "src_port": data.get("id.orig_p"),
                        "dst_ip":   data.get("id.resp_h"),
                        "dst_port": data.get("id.resp_p"),
                        "proto":    data.get("proto"),
                        "service":  svc,
                        "duration": round(data.get("duration", 0) or 0, 3),
                        "state":    data.get("conn_state"),
                        "bytes":    (data.get("orig_bytes", 0) or 0) + (data.get("resp_bytes", 0) or 0),
                    }
                    status["recent_connections"].append(conn)
                except json.JSONDecodeError:
                    continue

            status["protocols_seen"] = sorted(protocols_seen)

        except Exception as e:
            logger.error(f"Error reading conn.log: {e}")

    return status
