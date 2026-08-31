"""
AeroShield Backend — FastAPI Application
=========================================
Cybersecurity audit & AI-assisted remediation platform
for connected airport security equipment (IoT/OT).

UNDERTAKER — CNISAI/AVSEC 2026 (ANAC-Togo)
"""

import logging
import os
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware

from app.models import ScanRequest
from app.scanner import scan_target, scan_network, scan_custom_command
from app.nvd import search_cves_for_service
from app.zeek_parser import get_network_status
from app.ai import analyze_scan_report

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s — %(message)s",
)
logger = logging.getLogger("aeroshield")

# ---------------------------------------------------------------------------
# App configuration
# ---------------------------------------------------------------------------

app = FastAPI(
    title="AeroShield API",
    description=(
        "Plateforme d'audit cybersécurité pour équipements de sûreté "
        "aéroportuaire connectés (IoT/OT). UNDERTAKER — CNISAI/AVSEC 2026."
    ),
    version="1.0.0",
)

ALLOWED_ORIGINS = os.getenv(
    "CORS_ORIGINS",
    "http://localhost:5173,http://localhost:3000",
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# In-memory state
# ---------------------------------------------------------------------------

TARGETS = [
    {
        "id": "target-1",
        "hostname": "target-1",
        "ip": "172.28.0.10",
        "type": "Portique de sécurité",
        "services_expected": ["telnet", "http", "snmp"],
        "description": "Portique de contrôle — services vulnérables simulés",
    },
    {
        "id": "target-2",
        "hostname": "target-2",
        "ip": "172.28.0.11",
        "type": "Caméra IP CCTV",
        "services_expected": ["ssh", "http", "rtsp"],
        "description": "Caméra de surveillance avec mot de passe faible et firmware obsolète",
    },
    {
        "id": "target-3",
        "hostname": "target-3",
        "ip": "172.28.0.12",
        "type": "Automate BHS",
        "services_expected": ["ftp", "modbus"],
        "description": "Automate de tri bagages (Baggage Handling System) avec accès anonyme",
    },
    {
        "id": "target-4",
        "hostname": "target-4",
        "ip": "172.28.0.13",
        "type": "FIDS Controller",
        "services_expected": ["http", "rdp", "telnet"],
        "description": "Système d'affichage d'informations de vol avec RDP exposé",
    },
    {
        "id": "target-5",
        "hostname": "target-5",
        "ip": "172.28.0.14",
        "type": "ACS Panel",
        "services_expected": ["http", "mqtt", "telnet"],
        "description": "Contrôleur d'accès portes d'embarquement (MQTT sans auth)",
    },
    {
        "id": "target-6",
        "hostname": "target-6",
        "ip": "172.28.0.15",
        "type": "Lighting SCADA",
        "services_expected": ["http", "snmp", "modbus", "telnet"],
        "description": "Contrôleur de balisage piste (SNMPv1 avec accès en écriture)",
    },
    {
        "id": "target-7",
        "hostname": "target-7",
        "ip": "172.28.0.16",
        "type": "HVAC Controller",
        "services_expected": ["http", "bacnet", "telnet"],
        "description": "Gestion climatique du terminal (BACnet/IP non authentifié)",
    },
    {
        "id": "target-8",
        "hostname": "target-8",
        "ip": "172.28.0.17",
        "type": "Fire Alarm Panel",
        "services_expected": ["http", "snmp", "telnet"],
        "description": "Centrale incendie avec gestion via HTTP clair et Telnet",
    },
    {
        "id": "target-9",
        "hostname": "target-9",
        "ip": "172.28.0.18",
        "type": "WiFi Gateway",
        "services_expected": ["http", "ssh", "dns"],
        "description": "Portail WiFi passager avec DNS exposé (risque d'empoisonnement)",
    },
    {
        "id": "target-10",
        "hostname": "target-10",
        "ip": "172.28.0.19",
        "type": "Fuel SCADA",
        "services_expected": ["http", "ftp", "snmp", "telnet"],
        "description": "Gestion carburant avec FTP anonyme en écriture",
    },
]

scan_reports: list[dict] = []
active_scans: dict[str, dict] = {}

# ---------------------------------------------------------------------------
# Routes — System
# ---------------------------------------------------------------------------


@app.get("/health", tags=["System"])
async def health_check():
    """Health check — used by frontend to verify backend connectivity."""
    return {
        "status": "ok",
        "service": "aeroshield-backend",
        "version": "1.0.0",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "environment": os.getenv("ENVIRONMENT", "development"),
        "ai_enabled": bool(os.getenv("DEEPSEEK_API_KEY")),
        "nvd_key_set": bool(os.getenv("NVD_API_KEY")),
    }


# ---------------------------------------------------------------------------
# Routes — Targets
# ---------------------------------------------------------------------------


@app.get("/api/targets", tags=["Targets"])
async def list_targets():
    """List all configured audit targets."""
    return {"targets": TARGETS, "count": len(TARGETS)}


# ---------------------------------------------------------------------------
# Routes — Dashboard Stats
# ---------------------------------------------------------------------------


@app.get("/api/stats", tags=["Stats"])
async def get_dashboard_stats():
    """
    Aggregate statistics for the dashboard overview.
    Computes totals from completed scan reports.
    """
    total_scans = len(scan_reports)
    total_vulns = 0
    total_open_ports = 0
    hosts_audited = set()
    risk_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "SECURE": 0, "UNKNOWN": 0}
    recent_risk = "UNKNOWN"

    for report in scan_reports:
        for host in report.get("hosts", []):
            hosts_audited.add(host.get("ip"))
            for svc in host.get("services", []):
                if svc.get("state") == "open":
                    total_open_ports += 1
                    total_vulns += len(svc.get("cves", []))

        # Count AI risk levels
        ai = report.get("ai_analysis", {})
        if ai and ai.get("status") == "success":
            risk = ai.get("risk_level", "UNKNOWN").upper()
            risk_counts[risk] = risk_counts.get(risk, 0) + 1

    # Most recent scan's risk level
    if scan_reports:
        ai = scan_reports[0].get("ai_analysis", {})
        if ai and ai.get("status") == "success":
            recent_risk = ai.get("risk_level", "UNKNOWN")

    return {
        "total_scans": total_scans,
        "hosts_audited": len(hosts_audited),
        "total_open_ports": total_open_ports,
        "total_vulnerabilities": total_vulns,
        "current_risk_level": recent_risk,
        "risk_distribution": risk_counts,
    }


# ---------------------------------------------------------------------------
# Enrichment helpers
# ---------------------------------------------------------------------------


async def enrich_scan_with_cves(scan_result: dict) -> dict:
    """Fetch CVEs for each open service discovered by Nmap."""
    for host in scan_result.get("hosts", []):
        for service in host.get("services", []):
            if service.get("state") == "open":
                service_name = service.get("product") or service.get("service")
                version = service.get("version", "")
                service["cves"] = await search_cves_for_service(service_name, version)
    return scan_result


async def enrich_scan_with_ai(scan_result: dict) -> dict:
    """Send scan results to LLM for risk analysis and remediation plan."""
    scan_result["ai_analysis"] = await analyze_scan_report(scan_result)
    return scan_result


# ---------------------------------------------------------------------------
# Routes — Scanning
# ---------------------------------------------------------------------------


async def _execute_scan(scan_id: str, request: ScanRequest):
    """Background task: run scan → enrich CVEs → AI analysis → store report."""
    active_scans[scan_id]["status"] = "running"
    logger.info(f"Scan {scan_id} started")

    try:
        if request.target:
            result = await scan_target(
                target=request.target,
                ports=request.ports,
                scan_type=request.scan_type,
            )
        else:
            result = await scan_network(scan_type=request.scan_type)

        result = await enrich_scan_with_cves(result)
        result = await enrich_scan_with_ai(result)

        # -- Auto-execute AI recommended deep scan --
        ai_cmd = result.get("ai_analysis", {}).get("recommended_scan_command")
        if ai_cmd:
            logger.info("AI suggested a deep scan. Executing...")
            deep_result = await scan_custom_command(ai_cmd, result["target"])
            if deep_result and deep_result["status"] == "completed":
                # Enrich new results with CVEs
                deep_result = await enrich_scan_with_cves(deep_result)
                # Merge deeper hosts data into the final report
                result["hosts"] = deep_result["hosts"]
                result["nmap_command"] = deep_result["nmap_command"]
                result["duration_seconds"] += deep_result["duration_seconds"]
                result["hosts_up"] = deep_result["hosts_up"]
                result["ai_analysis"]["recommended_scan_command"] += " (✅ EXÉCUTÉ AUTOMATIQUEMENT)"

        report = {"scan_id": scan_id, **result}
        scan_reports.insert(0, report)
        if len(scan_reports) > 50:
            scan_reports.pop()

        active_scans[scan_id] = {
            "status": "completed",
            "scan_id": scan_id,
            "result": report,
        }
        logger.info(f"Scan {scan_id} completed — {result.get('hosts_up', 0)} host(s)")

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        active_scans[scan_id] = {
            "status": "error",
            "scan_id": scan_id,
            "error": str(e),
        }


@app.post("/api/scan", tags=["Scanning"])
async def start_scan(request: ScanRequest, background_tasks: BackgroundTasks):
    """Launch an async background scan. Poll GET /api/scan/{scan_id} for results."""
    scan_id = str(uuid4())[:8]
    active_scans[scan_id] = {
        "status": "pending",
        "scan_id": scan_id,
        "target": request.target or os.getenv("TARGET_NETWORK", "172.28.0.0/24"),
        "scan_type": request.scan_type,
        "started_at": datetime.now(timezone.utc).isoformat(),
    }
    background_tasks.add_task(_execute_scan, scan_id, request)
    return {
        "message": "Scan started",
        "scan_id": scan_id,
        "status": "pending",
        "target": active_scans[scan_id]["target"],
        "scan_type": request.scan_type,
    }


@app.get("/api/scan/{scan_id}", tags=["Scanning"])
async def get_scan_status(scan_id: str):
    """Get status or result of a scan by ID."""
    if scan_id not in active_scans:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    scan = active_scans[scan_id]
    return scan["result"] if scan["status"] == "completed" else scan


@app.post("/api/scan/sync", tags=["Scanning"])
async def run_scan_sync(request: ScanRequest):
    """Execute scan synchronously and return results. Best for single targets."""
    scan_id = str(uuid4())[:8]
    try:
        if request.target:
            result = await scan_target(
                target=request.target,
                ports=request.ports,
                scan_type=request.scan_type,
            )
        else:
            result = await scan_network(scan_type=request.scan_type)

        result = await enrich_scan_with_cves(result)
        result = await enrich_scan_with_ai(result)

        # -- Auto-execute AI recommended deep scan --
        ai_cmd = result.get("ai_analysis", {}).get("recommended_scan_command")
        if ai_cmd:
            logger.info("AI suggested a deep scan. Executing...")
            deep_result = await scan_custom_command(ai_cmd, result["target"])
            if deep_result and deep_result["status"] == "completed":
                deep_result = await enrich_scan_with_cves(deep_result)
                result["hosts"] = deep_result["hosts"]
                result["nmap_command"] = deep_result["nmap_command"]
                result["duration_seconds"] += deep_result["duration_seconds"]
                result["hosts_up"] = deep_result["hosts_up"]
                result["ai_analysis"]["recommended_scan_command"] += " (✅ EXÉCUTÉ AUTOMATIQUEMENT)"

        report = {"scan_id": scan_id, **result}
        scan_reports.insert(0, report)
        if len(scan_reports) > 50:
            scan_reports.pop()

        return report
    except Exception as e:
        logger.error(f"Sync scan failed: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.delete("/api/scan/{scan_id}", tags=["Scanning"])
async def delete_scan(scan_id: str):
    """Remove a scan record from active and history."""
    found = False
    if scan_id in active_scans:
        del active_scans[scan_id]
        found = True
    for i, r in enumerate(scan_reports):
        if r.get("scan_id") == scan_id:
            scan_reports.pop(i)
            found = True
            break
    if not found:
        raise HTTPException(status_code=404, detail=f"Scan '{scan_id}' not found")
    return {"message": f"Scan '{scan_id}' deleted"}


# ---------------------------------------------------------------------------
# Routes — Reports
# ---------------------------------------------------------------------------


@app.get("/api/reports", tags=["Reports"])
async def get_reports(limit: int = 20):
    """Get scan report history, newest first."""
    return {"reports": scan_reports[:limit], "total": len(scan_reports)}


@app.get("/api/reports/{scan_id}", tags=["Reports"])
async def get_report(scan_id: str):
    """Get a specific scan report by ID."""
    for report in scan_reports:
        if report.get("scan_id") == scan_id:
            return report
    raise HTTPException(status_code=404, detail=f"Report '{scan_id}' not found")


@app.delete("/api/reports", tags=["Reports"])
async def clear_reports():
    """Clear all scan history."""
    count = len(scan_reports)
    scan_reports.clear()
    active_scans.clear()
    return {"message": f"Cleared {count} report(s)"}


# ---------------------------------------------------------------------------
# Routes — Network Analysis (Zeek)
# ---------------------------------------------------------------------------


@app.get("/api/network-status", tags=["Network"])
async def get_network_analysis():
    """Get real-time network anomalies and connection stats from Zeek."""
    return get_network_status()
