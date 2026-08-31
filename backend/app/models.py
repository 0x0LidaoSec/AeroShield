"""
AeroShield — Pydantic Models
==============================
Request/response models for the API.
"""

from typing import Optional

from pydantic import BaseModel, Field


# ---------------------------------------------------------------------------
# Scan requests
# ---------------------------------------------------------------------------

class ScanRequest(BaseModel):
    """Request body for POST /api/scan."""

    target: Optional[str] = Field(
        default=None,
        description=(
            "IP address, hostname, or CIDR range to scan. "
            "Defaults to the full Docker target network if omitted."
        ),
        examples=["172.28.0.10", "target-1", "172.28.0.0/24"],
    )

    ports: Optional[str] = Field(
        default=None,
        description=(
            "Port specification (e.g. '22,80,443' or '1-1024'). "
            "Omit to use Nmap defaults."
        ),
        examples=["23,80,161", "1-1024"],
    )

    scan_type: str = Field(
        default="full",
        description=(
            "'quick' for TCP-only fast scan, "
            "'full' for TCP + UDP with version detection."
        ),
        pattern="^(quick|full)$",
    )


# ---------------------------------------------------------------------------
# Scan results (for documentation / validation)
# ---------------------------------------------------------------------------

class CveInfo(BaseModel):
    """A Common Vulnerabilities and Exposures record."""
    id: str
    description: str
    cvss_score: float
    severity: str


class ServiceInfo(BaseModel):
    """A single service discovered on a port."""
    port: int
    protocol: str
    state: str
    service: str
    version: str
    product: str = ""
    extra_info: str = ""
    cpe: str = ""
    cves: list[CveInfo] = []


class HostResult(BaseModel):
    """Scan result for a single host."""
    ip: str
    hostname: str = ""
    state: str
    services: list[ServiceInfo] = []


class AiRemediation(BaseModel):
    """A recommended remediation action."""
    title: str
    description: str
    priority: str


class AiAnalysisResult(BaseModel):
    """AI Interpretation Result."""
    status: str
    risk_level: str = "UNKNOWN"
    executive_summary: str = ""
    remediations: list[AiRemediation] = []
    error: Optional[str] = None


class ScanResult(BaseModel):
    """Complete scan result."""
    status: str
    timestamp: str
    duration_seconds: float = 0
    target: str
    nmap_command: str = ""
    hosts_scanned: int = 0
    hosts_up: int = 0
    hosts: list[HostResult] = []
    ai_analysis: Optional[AiAnalysisResult] = None
    error: Optional[str] = None
