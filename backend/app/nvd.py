"""
AeroShield — NVD API Module
=============================
Interacts with the NIST National Vulnerability Database API 2.0
to find CVEs for discovered services.
"""

import asyncio
import logging
import os
import time
import urllib.parse
from typing import Optional

import httpx

logger = logging.getLogger("aeroshield.nvd")

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Rate limiting strategy
# Without API key: 5 requests per rolling 30 seconds -> ~6s delay between requests
# With API key: 50 requests per rolling 30 seconds -> ~0.6s delay between requests
NVD_API_KEY = os.getenv("NVD_API_KEY")
RATE_LIMIT_DELAY = 0.6 if NVD_API_KEY else 6.5
MAX_CVES_PER_SERVICE = 10  # Don't flood the UI, grab the top relevant ones

_last_request_time = 0.0
_lock = asyncio.Lock()


async def _enforce_rate_limit():
    """Ensure we don't exceed NVD rate limits."""
    global _last_request_time
    async with _lock:
        now = time.time()
        elapsed = now - _last_request_time
        if elapsed < RATE_LIMIT_DELAY:
            delay = RATE_LIMIT_DELAY - elapsed
            logger.debug(f"Rate limiting NVD API, sleeping for {delay:.2f}s")
            await asyncio.sleep(delay)
        _last_request_time = time.time()


async def search_cves_for_service(service_name: str, version: str = "") -> list[dict]:
    """
    Query the NVD API for CVEs related to a specific service and version.
    Returns a list of parsed CVE dictionaries.
    """
    # Build a reasonable keyword search.
    # Nmap often returns service="http" product="Apache httpd" version="2.4.41"
    # We want to search for "Apache httpd 2.4.41" ideally, or fallback to service name.
    
    if not service_name or service_name == "unknown":
        return []

    # Construct search keyword
    keyword = service_name
    if version:
        keyword += f" {version}"

    # We only care about exact phrase or all words matching if possible.
    params = {
        "keywordSearch": keyword,
        "resultsPerPage": MAX_CVES_PER_SERVICE,
    }

    headers = {}
    if NVD_API_KEY:
        headers["apiKey"] = NVD_API_KEY

    await _enforce_rate_limit()

    logger.info(f"Querying NVD API for: '{keyword}'")
    
    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            response = await client.get(NVD_API_URL, params=params, headers=headers)
            response.raise_for_status()
            data = response.json()
            return _parse_nvd_response(data)
    except httpx.HTTPStatusError as e:
        logger.error(f"NVD API HTTP error: {e.response.status_code} for query '{keyword}'")
    except Exception as e:
        logger.error(f"NVD API request failed for '{keyword}': {e}")
        
    return []


def _parse_nvd_response(data: dict) -> list[dict]:
    """Parse the raw NVD JSON into a simpler format for our frontend."""
    results = []
    vulnerabilities = data.get("vulnerabilities", [])
    
    for vuln_item in vulnerabilities:
        cve_data = vuln_item.get("cve", {})
        cve_id = cve_data.get("id")
        if not cve_id:
            continue
            
        # Get description (english)
        desc = "No description available"
        for d in cve_data.get("descriptions", []):
            if d.get("lang") == "en":
                desc = d.get("value")
                break
                
        # Get CVSS metrics (prefer v3.1, then v3.0, then v2)
        cvss_score = 0.0
        severity = "UNKNOWN"
        
        metrics = cve_data.get("metrics", {})
        cvss_data = None
        
        if "cvssMetricV31" in metrics:
            cvss_data = metrics["cvssMetricV31"][0].get("cvssData", {})
            severity = metrics["cvssMetricV31"][0].get("baseSeverity", "UNKNOWN")
        elif "cvssMetricV30" in metrics:
            cvss_data = metrics["cvssMetricV30"][0].get("cvssData", {})
            severity = metrics["cvssMetricV30"][0].get("baseSeverity", "UNKNOWN")
        elif "cvssMetricV2" in metrics:
            cvss_data = metrics["cvssMetricV2"][0].get("cvssData", {})
            severity = metrics["cvssMetricV2"][0].get("baseSeverity", "UNKNOWN")
            
        if cvss_data:
            cvss_score = cvss_data.get("baseScore", 0.0)
            
        # Optional: truncate description if too long
        if len(desc) > 300:
            desc = desc[:297] + "..."
            
        results.append({
            "id": cve_id,
            "description": desc,
            "cvss_score": cvss_score,
            "severity": severity.upper()
        })
        
    # Sort by score descending
    results.sort(key=lambda x: x["cvss_score"], reverse=True)
    return results
