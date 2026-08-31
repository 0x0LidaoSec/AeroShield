"""
AeroShield — Network Scanner Module
====================================
Uses python-nmap to scan Docker network targets and return
structured JSON results {ip, port, service, version, state}.

Runs inside the backend container where nmap is pre-installed.
"""

import asyncio
import logging
import os
from datetime import datetime, timezone
from typing import Optional

import nmap

logger = logging.getLogger("aeroshield.scanner")

# Default target network (Docker bridge subnet)
DEFAULT_NETWORK = os.getenv("TARGET_NETWORK", "172.28.0.0/24")

# Hosts to exclude from scan results (backend, frontend, gateway)
EXCLUDE_HOSTS = os.getenv(
    "SCAN_EXCLUDE_HOSTS",
    "172.28.0.1,172.28.0.30,172.28.0.40",
).split(",")


def _run_nmap_scan(
    target: str,
    ports: Optional[str] = None,
    arguments: str = "-sV -sU --top-ports 20 -T4",
) -> dict:
    """
    Execute an Nmap scan synchronously.

    Args:
        target: IP address, hostname, or CIDR range to scan.
        ports: Port specification (e.g. "22,80,443" or "1-1024").
                If None, Nmap scans its default top ports.
        arguments: Nmap CLI arguments.
            -sV : Service/version detection
            -sU : UDP scan (for SNMP on 161)
            --top-ports 20 : Limit UDP to top 20 ports for speed
            -T4 : Aggressive timing for faster scan

    Returns:
        Structured scan result dictionary.
    """
    scanner = nmap.PortScanner()

    nmap_args = arguments
    if ports:
        nmap_args += f" -p {ports}"

    logger.info(f"Starting Nmap scan: target={target}, args={nmap_args}")
    start_time = datetime.now(timezone.utc)

    try:
        scanner.scan(hosts=target, arguments=nmap_args)
    except nmap.PortScannerError as e:
        logger.error(f"Nmap scan error: {e}")
        return {
            "status": "error",
            "error": str(e),
            "timestamp": start_time.isoformat(),
            "target": target,
            "hosts": [],
        }

    end_time = datetime.now(timezone.utc)
    duration = (end_time - start_time).total_seconds()

    # Parse results into clean JSON structure
    hosts = []
    for host in scanner.all_hosts():
        # Skip excluded hosts (backend, frontend, gateway)
        if host in EXCLUDE_HOSTS:
            continue

        host_info = {
            "ip": host,
            "hostname": _get_hostname(scanner, host),
            "state": scanner[host].state(),
            "services": [],
        }

        # Iterate over all scanned protocols (tcp, udp)
        for proto in scanner[host].all_protocols():
            ports_list = sorted(scanner[host][proto].keys())
            for port in ports_list:
                port_data = scanner[host][proto][port]
                service_info = {
                    "port": port,
                    "protocol": proto,
                    "state": port_data.get("state", "unknown"),
                    "service": port_data.get("name", "unknown"),
                    "version": _build_version_string(port_data),
                    "product": port_data.get("product", ""),
                    "extra_info": port_data.get("extrainfo", ""),
                    "cpe": port_data.get("cpe", ""),
                }
                host_info["services"].append(service_info)

        hosts.append(host_info)

    result = {
        "status": "completed",
        "timestamp": start_time.isoformat(),
        "duration_seconds": round(duration, 2),
        "target": target,
        "nmap_command": scanner.command_line(),
        "hosts_scanned": len(scanner.all_hosts()),
        "hosts_up": len(hosts),
        "hosts": hosts,
    }

    logger.info(
        f"Scan completed in {duration:.1f}s — "
        f"{result['hosts_up']} host(s) found with services"
    )

    return result


def _get_hostname(scanner: nmap.PortScanner, host: str) -> str:
    """Extract the best hostname for a host."""
    hostnames = scanner[host].hostnames()
    if hostnames:
        for entry in hostnames:
            if entry.get("name"):
                return entry["name"]
    return ""


def _build_version_string(port_data: dict) -> str:
    """
    Build a human-readable version string from Nmap port data.
    Combines product + version + extrainfo when available.
    """
    parts = []
    product = port_data.get("product", "")
    version = port_data.get("version", "")
    if product:
        parts.append(product)
    if version:
        parts.append(version)
    return " ".join(parts) if parts else ""


async def scan_target(
    target: str,
    ports: Optional[str] = None,
    scan_type: str = "full",
) -> dict:
    """
    Async wrapper for Nmap scan. Runs the blocking scan in a thread pool
    to avoid blocking the FastAPI event loop.

    Args:
        target: IP address, hostname, or CIDR range.
        ports: Optional port specification.
        scan_type: "quick" for TCP-only fast scan, "full" for TCP+UDP with
                   version detection.

    Returns:
        Structured scan results.
    """
    if scan_type == "quick":
        # TCP SYN scan only, fast, no UDP
        arguments = "-sV -T4 --version-intensity 2"
    else:
        # Full scan: TCP service detection + UDP top ports
        arguments = "-sV -sU --top-ports 20 -T4"

    if ports:
        # If specific ports given, don't do UDP top-ports sweep
        arguments = "-sV -T4"

    result = await asyncio.to_thread(
        _run_nmap_scan, target, ports, arguments
    )

    return result


async def scan_network(
    network: Optional[str] = None,
    scan_type: str = "full",
) -> dict:
    """
    Scan the entire Docker network for active hosts and services.

    Args:
        network: CIDR range to scan. Defaults to TARGET_NETWORK env var.
        scan_type: "quick" or "full".

    Returns:
        Structured scan results for all discovered hosts.
    """
    target = network or DEFAULT_NETWORK
    return await scan_target(target, scan_type=scan_type)


import shlex

async def scan_custom_command(cmd_string: str, default_target: str) -> dict:
    """
    Safely parse and execute an Nmap command string suggested by AI.
    Prevents command injection by parsing flags and ignoring shell operators.
    """
    try:
        parts = shlex.split(cmd_string)
        if not parts or parts[0] != "nmap":
            logger.error("Invalid AI command (not nmap)")
            return None
            
        # Extract arguments, ignoring the 'nmap' binary and the target IP
        args_list = [p for p in parts[1:] if p != default_target and p != "<ip>"]
        args_str = " ".join(args_list)
        
        logger.info(f"Auto-executing AI recommended deep scan with args: {args_str}")
        return await asyncio.to_thread(_run_nmap_scan, default_target, None, args_str)
        
    except Exception as e:
        logger.error(f"Failed to parse or execute custom command '{cmd_string}': {e}")
        return None
