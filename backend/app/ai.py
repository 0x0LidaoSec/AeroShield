"""
AeroShield — AI Interpretation Module
=======================================
Interacts with DeepSeek LLM API to interpret raw
network scan results and CVEs, providing a human-readable
risk summary and remediation plan.
"""

import json
import logging
import os
import httpx

logger = logging.getLogger("aeroshield.ai")

DEEPSEEK_API_URL = "https://api.deepseek.com/chat/completions"
DEEPSEEK_API_KEY = os.getenv("DEEPSEEK_API_KEY")
AI_MODEL = os.getenv("AI_MODEL", "deepseek-chat")

# System prompt forces the LLM to act as a cybersecurity expert and output strict JSON.
SYSTEM_PROMPT = """
You are an elite cybersecurity consultant analyzing automated network scan reports (Nmap + CVEs) for airport IoT/OT equipment.
Your task is to interpret the raw technical data and provide an executive summary, a risk assessment, and specific remediation steps.

CRITICAL INSTRUCTIONS:
1. You MUST output your response as valid, parseable JSON and nothing else. No markdown wrappers, no introductory text.
2. Ensure all JSON keys are exactly as requested.
3. ALL textual content (executive_summary, title, description) MUST be written in BOTH French and English (e.g., "[FR] Texte en français. [EN] English text.").
4. The response MUST adhere strictly to the following JSON schema:
{
    "risk_level": "string (MUST be one of: CRITICAL, HIGH, MEDIUM, LOW, SECURE)",
    "executive_summary": "string (A clear, concise paragraph explaining the overall security posture and major threats, in FR and EN)",
    "remediations": [
        {
            "title": "string (Short action title, in FR and EN)",
            "description": "string (Detailed explanation of how and why to apply the fix, in FR and EN)",
            "priority": "string (MUST be one of: HIGH, MEDIUM, LOW)"
        }
    ],
    "recommended_scan_command": "string (A specific advanced nmap command to run to get more details on the target, e.g., 'nmap -p- -sV -sC -O <ip>', in FR and EN)"
}
"""

async def analyze_scan_report(scan_data: dict) -> dict:
    """
    Sends the scan data to the LLM for analysis.
    Returns the parsed JSON response.
    """
    if not DEEPSEEK_API_KEY:
        logger.info("DeepSeek API Key not set. Skipping AI analysis.")
        return {
            "status": "disabled",
            "error": "DEEPSEEK_API_KEY non configurée. L'analyse IA est désactivée."
        }

    # Prepare a condensed version of the scan data to avoid blowing up token limits
    condensed_data = {
        "target": scan_data.get("target"),
        "hosts_up": scan_data.get("hosts_up"),
        "hosts": []
    }
    
    for host in scan_data.get("hosts", []):
        h = {"ip": host.get("ip"), "services": []}
        for svc in host.get("services", []):
            if svc.get("state") == "open":
                s = {
                    "port": svc.get("port"),
                    "service": svc.get("service"),
                    "product": svc.get("product", ""),
                    "version": svc.get("version", ""),
                    "cve_count": len(svc.get("cves", [])),
                    "top_cves": [c.get("id") for c in svc.get("cves", [])[:3]] # Only send top 3 CVE IDs
                }
                h["services"].append(s)
        if h["services"]:
            condensed_data["hosts"].append(h)

    # Prompt user
    user_prompt = f"Analyze the following network scan report:\n\n{json.dumps(condensed_data, indent=2)}\n\nOutput only the requested JSON."

    headers = {
        "Authorization": f"Bearer {DEEPSEEK_API_KEY}",
        "Content-Type": "application/json"
    }

    payload = {
        "model": AI_MODEL,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_prompt}
        ],
        "response_format": {"type": "json_object"} # Hints model to use JSON
    }

    logger.info(f"Sending scan report to AI ({AI_MODEL}) for analysis...")

    try:
        async with httpx.AsyncClient(timeout=45.0) as client:
            response = await client.post(DEEPSEEK_API_URL, headers=headers, json=payload)
            response.raise_for_status()
            result = response.json()
            
            content = result["choices"][0]["message"]["content"].strip()
            
            # Clean up potential markdown wrappers even though we instructed not to
            if content.startswith("```json"):
                content = content[7:]
            if content.endswith("```"):
                content = content[:-3]
                
            ai_json = json.loads(content)
            ai_json["status"] = "success"
            return ai_json
            
    except httpx.HTTPStatusError as e:
        logger.error(f"DeepSeek API HTTP error: {e.response.status_code}")
        return {"status": "error", "error": f"API Error: {e.response.status_code}"}
    except json.JSONDecodeError as e:
        logger.error(f"Failed to parse LLM JSON output: {e}")
        return {"status": "error", "error": "Le LLM n'a pas renvoyé un JSON valide."}
    except Exception as e:
        logger.error(f"AI analysis request failed: {e}")
        return {"status": "error", "error": str(e)}
