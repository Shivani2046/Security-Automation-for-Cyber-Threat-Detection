"""VirusTotal v3 lookups. Only hashes, URLs and domains are sent; files are never uploaded."""
import base64

import httpx

from ..config import settings

VT = "https://www.virustotal.com/api/v3"


def _not_configured(kind: str) -> dict:
    return {"source": "VirusTotal", "kind": kind, "status": "not_configured",
            "summary": "Not connected. Add VIRUSTOTAL_API_KEY to backend/.env for live lookups."}


async def lookup(kind: str, value: str) -> dict:
    if not settings.vt_live:
        return _not_configured(kind)
    paths = {"file": f"/files/{value}", "domain": f"/domains/{value}", "ip": f"/ip_addresses/{value}",
             "url": "/urls/" + base64.urlsafe_b64encode(value.encode()).decode().strip("=")}
    if kind not in paths:
        return _not_configured(kind)
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(VT + paths[kind], headers={"x-apikey": settings.VIRUSTOTAL_API_KEY})
    except httpx.HTTPError as exc:
        return {"source": "VirusTotal", "kind": kind, "status": "error", "summary": f"Request failed: {exc.__class__.__name__}"}
    if r.status_code == 404:
        return {"source": "VirusTotal", "kind": kind, "status": "not_found", "summary": "Not seen by VirusTotal before."}
    if r.status_code == 429:
        return {"source": "VirusTotal", "kind": kind, "status": "rate_limited", "summary": "VirusTotal rate limit reached (free tier: 4/min)."}
    if r.status_code != 200:
        return {"source": "VirusTotal", "kind": kind, "status": "error", "summary": f"HTTP {r.status_code}"}
    attrs = r.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
    engines = sum(stats.values()) or 0
    return {"source": "VirusTotal", "kind": kind, "status": "live", "malicious": mal, "suspicious": sus,
            "harmless": stats.get("harmless", 0), "undetected": stats.get("undetected", 0), "engines": engines,
            "reputation": attrs.get("reputation"),
            "summary": f"{mal}/{engines} engines flagged as malicious" + (f", {sus} suspicious" if sus else "")}


def score_bonus(result: dict) -> int:
    if result.get("status") != "live":
        return 0
    mal, sus = result.get("malicious", 0), result.get("suspicious", 0)
    return 60 if mal >= 5 else 35 if mal >= 1 else 15 if sus >= 1 else 0
