"""Shared scan pipeline: analysis → threat intel → scoring → SOAR → persistence."""
from ..config import settings
from ..db import db, now_iso
from . import scoring, soar
from .virustotal import score_bonus

STAGES = {
    "file": ["Uploading", "File validation", "SHA-256 hashing", "IOC extraction", "Threat intelligence", "VirusTotal analysis", "Threat scoring", "SOAR response"],
    "url": ["URL parsing", "Domain reputation", "URL pattern analysis", "SSL & DNS check", "Block list check", "VirusTotal reputation", "Threat scoring", "SOAR response"],
    "email": ["Header parsing", "SPF / DKIM / DMARC", "Sender reputation", "Link analysis", "Attachment check", "Content analysis", "Threat scoring", "SOAR response"],
    "message": ["Message intake", "Link extraction", "Language analysis", "Scam pattern match", "Threat scoring", "SOAR response"],
    "phone": ["Phone number", "Number validation", "Reputation check", "Spam database", "Risk analysis", "Final result"],
}


def sandbox_status() -> dict:
    if settings.SANDBOX_URL:
        return {"source": "Sandbox detonation", "status": "configured", "summary": f"Sandbox configured at {settings.SANDBOX_URL}. Submit manually from the incident."}
    return {"source": "Sandbox detonation", "status": "not_configured", "summary": "No sandbox connected. ThreatShield runs static analysis only and never executes files."}


async def blocked_indicators() -> set[str]:
    out = set()
    for r in await db.threats.find({"blocked": True}, limit=2000):
        out.update(str(v).lower() for v in r.get("blocked_values", []) if v)
    return out


async def finalize(kind, indicator, analysis, intel, user, demo=False, created_at=None, simulated_note=None) -> dict:
    bonus = sum(score_bonus(i) for i in intel)
    findings = analysis["findings"]
    if simulated_note:
        intel = intel + [{"source": "Demo intelligence", "status": "simulated", "summary": simulated_note}]
    score = scoring.total(findings, bonus)
    verdict, level = scoring.verdict_for(kind, score)
    severity = scoring.severity_for(score)
    threat_type = analysis.get("threat_type") if analysis.get("threat_type") not in (None, "None detected") else None
    if level == "safe":
        threat_type = "None detected"
    elif kind == "phone":
        threat_type = f"Spam call: {analysis.get('category', 'Unknown')}"
    else:
        threat_type = threat_type or soar.playbook_for(kind)["threat"]

    scan = await db.scans.insert({
        "type": kind, "indicator": indicator, "user_id": user["_id"] if user else None,
        "mode": "demo" if demo or settings.mode == "demo" else "live", "demo": demo,
        "score": score, "severity": severity, "verdict": verdict, "level": level, "threat_type": threat_type,
        "findings": sorted(findings, key=lambda f: -f["weight"]), "intel": intel, "iocs": analysis.get("iocs", {}),
        "details": analysis["details"], "stages": _stage_details(kind, analysis, intel, score, verdict), "soar": None,
        "status": "Clean" if level == "safe" else "Incident open", "created_at": created_at or now_iso(),
    })
    if level != "safe":
        blocked_values = []
        if kind == "url":
            blocked_values = [analysis["details"].get("registered_domain", "")]
        elif kind == "message":
            blocked_values = [soar_url_host(u) for u in analysis.get("iocs", {}).get("urls", [])]
        await db.threats.insert({"scan_id": scan["_id"], "type": kind, "indicator": indicator, "score": score,
                                 "severity": severity, "verdict": verdict, "demo": demo,
                                 "blocked": level == "malicious", "blocked_values": blocked_values, "created_at": scan["created_at"]})
        scan = await db.scans.update(scan["_id"], {"soar": await soar.run(scan, user)})
    return scan


def soar_url_host(u: str) -> str:
    from .url_analyzer import normalize, registered_domain, urlparse
    return registered_domain(urlparse(normalize(u)).hostname or "")


def _stage_details(kind, analysis, intel, score, verdict) -> list[dict]:
    d = analysis["details"]
    vt = next((i for i in intel if i.get("source") == "VirusTotal"), {})
    nf = len(analysis["findings"])
    notes = {
        "file": [f"{d.get('file_name')} ({d.get('file_size', 0):,} bytes)", f"Detected type: {d.get('file_type')}", d.get("sha256", "")[:24] + "…",
                 f"{sum(len(v) for v in analysis['iocs'].values())} indicator(s) found", f"{len(intel)} feed(s) checked, {nf} rule(s) matched", vt.get("summary", ""), f"Score {score}/100", verdict],
        "url": [d.get("host", ""), d.get("registered_domain", ""), f"{nf} rule(s) matched", f"DNS {d.get('network', {}).get('dns', 'n/a')}, TLS {d.get('network', {}).get('ssl', 'n/a')}",
                "Checked", vt.get("summary", ""), f"Score {score}/100", verdict],
        "email": [d.get("sender") or "No sender", " / ".join(f"{k.upper()} {v}" for k, v in d.get("auth", {}).items()), d.get("sender_domain") or "n/a",
                  f"{len(d.get('links', []))} link(s)", f"{len(d.get('attachments', []))} attachment(s)", f"{nf} rule(s) matched", f"Score {score}/100", verdict],
        "message": [f"{d.get('length', 0)} characters via {d.get('channel')}", f"{len(d.get('links', []))} link(s)", f"{len(d.get('highlights', []))} flagged phrase(s)",
                    analysis.get("threat_type", ""), f"Score {score}/100", verdict],
        "phone": [d.get("formatted") or d.get("input"), "Valid" if d.get("valid") else "Invalid", d.get("reputation_source", ""),
                  f"{d.get('spam_reports', 0)} report(s)", f"{nf} rule(s) matched", verdict],
    }[kind]
    return [{"stage": s, "detail": notes[i] if i < len(notes) else ""} for i, s in enumerate(STAGES[kind])]
