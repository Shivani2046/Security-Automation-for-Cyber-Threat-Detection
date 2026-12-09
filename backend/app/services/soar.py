"""SOAR engine: picks a playbook, runs response actions, opens an incident, forwards to SIEM/SOAR."""
import json
import os

import httpx

from ..config import settings
from ..db import db, now_iso

PLAYBOOKS = {
    "email": {"key": "phishing_email", "name": "Phishing Email Playbook", "threat": "Phishing email",
              "actions": ["quarantine_email", "create_incident", "alert_analyst", "generate_ticket", "notify_user", "generate_report"]},
    "file": {"key": "malicious_file", "name": "Malicious File Playbook", "threat": "Malicious file",
             "actions": ["quarantine_file", "create_incident", "alert_analyst", "generate_ticket", "generate_report"]},
    "url": {"key": "malicious_url", "name": "Malicious URL Playbook", "threat": "Malicious URL",
            "actions": ["block_url", "create_incident", "alert_analyst", "notify_user", "generate_report"]},
    "message": {"key": "scam_message", "name": "Scam Message Playbook", "threat": "Scam message",
                "actions": ["block_url", "create_incident", "notify_user", "generate_report"]},
    "phone": {"key": "spam_call", "name": "Spam Call Playbook", "threat": "Spam call",
              "actions": ["block_number", "create_incident", "notify_user", "generate_report"]},
}
ACTION_LABELS = {
    "quarantine_email": "Quarantine email", "quarantine_file": "Quarantine file", "block_url": "Block URL",
    "block_number": "Block number", "create_incident": "Create incident", "alert_analyst": "Alert analyst",
    "generate_ticket": "Generate ticket", "notify_user": "Notify user", "generate_report": "Generate report",
}
SUSPICIOUS_ACTIONS = {"create_incident", "alert_analyst", "generate_report"}


def playbook_for(kind: str) -> dict:
    return PLAYBOOKS[kind]


def _action_result(action: str, scan: dict) -> str:
    d = scan.get("details", {})
    if action == "quarantine_file":
        return f"SHA-256 {d.get('sha256', '')[:16]}… added to the quarantine list. The upload was held in memory only and never written or executed."
    if action == "quarantine_email":
        return f"Message from {d.get('sender') or 'unknown sender'} marked quarantined; sender domain flagged."
    if action == "block_url":
        urls = scan.get("iocs", {}).get("urls") or []
        return f"{len(urls)} URL(s) added to the ThreatShield block list." if urls else "No URLs to block in this item."
    if action == "block_number":
        return f"{d.get('e164') or scan['indicator']} added to the call block list."
    if action == "alert_analyst":
        return "Alert raised on the analyst dashboard."
    if action == "notify_user":
        return "User notified with safety guidance for this threat."
    if action == "generate_ticket":
        return "Ticket opened for analyst follow-up."
    if action == "create_incident":
        return "Incident created and queued for triage."
    return "Report draft created. Open Reports to review and export."


async def forward_siem(event: dict) -> dict:
    status = {"wazuh": "skipped", "shuffle": "not_configured"}
    try:
        path = settings.WAZUH_ALERT_LOG
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"threatshield": event}) + "\n")
        status["wazuh"] = "logged"
    except OSError as exc:
        status["wazuh"] = f"error: {exc}"
    if settings.SHUFFLE_WEBHOOK_URL:
        try:
            async with httpx.AsyncClient(timeout=8) as client:
                r = await client.post(settings.SHUFFLE_WEBHOOK_URL, json=event)
            status["shuffle"] = "sent" if r.status_code < 300 else f"http {r.status_code}"
        except httpx.HTTPError as exc:
            status["shuffle"] = f"error: {exc.__class__.__name__}"
    return status


async def run(scan: dict, user: dict | None, force: bool = False) -> dict | None:
    if scan["level"] == "safe" and not force:
        return None
    pb = playbook_for(scan["type"])
    actions = pb["actions"] if (scan["level"] == "malicious" or force) else [a for a in pb["actions"] if a in SUSPICIOUS_ACTIONS]
    if scan["type"] == "message" and not scan.get("iocs", {}).get("urls"):
        actions = [a for a in actions if a != "block_url"]

    n = await db.incidents.count() + 1
    incident_id = f"INC-{now_iso()[:4]}-{n:04d}"
    ticket_id = f"TKT-{n:04d}" if "generate_ticket" in actions else None
    when = scan.get("created_at") or now_iso()
    executed = []
    for action in actions:
        rec = await db.soar_actions.insert({
            "scan_id": scan["_id"], "incident_id": incident_id, "playbook": pb["name"], "action": action,
            "label": ACTION_LABELS[action], "status": "completed", "result": _action_result(action, scan),
            "demo": scan.get("demo", False), "created_at": when,
        })
        executed.append({k: rec[k] for k in ("action", "label", "status", "result")})

    severity = scan["severity"] if scan["severity"] != "SAFE" else "LOW"
    incident = await db.incidents.insert({
        "incident_id": incident_id, "scan_id": scan["_id"], "threat_type": scan.get("threat_type") or pb["threat"],
        "severity": severity, "source": scan["type"], "indicator": scan["indicator"], "status": "New",
        "ticket_id": ticket_id, "playbook": pb["name"], "user_id": user["_id"] if user else None,
        "demo": scan.get("demo", False), "created_at": when,
        "timeline": [{"at": when, "event": f"Detected by {scan['type']} scanner (score {scan['score']})"},
                     {"at": when, "event": f"{pb['name']} ran {len(executed)} action(s)"}],
    })
    if scan.get("demo"):
        siem = {"wazuh": "skipped (demo data)", "shuffle": "skipped (demo data)"}
    else:
        siem = await forward_siem({"incident_id": incident_id, "type": scan["type"], "indicator": scan["indicator"],
                                   "score": scan["score"], "severity": severity, "verdict": scan["verdict"],
                                   "playbook": pb["name"], "actions": actions, "timestamp": incident["created_at"]})
    return {"playbook": pb["name"], "playbook_key": pb["key"], "actions": executed, "incident_id": incident_id,
            "incident_db_id": incident["_id"], "ticket_id": ticket_id, "siem": siem}
