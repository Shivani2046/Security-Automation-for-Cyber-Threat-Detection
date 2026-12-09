import datetime
import random

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel

from ..config import settings
from ..db import db, now_iso
from ..security import current_user
from ..services import samples, scans, virustotal
from .common import out

router = APIRouter(prefix="/api", tags=["data"])
SEVERITIES = ["SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
BLOCK_ACTIONS = ("quarantine_file", "quarantine_email", "block_url", "block_number")


@router.get("/dashboard/stats")
async def stats(user=Depends(current_user)):
    rows = await db.scans.find(limit=5000)
    incidents = await db.incidents.find(limit=5000)
    actions = await db.soar_actions.find(limit=10000)
    by_type = {t: 0 for t in ("file", "url", "email", "message", "phone")}
    sev = {s: 0 for s in SEVERITIES}
    for r in rows:
        by_type[r["type"]] += 1
        sev[r["severity"]] += 1
    spam_calls = sum(1 for r in rows if r["type"] == "phone" and r["level"] != "safe")
    blocked = sum(1 for a in actions if a["action"] in BLOCK_ACTIONS)

    today = datetime.datetime.now(datetime.timezone.utc).date()
    days = [(today - datetime.timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    series = {d: {"date": d[5:], "detected": 0, "resolved": 0, "suspicious": 0, "blocked": 0} for d in days}
    for r in rows:
        d = r["created_at"][:10]
        if d in series and r["level"] != "safe":
            series[d]["detected" if r["level"] == "malicious" else "suspicious"] += 1
    for i in incidents:
        d = (i.get("resolved_at") or "")[:10]
        if i["status"] == "Resolved" and d in series:
            series[d]["resolved"] += 1
    for a in actions:
        d = a["created_at"][:10]
        if d in series and a["action"] in BLOCK_ACTIONS:
            series[d]["blocked"] += 1

    return {
        "counts": {"files": by_type["file"], "urls": by_type["url"], "emails": by_type["email"], "messages": by_type["message"],
                   "spam_calls": spam_calls, "threats_blocked": blocked, "total": len(rows)},
        "severity": [{"name": s, "value": sev[s]} for s in SEVERITIES],
        "timeline": list(series.values()),
        "open_incidents": [out(i) for i in incidents if i["status"] != "Resolved"][:6],
        "recent": [{"id": r["_id"], "type": r["type"], "indicator": r["indicator"], "verdict": r["verdict"], "level": r["level"],
                    "score": r["score"], "created_at": r["created_at"], "demo": r.get("demo", False)} for r in rows[:8]],
        "last_scan": out(rows[0]) if rows else None,
        "has_demo_data": any(r.get("demo") for r in rows), "mode": settings.mode,
    }


@router.get("/threats")
async def threats(type: str | None = None, q: str | None = None, date_from: str | None = Query(None, alias="from"),
                  date_to: str | None = Query(None, alias="to"), level: str | None = None, limit: int = 300, user=Depends(current_user)):
    flt = {}
    if type:
        flt["type"] = "file" if type == "zip" else type
    if level:
        flt["level"] = level
    res = []
    for r in await db.scans.find(flt, limit=5000):
        if type == "zip" and r.get("details", {}).get("type_key") != "zip":
            continue
        if q and q.lower() not in (r["indicator"] + " " + (r.get("threat_type") or "")).lower():
            continue
        if (date_from and r["created_at"][:10] < date_from) or (date_to and r["created_at"][:10] > date_to):
            continue
        res.append({"id": r["_id"], "type": r["type"], "subtype": r.get("details", {}).get("type_key"), "indicator": r["indicator"],
                    "verdict": r["verdict"], "level": r["level"], "severity": r["severity"], "score": r["score"],
                    "status": r["status"], "threat_type": r.get("threat_type"), "created_at": r["created_at"], "demo": r.get("demo", False),
                    "incident_id": (r.get("soar") or {}).get("incident_id")})
        if len(res) >= limit:
            break
    return res


@router.get("/threats/{scan_id}")
async def threat(scan_id: str, user=Depends(current_user)):
    scan = await db.scans.get(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    return {"scan": out(scan), "incident": out(await db.incidents.find_one({"scan_id": scan_id}))}


@router.get("/incidents")
async def incidents(status: str | None = None, user=Depends(current_user)):
    return [out(i) for i in await db.incidents.find({"status": status} if status else {}, limit=1000)]


class IncidentPatch(BaseModel):
    status: str
    note: str | None = None


@router.patch("/incidents/{inc_id}")
async def update_incident(inc_id: str, body: IncidentPatch, user=Depends(current_user)):
    if body.status not in ("New", "Investigating", "Contained", "Resolved"):
        raise HTTPException(422, "Unknown status.")
    inc = await db.incidents.get(inc_id)
    if not inc:
        raise HTTPException(404, "Incident not found.")
    event = f"Status set to {body.status} by {user['name']}" + (f": {body.note}" if body.note else "")
    fields = {"status": body.status, "timeline": inc.get("timeline", []) + [{"at": now_iso(), "event": event}], "updated_at": now_iso()}
    if body.status == "Resolved":
        fields["resolved_at"] = now_iso()
    inc = await db.incidents.update(inc_id, fields)
    await db.scans.update(inc["scan_id"], {"status": "Resolved" if body.status == "Resolved" else f"Incident {body.status.lower()}"})
    return out(inc)


@router.get("/intel/iocs")
async def ioc_db(user=Depends(current_user)):
    table, seen = [], set()
    kinds = {"ips": "IP", "domains": "Domain", "urls": "URL", "hashes": "File hash", "emails": "Email", "phones": "Phone number"}
    for r in await db.scans.find({"level": {"$in": ["malicious", "suspicious"]}}, limit=2000):
        iocs = {k: list(v) for k, v in (r.get("iocs") or {}).items()}
        if r["type"] == "file":
            iocs.setdefault("hashes", []).append(r["details"].get("sha256"))
        if r["type"] == "email" and r["details"].get("sender"):
            iocs.setdefault("emails", []).append(r["details"]["sender"])
        for k, label in kinds.items():
            for v in iocs.get(k, []) or []:
                if v and (label, v) not in seen:
                    seen.add((label, v))
                    table.append({"type": label, "value": v, "source": r["type"], "score": r["score"], "level": r["level"],
                                  "first_seen": r["created_at"], "scan_id": r["_id"], "demo": r.get("demo", False)})
    return table[:500]


class LookupIn(BaseModel):
    value: str


@router.post("/intel/lookup")
async def lookup(body: LookupIn, user=Depends(current_user)):
    v = body.value.strip()
    if not v:
        raise HTTPException(422, "Enter an IP, domain, URL, hash, email or phone number.")
    local = [t for t in await ioc_db(user) if v.lower() in t["value"].lower()][:10]
    kind = "file" if len(v) == 64 and all(c in "0123456789abcdefABCDEF" for c in v) else "url" if v.startswith("http") else "domain"
    return {"value": v, "local_matches": local, "virustotal": await virustotal.lookup(kind, v)}


@router.get("/system/status")
async def system_status(user=Depends(current_user)):
    return {
        "mode": settings.mode, "database": db.backend,
        "integrations": [
            {"name": "VirusTotal", "status": "connected" if settings.vt_live else "not_configured", "detail": "Hash, URL and domain reputation (v3 API). Files are never uploaded."},
            {"name": "Sandbox detonation", "status": "configured" if settings.SANDBOX_URL else "not_configured", "detail": "Optional external sandbox. ThreatShield never runs files."},
            {"name": "URL / domain reputation", "status": "active", "detail": "Local rules, block list and SOAR blocks."},
            {"name": "Phone reputation", "status": "configured" if settings.PHONE_REPUTATION_API_URL else "not_configured", "detail": "Numbering-plan rules and user reports; live API optional."},
            {"name": "Shuffle SOAR", "status": "connected" if settings.SHUFFLE_WEBHOOK_URL else "not_configured", "detail": "Incidents are POSTed to a Shuffle workflow webhook."},
            {"name": "Wazuh", "status": "logging", "detail": f"JSON alerts appended to {settings.WAZUH_ALERT_LOG}."},
            {"name": "Network checks", "status": "active" if settings.ENABLE_NETWORK_CHECKS else "disabled", "detail": "Live DNS and TLS certificate checks for URLs."},
        ],
    }


@router.get("/demo/samples")
async def demo_samples(user=Depends(current_user)):
    return [{"key": k, **v} for k, v in samples.SAMPLES.items()]


@router.post("/demo/seed")
async def seed(user=Depends(current_user)):
    """Build a 14-day DEMO history by running synthetic inputs through the real engine."""
    rnd = random.Random(7)
    now = datetime.datetime.now(datetime.timezone.utc)

    def ts():
        return (now - datetime.timedelta(days=rnd.randint(0, 13), hours=rnd.randint(0, 23), minutes=rnd.randint(0, 59))).isoformat()

    note, made = samples.SIM, 0
    for _ in range(2):
        for u in samples.HISTORY_URLS:
            await scans.scan_url(u, user, demo=True, created_at=ts(), note=note, network=False); made += 1
        for m in samples.HISTORY_MESSAGES:
            await scans.scan_message(m, rnd.choice(["SMS", "WhatsApp", "Telegram"]), user, demo=True, created_at=ts(), note=note); made += 1
        for p in samples.HISTORY_PHONES:
            await scans.scan_phone(p, user, "call", demo=True, created_at=ts(), note=note); made += 1
    for fn in (samples.safe_pdf, samples.malicious_zip, samples.safe_pdf):
        data, name = fn()
        await scans.scan_file(data, name, user, demo=True, created_at=ts(), note=note); made += 1
    for _ in range(3):
        await scans.scan_email(samples.PHISHING_EMAIL, "", "", "", "", user, demo=True, created_at=ts(), note=note); made += 1
    await scans.scan_email(None, "GitHub <noreply@github.com>", "Your weekly digest", "Here is what happened in your repositories this week.", "", user, demo=True, created_at=ts(), note=note); made += 1

    for inc in await db.incidents.find({"demo": True}, limit=500):
        st = rnd.choice(["Investigating", "Contained", "Resolved", "Resolved", "New"])
        await db.incidents.update(inc["_id"], {"status": st, **({"resolved_at": inc["created_at"]} if st == "Resolved" else {})})
        await db.scans.update(inc["scan_id"], {"status": "Resolved" if st == "Resolved" else f"Incident {st.lower()}"})
    return {"created": made}


@router.delete("/demo/seed")
async def clear_demo(user=Depends(current_user)):
    removed = 0
    for col in (db.scans, db.threats, db.incidents, db.soar_actions, db.reports):
        removed += await col.delete_many({"demo": True})
    return {"removed": removed}
