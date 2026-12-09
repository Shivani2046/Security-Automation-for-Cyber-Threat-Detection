"""Orchestrates each scan type: analyzer → intel lookups → pipeline.finalize."""
import asyncio

from ..db import db
from . import email_analyzer, file_analyzer, message_analyzer, phone_analyzer, pipeline, url_analyzer, virustotal


async def scan_file(data: bytes, filename: str, user, demo=False, created_at=None, note=None):
    analysis = file_analyzer.analyze(data, filename)
    vt = await virustotal.lookup("file", analysis["details"]["sha256"])
    return await pipeline.finalize("file", analysis["details"]["file_name"], analysis, [vt, pipeline.sandbox_status()], user, demo, created_at, note)


async def scan_url(raw: str, user, demo=False, created_at=None, note=None, network=True):
    url = url_analyzer.normalize(raw)
    details, findings = url_analyzer.heuristics(url, await pipeline.blocked_indicators())
    net, nf = await url_analyzer.network_checks(details["host"], details["is_ip"]) if network else ({"dns": "skipped", "ssl": "skipped"}, [])
    details["network"] = net
    findings += nf
    vt_url, vt_dom = await asyncio.gather(virustotal.lookup("url", url),
                                          virustotal.lookup("ip" if details["is_ip"] else "domain", details["registered_domain"]))
    rep = {"source": "URL / domain reputation", "status": "local",
           "summary": "On block list" if any(f["id"] == "blocklist" for f in findings) else f"{len(findings)} reputation rule(s) matched"}
    analysis = {"details": details, "findings": findings, "iocs": {"urls": [url], "domains": [details["registered_domain"]]}}
    intel = [vt_url] + ([vt_dom] if vt_dom.get("status") == "live" else []) + [rep]
    return await pipeline.finalize("url", url, analysis, intel, user, demo, created_at, note)


async def scan_email(raw, sender, subject, body, headers, user, demo=False, created_at=None, note=None):
    analysis = email_analyzer.analyze(email_analyzer.parse_input(raw, sender, subject, body, headers))
    d = analysis["details"]
    intel = [await virustotal.lookup("domain", d["sender_domain"])] if d["sender_domain"] else []
    indicator = f"{d['sender'] or 'unknown sender'}: {d['subject'][:80]}"
    return await pipeline.finalize("email", indicator, analysis, intel, user, demo, created_at, note)


async def scan_message(text: str, channel: str, user, demo=False, created_at=None, note=None):
    analysis = message_analyzer.analyze(text, channel)
    intel = [await virustotal.lookup("url", url_analyzer.normalize(u)) for u in analysis["iocs"]["urls"][:2]]
    return await pipeline.finalize("message", text.strip().replace("\n", " ")[:90], analysis, intel, user, demo, created_at, note)


async def scan_phone(number: str, user, context="check", demo=False, created_at=None, note=None):
    e164 = phone_analyzer.analyze(number)["details"].get("e164") or number
    analysis = phone_analyzer.analyze(number, user_reports=await db.phone_reports.count({"number": e164}))
    analysis["details"]["context"] = context
    rep = {"source": "Phone reputation", "status": "not_configured",
           "summary": "No live phone-reputation API connected. Using numbering-plan rules and local reports (DEMO MODE)."}
    return await pipeline.finalize("phone", analysis["details"].get("formatted") or number, analysis, [rep], user, demo, created_at, note)
