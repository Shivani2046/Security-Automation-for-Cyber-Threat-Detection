import io

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from ..db import db, now_iso
from ..security import current_user
from .common import out

router = APIRouter(prefix="/api/reports", tags=["reports"])

RECOMMEND = {
    ("file", "malicious"): "Do not open this file. Delete it from every device it reached, run a full endpoint scan, and block the hash on your EDR.",
    ("file", "suspicious"): "Hold the file. Verify it with the sender through a separate channel before opening, ideally in an isolated VM.",
    ("url", "malicious"): "Do not visit this link. Keep the domain blocked at the proxy/DNS layer and reset credentials for anyone who entered them.",
    ("url", "suspicious"): "Avoid entering credentials. Reach the service by typing its known address instead of using this link.",
    ("email", "malicious"): "Delete the email, block the sender domain, and warn recipients. Anyone who clicked should reset passwords and enable MFA.",
    ("email", "suspicious"): "Confirm with the supposed sender via a known phone number before acting on this email.",
    ("message", "malicious"): "Do not click the link or share any OTP. Report the sender to your carrier (1909 in India) and at cybercrime.gov.in or 1930.",
    ("message", "suspicious"): "Don't reply. Contact the organisation through its official app or website to check.",
    ("phone", "malicious"): "Don't answer or call back. Block the number and report it via the TRAI DND app or 1909.",
    ("phone", "suspicious"): "Let it go to voicemail. Never share OTPs, card details or remote-access codes on a call.",
}


def recommendation(scan: dict) -> str:
    if scan["level"] == "safe":
        return "No threats found by the current rules. A clean result is not a guarantee, so stay alert to context."
    return RECOMMEND[(scan["type"], scan["level"])]


class ReportIn(BaseModel):
    scan_id: str


@router.get("")
async def list_reports(user=Depends(current_user)):
    return [{"id": r["_id"], "report_id": r["report_id"], "title": r["title"], "verdict": r["scan"]["verdict"], "level": r["scan"]["level"],
             "score": r["scan"]["score"], "created_at": r["created_at"], "demo": r.get("demo", False)} for r in await db.reports.find(limit=200)]


@router.post("")
async def create_report(body: ReportIn, user=Depends(current_user)):
    scan = await db.scans.get(body.scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    n = await db.reports.count() + 1
    rep = await db.reports.insert({
        "report_id": f"RPT-{now_iso()[:4]}-{n:04d}", "title": f"{scan['type'].upper()} analysis: {scan['indicator'][:60]}",
        "scan": out(scan), "incident": out(await db.incidents.find_one({"scan_id": scan["_id"]})),
        "recommendation": recommendation(scan), "author": user["name"], "demo": scan.get("demo", False),
    })
    return out(rep)


@router.get("/{rid}")
async def get_report(rid: str, user=Depends(current_user)):
    rep = await db.reports.get(rid)
    if not rep:
        raise HTTPException(404, "Report not found.")
    return out(rep)


@router.get("/{rid}/pdf")
async def report_pdf(rid: str, user=Depends(current_user)):
    rep = await db.reports.get(rid)
    if not rep:
        raise HTTPException(404, "Report not found.")
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        raise HTTPException(501, "PDF export needs reportlab: pip install reportlab")

    s, inc = rep["scan"], rep.get("incident")
    buf = io.BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=16 * mm, title=rep["report_id"])
    st = getSampleStyleSheet()
    h = st["Heading3"]
    h.textColor = colors.HexColor("#B3122E")
    esc = lambda t: str(t).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")  # noqa: E731

    def table(rows):
        t = Table([[Paragraph(f"<b>{esc(a)}</b>", st["Normal"]), Paragraph(esc(b), st["Normal"])] for a, b in rows], colWidths=[45 * mm, 129 * mm])
        t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor("#CCCCCC")), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                               ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F3F3F3"))]))
        return t

    story = [Paragraph("<b>THREATSHIELD</b> Security Report", st["Title"]),
             Paragraph(f"{rep['report_id']} &nbsp;|&nbsp; {rep['created_at'][:19].replace('T', ' ')} UTC &nbsp;|&nbsp; {esc(rep['author'])}", st["Normal"])]
    if rep.get("demo"):
        story.append(Paragraph("<font color='#B45309'><b>DEMO MODE</b>: synthetic sample; no live threat feed was queried.</font>", st["Normal"]))
    story.append(Spacer(1, 6))
    soar = s.get("soar") or {}
    sections = [
        ("Scan information", [("Type", s["type"]), ("Indicator", s["indicator"]), ("Scanned", s["created_at"][:19]), ("Mode", s["mode"])]),
        ("Threat score", [("Score", f"{s['score']} / 100"), ("Severity", s["severity"]), ("Verdict", s["verdict"]), ("Threat type", s.get("threat_type", ""))]),
        ("Detection reasons", [(f["title"], f"{f['detail']} (+{f['weight']})") for f in s["findings"]] or [("None", "No rules matched.")]),
        ("IOC information", [(k, ", ".join(map(str, v[:8]))) for k, v in (s.get("iocs") or {}).items() if v] or [("None", "No indicators extracted.")]),
        ("Threat intelligence", [(i.get("source", ""), f"{i.get('status')}: {i.get('summary', '')}") for i in s.get("intel", [])] or [("None", "-")]),
        ("SOAR actions", [(a["label"], a["result"]) for a in soar.get("actions", [])] or [("None", "No playbook ran (clean result).")]),
        ("Incident status", [("Incident", inc["incident_id"]), ("Status", inc["status"]), ("Ticket", inc.get("ticket_id") or "-")] if inc else [("Incident", "None")]),
    ]
    for title, rows in sections:
        story += [Paragraph(title, h), table(rows)]
    story += [Paragraph("Final recommendation", h), Paragraph(esc(rep["recommendation"]), st["Normal"])]
    doc.build(story)
    buf.seek(0)
    return StreamingResponse(buf, media_type="application/pdf", headers={"Content-Disposition": f'attachment; filename="{rep["report_id"]}.pdf"'})
