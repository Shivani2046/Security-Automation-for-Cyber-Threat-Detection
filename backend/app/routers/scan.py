from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from pydantic import BaseModel

from ..config import settings
from ..db import db
from ..security import current_user
from ..services import phone_analyzer, samples, scans
from .common import out

router = APIRouter(prefix="/api/scan", tags=["scan"])


async def _read_upload(file: UploadFile) -> bytes:
    limit = settings.MAX_UPLOAD_MB * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File is larger than {settings.MAX_UPLOAD_MB} MB.")
    if not data:
        raise HTTPException(422, "The file is empty.")
    return data


@router.post("/file")
async def scan_file(file: UploadFile = File(...), user=Depends(current_user)):
    data = await _read_upload(file)  # held in memory only; never saved or executed
    return out(await scans.scan_file(data, file.filename or "upload.bin", user))


class UrlIn(BaseModel):
    url: str


@router.post("/url")
async def scan_url(body: UrlIn, user=Depends(current_user)):
    u = body.url.strip()
    if len(u) < 4 or " " in u or "." not in u:
        raise HTTPException(422, "Paste a full URL, for example https://example.com/login.")
    return out(await scans.scan_url(u, user))


@router.post("/email")
async def scan_email(sender: str = Form(""), subject: str = Form(""), body: str = Form(""), headers: str = Form(""),
                     file: UploadFile | None = File(None), user=Depends(current_user)):
    raw = await _read_upload(file) if file is not None else None
    if not raw and not (body.strip() or subject.strip()):
        raise HTTPException(422, "Paste the email or upload an .eml file.")
    return out(await scans.scan_email(raw, sender, subject, body, headers, user))


class MessageIn(BaseModel):
    text: str
    channel: str = "SMS"


@router.post("/message")
async def scan_message(body: MessageIn, user=Depends(current_user)):
    if len(body.text.strip()) < 3:
        raise HTTPException(422, "Paste the message you received.")
    return out(await scans.scan_message(body.text[:5000], body.channel, user))


class PhoneIn(BaseModel):
    number: str
    context: str = "check"


@router.post("/phone")
async def scan_phone(body: PhoneIn, user=Depends(current_user)):
    if len([c for c in body.number if c.isdigit()]) < 5:
        raise HTTPException(422, "Enter a phone number with country code, e.g. +91 98765 43210.")
    return out(await scans.scan_phone(body.number, user, body.context))


@router.post("/phone/report")
async def report_phone(body: PhoneIn, user=Depends(current_user)):
    e164 = phone_analyzer.analyze(body.number)["details"].get("e164") or body.number
    await db.phone_reports.insert({"number": e164, "user_id": user["_id"]})
    return {"number": e164, "reports": await db.phone_reports.count({"number": e164})}


@router.post("/sample/{name}")
async def scan_sample(name: str, user=Depends(current_user)):
    """Run a built-in DEMO sample through the real engine."""
    if name not in samples.SAMPLES:
        raise HTTPException(404, "Unknown sample.")
    note = samples.SIM
    if name in ("safe_pdf", "malicious_zip"):
        data, fn = samples.safe_pdf() if name == "safe_pdf" else samples.malicious_zip()
        return out(await scans.scan_file(data, fn, user, demo=True, note=note))
    if name == "phishing_url":
        return out(await scans.scan_url(samples.PHISHING_URL, user, demo=True, note=note, network=False))
    if name == "phishing_email":
        return out(await scans.scan_email(samples.PHISHING_EMAIL, "", "", "", "", user, demo=True, note=note))
    if name == "scam_message":
        return out(await scans.scan_message(samples.SCAM_MESSAGE, "SMS", user, demo=True, note=note))
    return out(await scans.scan_phone(samples.SPAM_PHONE, user, "call", demo=True, note=note))
