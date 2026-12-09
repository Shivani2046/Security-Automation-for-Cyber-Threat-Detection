"""File handoff for the Windows desktop companion ("Open with ThreatShield").
The companion POSTs the chosen file from the same machine, then opens the browser at
/scan/file?handoff=<id>. The signed-in user sees the file and the scan starts there."""
import secrets
import time

from fastapi import APIRouter, Depends, File, Header, HTTPException, Request, UploadFile

from ..config import settings
from ..security import current_user
from ..services import scans
from .common import out

router = APIRouter(prefix="/api", tags=["handoff"])
_PENDING: dict[str, dict] = {}
TTL = 600


def _gc():
    now = time.time()
    for k in [k for k, v in _PENDING.items() if now - v["at"] > TTL]:
        del _PENDING[k]


@router.post("/handoff")
async def create_handoff(request: Request, file: UploadFile = File(...), x_handoff_token: str | None = Header(default=None)):
    if request.client is None or request.client.host not in ("127.0.0.1", "::1", "localhost", "testclient"):
        raise HTTPException(403, "Handoffs are only accepted from this computer.")
    if settings.HANDOFF_TOKEN and x_handoff_token != settings.HANDOFF_TOKEN:
        raise HTTPException(403, "Handoff token mismatch. Check HANDOFF_TOKEN in companion/config.ini.")
    limit = settings.MAX_UPLOAD_MB * 1024 * 1024
    data = await file.read(limit + 1)
    if len(data) > limit:
        raise HTTPException(413, f"File is larger than {settings.MAX_UPLOAD_MB} MB.")
    _gc()
    hid = secrets.token_urlsafe(16)
    _PENDING[hid] = {"name": file.filename or "file", "data": data, "at": time.time()}
    return {"handoff_id": hid, "open_url": f"{settings.FRONTEND_URL}/scan/file?handoff={hid}"}


@router.get("/handoff/{hid}")
async def handoff_info(hid: str, user=Depends(current_user)):
    _gc()
    item = _PENDING.get(hid)
    if not item:
        raise HTTPException(404, "This handoff expired or was already scanned. Use Open with ThreatShield again.")
    return {"file_name": item["name"], "file_size": len(item["data"])}


@router.post("/scan/file/handoff/{hid}")
async def scan_handoff(hid: str, user=Depends(current_user)):
    item = _PENDING.pop(hid, None)
    if not item:
        raise HTTPException(404, "This handoff expired or was already scanned.")
    return out(await scans.scan_file(item["data"], item["name"], user))
