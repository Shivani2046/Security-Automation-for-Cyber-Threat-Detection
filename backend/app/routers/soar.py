from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from ..db import db
from ..security import current_user
from ..services import soar
from .common import out

router = APIRouter(prefix="/api/soar", tags=["soar"])


@router.get("/playbooks")
async def playbooks(user=Depends(current_user)):
    acts = await db.soar_actions.find(limit=10000)
    return [{"source": kind, "key": pb["key"], "name": pb["name"], "actions": [soar.ACTION_LABELS[a] for a in pb["actions"]],
             "runs": len({a["incident_id"] for a in acts if a["playbook"] == pb["name"]})} for kind, pb in soar.PLAYBOOKS.items()]


@router.get("/actions")
async def actions(user=Depends(current_user)):
    return [out(a) for a in await db.soar_actions.find(limit=100)]


class TriggerIn(BaseModel):
    scan_id: str


@router.post("/trigger")
async def trigger(body: TriggerIn, user=Depends(current_user)):
    """Run the playbook for a scan manually, e.g. when an analyst escalates a result."""
    scan = await db.scans.get(body.scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found.")
    if (scan.get("soar") or {}).get("incident_id"):
        raise HTTPException(409, f"Playbook already ran: incident {scan['soar']['incident_id']}.")
    result = await soar.run(scan, user, force=True)
    return out(await db.scans.update(scan["_id"], {"soar": result, "status": "Incident open"}))
