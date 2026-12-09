import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from .config import settings
from .db import db
from .routers import auth, data, handoff, reports, scan, soar

logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await db.connect()
    logging.getLogger("threatshield").info("Mode: %s | Database: %s", settings.mode.upper(), db.backend)
    yield


app = FastAPI(title="ThreatShield API", version="1.0.0", lifespan=lifespan,
              description="Security Automation for Cyber Threat Detection using SOAR")
app.add_middleware(CORSMiddleware, allow_origins=[settings.FRONTEND_URL, "http://127.0.0.1:5173", "http://localhost", "https://localhost", "capacitor://localhost"],
                   allow_credentials=True, allow_methods=["*"], allow_headers=["*"])
for r in (auth.router, scan.router, data.router, soar.router, reports.router, handoff.router):
    app.include_router(r)


@app.get("/api/health")
async def health():
    return {"status": "ok", "mode": settings.mode, "database": db.backend}
