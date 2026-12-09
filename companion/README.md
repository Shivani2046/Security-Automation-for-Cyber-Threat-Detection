# ThreatShield desktop companion ("Open with ThreatShield")

A browser cannot register itself as a Windows file handler, so this tiny helper does that part.

```
Explorer → right-click document.zip → Open with ThreatShield
   → threatshield_open.py reads the bytes (never runs the file)
   → POST http://127.0.0.1:8000/api/handoff   (localhost only, X-Handoff-Token header)
   → browser opens http://localhost:5173/scan/file?handoff=<id>
   → File Scanner shows the file and starts: SHA-256 → IOCs → threat intel → score → SOAR
```

## Install (Windows, no admin)
1. Make sure the backend is running and `handoff_token` in `config.ini` matches `HANDOFF_TOKEN` in `backend/.env`.
2. In PowerShell inside this folder: `.\install.ps1`
   (If scripts are blocked: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`)
3. Right-click any file → **Open with ThreatShield** (on Windows 11 it is under *Show more options*).

Optional single .exe: `pip install pyinstaller` then `pyinstaller --onefile --noconsole --name ThreatShieldOpen threatshield_open.py`, copy `config.ini` next to `dist\ThreatShieldOpen.exe`, and re-run `install.ps1`.

Remove with `.\uninstall.ps1`.

## Safety
- The companion only reads the file. It never executes it or passes it to another program.
- Handoffs expire after 10 minutes and are held in memory, not on disk.
- The backend rejects handoffs that don't come from 127.0.0.1 or that carry the wrong token.
