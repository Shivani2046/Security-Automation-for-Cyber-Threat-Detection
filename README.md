# THREATSHIELD — Detect. Analyze. Respond.
**Security Automation for Cyber Threat Detection using SOAR** (final-year project)

A mini Security Operations Center: six scanners feed one SOAR engine that enriches, scores and
responds automatically, opening incidents and reports along the way.

```
USER INPUT ─► Email · File/ZIP · URL · Message · Contact/Phone · Spam call
          ─► SOAR ENGINE (ingest → playbooks → intel enrichment → decision & scoring → case mgmt)
          ─► THREAT INTEL (VirusTotal · sandbox · URL/domain reputation · IOC database)
          ─► AUTOMATED RESPONSE (quarantine · block · alert + ticket · incident · notify)
          ─► ALERT / INCIDENT / REPORT ─► ANALYST DASHBOARD & SIEM (Wazuh log, Shuffle webhook)
```

Detection is **rule-based and threat-intel driven** (no machine learning). Every verdict lists the
exact rules that fired and their weights, so results are explainable in a viva.

## Quick start (Windows, PowerShell)

Prerequisites: Python 3.10+, Node.js 18+, and optionally MongoDB Community Server.

```powershell
# 1) Backend
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
copy .env.example .env          # then edit JWT_SECRET (and VIRUSTOTAL_API_KEY if you have one)
uvicorn app.main:app --reload --port 8000

# 2) Frontend (new terminal)
cd frontend
npm install
npm run dev                      # http://localhost:5173
```

Register an account, then press **Load demo dataset** on the dashboard to fill the charts.
API docs: http://127.0.0.1:8000/docs

**MongoDB:** if MongoDB is running at `MONGO_URI`, data persists in the `threatshield` database
(collections `users, scans, threats, incidents, reports, soar_actions`, plus `phone_reports`).
If it isn't reachable the backend logs a warning and uses an in-memory store, so the demo still works.

## Demo Mode vs live intel
- With no `VIRUSTOTAL_API_KEY`, the app runs in **DEMO MODE** and shows that badge everywhere.
- The rule engine always runs for real. What changes is the threat-intel layer: VirusTotal shows
  "not configured" instead of fake detections, and built-in samples are labelled *simulated*.
- Built-in samples: Safe PDF, Malicious ZIP, Phishing URL, Phishing email, Scam message, Spam phone
  number. All are synthetic and inert (the "malicious" ZIP contains text stubs, not working code).
- Phone reputation has no live provider: results come from numbering-plan rules (`phonenumbers`),
  India's 140-series telemarketing prefix, a small demo list, and reports made in your workspace.

Add a key to switch the VirusTotal feed to live (hash/URL/domain lookups; files are never uploaded):
```
VIRUSTOTAL_API_KEY=your_key      # backend/.env only — never in the frontend
```

## SIEM / SOAR integrations
**Wazuh** — every real incident is appended as one JSON line to `WAZUH_ALERT_LOG`. Point a Wazuh agent at it:
```xml
<localfile>
  <log_format>json</log_format>
  <location>C:\path\to\backend\logs\threatshield_alerts.json</location>
</localfile>
```
**Shuffle** — create a workflow with a *Webhook* trigger, paste its URL into `SHUFFLE_WEBHOOK_URL`.
Each incident is POSTed there so Shuffle can run further actions (Slack, email, firewall, …).

## "Open with ThreatShield"
A browser can't register as a Windows file handler, so `companion/` holds a tiny helper that does.
Right-click → *Open with ThreatShield* → the file is handed to the local backend → the File Scanner
opens and scans it. See `companion/README.md`. It reads files only; nothing is ever executed.

## What each scanner checks
| Scanner | Checks |
|---|---|
| File / ZIP | magic-byte type vs extension, double extensions, executables/scripts, PDF JavaScript/Launch, Office macros, encoded PowerShell & LOLBins, entropy, ZIP bombs, path traversal, encrypted entries, SHA-256/MD5, IOC extraction, VirusTotal hash |
| URL | block list (incl. SOAR blocks), raw IPs, punycode, `@` tricks, high-abuse TLDs, shorteners, brand impersonation & lookalikes, keywords, live DNS + TLS certificate, VirusTotal |
| Email | SPF / DKIM / DMARC from headers, display-name spoofing, Reply-To / Return-Path mismatch, lookalike sender domain, link-text mismatch, risky attachments, pressure language |
| Message | links, urgency, OTP/PIN requests, payment requests, prize offers, KYC/banking bait, job scams, impersonation; highlights the exact phrases |
| Contact / Call | validity, country, line type, 140-series, premium/VoIP, wangiri country codes, spoof patterns, user reports |

Scoring: findings add weighted points (capped at 100). 0–29 safe, 30–59 suspicious, 60+ malicious.
Severity: <20 SAFE, 20 LOW, 40 MEDIUM, 60 HIGH, 80 CRITICAL. Malicious results run the full playbook;
suspicious results open an incident and alert an analyst.

## API
`POST /api/auth/register|login` · `POST /api/scan/file|url|email|message|phone` · `GET /api/dashboard/stats`
· `GET /api/threats` · `GET /api/threats/{id}` · `POST /api/soar/trigger` · `GET /api/reports`
(+ incidents, intel lookup, report PDF, demo seed, handoff — see `/docs`).

## Security notes
Passwords hashed with bcrypt · JWT sessions · API keys only in `backend/.env` · uploads held in memory,
never written or executed · handoffs accepted from localhost only with a shared token.
