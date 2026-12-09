"""Rule-based scoring. Every finding carries a weight; the score is the capped sum."""

VERDICTS = {
    "file": ("SAFE", "SUSPICIOUS", "MALICIOUS"),
    "url": ("SAFE", "SUSPICIOUS", "MALICIOUS"),
    "email": ("SAFE", "SUSPICIOUS", "PHISHING"),
    "message": ("SAFE", "SUSPICIOUS", "SCAM"),
    "phone": ("SAFE", "SUSPICIOUS", "SPAM"),
}


def finding(fid: str, title: str, detail: str, weight: int) -> dict:
    sev = "critical" if weight >= 40 else "high" if weight >= 25 else "medium" if weight >= 12 else "low"
    return {"id": fid, "title": title, "detail": detail, "weight": weight, "severity": sev}


def severity_for(score: int) -> str:
    if score >= 80:
        return "CRITICAL"
    if score >= 60:
        return "HIGH"
    if score >= 40:
        return "MEDIUM"
    if score >= 20:
        return "LOW"
    return "SAFE"


def verdict_for(kind: str, score: int) -> tuple[str, str]:
    safe, sus, bad = VERDICTS[kind]
    if score >= 60:
        return bad, "malicious"
    if score >= 30:
        return sus, "suspicious"
    return safe, "safe"


def total(findings: list[dict], bonus: int = 0) -> int:
    return max(0, min(100, sum(f["weight"] for f in findings) + bonus))
