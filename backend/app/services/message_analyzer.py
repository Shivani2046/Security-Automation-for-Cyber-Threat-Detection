import re

from . import iocs, url_analyzer
from .scoring import finding

RULES = [
    ("urgency", "Urgent / threatening language", 15, r"\b(urgent(ly)?|immediately|right now|within \d+\s?(hours?|hrs?|minutes?|mins?)|today only|last chance|expir(e|es|ed|ing)|will be (blocked|suspended|deactivated|closed|disconnected)|blocked|suspended|deactivated|disconnected|legal action|arrest)\b"),
    ("otp", "OTP / code request", 30, r"\b(share (the|your) (otp|code|pin)|send (the|your) (otp|code)|otp you receive|tell (us|me) the (otp|code)|cvv|upi pin|m-?pin)\b"),
    ("payment", "Payment request", 18, r"(\b(pay|payment|transfer|send money|processing fee|registration fee|refundable|advance fee|upi id|scan (the|this) qr)\b|₹\s?\d|\brs\.?\s?\d)"),
    ("offer", "Too-good-to-be-true offer", 18, r"\b(you('ve| have)? won|winner|lottery|prize|cash ?back|free gift|reward points?|congratulations|lucky draw|jackpot|selected for)\b"),
    ("banking", "Banking / KYC bait", 18, r"\b(kyc|pan( card)?|aadhaa?r|account number|debit card|credit card|net ?banking|bank account|electricity (bill|connection))\b"),
    ("verify", "Account verification request", 15, r"\b(verify|update your|update now|confirm your|re-?activate|validate your|click (here|below|the link|this link)|login to)\b"),
    ("job", "Job / task scam pattern", 18, r"(\b(work from home|part[- ]time job|daily (income|payment)|like (and|&) subscribe|telegram task|prepaid task)\b|\bearn (rs\.?|₹)?\s?\d+)"),
    ("impersonation", "Authority / brand impersonation", 12, r"\b(customs|police|cbi|income tax|courier|fedex|trai|rbi|sbi|hdfc|icici|amazon|flipkart|paytm|phonepe|kbc)\b"),
]
THREAT_TYPES = [
    ({"otp"}, "OTP fraud"),
    ({"offer", "payment"}, "Lottery / prize scam"),
    ({"job"}, "Job / task scam"),
    ({"banking", "verify"}, "Banking / KYC phishing"),
    ({"link", "verify"}, "Phishing / Scam"),
    ({"link", "urgency"}, "Phishing / Scam"),
    ({"urgency", "impersonation"}, "Impersonation scam"),
    ({"payment"}, "Payment scam"),
]


def analyze(text: str, channel: str) -> dict:
    findings, highlights, cats = [], [], set()
    for rid, title, weight, pat in RULES:
        matches = list(re.finditer(pat, text, re.I))
        if matches:
            cats.add(rid)
            words = list(dict.fromkeys(m.group(0) for m in matches))[:4]
            findings.append(finding(rid, title, ", ".join(f"“{w}”" for w in words), weight))
            highlights += [{"start": m.start(), "end": m.end(), "label": title, "kind": rid} for m in matches]

    links = []
    for m in iocs.URL_RE.finditer(text):
        raw = m.group(0).rstrip(".,;")
        _, fs = url_analyzer.heuristics(url_analyzer.normalize(raw))
        links.append({"url": raw, "score": min(100, sum(f["weight"] for f in fs)), "reasons": [f["title"] for f in fs][:4]})
        highlights.append({"start": m.start(), "end": m.start() + len(raw), "label": "Suspicious link", "kind": "link"})
        cats.add("link")
    if links:
        worst = max(links, key=lambda u: u["score"])
        findings.append(finding("link", "Suspicious link", worst["url"] + (f" ({', '.join(worst['reasons'][:3])})" if worst["reasons"] else ""), 15 + min(25, worst["score"] // 3)))

    phones = [p.strip() for p in iocs.PHONE_RE.findall(text) if len(re.sub(r"\D", "", p)) >= 10][:5]
    if phones and cats & {"payment", "otp", "banking", "urgency"}:
        findings.append(finding("callback", "Asks you to call or message a number", ", ".join(phones), 10))
        for p in phones:
            i = text.find(p)
            highlights.append({"start": i, "end": i + len(p), "label": "Call-back number", "kind": "callback"})

    threat_type = "None detected"
    for need, label in THREAT_TYPES:
        if need <= cats:
            threat_type = label
            break
    else:
        if findings:
            threat_type = "Suspicious message"

    highlights.sort(key=lambda h: h["start"])
    merged = []
    for h in highlights:
        if merged and h["start"] < merged[-1]["end"]:
            merged[-1]["end"] = max(merged[-1]["end"], h["end"])
            continue
        merged.append(dict(h))
    found = iocs.extract(text)
    found["phones"] = phones
    return {"details": {"channel": channel, "text": text, "highlights": merged, "links": links, "threat_type": threat_type, "length": len(text)},
            "findings": findings, "iocs": found, "threat_type": threat_type}
