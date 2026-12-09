import email
import re
from email import policy
from email.utils import parseaddr

from . import iocs, url_analyzer
from .file_analyzer import EXEC_EXT, SCRIPT_EXT, _exts
from .scoring import finding

FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com", "rediffmail.com", "aol.com", "yandex.com", "mail.com"}
URGENCY = ["urgent", "immediately", "suspended", "verify your", "within 24 hours", "action required", "unusual activity",
           "confirm your", "account will be", "final notice", "password expires", "unauthorized", "locked", "gift card",
           "wire transfer", "invoice attached", "lottery", "you have won", "kyc", "reset your password"]


def _domain(addr: str) -> str:
    return addr.rsplit("@", 1)[-1].lower().strip(">") if "@" in addr else ""


def _auth_results(msg) -> dict:
    res = {"spf": "NONE", "dkim": "NONE", "dmarc": "NONE"}
    headers = " ".join(str(v) for v in (msg.get_all("Authentication-Results") or []))
    for key in res:
        m = re.search(rf"\b{key}\s*=\s*(\w+)", headers, re.I)
        if m:
            res[key] = m.group(1).upper()
    if res["spf"] == "NONE" and msg.get("Received-SPF"):
        res["spf"] = str(msg.get("Received-SPF")).split()[0].upper()
    return res


def parse_input(raw: bytes | None, sender: str, subject: str, body: str, headers: str):
    if raw:
        return email.message_from_bytes(raw, policy=policy.default)
    text = (headers.strip() + "\n") if headers.strip() else ""
    if "from:" not in text.lower():
        text += f"From: {sender}\n"
    if "subject:" not in text.lower():
        text += f"Subject: {subject}\n"
    return email.message_from_string(text + "\n" + body, policy=policy.default)


def _bodies(msg) -> tuple[str, str, list[str]]:
    plain, html, attachments = [], [], []
    for part in (msg.walk() if msg.is_multipart() else [msg]):
        if part.is_multipart():
            continue
        fname = part.get_filename()
        if fname:
            attachments.append(fname)
            continue
        try:
            content = str(part.get_content())
        except Exception:  # noqa: BLE001
            raw = part.get_payload(decode=True) or b""
            content = raw.decode("utf-8", "ignore") if isinstance(raw, bytes) else str(raw)
        (html if part.get_content_type() == "text/html" else plain).append(content)
    return "\n".join(plain), "\n".join(html), attachments


def analyze(msg) -> dict:
    findings = []
    disp, from_addr = parseaddr(str(msg.get("From", "")))
    _, reply_to = parseaddr(str(msg.get("Reply-To", "")))
    _, return_path = parseaddr(str(msg.get("Return-Path", "")))
    subject = str(msg.get("Subject", ""))
    from_dom = _domain(from_addr)
    plain, html, attachments = _bodies(msg)
    text_all = f"{subject}\n{plain}\n{html}"
    auth = _auth_results(msg)

    for key, val in auth.items():
        if val in ("FAIL", "SOFTFAIL", "PERMERROR"):
            findings.append(finding(f"{key}_fail", f"{key.upper()} {val}", f"The sender failed {key.upper()} authentication.", 22))
        elif val == "NONE":
            findings.append(finding(f"{key}_none", f"{key.upper()} not present", "No authentication result in the headers, so the sender can't be verified.", 4))
    if reply_to and _domain(reply_to) and _domain(reply_to) != from_dom:
        findings.append(finding("reply_to", "Reply-To points elsewhere", f"Replies go to {_domain(reply_to)}, not {from_dom}.", 15))
    if return_path and _domain(return_path) and _domain(return_path) != from_dom:
        findings.append(finding("return_path", "Return-Path mismatch", f"Bounce address domain {_domain(return_path)} differs from sender.", 8))

    disp_l = disp.lower()
    for brand in url_analyzer.BRANDS:
        if brand in disp_l and brand not in from_dom:
            findings.append(finding("display_spoof", "Display name impersonation", f"'{disp}' claims to be {brand} but sends from {from_dom or 'an unknown domain'}.", 25))
            break
    if from_dom in FREE_MAIL and re.search(r"bank|support|security|team|service|billing|admin", disp_l):
        findings.append(finding("freemail_org", "Organisation using free webmail", f"'{disp}' writes from a {from_dom} address.", 12))
    if from_dom:
        _, dom_f = url_analyzer.heuristics("https://" + from_dom)
        for f in dom_f:
            if f["id"] in ("homoglyph", "brand_combo", "blocklist", "punycode", "tld"):
                findings.append(finding("sender_" + f["id"], "Sender domain: " + f["title"], f["detail"], f["weight"]))

    urgent = [w for w in URGENCY if w in text_all.lower()]
    if urgent:
        findings.append(finding("urgency", "Pressure / bait language", ", ".join(urgent[:6]), min(25, 6 * len(urgent))))

    for href, label in re.findall(r"<a[^>]+href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>", html, re.I | re.S):
        label_urls = iocs.URL_RE.findall(re.sub("<[^>]+>", "", label))
        if label_urls:
            h1 = url_analyzer.urlparse(url_analyzer.normalize(href)).hostname or ""
            h2 = url_analyzer.urlparse(url_analyzer.normalize(label_urls[0])).hostname or ""
            if h1 and h2 and url_analyzer.registered_domain(h1) != url_analyzer.registered_domain(h2):
                findings.append(finding("link_mismatch", "Link text hides the real destination", f"Shows {h2} but opens {h1}.", 25))
                break

    found = iocs.extract(text_all)
    links = []
    for u in found["urls"][:10]:
        _, fs = url_analyzer.heuristics(url_analyzer.normalize(u))
        links.append({"url": u, "score": min(100, sum(f["weight"] for f in fs)), "reasons": [f["title"] for f in fs][:4]})
    worst = max(links, key=lambda x: x["score"], default=None)
    if worst and worst["score"] >= 25:
        findings.append(finding("bad_link", "Suspicious link in email", f"{worst['url']} ({', '.join(worst['reasons'][:3])})", min(35, worst["score"] // 2 + 10)))

    risky_att = [a for a in attachments if (_exts(a)[-1:] or [""])[0] in EXEC_EXT | SCRIPT_EXT | {".zip", ".rar", ".7z", ".docm", ".xlsm", ".iso"}]
    if risky_att:
        findings.append(finding("attachment", "Risky attachment", ", ".join(risky_att[:5]), 30))

    return {
        "details": {"sender": from_addr, "display_name": disp, "sender_domain": from_dom, "subject": subject,
                    "reply_to": reply_to, "return_path": return_path, "auth": auth, "attachments": attachments,
                    "links": links, "body_preview": (plain.strip() or re.sub("<[^>]+>", " ", html)).strip()[:1200],
                    "headers_present": bool(msg.get("Received") or msg.get("Authentication-Results"))},
        "findings": findings,
        "iocs": found,
    }
