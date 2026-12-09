import asyncio
import ipaddress
import os
import socket
import ssl
from urllib.parse import urlparse

from ..config import settings
from .scoring import finding

SUSPICIOUS_TLDS = {"zip", "mov", "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "rest", "fit", "loan", "cam", "icu", "buzz", "monster", "sbs", "cfd"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "ow.ly", "shorturl.at", "tiny.cc", "rebrand.ly"}
BRANDS = {"paypal", "sbi", "hdfc", "icici", "kotak", "amazon", "flipkart", "microsoft", "office365", "outlook", "apple", "icloud", "google", "gmail", "netflix", "paytm", "phonepe", "whatsapp", "facebook", "instagram", "irctc", "incometax", "uidai", "linkedin", "fedex"}
KEYWORDS = ["login", "signin", "verify", "verification", "secure", "account", "update", "banking", "wallet", "password", "kyc", "otp", "confirm", "unlock", "suspend", "refund", "reward"]
MULTI_PART_SUFFIX = {"co.in", "co.uk", "gov.in", "ac.in", "org.in", "net.in", "com.au", "co.jp", "com.br"}
HOMOGLYPHS = str.maketrans({"0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "$": "s"})
_BLOCKLIST_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "blocklist.txt")


def load_blocklist() -> set[str]:
    try:
        with open(_BLOCKLIST_PATH, encoding="utf-8") as fh:
            return {l.strip().lower() for l in fh if l.strip() and not l.startswith("#")}
    except FileNotFoundError:
        return set()


def normalize(raw: str) -> str:
    raw = raw.strip()
    if not raw.lower().startswith(("http://", "https://")):
        raw = "http://" + raw
    return raw


def registered_domain(host: str) -> str:
    labels = host.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in MULTI_PART_SUFFIX:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def heuristics(url: str, blocked: set[str] | None = None) -> tuple[dict, list[dict]]:
    p = urlparse(url)
    host = (p.hostname or "").lower()
    findings: list[dict] = []
    is_ip = False
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        pass
    reg = host if is_ip else registered_domain(host)
    tld = host.rsplit(".", 1)[-1] if "." in host else ""
    blocked = (blocked or set()) | load_blocklist()

    if host in blocked or reg in blocked or url.lower() in blocked:
        findings.append(finding("blocklist", "On block list", f"{reg} is on the ThreatShield block list.", 60))
    if is_ip:
        findings.append(finding("ip_host", "Raw IP address instead of a domain", f"Legitimate services rarely link to {host} directly.", 25))
    if "xn--" in host:
        findings.append(finding("punycode", "Punycode / lookalike characters", "Internationalised characters can imitate real brand names.", 20))
    if "@" in p.netloc:
        findings.append(finding("at_sign", "'@' in the address", "Text before '@' is ignored by browsers and used to disguise the real host.", 20))
    if tld in SUSPICIOUS_TLDS:
        findings.append(finding("tld", f"High-abuse domain ending (.{tld})", "This TLD is disproportionately used for phishing and malware.", 15))
    if reg in SHORTENERS:
        findings.append(finding("shortener", "Link shortener", "The real destination is hidden behind a shortening service.", 12))
    if len(url) > 100:
        findings.append(finding("long_url", "Unusually long URL", f"{len(url)} characters, often used to bury the real domain.", 8))
    if host.count(".") >= 4:
        findings.append(finding("subdomains", "Deep subdomain chain", host, 10))
    if p.scheme == "http":
        findings.append(finding("no_tls", "No HTTPS", "Data sent to this page is not encrypted.", 10))
    if p.port and p.port not in (80, 443):
        findings.append(finding("port", "Non-standard port", f"Port {p.port}", 10))

    reg_label = reg.split(".")[0]
    for brand in sorted(BRANDS, key=len, reverse=True):
        in_host = brand in host
        if in_host and brand not in reg_label.replace("-", ""):
            findings.append(finding("brand_sub", "Brand name outside the real domain", f"'{brand}' appears in the address but the site belongs to {reg}.", 30))
            break
        if brand in reg_label and reg_label != brand and ("-" in reg_label or any(k in reg_label for k in KEYWORDS)):
            findings.append(finding("brand_combo", "Brand combined with bait words", f"{reg} pairs '{brand}' with extra words, typical of lookalike domains.", 25))
            break
        if not in_host and brand in host.translate(HOMOGLYPHS):
            findings.append(finding("homoglyph", "Lookalike spelling of a brand", f"{host} imitates '{brand}' using swapped characters.", 30))
            break

    kw = [k for k in KEYWORDS if k in url.lower()]
    if kw:
        findings.append(finding("keywords", "Phishing keywords", ", ".join(kw[:5]), min(20, 5 * len(kw))))
    return {"url": url, "host": host, "registered_domain": reg, "tld": tld, "is_ip": is_ip, "scheme": p.scheme}, findings


def _tls_check(host: str, port: int = 443) -> dict:
    out = {"dns": "unresolved", "ssl": "unavailable", "issuer": None, "expires": None}
    try:
        out["dns"] = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)[0][4][0]
    except OSError:
        return out
    try:
        with socket.create_connection((host, port), timeout=4) as sock:
            with ssl.create_default_context().wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                out.update(ssl="valid", issuer=issuer.get("organizationName"), expires=cert.get("notAfter"))
    except ssl.SSLCertVerificationError as e:
        out.update(ssl="invalid", error=str(e.verify_message))
    except OSError:
        out["ssl"] = "unreachable"
    return out


async def network_checks(host: str, is_ip: bool) -> tuple[dict, list[dict]]:
    if not settings.ENABLE_NETWORK_CHECKS or not host:
        return {"dns": "skipped", "ssl": "skipped"}, []
    try:
        res = await asyncio.wait_for(asyncio.to_thread(_tls_check, host), timeout=8)
    except asyncio.TimeoutError:
        res = {"dns": "timeout", "ssl": "timeout"}
    fs = []
    if res.get("dns") == "unresolved" and not is_ip:
        fs.append(finding("nxdomain", "Domain does not resolve", "Newly registered or taken-down phishing domains often fail DNS.", 10))
    if res.get("ssl") == "invalid":
        fs.append(finding("bad_cert", "Invalid TLS certificate", res.get("error", "Certificate failed verification."), 20))
    return res, fs
