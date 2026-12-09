import re

URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"'\)\]]{3,300}", re.I)
IP_RE = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,190}\.[A-Za-z]{2,24}\b")
DOMAIN_RE = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|in|co|info|biz|xyz|top|ru|cn|tk|ml|ga|cf|gq|click|online|site|app|dev|me|us|uk|live|shop|icu)\b", re.I)
HASH_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")
PHONE_RE = re.compile(r"(?:\+?\d[\d\s-]{8,14}\d)")


def extract(text: str, limit: int = 25) -> dict:
    urls = list(dict.fromkeys(u.rstrip(".,;") for u in URL_RE.findall(text)))[:limit]
    ips = [ip for ip in dict.fromkeys(IP_RE.findall(text)) if not ip.startswith(("0.", "127.", "255."))][:limit]
    emails = list(dict.fromkeys(EMAIL_RE.findall(text)))[:limit]
    email_domains = {e.split("@")[1].lower() for e in emails}
    domains = [d.lower() for d in dict.fromkeys(DOMAIN_RE.findall(text))]
    domains = [d for d in dict.fromkeys(domains) if d not in email_domains][:limit]
    hashes = list(dict.fromkeys(HASH_RE.findall(text)))[:limit]
    return {"urls": urls, "ips": ips, "domains": domains, "emails": emails, "hashes": hashes}
