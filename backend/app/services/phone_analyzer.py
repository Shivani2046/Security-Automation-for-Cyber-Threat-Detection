import json
import os
import re

import phonenumbers
from phonenumbers import PhoneNumberType, carrier, geocoder

from .scoring import finding

TYPE_NAMES = {
    PhoneNumberType.MOBILE: "Mobile", PhoneNumberType.FIXED_LINE: "Landline",
    PhoneNumberType.FIXED_LINE_OR_MOBILE: "Mobile / landline", PhoneNumberType.TOLL_FREE: "Toll-free",
    PhoneNumberType.PREMIUM_RATE: "Premium rate", PhoneNumberType.SHARED_COST: "Shared cost",
    PhoneNumberType.VOIP: "VoIP", PhoneNumberType.PERSONAL_NUMBER: "Personal number",
    PhoneNumberType.PAGER: "Pager", PhoneNumberType.UAN: "Universal access number",
    PhoneNumberType.VOICEMAIL: "Voicemail", PhoneNumberType.UNKNOWN: "Unknown",
}
# Country codes frequently seen in "wangiri" missed-call fraud
WANGIRI_CC = {222, 223, 224, 225, 231, 232, 234, 237, 243, 247, 252, 257, 261, 290, 373, 381, 675, 677, 678, 682, 881, 882, 883}
_DB_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "data", "phone_demo_reputation.json")


def demo_reputation() -> dict:
    try:
        with open(_DB_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return {}


def analyze(raw: str, default_region: str = "IN", user_reports: int = 0) -> dict:
    findings = []
    details = {"input": raw, "valid": False, "e164": None, "country": "Unknown", "region_code": None,
               "number_type": "Unknown", "carrier": None, "category": "Unknown", "spam_reports": user_reports,
               "reputation_source": "Numbering-plan rules + ThreatShield user reports"}
    try:
        num = phonenumbers.parse(raw, default_region)
    except phonenumbers.NumberParseException:
        findings.append(finding("unparseable", "Not a valid phone number", "The number could not be parsed.", 30))
        return {"details": details, "findings": findings, "iocs": {"phones": [raw]}, "category": "Unknown"}

    e164 = phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.E164)
    valid = phonenumbers.is_valid_number(num)
    ntype = phonenumbers.number_type(num)
    national = str(num.national_number)
    details.update(valid=valid, e164=e164,
                   formatted=phonenumbers.format_number(num, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
                   country=geocoder.country_name_for_number(num, "en") or geocoder.description_for_number(num, "en") or "Unknown",
                   region_code=phonenumbers.region_code_for_number(num), number_type=TYPE_NAMES.get(ntype, "Unknown"),
                   carrier=carrier.name_for_number(num, "en") or None)
    category = "Unknown"

    if not valid:
        findings.append(finding("invalid", "Number fails numbering-plan validation", "Spoofed caller IDs often use numbers that can't exist.", 25))
    if num.country_code == 91 and re.match(r"^140\d{7}$", national):
        findings.append(finding("tm_140", "140-series telemarketing number", "India reserves the 140 prefix for registered promotional callers.", 35))
        category = "Telemarketing"
    if ntype in (PhoneNumberType.PREMIUM_RATE, PhoneNumberType.SHARED_COST):
        findings.append(finding("premium", f"{details['number_type']} number", "Calling back can incur high charges.", 25))
        category = "Fraud"
    if ntype == PhoneNumberType.VOIP:
        findings.append(finding("voip", "VoIP number", "VoIP numbers are cheap to spoof and rotate.", 15))
    if num.country_code in WANGIRI_CC:
        findings.append(finding("wangiri", "High-risk international origin", f"+{num.country_code} is common in missed-call (wangiri) fraud. Don't call back.", 30))
        category = "Scam"
    if re.search(r"(\d)\1{5,}", national) or national in "01234567890123456789":
        findings.append(finding("pattern", "Artificial digit pattern", "Repeated or sequential digits suggest a spoofed caller ID.", 10))

    rep = demo_reputation().get(e164)
    if rep:
        details["demo_entry"] = True
        details["spam_reports"] = rep["reports"] + user_reports
        category = rep["category"]
        findings.append(finding("demo_rep", f"In demo reputation list: {rep['category']}", "Sample entry from the bundled DEMO dataset, not a live service.", rep["weight"]))
    elif user_reports:
        findings.append(finding("user_reports", "Reported by ThreatShield users", f"{user_reports} spam report(s) in this workspace.", min(40, 12 * user_reports)))
        if category == "Unknown" and user_reports >= 3:
            category = "Robocall"
    details["category"] = category
    return {"details": details, "findings": findings, "iocs": {"phones": [e164]}, "category": category}
