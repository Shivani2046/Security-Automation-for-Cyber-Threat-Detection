"""Static file analysis. Files are only read as bytes in memory: never written to
disk, never extracted to disk, never executed."""
import hashlib
import io
import math
import os
import re
import zipfile
from collections import Counter

from . import iocs
from .scoring import finding

MAGIC = [
    (b"%PDF", "PDF document", "pdf"),
    (b"PK\x03\x04", "ZIP container", "zip"),
    (b"MZ", "Windows executable (PE)", "exe"),
    (b"\x7fELF", "Linux executable (ELF)", "elf"),
    (b"\x89PNG", "PNG image", "png"),
    (b"\xff\xd8\xff", "JPEG image", "jpg"),
    (b"GIF8", "GIF image", "gif"),
    (b"Rar!", "RAR archive", "rar"),
    (b"7z\xbc\xaf\x27\x1c", "7-Zip archive", "7z"),
    (b"\xd0\xcf\x11\xe0", "Legacy Office document (OLE)", "ole"),
]
EXEC_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".apk", ".elf", ".bin"}
SCRIPT_EXT = {".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".wsf", ".lnk", ".jar", ".sh", ".iso", ".img"}
DOC_EXT = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".jpg", ".jpeg", ".png", ".gif", ".rtf"}
SCRIPT_PATTERNS = [
    (rb"powershell(\.exe)?\s+[^\n]{0,40}-e(nc|ncodedcommand)?\s", "Encoded PowerShell command"),
    (rb"FromBase64String", "Base64 payload decoding"),
    (rb"Invoke-Expression|\bIEX\s*\(", "Dynamic PowerShell execution"),
    (rb"WScript\.Shell|Shell\.Application", "Windows scripting shell access"),
    (rb"cmd(\.exe)?\s+/c", "Command shell execution"),
    (rb"certutil(\.exe)?\s+-urlcache", "certutil download (LOLBin)"),
    (rb"bitsadmin\s+/transfer", "bitsadmin download (LOLBin)"),
    (rb"DownloadString|DownloadFile|Net\.WebClient", "Remote payload download"),
    (rb"vssadmin\s+delete\s+shadows", "Shadow copy deletion (ransomware behaviour)"),
]
PDF_PATTERNS = [
    (rb"/JavaScript|/JS\b", "Embedded JavaScript", 25),
    (rb"/Launch", "Launch action (can start programs)", 30),
    (rb"/OpenAction|/AA\b", "Automatic action on open", 12),
    (rb"/EmbeddedFile", "Embedded file", 12),
]
MAX_MEMBER_READ = 2 * 1024 * 1024


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    sample = data[: 4 * 1024 * 1024]
    counts = Counter(sample)
    n = len(sample)
    return -sum(c / n * math.log2(c / n) for c in counts.values())


def detect_type(data: bytes) -> tuple[str, str]:
    for sig, label, key in MAGIC:
        if data.startswith(sig):
            if key == "zip":
                return _zip_subtype(data)
            return label, key
    try:
        data[:2048].decode("utf-8")
        return "Text / script", "txt"
    except UnicodeDecodeError:
        return "Unknown binary", "bin"


def _zip_subtype(data: bytes) -> tuple[str, str]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = set(z.namelist())
    except zipfile.BadZipFile:
        return "Corrupt ZIP", "zip"
    if "AndroidManifest.xml" in names and any(n.endswith(".dex") for n in names):
        return "Android package (APK)", "apk"
    if "word/document.xml" in names:
        return "Word document (DOCX)", "docx"
    if any(n.startswith("xl/") for n in names):
        return "Excel workbook (XLSX)", "xlsx"
    if any(n.startswith("ppt/") for n in names):
        return "PowerPoint (PPTX)", "pptx"
    return "ZIP archive", "zip"


def _exts(name: str) -> list[str]:
    parts = name.lower().split(".")
    return ["." + p for p in parts[1:]] if len(parts) > 1 else []


def _name_findings(name: str, prefix: str = "") -> list[dict]:
    out = []
    exts = _exts(os.path.basename(name))
    if len(exts) >= 2 and exts[-2] in DOC_EXT and exts[-1] in EXEC_EXT | SCRIPT_EXT:
        out.append(finding("double_ext", f"{prefix}Double extension", f"'{os.path.basename(name)}' hides an executable behind a document extension.", 35))
    if re.search(r"\s{5,}\.\w+$", name) or "\u202e" in name:
        out.append(finding("ext_spoof", f"{prefix}Extension spoofing", "Filename uses padding or right-to-left override to hide its real extension.", 30))
    return out


def _content_findings(blob: bytes, prefix: str = "") -> list[dict]:
    hits = [label for pat, label in SCRIPT_PATTERNS if re.search(pat, blob, re.I)]
    if hits:
        return [finding("script_ioc", f"{prefix}Malicious script indicators", "; ".join(hits[:5]), min(45, 18 * len(hits)))]
    return []


def analyze(data: bytes, filename: str) -> dict:
    name = os.path.basename(filename or "upload.bin")
    ftype, key = detect_type(data)
    exts = _exts(name)
    ext = exts[-1] if exts else ""
    findings: list[dict] = []
    archive: dict | None = None

    findings += _name_findings(name)
    if key in ("exe", "elf") and ext and ext not in EXEC_EXT:
        findings.append(finding("type_mismatch", "Disguised executable", f"Named '{ext}' but the file header is {ftype}.", 45))
    if key in ("exe", "elf", "apk"):
        findings.append(finding("executable", "Executable file", f"{ftype} files can run code on the device. Only open from trusted sources.", 20))
    if ext in SCRIPT_EXT:
        findings.append(finding("script_file", "Script / shortcut file type", f"'{ext}' files are commonly used to deliver malware.", 25))

    ent = entropy(data)
    if key in ("exe", "elf", "bin") and ent > 7.2:
        findings.append(finding("packed", "High entropy (packed/encrypted)", f"Entropy {ent:.2f}/8 suggests a packed or encrypted payload.", 15))
    if key == "pdf":
        for pat, label, w in PDF_PATTERNS:
            if re.search(pat, data):
                findings.append(finding("pdf_" + label.split()[0].lower(), f"PDF: {label}", "Active content inside a PDF is a common exploit vector.", w))

    findings += _content_findings(data[: 5 * 1024 * 1024])
    if key in ("zip", "apk", "docx", "xlsx", "pptx"):
        archive, zf = _inspect_zip(data)
        findings += zf

    found = iocs.extract(data[: 5 * 1024 * 1024].decode("latin-1", errors="ignore"))
    return {
        "details": {
            "file_name": name, "file_size": len(data), "file_type": ftype, "type_key": key, "extension": ext or "(none)",
            "md5": hashlib.md5(data).hexdigest(), "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest(),
            "entropy": round(ent, 2), "archive": archive, "executed": False,
        },
        "findings": _dedupe(findings),
        "iocs": found,
    }


def _inspect_zip(data: bytes) -> tuple[dict, list[dict]]:
    findings: list[dict] = []
    entries = []
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return {"entries": [], "count": 0, "error": "Corrupt archive"}, [finding("corrupt_zip", "Corrupt archive", "The archive structure is malformed, a common evasion trick.", 15)]
    with z:
        infos = z.infolist()
        total_uncompressed = sum(i.file_size for i in infos)
        total_compressed = sum(i.compress_size for i in infos) or 1
        encrypted = [i.filename for i in infos if i.flag_bits & 0x1]
        risky = []
        for info in infos[:500]:
            n = info.filename
            member_exts = _exts(os.path.basename(n))
            flag = None
            if ".." in n.replace("\\", "/").split("/") or n.startswith(("/", "\\")):
                findings.append(finding("path_traversal", "Path traversal entry", f"'{n}' tries to write outside the extraction folder.", 30))
                flag = "traversal"
            if member_exts and member_exts[-1] in EXEC_EXT | SCRIPT_EXT:
                risky.append(n)
                flag = flag or "executable"
            for f in _name_findings(n, prefix="Inside archive: "):
                findings.append(f)
                flag = "spoofed"
            if n.endswith("vbaProject.bin"):
                findings.append(finding("macro", "Office macros present", "The document contains VBA macros, a top malware delivery method.", 30))
                flag = "macro"
            # Small text/script members are read into memory for pattern checks only (never written or run)
            if not (info.flag_bits & 0x1) and 0 < info.file_size <= MAX_MEMBER_READ and member_exts[-1:] and member_exts[-1] in SCRIPT_EXT | {".txt", ".xml", ".html", ".htm"}:
                try:
                    cf = _content_findings(z.read(info), prefix=f"Inside {os.path.basename(n)}: ")
                    if cf:
                        findings += cf
                        flag = flag or "script"
                except Exception:  # noqa: BLE001
                    pass
            if len(entries) < 60:
                entries.append({"name": n, "size": info.file_size, "compressed": info.compress_size, "encrypted": bool(info.flag_bits & 0x1), "flag": flag})
        if risky:
            findings.append(finding("archive_exec", "Executable or script inside archive", ", ".join(risky[:5]), 30))
        if encrypted:
            findings.append(finding("encrypted", "Password-protected entries", "Encryption hides contents from scanners; attackers use it to slip past email filters.", 20))
        ratio = total_uncompressed / total_compressed
        if total_uncompressed > 500 * 1024 * 1024 or ratio > 200:
            findings.append(finding("zip_bomb", "Possible decompression bomb", f"Expands {ratio:.0f}x to {total_uncompressed/1e6:.0f} MB.", 40))
    return {"entries": entries, "count": len(infos), "uncompressed_size": total_uncompressed, "ratio": round(ratio, 1)}, findings


def _dedupe(fs: list[dict]) -> list[dict]:
    seen, out = set(), []
    for f in fs:
        k = (f["id"], f["detail"])
        if k not in seen:
            seen.add(k)
            out.append(f)
    return out
