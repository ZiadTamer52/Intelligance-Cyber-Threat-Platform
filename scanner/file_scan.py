"""
scanner/file_scan.py
Static scan of an uploaded file. The file is never run and never written to disk.

Steps:
  1. Hash it (SHA-256, SHA-1, MD5) and record its size.
  2. Identify the type from its first bytes, not its name.
  3. Measure entropy (very high values often mean packed or encrypted content).
  4. Extract IPs, domains and URLs from the readable text inside the file.
  5. Match those against the local threat database (exact matches only) and,
     if configured, Hybrid Analysis by SHA-256.

It does NOT run the file and cannot prove a file is clean. "No match" is not "safe".
"""
import hashlib
import ipaddress
import json
import math
import os
import re
from collections import Counter

from database.sqlite_client import get_conn
from scanner.lnk import parse_shortcut
from collectors.sandbox_hybrid_analysis import search_hash as ha_search_hash, is_configured as ha_is_configured

MAX_BYTES = 32 * 1024 * 1024
MAX_TEXT = 20 * 1024 * 1024
MAX_PER_TYPE = 100
EXEC_EXTS = {"exe", "dll", "sys", "msi", "bin", "so", "elf", "com", "scr", "ocx", "cpl", "app", "dmg"}
NOT_DOMAIN_TLDS = {  # file extensions that look like domains
    "exe", "dll", "sys", "txt", "pdf", "png", "jpg", "jpeg", "gif", "xml", "json", "html", "htm",
    "js", "css", "tmp", "dat", "log", "ini", "bin", "zip", "rar", "doc", "docx", "xls", "xlsx",
    "ps1", "bat", "vbs", "msi", "dmg", "so", "py", "cs", "cpp", "h", "php", "asp", "aspx", "dll",
}
STRING_RE = re.compile(rb"[\x20-\x7e]{6,}")
URL_RE = re.compile(r"https?://[^\s\"'<>\x00-\x1f]{4,300}", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN_RE = re.compile(r"(?<![\w-])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}(?![\w-])", re.I)


def identify(head: bytes) -> str:
    if head.startswith(b"MZ"):
        return "Windows executable (PE)"
    if head.startswith(b"\x7fELF"):
        return "Linux executable (ELF)"
    if head[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macOS executable (Mach-O)"
    if head.startswith(b"%PDF"):
        return "PDF document"
    if head.startswith(b"PK\x03\x04"):
        return "ZIP container (also DOCX, XLSX, JAR, APK)"
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return "Legacy Office document (OLE)"
    if head.startswith(b"Rar!"):
        return "RAR archive"
    if head.startswith(b"{\\rtf"):
        return "RTF document"
    if head.startswith(b"\x89PNG"):
        return "PNG image"
    if head.startswith(b"\xff\xd8\xff"):
        return "JPEG image"
    if head.startswith(b"GIF8"):
        return "GIF image"
    if head.startswith(LNK_MAGIC):
        return "Windows shortcut (LNK)"
    text = _text_of(head)
    if text is None:
        return "Unknown binary"
    kind = script_kind(text)
    return kind[1] if kind else "Plain text"


LNK_MAGIC = b"L\x00\x00\x00\x01\x14\x02\x00"  # Shell Link header: size 0x4C + LinkCLSID
SCRIPT_KIND_EXTS = {"bat", "ps1", "vbs", "py", "sh", "reg"}
COMPATIBLE_NAMES = {"bat": {"cmd"}, "vbs": {"vbe"}, "py": {"pyw"}}
REAL_EXT_BY_TYPE = {
    "Windows executable (PE)": "exe", "Linux executable (ELF)": "elf", "macOS executable (Mach-O)": "macho",
    "PDF document": "pdf", "RAR archive": "rar", "PNG image": "png", "JPEG image": "jpg",
    "GIF image": "gif", "RTF document": "rtf", "Windows shortcut (LNK)": "lnk",
}
_FLAGS = re.M | re.I
# (extension, label, weak line markers, strong command markers). A file needs a score of 2 to count.
SCRIPT_RULES = [
    ("bat", "Windows batch script",
     re.compile(r"^\s*(rem\s|::|setlocal\b|endlocal\b|goto\s+\w|if\s+(not\s+)?(exist|defined|errorlevel)\b|"
                r"call\s+\S|%~\w|%\d|%%\w|pause\s*$|start\s+\S|set\s+\"?\w+=)", _FLAGS),
     re.compile(r"^\s*(@echo\s+(off|on)\b|shutdown\s+/|taskkill\s+/|reg\s+(add|delete)\s|"
                r"net\s+(user|localgroup)\s|cmd\s*/c\b|powershell\s+-|"
                r"ping\s+(?:-\w+\s+\S+\s+)*[\w.:-]+(?:\s+-\w+(?:\s+\S+)?)*\s*$|"
                r"certutil\s+-urlcache|bitsadmin\s+/transfer|schtasks\s+/create|netsh\s|tasklist\s+/|"
                r"del\s+/[fqs]|copy\s+/y|curl\s+-|wmic\s|sc\s+(create|config|stop)\s)", _FLAGS)),
    ("ps1", "PowerShell script",
     re.compile(r"^\s*(param\s*\(|\$\w+\s*=|write-host\b|invoke-expression\b|start-process\b|"
                r"get-\w+\b|set-\w+\b|\[system\.)", _FLAGS),
     re.compile(r"-encodedcommand|invoke-expression|frombase64string", _FLAGS)),
    ("vbs", "VBScript",
     re.compile(r"^\s*(dim\s+\w+|option explicit|sub\s+\w+|end sub|wscript\.|msgbox\s|"
                r"set\s+\w+\s*=\s*createobject)", _FLAGS),
     re.compile(r"createobject\(\"?wscript\.shell", _FLAGS)),
    ("py", "Python script",
     re.compile(r"^\s*(import\s+\w+|from\s+\w+\s+import\s|def\s+\w+\(|class\s+\w+[:(]|print\()", _FLAGS),
     None),
]


def _text_of(head: bytes):
    """Decoded text if the bytes look like readable text, else None. Accepts UTF-8 (e.g. Arabic names)."""
    if not head or b"\x00" in head:
        return None
    text = head.decode("utf-8", "replace").lstrip("\ufeff")
    if not text:
        return None
    readable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
    return text if readable / len(text) >= 0.95 else None


def script_kind(text: str):
    """(extension, label) when the text's own commands look like a known script. The file name is never used."""
    if re.match(r"\s*#!.*\b(?:ba|z|k)?sh\b", text):
        return "sh", "Shell script"
    if re.search(r"windows registry editor version", text, re.I):
        return "reg", "Registry file"
    best = None
    for ext, label, weak, strong in SCRIPT_RULES:
        score = len(weak.findall(text)) + (2 if strong and strong.search(text) else 0)
        if score >= 2 and (best is None or score > best[0]):
            best = (score, ext, label)
    return (best[1], best[2]) if best else None


def real_extension(head: bytes, ftype: str):
    """The extension the content itself points to, or None when it is not a recognised type."""
    if ftype in REAL_EXT_BY_TYPE:
        return REAL_EXT_BY_TYPE[ftype]
    kind = script_kind(_text_of(head) or "")
    if kind:
        return kind[0]
    return "txt" if ftype == "Plain text" else None


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def extract_iocs(text: str) -> dict:
    ips, domains, urls = [], [], []
    for m in IP_RE.findall(text):
        try:
            addr = ipaddress.ip_address(m)
        except ValueError:
            continue
        if addr.is_global and m not in ips:
            ips.append(m)
    for m in DOMAIN_RE.findall(text):
        d = m.lower().rstrip(".")
        if d.rsplit(".", 1)[-1] in NOT_DOMAIN_TLDS or d in domains:
            continue
        domains.append(d)
    for m in URL_RE.findall(text):
        u = m.rstrip(".,;)")
        if u not in urls:
            urls.append(u)
    return {"ips": ips[:MAX_PER_TYPE], "domains": domains[:MAX_PER_TYPE], "urls": urls[:MAX_PER_TYPE]}


_COLUMNS = {"hash": "hash", "ip": "ip", "domain": "domain", "url": "url"}  # fixed names, never user input


def lookup_local(hashes: list, iocs: dict) -> list:
    """Exact-match lookups in the threats table. Returns one row per matched record."""
    wanted = {"hash": hashes, "ip": iocs["ips"], "domain": iocs["domains"], "url": iocs["urls"]}
    conn = get_conn()
    seen, out = set(), []
    try:
        for kind, values in wanted.items():
            col = _COLUMNS[kind]
            for v in values:
                rows = conn.execute(
                    f"SELECT id, ip, domain, url, hash, threat_type, source, severity, confidence, timestamp, description "
                    f"FROM threats WHERE {col} = ? LIMIT 5", (v,)
                ).fetchall()
                for r in rows:
                    rec = dict(r)
                    if rec["id"] in seen:
                        continue
                    seen.add(rec["id"])
                    rec["matched_on"] = v
                    rec["matched_type"] = kind
                    out.append(rec)
    finally:
        conn.close()
    return out


def lookup_ha(sha256: str) -> dict:
    if not ha_is_configured():
        return {"status": "not_configured", "message": "Add HYBRID_ANALYSIS_API_KEY to .env to check Hybrid Analysis."}
    res = ha_search_hash(sha256)
    if res.get("status") == "ok" and res.get("reports"):
        r = res["reports"][0]
        return {"status": "found", "verdict": r.get("verdict"), "threat_score": r.get("threat_score"),
                "family": r.get("vx_family"), "report_url": r.get("report_url")}
    if res.get("status") == "not_found":
        return {"status": "not_found"}
    return {"status": "error", "message": res.get("message", "Hybrid Analysis lookup failed")}


SCRIPT_EXTS = {"bat", "cmd", "ps1", "vbs", "js", "jse", "wsf", "hta", "py", "sh", "reg", "txt", "html", "htm"}
OBFUSCATION_HINTS = ["-encodedcommand", "frombase64string", "invoke-expression", "iex ", "downloadstring",
                     "-windowstyle hidden", "-executionpolicy bypass", "chr(", "eval(", "wscript.shell",
                     "createobject(", "shell.run"]
MAX_SCRIPT_CHARS = 4000
MAX_IMPORT_NAMES = 150


def script_preview(data: bytes, ext: str):
    """Readable text of a script, so the AI can explain it line by line. Returns None for binaries.
    The content decides the kind; the file name is used only when the content is plain text."""
    head = data[:4096]
    real = real_extension(head, identify(head))
    kind = ext if real in (None, "txt") else real
    if kind not in SCRIPT_EXTS:
        return None
    text = data[:200_000].decode("utf-8", "replace")
    sample = text[:2000] or " "
    readable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
    if readable / len(sample) < 0.9:
        return None
    low = text.lower()
    lines = text.splitlines()
    return {
        "text": text[:MAX_SCRIPT_CHARS],
        "truncated": len(text) > MAX_SCRIPT_CHARS,
        "line_count": len(lines),
        "obfuscation_hints": [h for h in OBFUSCATION_HINTS if h in low],
        "very_long_line_numbers": [i + 1 for i, line in enumerate(lines) if len(line) > 500][:10],
    }


def pe_imports(data: bytes):
    """Functions a Windows program imports. They show what it is able to do. Returns None for non-PE files."""
    if not data.startswith(b"MZ"):
        return None
    try:
        import pefile
    except ImportError:
        return {"status": "unavailable", "message": "pefile is not installed; run pip install -r requirements.txt"}
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        dlls = {}
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("ascii", "ignore")
            dlls[dll] = [imp.name.decode("ascii", "ignore") for imp in entry.imports if imp.name][:MAX_IMPORT_NAMES]
        pe.close()
        return {"status": "ok", "dlls": dlls, "function_count": sum(len(v) for v in dlls.values())}
    except Exception as e:  # malformed PE headers are common in malware
        return {"status": "error", "message": f"could not read the import table ({type(e).__name__})"}


_KB = None


def _knowledge_base() -> list:
    global _KB
    if _KB is None:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "file_indicators.json")
        with open(path, encoding="utf-8") as f:
            _KB = json.load(f)["indicators"]
    return _KB


def behaviour_hits(text: str) -> list:
    """Rule matches inside the readable text. Each one is a clue, not proof."""
    low = text.lower()
    hits = []
    for item in _knowledge_base():
        n = low.count(item["term"].lower())
        if n:
            hits.append({"term": item["term"], "meaning": item["meaning"], "count": n, "attack": item["attack"]})
    return sorted(hits, key=lambda h: -h["count"])[:20]


def _decide(local_matches: list, ha: dict) -> tuple:
    if any(m["matched_type"] == "hash" for m in local_matches) or ha.get("verdict") == "malicious":
        return "known_malicious", "Known malicious: matches a hash in the threat database or a Hybrid Analysis report."
    if local_matches:
        return "bad_indicators", "Contains indicators from the threat database. Investigate before trusting it."
    if ha.get("verdict") == "suspicious":
        return "suspicious", "Hybrid Analysis rates this suspicious."
    return "no_match", "No match found. This does NOT mean the file is safe."


def scan(filename: str, data: bytes) -> dict:
    if not data:
        raise ValueError("The file is empty.")
    if len(data) > MAX_BYTES:
        raise ValueError("The file is larger than 32 MB.")

    name = (filename or "unnamed").replace("\\", "/").split("/")[-1][:200]
    ext = name.rsplit(".", 1)[-1].lower() if "." in name else ""
    sha256 = hashlib.sha256(data).hexdigest()
    sha1 = hashlib.sha1(data).hexdigest()
    md5 = hashlib.md5(data).hexdigest()
    ftype = identify(data[:4096])
    ent = round(entropy(data[:8 * 1024 * 1024]), 2)

    warnings = []
    if "executable" in ftype.lower() and ext not in EXEC_EXTS:
        warnings.append(f"The name ends in .{ext or '(none)'} but the content is a {ftype}. Disguised files are a common tactic.")
    real_ext = real_extension(data[:4096], ftype)
    shortcut = parse_shortcut(data) if ftype == "Windows shortcut (LNK)" else None
    if real_ext in SCRIPT_KIND_EXTS | {"lnk"} and ext != real_ext and ext not in COMPATIBLE_NAMES.get(real_ext, set()):
        warnings.append(f"The name ends in .{ext or '(none)'} but the content is a {ftype} (.{real_ext}). "
                        "The content decides the type. Disguised files are a common tactic.")
    if ent > 7.2:
        warnings.append(f"High entropy ({ent} of 8). The content may be packed or encrypted.")

    text = " ".join(m.decode("ascii", "ignore") for m in STRING_RE.findall(data[:MAX_BYTES]))[:MAX_TEXT]
    iocs = extract_iocs(text)
    local = lookup_local([sha256, sha1, md5], iocs)
    ha = lookup_ha(sha256)
    verdict, label = _decide(local, ha)
    behaviours = behaviour_hits(text)

    return {
        "script_preview": script_preview(data, ext),
        "pe_imports": pe_imports(data),
        "behaviour_indicators": behaviours,
        # Separate from the verdict: several distinct malware-style behaviours is a warning on its own.
        "behaviour_risk": "elevated" if len(behaviours) >= 3 else ("some" if behaviours else "none"),
        "filename": name,
        "size_bytes": len(data),
        "hashes": {"sha256": sha256, "sha1": sha1, "md5": md5},
        "file_type": ftype,
        "name_extension": ext or None,
        "real_extension": real_ext,
        "shortcut": shortcut,
        "entropy": ent,
        "warnings": warnings,
        "indicators_found": {k: len(v) for k, v in iocs.items()},
        "indicator_samples": iocs,
        "indicator_note": (
            "This file is compressed or encrypted (high entropy). Text pulled from its raw bytes is often random noise, "
            "not real addresses. Only trust matches in the threat database."
            if ent > 7.2 and script_preview(data, ext) is None else None
        ),
        "local_matches": local,
        "hybrid_analysis": ha,
        "verdict": verdict,
        "verdict_label": label,
    }


def pair_shortcut(result: dict, filename: str, data: bytes) -> None:
    """If a second uploaded file has the name the shortcut launches, read it and attach its text."""
    sc = result.get("shortcut")
    if not sc or sc.get("error") or not sc.get("target"):
        return
    target_name = sc["target"].replace("\\", "/").split("/")[-1].lower()
    upload_name = (filename or "").replace("\\", "/").split("/")[-1]
    if not target_name or upload_name.lower() != target_name:
        return
    companion = scan(upload_name, data)
    sc["target_file"] = {
        "name": upload_name,
        "file_type": companion["file_type"],
        "content_says": companion["real_extension"],
        "script_text": companion["script_preview"],
    }
