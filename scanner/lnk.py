"""
scanner/lnk.py
Reads a Windows shortcut (.lnk) without running it: where it points and what arguments it passes.
Follows the MS-SHLLINK layout. Any malformed field stops the parse and the result says so.
"""
import re
import struct

HEADER_SIZE = 0x4C
CLSID = bytes.fromhex("0114020000000000C000000000000046")
F_IDLIST, F_LINKINFO, F_NAME, F_RELPATH, F_WORKDIR, F_ARGS, F_ICON, F_UNICODE = 1, 2, 4, 8, 0x10, 0x20, 0x40, 0x80
RUNNABLE = re.compile(r'[^\s"<>|*?]+\.(?:bat|cmd|ps1|vbs|vbe|js|jse|hta|wsf|exe|dll|py|sh|reg|scr|msi|lnk)\b', re.I)


def _cstr(data: bytes, pos: int, wide: bool) -> str:
    end = pos
    if wide:
        while end + 1 < len(data) and data[end:end + 2] != b"\x00\x00":
            end += 2
        return data[pos:end].decode("utf-16-le", "replace")
    end = data.find(b"\x00", pos)
    return data[pos:end if end != -1 else len(data)].decode("cp1252", "replace")


def parse_shortcut(data: bytes):
    """Return a dict describing the shortcut, or None when the bytes are not a shortcut."""
    if len(data) < HEADER_SIZE or struct.unpack_from("<I", data, 0)[0] != HEADER_SIZE or data[4:20] != CLSID:
        return None
    try:
        flags = struct.unpack_from("<I", data, 0x14)[0]
        pos = HEADER_SIZE
        if flags & F_IDLIST:
            pos += 2 + struct.unpack_from("<H", data, pos)[0]
        local_path = None
        if flags & F_LINKINFO:
            li = pos
            li_size, li_header, li_flags = struct.unpack_from("<III", data, li)
            if li_flags & 1:  # the target is on a local volume
                if li_header >= 0x24 and struct.unpack_from("<I", data, li + 28)[0]:
                    local_path = _cstr(data, li + struct.unpack_from("<I", data, li + 28)[0], True)
                else:
                    local_path = _cstr(data, li + struct.unpack_from("<I", data, li + 16)[0], False)
            pos += li_size
        wide = bool(flags & F_UNICODE)
        width = 2 if wide else 1
        out = {}
        for bit, key in ((F_NAME, "description"), (F_RELPATH, "relative_path"), (F_WORKDIR, "working_dir"),
                         (F_ARGS, "arguments"), (F_ICON, "icon")):
            if flags & bit:
                n = struct.unpack_from("<H", data, pos)[0]
                pos += 2
                out[key] = data[pos:pos + n * width].decode("utf-16-le" if wide else "cp1252", "replace")
                pos += n * width
    except (struct.error, IndexError):
        return {"error": "The shortcut is truncated or damaged, so its target could not be read."}

    target = local_path or out.get("relative_path") or ""
    text = " ".join(filter(None, [target, out.get("arguments", "")]))
    runs = []
    for m in RUNNABLE.findall(text):
        if m.lower() not in [r.lower() for r in runs]:
            runs.append(m)
    return {
        "target": target or None,
        "arguments": out.get("arguments") or None,
        "working_dir": out.get("working_dir") or None,
        "icon": out.get("icon") or None,
        "description": out.get("description") or None,
        "runs": runs[:10],
        "error": None,
    }
