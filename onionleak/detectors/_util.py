from __future__ import annotations

import re

V3 = re.compile(r"\b([a-z2-7]{56})\.onion\b", re.I)
V2 = re.compile(r"\b([a-z2-7]{16})\.onion\b", re.I)


def banner_text(b: dict) -> str:
    """All the text in a banner that could contain a leak."""
    http = b.get("http") or {}
    ssl = b.get("ssl") or {}
    cert = ssl.get("cert") or {}
    parts = [
        b.get("data") or "",
        http.get("html") or "",
        http.get("title") or "",
        " ".join(str(v) for v in (cert.get("subject") or {}).values()),
        " ".join(b.get("hostnames") or []),
    ]
    return "\n".join(parts)


def onions(text: str) -> list[tuple[str, str]]:
    """Return [(address, version)], deduped, lowercased."""
    seen, out = set(), []
    for rx, ver in ((V3, "v3"), (V2, "v2")):
        for m in rx.finditer(text):
            addr = m.group(1).lower() + ".onion"
            if addr not in seen:
                seen.add(addr)
                out.append((addr, ver))
    return out
