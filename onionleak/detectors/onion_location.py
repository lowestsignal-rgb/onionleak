"""Onion-Location header: the clearnet host openly maps to an onion."""
import re

from ._util import onions

NAME = "onion_location"
HDR = re.compile(r"^onion-location:\s*(\S+)", re.I | re.M)


def detect(banner: dict) -> list[dict]:
    out = []
    for m in HDR.finditer(banner.get("data") or ""):
        found = onions(m.group(1))
        out.append({"severity": "info",
                    "onion": found[0][0] if found else None,
                    "detail": f"Onion-Location header: {m.group(1)}"})
    return out
