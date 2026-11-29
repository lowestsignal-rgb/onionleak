"""Any .onion address appearing in a clearnet banner."""
from ._util import banner_text, onions

NAME = "onion_address"


def detect(banner: dict) -> list[dict]:
    return [
        {"severity": "high" if ver == "v3" else "medium",
         "onion": addr, "onion_version": ver,
         "detail": f"{ver} onion address in clearnet response"}
        for addr, ver in onions(banner_text(banner))
    ]
