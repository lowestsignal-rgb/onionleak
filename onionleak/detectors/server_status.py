"""Exposed Apache mod_status / nginx stub_status pages."""
from ._util import banner_text, onions

NAME = "server_status"


def detect(banner: dict) -> list[dict]:
    text = banner_text(banner)
    title = ((banner.get("http") or {}).get("title") or "")
    if "Apache Status" not in title and "Apache Server Status" not in text:
        return []
    found = onions(text)
    return [{"severity": "critical" if found else "medium",
             "onion": found[0][0] if found else None,
             "detail": ("mod_status exposed and lists onion vhost(s): "
                        + ", ".join(a for a, _ in found)) if found
             else "Apache mod_status exposed publicly"}]
