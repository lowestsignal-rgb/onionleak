"""Tor SOCKS/control ports reachable from the internet."""
NAME = "tor_ports"

PORTS = {9050: "SOCKS", 9150: "SOCKS (Tor Browser)", 9051: "control", 9151: "control (Tor Browser)"}


def detect(banner: dict) -> list[dict]:
    port = banner.get("port")
    product = (banner.get("product") or "").lower()
    data = (banner.get("data") or "").lower()
    if port not in PORTS:
        return []
    if "tor" not in product and "514 authentication required" not in data and "tor" not in data:
        return []
    return [{"severity": "high" if "control" in PORTS[port] else "medium",
             "onion": None,
             "detail": f"Tor {PORTS[port]} port {port} exposed"}]
