"""Detectors inspect one Shodan banner and return findings.

To add a detector, create a module in this package that defines
`NAME` (str) and `detect(banner: dict) -> list[dict]`, then list it in DETECTORS.
"""
from __future__ import annotations

from . import onion_address, onion_location, server_status, tor_ports

DETECTORS = [onion_address, onion_location, server_status, tor_ports]


def run_all(banner: dict, enabled: set[str] | None = None) -> list[dict]:
    findings = []
    for mod in DETECTORS:
        if enabled and mod.NAME not in enabled:
            continue
        for f in mod.detect(banner):
            f.setdefault("detector", mod.NAME)
            findings.append(f)
    return findings
