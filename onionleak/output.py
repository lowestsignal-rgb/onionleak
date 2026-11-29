"""Writers for findings. Each finding row is a flat dict."""
from __future__ import annotations

import csv
import json
import sys

FIELDS = ["severity", "detector", "query", "ip", "port", "org", "country",
          "hostnames", "onion", "onion_version", "detail", "timestamp"]


def row(banner: dict, finding: dict, query: str) -> dict:
    return {
        "severity": finding.get("severity"),
        "detector": finding.get("detector"),
        "query": query,
        "ip": banner.get("ip_str"),
        "port": banner.get("port"),
        "org": banner.get("org"),
        "country": (banner.get("location") or {}).get("country_code"),
        "hostnames": ",".join(banner.get("hostnames") or []),
        "onion": finding.get("onion"),
        "onion_version": finding.get("onion_version"),
        "detail": finding.get("detail"),
        "timestamp": banner.get("timestamp"),
    }


class Writer:
    def __init__(self, fmt: str = "table", path: str | None = None):
        self.fmt = fmt
        self.fh = open(path, "w", newline="") if path else sys.stdout
        self._csv = None
        if fmt == "csv":
            self._csv = csv.DictWriter(self.fh, fieldnames=FIELDS)
            self._csv.writeheader()

    def write(self, r: dict):
        if self.fmt == "jsonl":
            self.fh.write(json.dumps(r) + "\n")
        elif self.fmt == "csv":
            self._csv.writerow(r)
        else:
            self.fh.write(f"[{r['severity']:<8}] {r['ip']}:{r['port']}  "
                          f"{r['detector']}  {r['onion'] or ''}  {r['detail']}\n")
        self.fh.flush()

    def close(self):
        if self.fh is not sys.stdout:
            self.fh.close()
