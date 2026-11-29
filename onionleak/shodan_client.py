"""Minimal Shodan REST client (stdlib only).

Only the two endpoints this tool needs: account info and host search.
The API key is passed in by the caller and never written to disk or logs.
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.shodan.io"


class ShodanError(RuntimeError):
    pass


class ShodanClient:
    def __init__(self, api_key: str, delay: float = 1.0, timeout: float = 30.0):
        if not api_key:
            raise ShodanError("missing Shodan API key")
        self._key = api_key
        self.delay = delay  # Shodan allows ~1 request/second
        self.timeout = timeout
        self._last = 0.0

    def _get(self, path: str, **params) -> dict:
        wait = self.delay - (time.monotonic() - self._last)
        if wait > 0:
            time.sleep(wait)
        params["key"] = self._key
        url = f"{API}{path}?{urllib.parse.urlencode(params)}"
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as r:
                data = json.load(r)
        except urllib.error.HTTPError as e:
            try:
                msg = json.load(e).get("error", e.reason)
            except Exception:
                msg = e.reason
            raise ShodanError(f"HTTP {e.code}: {msg}") from None
        except urllib.error.URLError as e:
            raise ShodanError(f"network error: {e.reason}") from None
        finally:
            self._last = time.monotonic()
        if isinstance(data, dict) and "error" in data:
            raise ShodanError(data["error"])
        return data

    def info(self) -> dict:
        """Plan and remaining query/scan credits."""
        return self._get("/api-info")

    def search(self, query: str, pages: int = 1):
        """Yield banner dicts for a query. Pages beyond 1 (and most filters)
        cost one query credit each."""
        for page in range(1, pages + 1):
            data = self._get("/shodan/host/search", query=query, page=page)
            matches = data.get("matches", [])
            yield from matches
            if len(matches) < 100:
                break
