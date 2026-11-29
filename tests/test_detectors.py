import json
import pathlib
import unittest

from onionleak import detectors, queries
from onionleak.cli import main

FIX = pathlib.Path(__file__).with_name("fixtures.jsonl")
BANNERS = [json.loads(l) for l in FIX.read_text().splitlines()]


def names(b):
    return {f["detector"] for f in detectors.run_all(b)}


class Detectors(unittest.TestCase):
    def test_server_status_with_onion_is_critical(self):
        fs = detectors.run_all(BANNERS[0])
        ss = [f for f in fs if f["detector"] == "server_status"][0]
        self.assertEqual(ss["severity"], "critical")
        self.assertTrue(ss["onion"].endswith(".onion"))

    def test_onion_location(self):
        self.assertIn("onion_location", names(BANNERS[1]))

    def test_tor_control_port(self):
        self.assertEqual(names(BANNERS[2]), {"tor_ports"})

    def test_clean_banner(self):
        self.assertEqual(detectors.run_all(BANNERS[3]), [])

    def test_v2_onion(self):
        f = detectors.run_all(BANNERS[4])[0]
        self.assertEqual(f["onion_version"], "v2")


class Catalog(unittest.TestCase):
    def test_catalog_loads_and_filters(self):
        qs = queries.load()
        self.assertGreater(len(qs), 5)
        self.assertTrue(all("leak" in q.tags for q in queries.select(qs, tags=["leak"])))


class CLI(unittest.TestCase):
    def test_analyze_runs(self):
        self.assertEqual(main(["analyze", str(FIX), "-f", "jsonl", "-o", "/dev/null"]), 0)

    def test_dry_run_needs_no_key(self):
        self.assertEqual(main(["search", "--tag", "leak", "--dry-run"]), 0)


if __name__ == "__main__":
    unittest.main()
