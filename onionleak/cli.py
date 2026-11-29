"""Command line entry point.

  onionleak list                       show the search catalog
  onionleak info                       show plan and remaining credits
  onionleak search [--query N] [--tag T] [--pages P] [--format F] [--out FILE]
  onionleak analyze FILE.json[l]       run detectors on saved Shodan results (no API)
"""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import detectors, queries
from .output import Writer, row
from .shodan_client import ShodanClient, ShodanError


def _key(args) -> str:
    key = args.api_key or os.environ.get("SHODAN_API_KEY", "")
    if not key:
        sys.exit("error: pass --api-key or set SHODAN_API_KEY")
    return key


def _process(banners, query_name, writer, enabled, seen, min_sev):
    order = {"info": 0, "medium": 1, "high": 2, "critical": 3}
    n = 0
    for b in banners:
        for f in detectors.run_all(b, enabled):
            if order.get(f.get("severity"), 0) < order[min_sev]:
                continue
            key = (b.get("ip_str"), b.get("port"), f.get("detector"), f.get("onion"))
            if key in seen:
                continue
            seen.add(key)
            writer.write(row(b, f, query_name))
            n += 1
    return n


def cmd_list(args):
    for q in queries.select(queries.load(args.catalog), args.query, args.tag):
        print(f"{q.name:<26} [{','.join(q.tags)}]\n    {q.query}\n    {q.description}")


def cmd_info(args):
    info = ShodanClient(_key(args)).info()
    print(json.dumps({k: info.get(k) for k in ("plan", "query_credits", "scan_credits")}, indent=2))


def cmd_search(args):
    sel = queries.select(queries.load(args.catalog), args.query, args.tag)
    if not sel:
        sys.exit("error: no queries matched")
    if args.dry_run:
        for q in sel:
            print(f"would run: {q.name}: {q.query} (pages={args.pages})")
        return
    client = ShodanClient(_key(args), delay=args.delay)
    writer, seen, total = Writer(args.format, args.out), set(), 0
    raw = open(args.save_raw, "a") if args.save_raw else None
    try:
        for q in sel:
            print(f"# {q.name}: {q.query}", file=sys.stderr)
            try:
                banners = list(client.search(q.query, pages=args.pages))
            except ShodanError as e:
                print(f"#   skipped: {e}", file=sys.stderr)
                continue
            if raw:
                for b in banners:
                    raw.write(json.dumps({"_query": q.name, **b}) + "\n")
            n = _process(banners, q.name, writer, set(args.detector or []), seen, args.min_severity)
            print(f"#   {len(banners)} results, {n} findings", file=sys.stderr)
            total += n
    finally:
        writer.close()
        if raw:
            raw.close()
    print(f"# total findings: {total}", file=sys.stderr)


def cmd_analyze(args):
    writer, seen = Writer(args.format, args.out), set()
    with open(args.file) as fh:
        text = fh.read().strip()
    if text.startswith("{") and "\n" in text:
        banners = [json.loads(l) for l in text.splitlines() if l.strip()]
    else:
        data = json.loads(text)
        banners = data.get("matches", data) if isinstance(data, dict) else data
    n = _process(banners, "file", writer, set(args.detector or []), seen, args.min_severity)
    writer.close()
    print(f"# {len(banners)} banners, {n} findings", file=sys.stderr)


def build_parser():
    p = argparse.ArgumentParser(prog="onionleak", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api-key", help="Shodan API key (or set SHODAN_API_KEY)")
    p.add_argument("--catalog", help="custom queries.toml (default: built-in)")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--query", "-q", action="append", help="query name (repeatable)")
        sp.add_argument("--tag", "-t", action="append", help="query tag, e.g. leak, software")

    def outopts(sp):
        sp.add_argument("--format", "-f", choices=["table", "jsonl", "csv"], default="table")
        sp.add_argument("--out", "-o", help="write findings to file")
        sp.add_argument("--detector", "-d", action="append",
                        help="only run these detectors (repeatable)")
        sp.add_argument("--min-severity", choices=["info", "medium", "high", "critical"],
                        default="info")

    common(sub.add_parser("list", help="show search catalog"))
    sub.add_parser("info", help="show Shodan plan and credits")
    s = sub.add_parser("search", help="run catalog queries against Shodan")
    common(s)
    outopts(s)
    s.add_argument("--pages", type=int, default=1, help="pages per query (each extra page costs a credit)")
    s.add_argument("--delay", type=float, default=1.0, help="seconds between API calls")
    s.add_argument("--save-raw", help="append raw banners (JSONL) for later `analyze`")
    s.add_argument("--dry-run", action="store_true", help="print queries, spend no credits")
    a = sub.add_parser("analyze", help="run detectors on saved Shodan JSON/JSONL")
    a.add_argument("file")
    outopts(a)
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    try:
        {"list": cmd_list, "info": cmd_info, "search": cmd_search, "analyze": cmd_analyze}[args.cmd](args)
    except ShodanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0
