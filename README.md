# onionleak

Passive Shodan search for misconfigured Tor onion services: clearnet hosts that leak `.onion`
addresses, and exposed software commonly run alongside onion services. It only reads Shodan's
existing index. It never connects to the hosts it finds.

No dependencies beyond Python 3.11+.

## Use

```sh
export SHODAN_API_KEY=...            # or pass --api-key
python3 -m onionleak list            # show the search catalog
python3 -m onionleak info            # plan + remaining query credits
python3 -m onionleak search --tag leak --dry-run          # preview, spends nothing
python3 -m onionleak search --tag leak -f jsonl -o leaks.jsonl --save-raw raw.jsonl
python3 -m onionleak search -q server_status_onion --pages 3 --min-severity high
python3 -m onionleak analyze raw.jsonl                    # re-run detectors offline
```

Or `pip install -e .` and run `onionleak ...`.

## How it's built

| Piece | File | Extend by |
|---|---|---|
| Searches | `onionleak/queries.toml` | adding a `[query.<name>]` table (or `--catalog mine.toml`) |
| Detectors | `onionleak/detectors/*.py` | adding a module with `NAME` + `detect(banner) -> list[dict]`, then listing it in `detectors/__init__.py` |
| Shodan API | `onionleak/shodan_client.py` | |
| Output | `onionleak/output.py` | table, jsonl, csv |

Built-in detectors: `onion_address` (v2/v3 addresses anywhere in the banner, HTML, title, cert or
hostnames), `onion_location` (Onion-Location header), `server_status` (exposed Apache mod_status,
critical when it lists onion vhosts), `tor_ports` (internet-facing Tor SOCKS/control ports).

Findings are deduplicated by ip, port, detector and onion across queries.

## Credits

Most filters (`http.html`, `http.title`, `ssl.cert.*`) require a paid Shodan plan and each search
page costs one query credit. Use `info` and `--dry-run` first. Requests are spaced 1s apart.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```
