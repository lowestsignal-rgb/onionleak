"""Load the search catalog (queries.toml) and select queries by name/tag."""
from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from importlib import resources
from pathlib import Path


@dataclass(frozen=True)
class Query:
    name: str
    query: str
    description: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)


def load(path: str | Path | None = None) -> list[Query]:
    if path:
        raw = Path(path).read_bytes()
    else:
        raw = resources.files("onionleak").joinpath("queries.toml").read_bytes()
    data = tomllib.loads(raw.decode())
    out = []
    for name, q in data.get("query", {}).items():
        out.append(Query(name=name, query=q["query"],
                         description=q.get("description", ""),
                         tags=tuple(q.get("tags", []))))
    return out


def select(queries: list[Query], names=None, tags=None) -> list[Query]:
    names, tags = set(names or []), set(tags or [])
    if not names and not tags:
        return queries
    return [q for q in queries if q.name in names or tags & set(q.tags)]
