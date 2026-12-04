"""Local advisory store and lexical retrieval.

Each advisory is a Markdown file with a small front-matter block (id, cve,
published, source). Retrieval is deliberately simple and transparent: a
document is retrieved when it mentions the query terms (CVE id, package or
product names). Swap in vector search if your advisory store is large.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class Advisory:
    id: str
    cve: str
    published: str
    source: str
    path: Path
    text: str
    meta: dict = field(default_factory=dict)


def _parse(path: Path) -> Advisory:
    raw = path.read_text(encoding="utf-8")
    meta, body = {}, raw
    m = re.match(r"^---\n(.*?)\n---\n(.*)$", raw, flags=re.S)
    if m:
        for line in m.group(1).splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()
        body = m.group(2)
    return Advisory(
        id=meta.get("id", path.stem),
        cve=meta.get("cve", ""),
        published=meta.get("published", ""),
        source=meta.get("source", ""),
        path=path,
        text=body.strip(),
        meta=meta,
    )


def load_store(folder: Path) -> list[Advisory]:
    return [_parse(p) for p in sorted(Path(folder).glob("*.md"))]


def retrieve(store: list[Advisory], query_terms: list[str]) -> list[tuple[Advisory, int]]:
    """Return advisories that mention any query term, best match first."""
    terms = [t.lower() for t in query_terms if t.strip()]
    hits = []
    for adv in store:
        hay = (adv.cve + "\n" + adv.text).lower()
        score = sum(hay.count(t) for t in terms)
        if score > 0:
            hits.append((adv, score))
    hits.sort(key=lambda x: (-x[1], x[0].id))
    return hits
