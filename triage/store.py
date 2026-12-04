"""Local advisory store and retrieval.

Each advisory is a Markdown file with a small front-matter block (id, cve,
published, source). Two retrievers:

- lexical: the advisory mentions the CVE id.
- hybrid (default): lexical OR embedding similarity between the CVE
  description and the advisory text is at least a threshold. Embeddings find
  advisories that describe the same issue without citing the CVE id, such as
  a framework bulletin or a vendor notice written before the CVE existed.

Every advisory gets both scores in the report, retrieved or not.
"""
from __future__ import annotations

import math
import os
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


@dataclass
class Hit:
    advisory: Advisory
    mentions: int
    similarity: float | None
    retrieved: bool
    reason: str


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


def _mentions(adv: Advisory, cve_id: str) -> int:
    return (adv.cve + "\n" + adv.text).lower().count(cve_id.lower())


def embed(texts: list[str]) -> list[list[float]]:
    from openai import OpenAI

    model = os.environ.get("EMBEDDING_MODEL", "text-embedding-3-small")
    resp = OpenAI().embeddings.create(model=model, input=texts)
    return [d.embedding for d in sorted(resp.data, key=lambda d: d.index)]


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    return dot / (math.sqrt(sum(x * x for x in a)) * math.sqrt(sum(y * y for y in b)))


def retrieve(store: list[Advisory], cve_id: str, description: str = "",
             mode: str = "hybrid", min_similarity: float = 0.5) -> list[Hit]:
    """Score every advisory; mark those retrieved. Best matches first."""
    sims: list[float | None] = [None] * len(store)
    if mode == "hybrid":
        if not description:
            raise ValueError("hybrid retrieval needs the CVE description as the query")
        vectors = embed([description] + [a.text for a in store])
        sims = [_cosine(vectors[0], v) for v in vectors[1:]]
    elif mode != "lexical":
        raise ValueError(f"unknown retrieval mode {mode!r}")

    hits = []
    for adv, sim in zip(store, sims):
        n = _mentions(adv, cve_id)
        reasons = []
        if n:
            reasons.append(f"mentions {cve_id}")
        if sim is not None and sim >= min_similarity:
            reasons.append(f"similarity {sim:.2f} >= {min_similarity}")
        miss = "no mention of the CVE id" + ("" if sim is None else ", similarity below threshold")
        hits.append(Hit(adv, n, sim, bool(reasons), "; ".join(reasons) or miss))
    hits.sort(key=lambda h: (not h.retrieved, -(h.similarity or 0), -h.mentions, h.advisory.id))
    return hits
