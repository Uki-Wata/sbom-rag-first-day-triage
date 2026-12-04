"""Check extracted rules against the advisory text before they are used.

A rule is kept only when every quote it relies on appears in the cited
advisory and every version range parses. Rejected rules are reported, not
silently dropped.
"""
from __future__ import annotations

import re

from .schema import ASSET_ATTRIBUTES
from .store import Advisory
from .versions import Version, parse_range

_QUOTES = {"‘": "'", "’": "'", "“": '"', "”": '"'}


def _norm(text: str) -> str:
    for k, v in _QUOTES.items():
        text = text.replace(k, v)
    return re.sub(r"\s+", " ", text).strip()


def verify(conditions: dict, advisories: list[Advisory]) -> tuple[list[dict], list[dict]]:
    by_id = {a.id: _norm(a.text) for a in advisories}
    kept, rejected = [], []
    for rule in conditions.get("rules", []):
        problems = []
        quotes = [(e["source"], e["quote"]) for e in rule.get("evidence", [])]
        quotes += [(r["source"], r["quote"]) for r in rule.get("requires", [])]
        if not rule.get("evidence"):
            problems.append("no evidence quote")
        for src, quote in quotes:
            if src not in by_id:
                problems.append(f"cites unknown advisory {src!r}")
            elif _norm(quote) not in by_id[src]:
                problems.append(f"quote not found in {src}: {quote[:80]!r}")
        if not rule.get("affected_ranges"):
            problems.append("no affected ranges")
        for rng in rule.get("affected_ranges", []):
            try:
                parse_range(rng)
            except ValueError as e:
                problems.append(str(e))
        for fv in rule.get("fixed_versions", []):
            try:
                Version(fv.rstrip("+"))
            except ValueError as e:
                problems.append(str(e))
        for req in rule.get("requires", []):
            if req["attribute"] not in ASSET_ATTRIBUTES:
                problems.append(f"unknown asset attribute {req['attribute']!r}")
        (rejected if problems else kept).append({**rule, "_problems": problems} if problems else rule)
    return kept, rejected
