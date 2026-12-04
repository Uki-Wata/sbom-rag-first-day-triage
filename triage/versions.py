"""Semantic version parsing and range checks (npm-style, including prereleases)."""
from __future__ import annotations

import re
from functools import total_ordering

_SEMVER = re.compile(r"^\s*v?(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?\s*$")


@total_ordering
class Version:
    def __init__(self, text: str):
        m = _SEMVER.match(text)
        if not m:
            raise ValueError(f"not a semantic version: {text!r}")
        self.text = text.strip()
        self.core = tuple(int(x) for x in m.group(1, 2, 3))
        self.pre = tuple(m.group(4).split(".")) if m.group(4) else ()

    @staticmethod
    def _pre_key(pre):
        # A release without prerelease sorts after any prerelease of the same core.
        if not pre:
            return (1,)
        parts = []
        for p in pre:
            parts.append((0, int(p), "") if p.isdigit() else (1, 0, p))
        return (0, tuple(parts))

    def _key(self):
        return (self.core, self._pre_key(self.pre))

    def __eq__(self, other):
        return self._key() == other._key()

    def __lt__(self, other):
        return self._key() < other._key()

    def __repr__(self):
        return f"Version({self.text!r})"


_CMP = re.compile(r"^(>=|<=|>|<|=)?\s*(\S+)$")


def parse_range(text: str):
    """Parse '>= 15.1.0-0, < 15.1.9' or '= 19.2.0' into a list of (op, Version)."""
    parts = [p.strip() for p in text.split(",") if p.strip()]
    if not parts:
        raise ValueError(f"empty range: {text!r}")
    out = []
    for p in parts:
        m = _CMP.match(p)
        if not m:
            raise ValueError(f"bad comparator in range {text!r}: {p!r}")
        out.append((m.group(1) or "=", Version(m.group(2))))
    return out


def in_range(version: str, range_text: str) -> bool:
    v = Version(version)
    for op, bound in parse_range(range_text):
        ok = {
            ">=": v >= bound,
            ">": v > bound,
            "<=": v <= bound,
            "<": v < bound,
            "=": v == bound,
        }[op]
        if not ok:
            return False
    return True


def pick_fix(version: str, fixed_versions: list[str]) -> str | None:
    """Fixed version on the same major.minor line, else the lowest fixed version above it."""
    v = Version(version)
    stable = [Version(f) for f in fixed_versions if _SEMVER.match(f) and not Version(f).pre]
    same_line = [f for f in stable if f.core[:2] == v.core[:2] and f > v]
    if same_line:
        return min(same_line).text
    higher = [f for f in stable if f > v]
    return min(higher).text if higher else None
