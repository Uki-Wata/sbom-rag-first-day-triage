"""Deterministic matching of verified rules against SBOMs and asset records.

The LLM never decides whether a system is affected: this module does, using
only the verified rules, the SBOM components and the asset attributes.
"""
from __future__ import annotations

import csv
import json
from dataclasses import dataclass, field
from pathlib import Path

from .versions import in_range, pick_fix

REQUIRES_ACTION = "requires action"
NEEDS_CONFIRMATION = "needs confirmation"
NOT_AFFECTED = "not affected"
NO_MATCH = "no match"
_RANK = {REQUIRES_ACTION: 3, NEEDS_CONFIRMATION: 2, NOT_AFFECTED: 1, NO_MATCH: 0}


@dataclass
class Finding:
    package: str
    version: str
    status: str
    reason: str
    evidence: list[dict]
    questions: list[str]
    fix: str | None = None


@dataclass
class SystemResult:
    system: str
    owner: str
    contact: str
    sbom: str
    status: str
    findings: list[Finding] = field(default_factory=list)
    baselines: dict = field(default_factory=dict)


def load_assets(path: Path) -> list[dict]:
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def load_components(path: Path) -> dict[str, str]:
    bom = json.loads(Path(path).read_text(encoding="utf-8"))
    return {c["name"]: c.get("version", "") for c in bom.get("components", [])}


def evaluate_rule(rule: dict, version: str, asset: dict) -> Finding:
    pkg = rule["package"]
    evidence = rule.get("evidence", [])
    if not any(in_range(version, r) for r in rule["affected_ranges"]):
        fixed = version in rule.get("fixed_versions", [])
        reason = f"{pkg} {version} is a fixed release." if fixed else f"{pkg} {version} is outside the affected ranges."
        return Finding(pkg, version, NOT_AFFECTED, reason, evidence, [])

    fix = pick_fix(version, rule.get("fixed_versions", []))
    upgrade_q = f"When can {pkg} be upgraded to {fix} or later?" if fix else f"When can {pkg} be upgraded to a fixed release?"
    unknown, unmet = [], []
    for req in rule.get("requires", []):
        value = (asset.get(req["attribute"]) or "").strip().lower()
        if not value:
            unknown.append(req)
        elif value != req["value"].strip().lower():
            unmet.append((req, value))

    req_evidence = [{"source": r["source"], "quote": r["quote"]} for r in rule.get("requires", [])]
    if unmet:
        req, value = unmet[0]
        return Finding(
            pkg, version, NOT_AFFECTED,
            f"{pkg} {version} is in an affected range, but the asset record says "
            f"{req['attribute']} = {value} (affected only when {req['value']}).",
            evidence + req_evidence,
            [f"Please confirm: {req['question']}"],
            fix,
        )
    if unknown:
        return Finding(
            pkg, version, NEEDS_CONFIRMATION,
            f"{pkg} {version} is in an affected range. The asset record does not say "
            + ", ".join(r["attribute"] for r in unknown) + ".",
            evidence + req_evidence,
            [r["question"] for r in unknown] + [upgrade_q],
            fix,
        )
    met = "; ".join(f"{r['attribute']} = {r['value']}" for r in rule.get("requires", []))
    return Finding(
        pkg, version, REQUIRES_ACTION,
        f"{pkg} {version} is in an affected range" + (f" and the asset record matches ({met})." if met else "."),
        evidence + req_evidence,
        [upgrade_q],
        fix,
    )


def triage(rules: list[dict], assets: list[dict], sbom_dir: Path, baselines=None) -> list[SystemResult]:
    results = []
    for asset in assets:
        comps = load_components(Path(sbom_dir) / asset["sbom"])
        findings = [evaluate_rule(r, comps[r["package"]], asset) for r in rules if r["package"] in comps]
        status = max((f.status for f in findings), key=_RANK.get, default=NO_MATCH)
        res = SystemResult(asset["system"], asset["owner"], asset["contact"], asset["sbom"], status, findings)
        for name, fn in (baselines or {}).items():
            res.baselines[name] = fn(comps)
        results.append(res)
    results.sort(key=lambda r: (-_RANK[r.status], r.system))
    return results
