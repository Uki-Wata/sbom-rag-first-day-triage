"""First-day triage demo for CVE-2025-55182 (React2Shell).

    python run_demo.py --provider anthropic     # needs ANTHROPIC_API_KEY
    python run_demo.py --provider openai        # needs OPENAI_API_KEY
    python run_demo.py --conditions out/conditions.json   # re-run matching on a saved extraction

Steps: retrieve advisories -> LLM extraction -> verify quotes and ranges ->
rule-based matching against SBOMs and asset records -> investigation list.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from triage.extract import extract
from triage.match import load_assets, triage
from triage.report import text_table, write_html, write_json
from triage.store import load_store, retrieve
from triage.verify import verify

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data"
VULN = "CVE-2025-55182"

TIMELINE = [
    ("2025-12-03 16:15 UTC", "CVE-2025-55182 published. The NVD record has a description, CVSS and references, but no CPE."),
    ("2025-12-03 19:07 UTC", "React and Next.js publish GitHub advisories (GHSA-fv66-9v8q-g76r, GHSA-9qr9-h5gf-34mp)."),
    ("2025-12-03", "Next.js's own CVE (CVE-2025-66478) is rejected as a duplicate of CVE-2025-55182."),
    ("2025-12-05", "Added to the CISA KEV catalog."),
    ("2025-12-05 17:44 UTC", "NVD adds CPE configurations for React and Next.js."),
]

# Versions named in the React advisory. Used only for the naive baseline column.
_REACT_ADVISORY_VERSIONS = {"19.0.0", "19.1.0", "19.1.1", "19.2.0"}


def baselines(nvd_day0: dict) -> dict:
    has_cpe = bool(nvd_day0.get("configurations"))

    def nvd_cpe(comps):
        return "would need CPE data" if has_cpe else "no match (no CPE yet)"

    def naive_react(comps):
        v = comps.get("react")
        return f"match (react {v})" if v in _REACT_ADVISORY_VERSIONS else "no match"

    def rsc_package(comps):
        hits = [f"{n} {v}" for n, v in comps.items() if n.startswith("react-server-dom-")]
        return "listed: " + ", ".join(hits) if hits else "not listed"

    return {
        "NVD CPE match on day one": nvd_cpe,
        "Name search for 'react' 19.0.0-19.2.0": naive_react,
        "react-server-dom-* in SBOM": rsc_package,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--provider", choices=["anthropic", "openai"], help="LLM provider for extraction")
    ap.add_argument("--conditions", type=Path, help="reuse a saved extraction instead of calling an LLM")
    ap.add_argument("--retriever", choices=["hybrid", "lexical"], default="hybrid",
                    help="hybrid = CVE id match OR embedding similarity (needs OPENAI_API_KEY); lexical = CVE id match only")
    ap.add_argument("--min-similarity", type=float, default=0.5,
                    help="embedding similarity threshold for hybrid retrieval (default 0.5)")
    ap.add_argument("--out", type=Path, default=ROOT / "out")
    args = ap.parse_args()
    if not args.provider and not args.conditions:
        ap.error("choose --provider anthropic|openai, or pass --conditions from an earlier run")

    nvd_day0 = json.loads((DATA / "nvd_CVE-2025-55182_day0.json").read_text(encoding="utf-8"))
    store = load_store(DATA / "advisories")
    hits = retrieve(store, VULN, nvd_day0["description"], args.retriever, args.min_similarity)
    advisories = [h.advisory for h in hits if h.retrieved]
    print(f"Retrieved {len(advisories)} of {len(store)} advisories ({args.retriever}):")
    for h in hits:
        sim = "-" if h.similarity is None else f"{h.similarity:.2f}"
        print(f"  {'+' if h.retrieved else ' '} {h.advisory.id}  similarity {sim}  ({h.reason})")

    args.out.mkdir(parents=True, exist_ok=True)
    if args.conditions:
        conditions = json.loads(args.conditions.read_text(encoding="utf-8"))
    else:
        print(f"Extracting conditions with {args.provider} ...")
        conditions = extract(VULN, advisories, args.provider)
        saved = args.out / f"conditions_{args.provider}.json"
        saved.write_text(json.dumps(conditions, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"Saved extraction to {saved}")

    kept, rejected = verify(conditions, advisories)
    print(f"Rules kept: {len(kept)}, rejected: {len(rejected)}")
    for r in rejected:
        print(f"  rejected {r.get('package')}: {'; '.join(r['_problems'])}")

    results = triage(kept, load_assets(DATA / "assets.csv"), DATA / "sboms", baselines(nvd_day0))

    ctx = {
        "vulnerability": VULN,
        "timeline": TIMELINE,
        "sources": {a.id: a.source for a in store},
        "hits": hits,
        "retriever": args.retriever,
        "query": nvd_day0["description"],
        "extraction": conditions.get("_extraction", {}),
        "kept": len(kept),
        "rejected": rejected,
    }
    write_html(args.out / "report.html", results, ctx)
    write_json(args.out / "investigation_list.json", results, ctx)
    print()
    print(text_table(results))
    print(f"\nReport: {args.out / 'report.html'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
