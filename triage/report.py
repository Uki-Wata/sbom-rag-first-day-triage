"""Write the investigation list as HTML, JSON and plain text."""
from __future__ import annotations

import html
import json
import re
from dataclasses import asdict
from pathlib import Path

from .match import NEEDS_CONFIRMATION, NO_MATCH, NOT_AFFECTED, REQUIRES_ACTION, SystemResult

_COLORS = {
    REQUIRES_ACTION: ("#b42318", "#fef3f2"),
    NEEDS_CONFIRMATION: ("#b54708", "#fffaeb"),
    NOT_AFFECTED: ("#067647", "#ecfdf3"),
    NO_MATCH: ("#475467", "#f2f4f7"),
}

_CSS = """
body{font-family:system-ui,-apple-system,"Segoe UI",sans-serif;margin:0;background:#f8f9fb;color:#1d2939;line-height:1.5}
main{max-width:1100px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px} h2{font-size:19px;margin:36px 0 10px} h3{font-size:16px;margin:0}
.sub{color:#475467;margin:0 0 20px}
table{border-collapse:collapse;width:100%;background:#fff;border:1px solid #e4e7ec;border-radius:8px;overflow:hidden}
th,td{text-align:left;padding:9px 12px;border-bottom:1px solid #eaecf0;vertical-align:top;font-size:14px}
th{background:#f9fafb;font-weight:600;color:#344054}
.badge{display:inline-block;padding:2px 9px;border-radius:999px;font-size:12.5px;font-weight:600;white-space:nowrap}
.card{background:#fff;border:1px solid #e4e7ec;border-radius:8px;padding:16px 18px;margin:12px 0}
.card header{display:flex;gap:12px;align-items:center;justify-content:space-between}
.meta{color:#475467;font-size:13.5px}
blockquote{margin:8px 0;padding:6px 12px;border-left:3px solid #d0d5dd;background:#f9fafb;font-size:13.5px}
ul{margin:6px 0 0 18px;padding:0} li{margin:2px 0}
.tl td:first-child{white-space:nowrap;color:#475467}
code{background:#f2f4f7;padding:1px 5px;border-radius:4px;font-size:13px}
"""


def _plain(quote: str) -> str:
    """Show Markdown quotes as plain text: [text](url) -> text, drop HTML tags and list markers."""
    q = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", quote)
    q = re.sub(r"<[^>]+>", "", q)
    return re.sub(r"^\s*[*-]\s+", "", q).strip()


def _unique(evidence: list[dict]) -> list[dict]:
    seen, out = set(), []
    for ev in evidence:
        key = (ev["source"], ev["quote"])
        if key not in seen:
            seen.add(key)
            out.append(ev)
    return out


def _badge(status: str) -> str:
    fg, bg = _COLORS[status]
    return f'<span class="badge" style="color:{fg};background:{bg}">{html.escape(status)}</span>'


def _src_link(src: str, sources: dict) -> str:
    url = sources.get(src, "")
    label = html.escape(src)
    return f'<a href="{html.escape(url)}">{label}</a>' if url else label


def write_html(path: Path, results: list[SystemResult], ctx: dict) -> None:
    e = html.escape
    sources = ctx["sources"]
    shortlisted = [r for r in results if r.status in (REQUIRES_ACTION, NEEDS_CONFIRMATION)]
    rows = []
    for r in results:
        if r.status == NO_MATCH:
            continue
        reasons = "<br>".join(e(f.reason) for f in r.findings)
        qs = "".join(f"<li>{e(q)}</li>" for f in r.findings for q in f.questions)
        rows.append(
            f"<tr><td><b>{e(r.system)}</b><div class='meta'>{e(r.owner)} · {e(r.contact)}</div></td>"
            f"<td>{_badge(r.status)}</td><td>{reasons}</td><td><ul>{qs}</ul></td></tr>"
        )
    cards = []
    for r in results:
        if r.status == NO_MATCH:
            continue
        parts = []
        for f in r.findings:
            quotes = "".join(
                f"<blockquote>“{e(_plain(ev['quote']))}”<div class='meta'>— {_src_link(ev['source'], sources)}</div></blockquote>"
                for ev in _unique(f.evidence)
            )
            parts.append(f"<p>{_badge(f.status)} <code>{e(f.package)} {e(f.version)}</code> {e(f.reason)}</p>{quotes}")
        cards.append(
            f"<div class='card'><header><h3>{e(r.system)}</h3>{_badge(r.status)}</header>"
            f"<div class='meta'>Owner: {e(r.owner)} ({e(r.contact)}) · SBOM: <code>{e(r.sbom)}</code></div>{''.join(parts)}</div>"
        )
    base_names = list(results[0].baselines) if results else []
    comp_rows = "".join(
        f"<tr><td>{e(r.system)}</td>"
        + "".join(f"<td>{e(r.baselines[b])}</td>" for b in base_names)
        + f"<td>{_badge(r.status)}</td></tr>"
        for r in results
    )
    timeline = "".join(f"<tr><td>{e(t)}</td><td>{e(d)}</td></tr>" for t, d in ctx["timeline"])
    retrieval_rows = "".join(
        f"<tr><td>{_src_link(h.advisory.id, sources)}</td><td>{h.mentions}</td>"
        f"<td>{'-' if h.similarity is None else f'{h.similarity:.2f}'}</td>"
        f"<td>{'retrieved' if h.retrieved else 'skipped'}</td><td>{e(h.reason)}</td></tr>"
        for h in ctx["hits"]
    )
    rejected = "".join(
        f"<li><code>{e(r.get('package', '?'))}</code>: {e('; '.join(r['_problems']))}</li>" for r in ctx["rejected"]
    ) or "<li>None</li>"
    x = ctx["extraction"]
    doc = f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>First-day investigation list: {e(ctx['vulnerability'])}</title><style>{_CSS}</style></head><body><main>
<h1>First-day investigation list: {e(ctx['vulnerability'])} (React2Shell)</h1>
<p class="sub">{len(shortlisted)} of {len(results)} systems to investigate. Fictional assets and SBOMs; real advisory text as published on day one.</p>

<h2>Investigation list</h2>
<table><tr><th>System / owner</th><th>Status</th><th>Why</th><th>Questions for the owner</th></tr>{''.join(rows)}</table>

<h2>What was known, and when</h2>
<table class="tl">{timeline}</table>

<h2>Compared with simple matching</h2>
<table><tr><th>System</th>{''.join(f'<th>{e(b)}</th>' for b in base_names)}<th>This workflow</th></tr>{comp_rows}</table>

<h2>Evidence per system</h2>
{''.join(cards)}

<h2>How this list was produced</h2>
<p>Retrieval ({e(ctx['retriever'])}). Query: the CVE description as published on day one.</p>
<blockquote>{e(ctx['query'])}</blockquote>
<table><tr><th>Advisory</th><th>Mentions of {e(ctx['vulnerability'])}</th><th>Embedding similarity</th><th>Result</th><th>Why</th></tr>{retrieval_rows}</table>
<ul>
<li>Extraction: {e(x.get('provider', '?'))} / <code>{e(x.get('model', '?'))}</code> at {e(x.get('extracted_at', '?'))}</li>
<li>Rules kept after quote and range checks: {ctx['kept']}. Rejected:<ul>{rejected}</ul></li>
<li>Matching is rule-based: package name, version ranges and asset attributes. The LLM only extracted the rules.</li>
</ul>
</main></body></html>"""
    path.write_text(doc, encoding="utf-8")


def write_json(path: Path, results: list[SystemResult], ctx: dict) -> None:
    payload = {
        "vulnerability": ctx["vulnerability"],
        "extraction": ctx["extraction"],
        "systems": [asdict(r) for r in results],
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")


def text_table(results: list[SystemResult]) -> str:
    lines = [f"{'System':<18} {'Status':<20} Questions"]
    for r in results:
        qs = " | ".join(q for f in r.findings for q in f.questions)
        lines.append(f"{r.system:<18} {r.status:<20} {qs}")
    return "\n".join(lines)
