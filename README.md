# First-day vulnerability triage with SBOMs and RAG

When a critical vulnerability is announced, the first question a CSIRT hears is: "Are we affected?" SBOM scanners answer it by matching components against vulnerability databases. In the first hours those databases are often incomplete, and the only reliable information is an advisory written for humans.

This prototype turns early advisories into an investigation list:

1. **Retrieve** advisories from a local store: those that mention the CVE id, plus those whose embedding is close to the CVE description (OpenAI `text-embedding-3-small`). Every advisory's scores are shown in the report.
2. **Extract** affected packages, version ranges, conditions and fixes with an LLM (Claude or OpenAI), as JSON with exact quotes from the advisories.
3. **Verify** every quote against the advisory text and every version range. Rules that fail are rejected and reported.
4. **Match** the verified rules against SBOMs (CycloneDX) and asset records with plain code.
5. **Report** each system with a status (`requires action`, `needs confirmation`, `not affected`), the evidence, and questions for its owner.

The LLM never decides whether a system is affected. It only turns advisory text into rules; matching is deterministic and every claim links back to a source.

## Worked example: React2Shell (CVE-2025-55182)

| Time (UTC) | What was known |
| --- | --- |
| 2025-12-03 16:15 | CVE published. The NVD record has no CPE, so CPE-based matching finds nothing. |
| 2025-12-03 19:07 | React and Next.js publish GitHub advisories. |
| 2025-12-03 | Next.js's own CVE (CVE-2025-66478) is rejected as a duplicate. |
| 2025-12-05 | Added to CISA KEV; NVD adds CPEs for React and Next.js. |

Next.js ships its own copy of the vulnerable `react-server-dom-*` code, so SBOMs built from declared dependencies list `next` but not the vulnerable React packages. The Next.js advisory names the affected Next.js versions, and only apps using the App Router are affected. The demo shows how the workflow handles this:

| Fictional system | SBOM | Asset record | Expected status |
| --- | --- | --- | --- |
| Customer portal | next 15.4.2 | App Router | requires action |
| Partner site | next 15.1.3 | router not recorded | needs confirmation |
| Marketing site | next 15.3.1 | Pages Router | not affected (owner asked to confirm) |
| Internal wiki | next 15.5.7 | App Router | not affected (fixed release) |
| Legacy blog | next 14.2.15 | Pages Router | not affected |
| RSC lab | react-server-dom-webpack 19.2.0 | uses Server Components | requires action |
| Billing API | no React | - | no match |

The report also compares these results with CPE matching on day one and with a plain name search for `react`.

### Example output

A real run with OpenAI `gpt-6.2-sol` and `text-embedding-3-small`:

- [Investigation list (HTML report)](https://uki-wata.github.io/sbom-rag-first-day-triage/examples/react2shell/report.html)
- [Rules extracted by the LLM](examples/react2shell/conditions_openai.json)
- [Investigation list (JSON)](examples/react2shell/investigation_list.json)

All seven systems got the expected status, and all four extracted rules passed the quote and range checks. The `next` rule covers every affected minor line and the canary releases named in the advisory. Retrieval also picked up an unrelated Next.js advisory (GHSA-4342, SSRF) at similarity 0.52; the model wrote no rule from it, so it did not change any result.

## Run it

### With Docker

```
docker build -t first-day-triage .

# Claude (default model claude-opus-5-5; override with -e ANTHROPIC_MODEL=...)
docker run --rm -e ANTHROPIC_API_KEY -v "$(pwd)/out:/app/out" first-day-triage --provider anthropic

# OpenAI (default model gpt-6.2-sol; override with -e OPENAI_MODEL=...)
docker run --rm -e OPENAI_API_KEY -v "$(pwd)/out:/app/out" first-day-triage --provider openai
```

Set the key in your shell first (`export ANTHROPIC_API_KEY=...`). On Windows PowerShell, use `-v "${PWD}/out:/app/out"`. On Linux, add `--user "$(id -u):$(id -g)"` so the report files belong to you.

Tests: `docker run --rm --entrypoint python first-day-triage -m unittest discover -s tests`

### With Python

Python 3.10+.

```
pip install -r requirements.txt

# Claude (default model claude-opus-5-5; override with ANTHROPIC_MODEL)
export ANTHROPIC_API_KEY=...
python run_demo.py --provider anthropic

# OpenAI (default model gpt-6.2-sol; override with OPENAI_MODEL)
export OPENAI_API_KEY=...
python run_demo.py --provider openai
```

Retrieval uses OpenAI embeddings, so `OPENAI_API_KEY` is needed even with `--provider anthropic` (pass `-e OPENAI_API_KEY` too). Without it, add `--retriever lexical` to retrieve by CVE id only. The embedding model can be changed with `EMBEDDING_MODEL`.

Output goes to `out/`: `report.html`, `investigation_list.json`, and the raw extraction `conditions_<provider>.json`. To re-run matching on a saved extraction without calling an LLM again:

```
python run_demo.py --conditions out/conditions_anthropic.json
```

Tests for the deterministic parts (no API key needed): `python -m unittest discover -s tests`

## What is in the repository

| Path | Contents |
| --- | --- |
| `data/advisories/` | Advisory text from the GitHub Advisory Database as published, plus two unrelated Next.js advisories that retrieval should skip |
| `data/nvd_CVE-2025-55182_day0.json` | The NVD record at publication, reconstructed from the NVD change history |
| `data/sboms/`, `data/assets.csv` | Fictional CycloneDX SBOMs and asset records |
| `prompts/system.md` | Extraction instructions |
| `triage/` | Retrieval, extraction, verification, matching, report |

## Limits

- The advisory store is small and local. A real deployment would collect advisories from vendor feeds and keep the embeddings in a vector database.
- The similarity threshold (`--min-similarity`, default 0.5) is a starting point, not a tuned value. The report lists every score so you can check it.
- Asset attributes (such as the Next.js router type) come from the asset records. When they are missing, the system is marked `needs confirmation` and the owner gets a question.
- This is a prototype with one worked example, not an evaluation.

## License

Code: MIT. Advisory texts in `data/advisories/` come from the [GitHub Advisory Database](https://github.com/advisories) (CC-BY-4.0); each file links to its source.
