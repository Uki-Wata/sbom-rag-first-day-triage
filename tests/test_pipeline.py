"""Unit tests for the deterministic parts (no LLM call). Run: python -m unittest"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from triage.match import NEEDS_CONFIRMATION, NOT_AFFECTED, REQUIRES_ACTION, evaluate_rule  # noqa: E402
from triage.schema import CONDITIONS_SCHEMA  # noqa: E402
from triage.store import load_store, retrieve  # noqa: E402
from triage.verify import verify  # noqa: E402
from triage.versions import in_range, pick_fix  # noqa: E402


class VersionTests(unittest.TestCase):
    def test_ranges(self):
        self.assertTrue(in_range("15.4.2", ">= 15.4.0-0, < 15.4.8"))
        self.assertFalse(in_range("15.4.8", ">= 15.4.0-0, < 15.4.8"))
        self.assertTrue(in_range("15.4.0-canary.3", ">= 15.4.0-0, < 15.4.8"))
        self.assertTrue(in_range("14.3.0-canary.77", ">= 14.3.0-canary.77, < 15.0.5"))
        self.assertFalse(in_range("14.3.0-canary.76", ">= 14.3.0-canary.77, < 15.0.5"))
        self.assertFalse(in_range("14.2.15", ">= 14.3.0-canary.77, < 15.0.5"))
        self.assertTrue(in_range("19.2.0", "= 19.2.0"))

    def test_pick_fix(self):
        fixes = ["15.0.5", "15.1.9", "15.4.8", "16.0.7", "16.1.0-canary.12"]
        self.assertEqual(pick_fix("15.4.2", fixes), "15.4.8")
        self.assertEqual(pick_fix("15.1.3", fixes), "15.1.9")


RULE = {
    "package": "next",
    "affected_ranges": [">= 15.4.0-0, < 15.4.8"],
    "fixed_versions": ["15.4.8"],
    "requires": [{"attribute": "nextjs_router", "value": "app", "question": "Does it use the App Router?",
                  "source": "X", "quote": "q"}],
    "evidence": [{"source": "X", "quote": "q"}],
}


class MatchTests(unittest.TestCase):
    def test_status_follows_asset_record(self):
        self.assertEqual(evaluate_rule(RULE, "15.4.2", {"nextjs_router": "app"}).status, REQUIRES_ACTION)
        self.assertEqual(evaluate_rule(RULE, "15.4.2", {"nextjs_router": ""}).status, NEEDS_CONFIRMATION)
        self.assertEqual(evaluate_rule(RULE, "15.4.2", {"nextjs_router": "pages"}).status, NOT_AFFECTED)
        self.assertEqual(evaluate_rule(RULE, "15.4.8", {"nextjs_router": "app"}).status, NOT_AFFECTED)


class SchemaAndStoreTests(unittest.TestCase):
    def test_schema_is_strict(self):
        # Strict JSON schema: every object lists all its properties as required.
        def walk(node):
            if node.get("type") == "object":
                self.assertFalse(node.get("additionalProperties", True))
                self.assertEqual(sorted(node["required"]), sorted(node["properties"]))
                for child in node["properties"].values():
                    walk(child)
            if node.get("type") == "array":
                walk(node["items"])
        walk(CONDITIONS_SCHEMA)

    def test_retrieval_finds_both_advisories(self):
        store = load_store(ROOT / "data" / "advisories")
        hits = retrieve(store, "CVE-2025-55182", mode="lexical")
        ids = [h.advisory.id for h in hits if h.retrieved]
        self.assertEqual(sorted(ids), ["GHSA-9qr9-h5gf-34mp", "GHSA-fv66-9v8q-g76r"])
        self.assertEqual(len(hits), 4)  # unrelated advisories are scored but skipped

    def test_verify_rejects_invented_quote(self):
        store = load_store(ROOT / "data" / "advisories")
        rule = dict(RULE, requires=[], evidence=[{"source": "GHSA-fv66-9v8q-g76r", "quote": "All versions are affected."}])
        kept, rejected = verify({"rules": [rule]}, store)
        self.assertEqual((len(kept), len(rejected)), (0, 1))


if __name__ == "__main__":
    unittest.main()
