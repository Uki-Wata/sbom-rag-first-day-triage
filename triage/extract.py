"""Turn retrieved advisory text into structured matching rules with an LLM.

Two providers are supported, each through its official SDK:
  - anthropic: Claude (default model claude-opus-5-5, override with ANTHROPIC_MODEL)
  - openai:    OpenAI (default model gpt-6.2-sol, override with OPENAI_MODEL)
Both use a JSON schema so the output can be validated before matching.
"""
from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path

from .schema import ASSET_ATTRIBUTES, CONDITIONS_SCHEMA
from .store import Advisory

PROMPT_DIR = Path(__file__).resolve().parent.parent / "prompts"


def build_messages(vulnerability: str, advisories: list[Advisory]) -> tuple[str, str]:
    system = (PROMPT_DIR / "system.md").read_text(encoding="utf-8")
    attrs = "\n".join(f"- {k}: {v}" for k, v in ASSET_ATTRIBUTES.items())
    docs = "\n\n".join(
        f'<advisory id="{a.id}" published="{a.published}" source="{a.source}">\n{a.text}\n</advisory>'
        for a in advisories
    )
    user = (
        f"Vulnerability: {vulnerability}\n\n"
        f"Asset attributes you may use in `requires`:\n{attrs}\n\n"
        f"Retrieved advisories:\n\n{docs}"
    )
    return system, user


def _call_anthropic(system: str, user: str) -> tuple[dict, str]:
    import anthropic

    model = os.environ.get("ANTHROPIC_MODEL", "claude-opus-5-5")
    client = anthropic.Anthropic()
    # Server-side fallback re-runs a declined request on a suitable model in the same call.
    response = client.beta.messages.create(
        model=model,
        max_tokens=16000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",
        system=system,
        messages=[{"role": "user", "content": user}],
        output_config={
            "effort": "high",
            "format": {"type": "json_schema", "schema": CONDITIONS_SCHEMA},
        },
    )
    if response.stop_reason == "refusal":
        raise RuntimeError(f"The model declined the request: {response.stop_details}")
    if response.stop_reason == "max_tokens":
        raise RuntimeError("The output hit max_tokens before the JSON was complete.")
    text = next(b.text for b in response.content if b.type == "text")
    return json.loads(text), response.model


def _call_openai(system: str, user: str) -> tuple[dict, str]:
    from openai import OpenAI

    model = os.environ.get("OPENAI_MODEL", "gpt-6.2-sol")
    client = OpenAI()
    response = client.responses.create(
        model=model,
        instructions=system,
        input=user,
        text={
            "format": {
                "type": "json_schema",
                "name": "advisory_conditions",
                "schema": CONDITIONS_SCHEMA,
                "strict": True,
            }
        },
    )
    if response.status != "completed":
        raise RuntimeError(f"OpenAI response not completed: {response.status} {response.incomplete_details}")
    return json.loads(response.output_text), response.model


PROVIDERS = {"anthropic": _call_anthropic, "openai": _call_openai}


def extract(vulnerability: str, advisories: list[Advisory], provider: str) -> dict:
    if provider not in PROVIDERS:
        raise ValueError(f"unknown provider {provider!r}; choose from {sorted(PROVIDERS)}")
    system, user = build_messages(vulnerability, advisories)
    data, model = PROVIDERS[provider](system, user)
    data["_extraction"] = {
        "provider": provider,
        "model": model,
        "extracted_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "advisories": [a.id for a in advisories],
    }
    return data
