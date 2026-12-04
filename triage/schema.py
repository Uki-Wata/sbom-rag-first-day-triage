"""Output schema for advisory extraction and the asset attributes the rules may use."""

# Attributes recorded in data/assets.csv. The model may only write conditions
# on these, so every condition can be checked against the asset inventory.
ASSET_ATTRIBUTES = {
    "nextjs_router": "Which Next.js router the app uses: 'app' (App Router) or 'pages' (Pages Router).",
    "react_server_components": "Whether the app runs React Server Components on a server: 'yes' or 'no'.",
    "internet_facing": "Whether the system is reachable from the internet: 'yes' or 'no'.",
}

_EVIDENCE = {
    "type": "object",
    "additionalProperties": False,
    "required": ["source", "quote"],
    "properties": {
        "source": {"type": "string", "description": "Advisory id the quote comes from."},
        "quote": {"type": "string", "description": "Exact sentence or line copied from that advisory."},
    },
}

_REQUIREMENT = {
    "type": "object",
    "additionalProperties": False,
    "required": ["attribute", "value", "question", "source", "quote"],
    "properties": {
        "attribute": {"type": "string", "enum": sorted(ASSET_ATTRIBUTES)},
        "value": {"type": "string", "description": "Value the attribute must have for the system to be affected."},
        "question": {"type": "string", "description": "Question to ask the system owner when the value is unknown."},
        "source": {"type": "string"},
        "quote": {"type": "string"},
    },
}

_RULE = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "package", "ecosystem", "affected_ranges", "fixed_versions",
        "requires", "evidence", "remediation",
    ],
    "properties": {
        "package": {"type": "string", "description": "Package name exactly as it appears in an SBOM."},
        "ecosystem": {"type": "string", "enum": ["npm", "pypi", "maven", "go", "other"]},
        "affected_ranges": {
            "type": "array",
            "items": {"type": "string"},
            "description": "Comparator ranges such as '>= 15.1.0-0, < 15.1.9' or '= 19.2.0'.",
        },
        "fixed_versions": {"type": "array", "items": {"type": "string"}},
        "requires": {"type": "array", "items": _REQUIREMENT},
        "evidence": {"type": "array", "items": _EVIDENCE},
        "remediation": {"type": "string"},
    },
}

CONDITIONS_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["vulnerability", "rules"],
    "properties": {
        "vulnerability": {"type": "string"},
        "rules": {"type": "array", "items": _RULE},
    },
}
