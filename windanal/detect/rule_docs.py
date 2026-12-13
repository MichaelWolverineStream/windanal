"""Investigation reference for detection rules (rule_docs.yaml -> dashboard_data.rules)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

RULE_DOCS_PATH = Path(__file__).with_name("rule_docs.yaml")
FIELDS = ("title", "summary", "false_positives", "next_steps", "needs")


@lru_cache(maxsize=1)
def load_rule_docs() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(RULE_DOCS_PATH.read_text(encoding="utf-8")) or {}
    if doc.get("version", 1) != 1:
        raise ValueError(f"{RULE_DOCS_PATH}: unsupported version {doc.get('version')}")
    out: dict[str, dict[str, Any]] = {}
    for rule, item in (doc.get("rules") or {}).items():
        out[str(rule)] = {
            "title": str(item.get("title") or rule),
            "summary": str(item.get("summary") or ""),
            "false_positives": [str(x) for x in item.get("false_positives") or []],
            "next_steps": [str(x) for x in item.get("next_steps") or []],
            "needs": [str(x) for x in item.get("needs") or []],
        }
    return out
