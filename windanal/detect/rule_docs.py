"""Investigation reference for detection rules (rule_docs.yaml -> dashboard_data.rules)."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Any

import yaml

RULE_DOCS_PATH = Path(__file__).with_name("rule_docs.yaml")
GLOSSARY_PATH = Path(__file__).resolve().parent.parent / "glossary.yaml"
FIELDS = ("title", "summary", "false_positives", "next_steps", "needs", "plain")


@lru_cache(maxsize=1)
def load_rule_docs() -> dict[str, dict[str, Any]]:
    doc = yaml.safe_load(RULE_DOCS_PATH.read_text(encoding="utf-8")) or {}
    if doc.get("version", 1) != 1:
        raise ValueError(f"{RULE_DOCS_PATH}: unsupported version {doc.get('version')}")
    out: dict[str, dict[str, Any]] = {}
    for rule, item in (doc.get("rules") or {}).items():
        plain = item.get("plain") or {}
        title = str(item.get("title") or rule)
        out[str(rule)] = {
            "title": title,
            "summary": str(item.get("summary") or ""),
            "false_positives": [str(x) for x in item.get("false_positives") or []],
            "next_steps": [str(x) for x in item.get("next_steps") or []],
            "needs": [str(x) for x in item.get("needs") or []],
            "plain": {
                "one": str(plain.get("one") or title),
                "many": str(plain.get("many") or f"{title} ({{n}})"),
                "why": str(plain.get("why") or ""),
                "fine": str(plain.get("fine") or ""),
                "check": [str(x) for x in plain.get("check") or []],
            },
        }
    return out


@lru_cache(maxsize=1)
def load_glossary() -> dict[str, str]:
    """term -> one plain sentence (windanal/glossary.yaml), for the dashboard's '?' hints."""
    doc = yaml.safe_load(GLOSSARY_PATH.read_text(encoding="utf-8")) or {}
    return {str(k): str(v) for k, v in (doc.get("terms") or {}).items()}
