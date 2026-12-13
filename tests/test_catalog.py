"""Structural validation of windanal/catalog/events.yaml against the closed sets in windanal/__init__.py."""
import re
from pathlib import Path

import pytest
import yaml

import windanal

CATALOG = Path(windanal.__file__).parent / "catalog" / "events.yaml"
SYSTEM_FIELDS = {"@user_sid", "@pid", "@tid", "@provider"}
ATTACK_RE = re.compile(r"^T\d{4}(\.\d{3})?$")
PLACEHOLDER_RE = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)\}")


@pytest.fixture(scope="module")
def catalog():
    with open(CATALOG, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


@pytest.fixture(scope="module")
def events(catalog):
    return catalog["events"]


def test_version(catalog):
    assert catalog["version"] == 1


def test_unique_ids(events):
    ids = [e["id"] for e in events]
    dupes = {i for i in ids if ids.count(i) > 1}
    assert not dupes, f"duplicate ids: {dupes}"
    assert all(isinstance(i, str) and re.match(r"^[a-z0-9]+(-[a-z0-9]+)*$", i) for i in ids), "ids must be kebab-case"


def test_required_keys(events):
    for e in events:
        assert {"id", "match", "category", "subcategory", "severity", "summary"} <= set(e), e["id"]


def test_closed_sets(events, catalog):
    for e in events:
        assert e["category"] in windanal.CATEGORIES, e["id"]
        for t in e.get("tags", []):
            assert t in windanal.TAGS, f"{e['id']}: unknown tag {t}"
        for ent in e.get("fields", {}):
            assert ent in windanal.ENTITIES, f"{e['id']}: unknown entity {ent}"
    for p in catalog["providers"]:
        assert p["category"] in windanal.CATEGORIES, p
        assert p["severity"] in windanal.SEVERITIES, p
        for t in p.get("tags", []):
            assert t in windanal.TAGS, p


def test_severity(events):
    for e in events:
        assert e["severity"] in windanal.SEVERITIES, e["id"]


def test_event_id_types(events):
    for e in events:
        eid = e["match"]["event_id"]
        if isinstance(eid, list):
            assert eid and all(isinstance(i, int) and not isinstance(i, bool) for i in eid), e["id"]
        else:
            assert isinstance(eid, int) and not isinstance(eid, bool), e["id"]


def test_match_has_provider(events):
    for e in events:
        assert isinstance(e["match"].get("provider"), str), f"{e['id']}: provider is required"


def test_fields_values(events):
    for e in events:
        for ent, val in e.get("fields", {}).items():
            if isinstance(val, str):
                assert val.startswith("@") is False or val in SYSTEM_FIELDS, f"{e['id']}.{ent}: {val}"
            elif isinstance(val, list):
                assert val and all(isinstance(v, str) for v in val), f"{e['id']}.{ent}"
                for v in val:
                    assert not v.startswith("@") or v in SYSTEM_FIELDS, f"{e['id']}.{ent}: {v}"
            else:
                pytest.fail(f"{e['id']}.{ent}: bad type {type(val)}")


def test_summary_placeholders(events):
    for e in events:
        fields = set(e.get("fields", {}))
        used = set(PLACEHOLDER_RE.findall(e["summary"]))
        assert used <= fields, f"{e['id']}: summary uses {used - fields} not present in fields"


def test_attack_ids(events):
    for e in events:
        for a in e.get("attack", []):
            assert ATTACK_RE.match(a), f"{e['id']}: {a}"


def test_when_shape(events):
    for e in events:
        when = e["match"].get("when")
        if when is None:
            continue
        assert isinstance(when, dict) and when, e["id"]
        for k, v in when.items():
            assert isinstance(k, str), e["id"]
            assert isinstance(v, list) and v and all(isinstance(x, str) for x in v), f"{e['id']}: {k}"


def test_unique_match_keys(events):
    seen = {}
    for e in events:
        m = e["match"]
        ids = m["event_id"] if isinstance(m["event_id"], list) else [m["event_id"]]
        when = tuple(sorted((k, tuple(sorted(v))) for k, v in (m.get("when") or {}).items()))
        for i in ids:
            key = (m.get("provider"), m.get("channel"), i, when)
            assert key not in seen, f"{e['id']} duplicates match key of {seen[key]}: {key}"
            seen[key] = e["id"]


def test_provider_fallbacks_shape(catalog):
    for p in catalog["providers"]:
        assert set(p["match"]) <= {"provider", "channel"} and p["match"], p
        assert p["subcategory"], p


def test_verified_markers():
    """Every entry has a `# verified:` marker directly above its `- id:` line."""
    lines = CATALOG.read_text(encoding="utf-8").splitlines()
    in_events = False
    for n, line in enumerate(lines):
        if line.startswith("events:"):
            in_events = True
        elif line.startswith("providers:"):
            in_events = False
        if in_events and line.startswith("  - id:"):
            j = n - 1
            while lines[j].lstrip().startswith("#"):
                if "# verified:" in lines[j]:
                    break
                j -= 1
            else:
                pytest.fail(f"line {n + 1}: no '# verified:' marker above {line.strip()}")
            assert re.search(r"verified: (local-sample|local-manifest|docs|UNVERIFIED)\s*$", lines[j]), lines[j]
