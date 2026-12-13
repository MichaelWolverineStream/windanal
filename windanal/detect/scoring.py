"""Finding scoring, de-duplication, allowlist suppression and ordering."""

from __future__ import annotations

from windanal.context import Finding

SEVERITY_BASE = {"high": 70.0, "medium": 45.0, "low": 20.0, "info": 5.0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


class Score(float):
    """A score that remembers how it was built; exported as the finding's ``score_parts``.
    ``parts`` always sums to the score (``cap`` absorbs clamping to 0–100 and rounding)."""

    parts: dict[str, float]

    def __new__(cls, value: float, parts: dict[str, float]) -> Score:
        obj = super().__new__(cls, value)
        obj.parts = parts
        return obj


def score(
    severity: str,
    *,
    rarity: float = 0.0,
    in_detection: bool = False,
    off_hours: bool = False,
    indicators: int = 1,
    extra: float = 0.0,
) -> Score:
    """0–100. Severity sets the band; modifiers order findings within (and slightly across) bands.

    rarity: windanal.stats.rarity() value (≈0–5) -> up to +15
    in_detection: event falls in the detection window -> +10
    off_hours: outside the learned active hours -> +5
    indicators: number of independent suspicious indicators -> +3 per extra, max +10
    """
    parts = {
        "base": SEVERITY_BASE[severity],
        "rarity": min(15.0, max(0.0, rarity) * 5.0),
        "detection_window": 10.0 if in_detection else 0.0,
        "off_hours": 5.0 if off_hours else 0.0,
        "indicators": min(10.0, 3.0 * max(0, indicators - 1)),
        "extra": float(extra),
    }
    raw = sum(parts.values())
    final = round(max(0.0, min(100.0, raw)), 1)
    parts = {k: round(v, 2) for k, v in parts.items()}
    parts["cap"] = round(final - sum(parts.values()), 2)
    return Score(final, parts)


def finalize(findings: list[Finding], allowlist) -> list[Finding]:
    """Drop allowlisted findings, merge exact duplicates, order by severity then score then time."""
    seen: dict[tuple, Finding] = {}
    for f in findings:
        if allowlist is not None and allowlist.finding_suppressed(f.rule, f.entity):
            continue
        key = (f.rule, (f.entity or "").lower(), f.t_start)
        prev = seen.get(key)
        if prev is None:
            seen[key] = f
            continue
        # merge duplicate: keep the more severe/higher score, union evidence
        keep, other = (prev, f) if (SEVERITY_ORDER[prev.severity], -prev.score) <= (
            SEVERITY_ORDER[f.severity], -f.score) else (f, prev)
        known = {(e.type, e.key) for e in keep.evidence}
        keep.evidence.extend(e for e in other.evidence if (e.type, e.key) not in known)
        keep.count = max(keep.count, other.count)
        seen[key] = keep
    out = list(seen.values())
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], -f.score,
                            f.t_start.value if f.t_start is not None else 0, f.rule))
    return out
