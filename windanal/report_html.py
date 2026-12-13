"""analysis/summary.html: the summary page as one static, printable HTML file (no scripts, no external files).

Rendered from dashboard_data.summary, the same content as the dashboard's Summary view. Every string from the
logs goes through html.escape; the page carries a Content-Security-Policy that forbids scripts.
"""

from __future__ import annotations

from html import escape
from typing import Any

CSS = """
:root { color-scheme: light; }
body { font: 15px/1.5 system-ui, -apple-system, "Segoe UI", sans-serif; color: #191919; background: #fff;
       max-width: 900px; margin: 24px auto; padding: 0 20px; }
h1 { font-size: 24px; margin: 0; } h2 { font-size: 18px; margin: 28px 0 8px; } h3 { font-size: 16px; margin: 0; }
.sub, .muted { color: #666; }
.headline { font-size: 20px; font-weight: 650; margin: 14px 0 4px; }
.item { border: 1px solid #ddd; border-left: 5px solid #ccc; border-radius: 8px; padding: 10px 14px; margin: 10px 0;
        break-inside: avoid; }
.item.check { border-left-color: #dc3c3d; } .item.look { border-left-color: #f18a59; }
.item.routine { border-left-color: #fbb315; }
.level { font-size: 12px; font-weight: 650; text-transform: uppercase; letter-spacing: .05em; color: #666; }
.item.check .level { color: #b3262a; } .item.look .level { color: #a04a14; } .item.routine .level { color: #7a5200; }
.when { color: #666; font-size: 13px; }
.what { overflow-wrap: anywhere; }
.explain { display: grid; grid-template-columns: repeat(3, 1fr); gap: 12px; font-size: 13px; }
.explain b { display: block; font-size: 11px; text-transform: uppercase; letter-spacing: .05em; color: #666; }
.explain ul { margin: 2px 0 0; padding-left: 18px; } .explain p { margin: 2px 0 0; }
.strip { display: grid; grid-template-columns: repeat(24, 1fr); gap: 2px; height: 48px; align-items: end; max-width: 620px; }
.strip div { background: #f2f2f2; height: 100%; display: flex; align-items: flex-end; border-radius: 2px; }
.strip span { display: block; width: 100%; border-radius: 2px; }
.u span { background: #257de0; } .o span { background: #9dc8f7; } .r span { background: #c2c2c2; }
.axis { display: flex; justify-content: space-between; max-width: 620px; font-size: 11px; color: #666; }
.quiet { background: #f6f6f6; border-radius: 8px; padding: 8px 14px; }
@media (max-width: 700px) { .explain { grid-template-columns: 1fr; } }
@media print { body { margin: 0; max-width: none; } a { color: inherit; text-decoration: none; } }
"""


def _p(text: Any, cls: str | None = None) -> str:
    if not text:
        return ""
    attr = f' class="{cls}"' if cls else ""
    return f"<p{attr}>{escape(str(text))}</p>"


def _strip(uh: dict[str, Any]) -> str:
    share = uh.get("share_by_hour") or []
    if len(share) != 24:
        return ""
    usual, rare = set(uh.get("usual") or []), set(uh.get("rare") or [])
    cells = []
    for h in range(24):
        cls = "u" if h in usual else "r" if h in rare else "o"
        days = (uh.get("days_by_hour") or [0] * 24)[h]
        cells.append(f'<div class="{cls}" title="{h:02d}:00 – in use on {days} of {uh.get("days_observed", 0)} days">'
                     f'<span style="height:{max(4, round(float(share[h]) * 100))}%"></span></div>')
    return ('<div class="strip" role="img" aria-label="Share of days with use per hour">' + "".join(cells) + "</div>"
            '<div class="axis"><span>00:00</span><span>06:00</span><span>12:00</span><span>18:00</span><span>24:00</span></div>'
            '<p class="sub">Dark blue: usual hours. Light blue: sometimes. Gray: rarely or never.</p>')


def _item(it: dict[str, Any]) -> str:
    facts = [f"Started by <b>{escape(it['started_by'])}</b>" if it.get("started_by") else "",
             escape(it["seen"]) if it.get("seen") else ""]
    facts = [f for f in facts if f]
    check = "".join(f"<li>{escape(c)}</li>" for c in it.get("check") or [])
    return (f'<div class="item {escape(it["level"])}"><div class="level">{escape(it.get("level_text") or "")}</div>'
            f'<h3>{escape(it["title"])}</h3>'
            + (f'<div class="when">{escape(it["when"])}</div>' if it.get("when") else "")
            + _p(it.get("what"), "what")
            + (f'<p class="sub">{" · ".join(facts)}</p>' if facts else "")
            + '<div class="explain">'
            + (f'<div><b>Why it can matter</b><p>{escape(it["why"])}</p></div>' if it.get("why") else "")
            + (f'<div><b>Often harmless because</b><p>{escape(it["fine"])}</p></div>' if it.get("fine") else "")
            + (f"<div><b>What to check</b><ul>{check}</ul></div>" if check else "")
            + "</div></div>")


def render_summary_html(data: dict[str, Any]) -> str:
    s = data.get("summary") or {}
    host = data.get("host") or {}
    uu = s.get("usual_use") or {}
    items = s.get("items") or []
    important = [i for i in items if i.get("level") in ("check", "look")]
    routine = [i for i in items if i.get("level") == "routine"]
    hidden = s.get("hidden") or {}
    parts = [
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">",
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        f"<title>{escape(str(host.get('name') or ''))} – windanal summary</title><style>{CSS}</style></head><body>",
        f"<h1>{escape(str(host.get('name') or 'This PC'))}</h1>",
        _p(" · ".join(str(x) for x in (host.get("os_caption"), s.get("period")) if x), "sub"),
        f'<div class="headline">{escape(s.get("headline") or "")}</div>',
        _p("A starting point for spotting what is unusual on this PC, not a verdict. Most things listed here turn out "
           "to be harmless; the notes say why and what to look at. The dashboard has all the details.", "muted"),
        "<h2>How this PC is normally used</h2>",
        "".join(_p(t) for t in uu.get("sentences") or []),
        _strip((data.get("activity") or {}).get("usual_hours") or {}),
        "<h2>What stood out</h2>",
        "".join(_item(i) for i in important) or _p("Nothing needs a closer look."),
    ]
    if routine:
        parts.append(f"<h2>Probably routine ({len(routine)})</h2>")
        parts.append("".join(_item(i) for i in routine))
    notes = []
    if hidden.get("regular"):
        notes.append(f"{hidden['regular']} regular background activities (seen on many days since the start)")
    if hidden.get("for_reference"):
        notes.append(f"{hidden['for_reference']} minor notes")
    if notes:
        parts.append(_p("Not listed here: " + ", ".join(notes) + ". The dashboard's All findings view has everything.",
                        "muted"))
    if s.get("windanal"):
        parts.append('<h2>windanal itself</h2><div class="quiet">' + _p(s["windanal"].get("text")) + "</div>")
    parts.append("<h2>What this report cannot see</h2>")
    blind = s.get("blind_spots") or []
    parts.append("<ul>" + "".join(f"<li>{escape(b)}</li>" for b in blind) + "</ul>" if blind
                 else _p("All the usual sources were available."))
    parts.append(_p("Missing data is not proof that nothing happened.", "muted"))
    gen = data.get("generator") or {}
    parts.append(_p(f"Made by {gen.get('name', 'windanal')} {gen.get('version', '')} on {data.get('generated_utc', '')}.",
                    "sub"))
    parts.append("</body></html>\n")
    return "".join(parts)


__all__ = ["render_summary_html"]
