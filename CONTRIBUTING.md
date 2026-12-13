# Contributing to windanal

## Development Setup

### Python (analyzer & tests)

Requires Python 3.11 or newer (runs on Windows, Linux, or macOS):

```powershell
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"
```

On Linux/macOS, use `.venv/bin/python` instead of `.venv\Scripts\python`.

### Node.js (dashboard tests)

Requires Node.js 18+ (uses built-in `assert` and `vm` modules; no `npm install` needed).

### PowerShell (collector tests & linter, Windows)

Windows ships with Pester 3.4.0, while the collector tests require Pester 5+:

```powershell
Install-Module Pester -MinimumVersion 5.0.0 -Scope CurrentUser -Force -SkipPublisherCheck
Install-Module PSScriptAnalyzer -Scope CurrentUser -Force
```

## Running Tests and Linters

Run the relevant checks before opening a pull request:

```powershell
# Python unit & integration tests + linter
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m ruff check windanal tests

# Dashboard JS tests
node tests\dashboard\smoke.test.js
node tests\dashboard\explorer.test.js
node tests\dashboard\investigate.test.js

# PowerShell collector tests & lint (Windows)
Invoke-Pester tests\collector
Invoke-ScriptAnalyzer -Path collector -Recurse -Severity Warning,Error

# Generate synthetic dashboard demo data & validate against schema/
.venv\Scripts\python tests\fixtures\make_dashboard_sample.py --out tests\_out\sample
.venv\Scripts\python -m windanal validate tests\_out\sample\dashboard_data.json
```

## Architecture & Conventions

- **Data contract**: [docs/data-schema.md](docs/data-schema.md), [schema/collection.schema.json](schema/collection.schema.json), and [schema/dashboard_data.schema.json](schema/dashboard_data.schema.json) define the contract between collector, analyzer, and dashboard. Update both the documentation and JSON schemas in the same change.
- **Locale independence**: Analysis and collectors must rely on numeric event IDs, GUIDs, and structured XML fields rather than localized message text.
- **Event catalog**: Add new Windows event mappings in [windanal/catalog/events.yaml](windanal/catalog/events.yaml) using only the closed category, tag, and entity sets defined in `windanal/__init__.py` (verified by `tests/test_catalog.py`).
- **Detection rules**: Every rule in `windanal/detect/` must be explainable (clear `why` in plain words, and resolvable evidence), documented in [docs/detections.md](docs/detections.md), and have an investigation entry in [windanal/detect/rule_docs.yaml](windanal/detect/rule_docs.yaml), including its `plain` block (titles, why it can matter, why it is often harmless, what to check) for the summary page. Rules that match text should pass `indicators` (see `indicator()` in `windanal/detect/common.py`) so the dashboard can highlight the match.
- **Plain language first**: The summary page and the plain part of the finding drawer are for a PC owner, not a security analyst: no event ids, rule ids, scores or ATT&CK there. Explain any term that cannot be avoided in [windanal/glossary.yaml](windanal/glossary.yaml).
- **Dashboard safety**: Never use `innerHTML`, `outerHTML`, or `document.write`; build DOM nodes with `WA.h` (`textContent`) and escape any tooltip strings with `WA.esc` / `WA.charts.tip`.
- **Collector compatibility**: Keep scripts in `collector/` compatible with both Windows PowerShell 5.1 and PowerShell 7.
- **Privacy**: Never commit collected `output/` folders, `.evtx` files, `SRUDB.dat`, personal `config/allowlist.yaml` rules, or real host/user data. Use synthetic fixtures (`tests/fixtures/`) for test data.
