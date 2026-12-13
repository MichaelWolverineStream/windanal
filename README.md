# windanal

windanal collects every readable Windows event log, plus related system state, for a time window (default 30 days).
It analyzes the data to show what normal use of the machine looks like, and flags what doesn't fit. It covers:
- programs run
- egress and ingress
- logons
- services and persistence
- errors and warnings
- coverage gaps

The results open in a local, static dashboard. Nothing leaves the machine.

```
collector (PowerShell)  ->  output/<HOST>_<time>/  ->  python -m windanal analyze  ->  dashboard/index.html
  admin for full data       raw events + snapshots       no admin needed                  opens from file://
```

## Privacy

Collected data contains command lines, PowerShell script blocks, user names, host names and IP addresses.
`output/` and `dashboard/data/` are gitignored. Never commit, share or upload them. The collector is read-only:
it changes nothing on the system. The one script that changes settings is the opt-in
`Enable-WindanalTelemetry.ps1` (see below).

An elevated collection writes into a new run folder that only administrators can change (you can read it) while
it runs, so ordinary programs cannot plant links in a folder the elevated collector writes to. At the end it resets
the folder to normal inherited permissions so the unelevated analyzer can read it and write `analysis\`. If it
finds a junction or link inside, it leaves the permissions alone and logs a warning.

The dashboard treats every string from the logs as text, never as HTML, and the "Open data file" picker only
parses JSON. Only open data files you trust: a file placed in `dashboard\data\` is loaded as a script. Triage
statuses and notes you enter stay in the browser's local storage; an exported triage file contains your notes and
the rule/entity of each finding, so treat it like the collected data.

## Requirements

- **Collector**: Windows 10 or 11, with Windows PowerShell 5.1 (`powershell`) or PowerShell 7 (`pwsh`)
- **Analyzer**: Python 3.11 or newer (runs on Windows, Linux, or macOS)
- **Dashboard**: Any modern browser. ECharts is vendored, so the dashboard needs no network access.

## Quick start

```powershell
# 1. Clone and set up (once)
git clone https://github.com/MichaelWolverineStream/windanal.git
cd windanal
python -m venv .venv
.venv\Scripts\python -m pip install -e ".[dev]"

# 2. Collect. Run in an ELEVATED PowerShell for full data. It also runs unelevated, with less data.
#    (Use `powershell` instead of `pwsh` if you only have Windows PowerShell 5.1.)
pwsh -NoProfile -ExecutionPolicy Bypass -File .\collector\Invoke-WindanalCollect.ps1 -Days 30
#    -> output\<HOST>_<yyyyMMdd-HHmmss>\   (a few minutes; size varies with log volume)

# 3. Analyze. No admin needed. This also copies the result to dashboard\data\.
.venv\Scripts\python -m windanal analyze output\<HOST>_<yyyyMMdd-HHmmss>

# 4. View
start dashboard\index.html
```

Want to preview the dashboard before running a collection? Generate synthetic demo data:

```powershell
.venv\Scripts\python tests\fixtures\make_dashboard_sample.py --out dashboard\data
start dashboard\index.html
```

`analyze` writes `analysis\` inside the collection folder. That folder holds:
- `summary.html`: the summary as one printable page (the command prints its path)
- `dashboard_data.json` / `.js`
- `findings.json` / `.csv`
- `events.parquet`, every normalized event, for your own queries

To view another run or host, use **Open data file…** in the dashboard and pick its `dashboard_data.json`.

### What admin rights add

| Source | Unelevated | Elevated |
|---|---|---|
| System, Application and ~500 operational logs | yes | yes |
| Security log: logons, failures, process creation, account changes, log clearing | no | yes |
| SRUM: per-app network bytes and foreground time | no | yes |
| Prefetch: program execution history | no | yes |
| Audit policy: what the Security log *can* contain | no | yes |

The dashboard's **coverage** banner lists every missing source and what it means. Missing data is not evidence
that nothing happened.

### Other hosts and offline logs

```powershell
# analyze exported .evtx files (from another machine) instead of the live logs
pwsh -File .\collector\Invoke-WindanalCollect.ps1 -EvtxPath D:\evtx\ -SkipSnapshots
```

Every record carries its host name, so collections from several machines can be analyzed and loaded one by one.

## Richer logging (optional, changes system settings)

By default, Windows doesn't log process command lines, DNS lookups, scheduled-task activity or firewall drops, and
it keeps small logs. `Enable-WindanalTelemetry.ps1` turns these on. It requires an elevated shell.

```powershell
.\collector\Enable-WindanalTelemetry.ps1 -ShowPlan     # what would change (works unelevated)
.\collector\Enable-WindanalTelemetry.ps1 -WhatIf       # dry run
.\collector\Enable-WindanalTelemetry.ps1               # apply; writes a backup of the previous state first
.\collector\Enable-WindanalTelemetry.ps1 -Revert latest   # undo the most recent apply (or name a backup file)
```

Optional flags: `-IncludeWfp` (per-connection Security events, which are very noisy) and `-LogAllowedFirewall`.
The new logging only helps collections made *after* it was enabled. See [docs/telemetry.md](docs/telemetry.md).

[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) is supported but never installed for you.
If you install it, run the script again to raise its log to 256 MB, and collect elevated: only administrators can
read the Sysmon log.

## Reading the results

The dashboard opens on the **Summary**, a starting point for spotting what is unusual on this PC rather than a
security console. `summary.html` holds the same page for printing or sharing with someone who helps you.

- **Summary**:
  - *How this PC is normally used*: days in use, the usual hours, the main programs and networks, and how much
    data a typical day sends and receives.
  - *What stood out*: at most a handful of grouped items, marked **Check this**, **Worth a look** or **Likely
    routine**. Each says what happened and when, which program started it, why it can matter, why it is often
    harmless, and what to check. **Show the details** opens the full finding.
  - *windanal itself*: what the collector and the telemetry script left in the logs. That activity raises no
    findings and does not count as use of the PC.
  - *What this report cannot see*: the most important missing sources.
- **Usual use**: in what share of days the PC was in use in each hour of the day (*usual*, *sometimes*,
  *rarely*), the day-by-day sessions and any use at unusual times. Usual hours are counted per day, so one busy
  afternoon does not change them. A session counts as *in use* only where there is evidence of a person: a sign-in
  or unlock, a program a person started, or keyboard/mouse input in SRUM. Programs that generate input by
  themselves, and PowerShell started hidden or non-interactive, do not count.
- **Details**: the full toolset for digging deeper.
  - *All findings*: the triage queue. Search, filter by rule, status or ATT&CK tactic, group near-identical
    findings and set a status for a whole group. Keys: `j`/`k` move, `Enter` opens, `1`–`5` set the status.
    **Export triage** / **Import triage…** move statuses and notes between browsers as a JSON file.
  - *Timeline*, *Programs*, *Network*, *Autostart & services*, *Sign-ins*, *Errors & crashes*: one view per area.
    Drag the timeline slider to set the time range for the other detail views.
  - *What was logged*: how far back each log reaches. Many logs keep only days of history.
  - *All events*: filter, search and export (CSV) the notable events, plus every event near medium and high
    findings.
  - *Key figures*: event counts, coverage and the findings by score (0–100).
- **Finding details** (the URL `#findings/F0003` links straight to one): first in plain words what happened, whether
  the PC was in use at that moment, why it can matter, why it is often harmless and what to check. *Technical
  details* below that has the matched text and where it matched, decoded `-EncodedCommand` / `FromBase64String`
  payloads, the score, events per day, the rule reference, ATT&CK, triage, an allowlist snippet and **Copy as
  Markdown**. The other tabs show the raw *Evidence*, the *Context* around it, the *Process tree* and *Related*
  findings.

Triage statuses and notes are stored in the browser (localStorage, per host) and never leave the machine unless you
export them. They are keyed by rule and entity, so they survive re-running `analyze`.

Detection is rule-based and explainable: each finding says what was observed and what it was compared with. The
last 14 days are the *detection window*, and the earlier days are the *baseline*. "First seen" only applies to logs
that actually reach back into the baseline (at least 3 baseline days by default). Data files from older windanal
versions still open; they start on *Key figures*. See [docs/detections.md](docs/detections.md) for every rule.

## Tuning

- Copy [config/allowlist.yaml.example](config/allowlist.yaml.example) to `config/allowlist.yaml` (gitignored) to drop
  known-good noise for your environment. If `config/allowlist.yaml` does not exist, `windanal` falls back to
  `config/allowlist.yaml.example` automatically. A few examples:

  ```yaml
  suppress_findings:
    - {rule: suspicious_powershell, entity_regex: '-command (add|remove|get)-appxpackage$', reason: "VS Code updater"}
  suppress_events:
    - {event_id: 4104, levels: [3], match: {script_text: 'MyCompanyModule'}, reason: "our own scripts"}
  known_good:
    programs: ['(?i)^c:\\program files\\mytool\\']
  ```
- [config/settings.yaml](config/settings.yaml) controls the detection-window length, spike thresholds, how usual hours
  are learned (or fixed) and export size, including how much raw evidence and surrounding context the dashboard gets
  (`export.detail_value_chars`, `export.context_*`).
- After editing either file, re-run `analyze`. You don't need to collect again.

## Repository layout

```
collector/    Invoke-WindanalCollect.ps1, Enable-WindanalTelemetry.ps1, lib/
windanal/     analyzer: ingest, normalize, srum, self_activity, features/, detect/ (rules + rule_docs.yaml), summary,
              report_html (summary.html), export, validate; catalog/events.yaml, glossary.yaml
config/       allowlist.yaml.example (copy to allowlist.yaml, gitignored), settings.yaml
schema/       collection.schema.json, dashboard_data.schema.json
dashboard/    index.html, css/, js/ (views/), vendor/echarts.min.js, data/ (generated, gitignored)
tests/        pytest suite, fixtures/ (synthetic collections), dashboard/ (Node tests), collector/ (Pester)
docs/         data-schema.md (data contract), detections.md, telemetry.md
```

## Development

```powershell
.venv\Scripts\python -m pytest -q
.venv\Scripts\python -m ruff check windanal tests
node tests\dashboard\smoke.test.js; node tests\dashboard\explorer.test.js; node tests\dashboard\investigate.test.js
Invoke-Pester tests\collector                     # requires Pester >= 5.0
Invoke-ScriptAnalyzer -Path collector -Recurse    # requires PSScriptAnalyzer
.venv\Scripts\python -m windanal validate output\<run>              # collection or analysis vs. schema
.venv\Scripts\python tests\fixtures\make_dashboard_sample.py --out dashboard\data   # demo data
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for setup details (including installing Pester 5+ and PSScriptAnalyzer).

## Security

See [SECURITY.md](SECURITY.md) for the security model and how to report vulnerabilities privately. Never attach
collected `output/` folders, `.evtx` files, `SRUDB.dat`, or `dashboard_data.json` to public issues.

## License

Released under the [MIT License](LICENSE).

The dashboard bundles [Apache ECharts](https://echarts.apache.org/) (Apache-2.0); see
[dashboard/vendor/VENDORED.md](dashboard/vendor/VENDORED.md),
[dashboard/vendor/echarts.LICENSE](dashboard/vendor/echarts.LICENSE), and
[dashboard/vendor/echarts.NOTICE](dashboard/vendor/echarts.NOTICE).
