# Security Policy

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues.

Instead, report them privately using GitHub's **Private Vulnerability Reporting** (Security Advisories) at:
<https://github.com/michaelwolverinestream/windanal/security/advisories/new>

Include as much detail as possible to reproduce the issue (affected script or module, PowerShell/Python/OS version, and minimal reproduction steps).

## Handling Sensitive Data

> **Never attach collected `output/` folders, `.evtx` files, `SRUDB.dat`, `dashboard_data.json`, or unredacted logs to GitHub issues or pull requests.**

Collected data contains full command lines, PowerShell script blocks, usernames, hostnames, and IP addresses. When reporting bugs, reproduce the problem with synthetic fixtures (`tests/fixtures/make_fixture.py` or `tests/fixtures/make_dashboard_sample.py`) or carefully redacted minimal snippets.

## Security Model & Built-in Safeguards

`windanal` is designed for local, offline analysis where nothing leaves the machine:

- **Read-only collector**: `collector/Invoke-WindanalCollect.ps1` makes no system configuration changes. The only script that modifies Windows settings is the opt-in `collector/Enable-WindanalTelemetry.ps1`, which writes a backup before applying changes and supports exact `-Revert`.
- **Elevated run hardening**: Elevated collections create a fresh run directory locked to Administrators/SYSTEM (read-only for the invoking user) while writing, check for junctions and symbolic links, and reset permissions with `/L` on completion only when no links are present.
- **Protected telemetry backups**: `Enable-WindanalTelemetry.ps1` restricts backup files to Administrators/SYSTEM, refuses symlinked backup directories, and validates backup ownership and managed targets before `-Revert`.
- **Path-escape protection**: `windanal` rejects manifest `file` paths that are absolute or escape the collection directory (e.g., via `..`).
- **Safe static dashboard**: All log-derived strings are rendered via `textContent` (never `innerHTML`), and the **Open data file…** picker only parses JSON. Because `dashboard/data/dashboard_data.js` is loaded via a `<script>` tag, only place trusted analysis outputs in `dashboard/data/`.
- **Spreadsheet safety**: CSV exports (`findings.csv` and Event explorer exports) neutralize spreadsheet formula injection (`=`, `+`, `-`, `@`, tab, CR).
