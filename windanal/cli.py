"""Command-line entry point: ``python -m windanal {analyze,validate}``."""

from __future__ import annotations

import argparse
import logging
import sys
from pathlib import Path

from windanal import __version__
from windanal.config import find_repo_dir

log = logging.getLogger(__name__)


def resolve_default_settings() -> Path:
    return find_repo_dir("config") / "settings.yaml"


def resolve_default_allowlist() -> Path:
    cfg = find_repo_dir("config")
    local = cfg / "allowlist.yaml"
    if local.is_file():
        return local
    example = cfg / "allowlist.yaml.example"
    if example.is_file():
        log.info("using default allowlist template %s (copy to %s to customize)", example, local)
        return example
    return local


def resolve_default_dashboard_data() -> Path | None:
    dash = find_repo_dir("dashboard")
    if dash.is_dir():
        return dash / "data"
    log.info("no dashboard/ directory found; skipping dashboard_data.js copy (pass --dashboard-data DIR to copy)")
    return None


def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="windanal", description=__doc__)
    p.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    p.add_argument("-v", "--verbose", action="store_true", help="Debug logging (per-feature timings).")
    p.add_argument("-q", "--quiet", action="store_true", help="Only warnings and errors.")
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("analyze", help="Analyze a collection folder and write analysis/ outputs.")
    a.add_argument("collection", type=Path, help="Collector output folder (contains manifest.json).")
    a.add_argument("--out", type=Path, default=None, help="Output folder (default: <collection>/analysis).")
    a.add_argument("--settings", type=Path, default=None, help="Settings YAML (default: config/settings.yaml).")
    a.add_argument(
        "--allowlist",
        type=Path,
        default=None,
        help="Allowlist YAML (default: config/allowlist.yaml, falling back to config/allowlist.yaml.example).",
    )
    a.add_argument(
        "--dashboard-data",
        type=Path,
        default=None,
        help="Also copy dashboard_data.js here (default: dashboard/data when present). Use --no-dashboard-copy to skip.",
    )
    a.add_argument("--no-dashboard-copy", action="store_true")

    v = sub.add_parser("validate", help="Validate a collection folder or an analysis folder against schema/.")
    v.add_argument("path", type=Path, help="Collection folder, analysis folder, or a dashboard_data.json file.")
    v.add_argument("--max-errors", type=int, default=50)
    return p


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    level = logging.DEBUG if args.verbose else logging.WARNING if args.quiet else logging.INFO
    logging.basicConfig(level=level, format="%(levelname)-7s %(name)s: %(message)s")
    if args.command == "analyze":
        from windanal.pipeline import run_analysis

        settings_path = args.settings if args.settings is not None else resolve_default_settings()
        allowlist_path = args.allowlist if args.allowlist is not None else resolve_default_allowlist()
        if args.no_dashboard_copy:
            dashboard_copy_dir = None
        elif args.dashboard_data is not None:
            dashboard_copy_dir = args.dashboard_data
        else:
            dashboard_copy_dir = resolve_default_dashboard_data()

        out = run_analysis(
            collection=args.collection,
            out_dir=args.out,
            settings_path=settings_path,
            allowlist_path=allowlist_path,
            dashboard_copy_dir=dashboard_copy_dir,
        )
        ctx = getattr(run_analysis, "last_context", None)
        if ctx is not None:
            sev = ctx.cache.get("finding_counts")
            if sev:
                print("findings: " + ", ".join(f"{k} {v}" for k, v in sev.items()))
            if ctx.cache.get("detector_errors"):
                print(f"WARNING: {len(ctx.cache['detector_errors'])} detector(s) failed; see log above", file=sys.stderr)
        print(f"analysis written to {out}")
        if (Path(out) / "summary.html").is_file():
            print(f"summary (one page, printable): {Path(out) / 'summary.html'}")
        return 0
    if args.command == "validate":
        from windanal.validate import validate_path

        errors = validate_path(args.path, max_errors=args.max_errors)
        for e in errors:
            print(e, file=sys.stderr)
        print("OK" if not errors else f"{len(errors)} problem(s)")
        return 0 if not errors else 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
