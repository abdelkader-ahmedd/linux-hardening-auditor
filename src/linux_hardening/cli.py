"""Command-line interface.

Examples:
    python -m linux_hardening --root examples/sample-root
    python -m linux_hardening --root examples/sample-root --format markdown
    python -m linux_hardening --system --format json --output report.json

Exit codes: 0 = no finding at/above --fail-on (default: critical),
1 = threshold reached, 2 = usage error (argparse).
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .auditor import ALL_CATEGORIES, audit_root
from .models import Severity
from .report import render_json, render_markdown


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="linux-hardening-auditor",
        description=(
            "Read-only auditor for common Linux hardening issues: sshd_config, "
            "passwd/shadow, sysctl values, and sensitive-file permissions. "
            "Audits a fixture root directory by default; use --system to "
            "inspect the live system paths. Never modifies anything."
        ),
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    target = parser.add_mutually_exclusive_group()
    target.add_argument(
        "--root", default="examples/sample-root", metavar="DIR",
        help="fixture root directory to audit (default: examples/sample-root)",
    )
    target.add_argument(
        "--system", action="store_true",
        help="audit the live system (root '/'); sensitive files are stat'ed directly",
    )
    parser.add_argument(
        "--format", choices=("json", "markdown"), default="json",
        help="report format (default: json)",
    )
    parser.add_argument(
        "--output", metavar="FILE",
        help="write the report to FILE instead of stdout",
    )
    parser.add_argument(
        "--checks", metavar="LIST",
        help="comma-separated categories to run: " + ",".join(ALL_CATEGORIES)
             + " (default: all)",
    )
    parser.add_argument(
        "--min-severity", default="info", metavar="LEVEL",
        help="only include findings at or above LEVEL "
             "(critical|high|medium|low|info; default: info)",
    )
    parser.add_argument(
        "--fail-on", default="critical", metavar="LEVEL",
        help="exit 1 if any finding is at or above LEVEL, or 'never' "
             "(default: critical)",
    )
    parser.add_argument(
        "--permissions-file", metavar="FILE",
        help="path to permissions metadata JSON (default: <root>/permissions.json)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        min_severity = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "never" else Severity.parse(args.fail_on)
    except ValueError as exc:
        parser.error(str(exc))

    if args.checks:
        categories = tuple(c.strip().lower() for c in args.checks.split(",") if c.strip())
        unknown = [c for c in categories if c not in ALL_CATEGORIES]
        if unknown:
            parser.error(f"unknown check categories: {', '.join(unknown)} "
                         f"(expected: {', '.join(ALL_CATEGORIES)})")
    else:
        categories = ALL_CATEGORIES

    root = "/" if args.system else args.root
    report = audit_root(
        root,
        categories=categories,
        permissions_file=args.permissions_file,
        stat_system_files=args.system,
    )

    # Exit status reflects the full report, before display filtering.
    threshold_hit = (
        fail_on is not None
        and any(f.severity.rank >= fail_on.rank for f in report.findings)
    )
    report.findings = [f for f in report.findings if f.severity.rank >= min_severity.rank]

    text = render_json(report) if args.format == "json" else render_markdown(report)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.format} report to {args.output} "
              f"({len(report.findings)} findings shown)", file=sys.stderr)
    else:
        sys.stdout.write(text)
    return 1 if threshold_hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
