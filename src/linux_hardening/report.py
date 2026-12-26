"""Render a Report as JSON or Markdown. Pure string functions."""

from __future__ import annotations

import json

from .models import Report, Severity


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_markdown(report: Report) -> str:
    counts = report.counts()
    lines: list[str] = [
        "# Linux Hardening Audit Report",
        "",
        f"- **Root audited:** `{report.root}`",
        "- **Mode:** read-only (nothing was modified)",
        f"- **Total findings:** {len(report.findings)}",
        f"- **Heuristic score:** {report.heuristic_score()}/100 "
        "(relative triage aid for this tool only; not a compliance score)",
        "",
        "## Summary by severity",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in Severity:
        lines.append(f"| {severity.value} | {counts[severity.value]} |")

    lines += ["", "## Sources", ""]
    if report.sources_checked:
        lines.append("Checked: " + ", ".join(f"`{s}`" for s in report.sources_checked))
    if report.sources_missing:
        lines.append("Missing: " + ", ".join(f"`{s}`" for s in report.sources_missing))
    if not report.sources_checked and not report.sources_missing:
        lines.append("No sources recorded.")

    lines += ["", "## Findings", ""]
    findings = report.sorted_findings()
    if not findings:
        lines.append("No findings. (This means no checked rule fired on the "
                     "provided input; it is not a guarantee the system is secure.)")
    current: Severity | None = None
    for finding in findings:
        if finding.severity is not current:
            current = finding.severity
            lines += [f"### {current.value.upper()}", ""]
        lines += [
            f"#### [{finding.check_id}] {finding.title}",
            "",
            f"- **Category:** {finding.category}",
            f"- **Source:** `{finding.source}`" if finding.source else "- **Source:** -",
        ]
        if finding.evidence:
            lines.append(f"- **Evidence:** `{finding.evidence}`")
        lines += [
            f"- **Why it matters:** {finding.description}",
            f"- **Remediation:** {finding.remediation}",
            "",
        ]
    return "\n".join(lines).rstrip() + "\n"
