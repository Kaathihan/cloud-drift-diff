"""Report formatters for Markdown, JSON, RFC 6902 Patch, and terminal output."""

from __future__ import annotations

import json
from typing import Any

from .models import DriftReport, Severity


def _format_value(value: Any, max_len: int = 60) -> str:
    """Format a JSON value concisely for Markdown/terminal tables."""
    if value is None:
        return "`null`"
    raw = json.dumps(value, separators=(",", ":"))
    if len(raw) > max_len:
        raw = raw[: max_len - 3] + "..."
    escaped = raw.replace("|", "\\|")
    return f"`{escaped}`"


def render_markdown(report: DriftReport) -> str:
    """Render a DriftReport as a structured Markdown document."""
    counts = report.summary_counts()
    lines: list[str] = [
        "# Cloud Drift & Remediation Report",
        "",
        f"- **Baseline:** `{report.baseline_source}`",
        f"- **Live:** `{report.live_source}`",
        f"- **Total Drift Findings:** {counts['TOTAL']}",
        f"- **Minimal Remediation Patch Ops:** {len(report.patch)}",
        "",
        "## Severity Summary",
        "",
        "| Severity | Count |",
        "| :--- | ---: |",
    ]
    for sev in Severity:
        lines.append(f"| **{sev.value}** | {counts[sev.value]} |")
    lines.append(f"| **TOTAL** | **{counts['TOTAL']}** |")
    lines.append("")

    if not report.findings:
        lines.append("No configuration drift detected. Live state matches baseline.")
        lines.append("")
        return "\n".join(lines)

    lines.extend([
        "## Drift Findings",
        "",
        "| Severity | Op | JSON Pointer | Reason | Live | Baseline |",
        "| :--- | :--- | :--- | :--- | :--- | :--- |",
    ])
    for finding in report.findings:
        lines.append(
            f"| **{finding.severity.value}** | `{finding.op.value}` | `{finding.path or '/'}` "
            f"| {finding.reason} | {_format_value(finding.live_value)} | {_format_value(finding.baseline_value)} |"
        )
    lines.append("")

    lines.extend([
        "## Minimal RFC 6902 Remediation Patch",
        "",
        "```json",
        json.dumps([op.to_dict() for op in report.patch], indent=2),
        "```",
        "",
    ])
    return "\n".join(lines)


def render_json(report: DriftReport) -> str:
    """Render a DriftReport as pretty-printed JSON."""
    return json.dumps(report.to_dict(), indent=2) + "\n"


def render_patch(report: DriftReport) -> str:
    """Render the minimal RFC 6902 JSON Patch array."""
    return json.dumps([op.to_dict() for op in report.patch], indent=2) + "\n"


def render_terminal_summary(report: DriftReport) -> str:
    """Render a concise terminal summary of drift findings."""
    counts = report.summary_counts()
    lines = [
        f"Drift Summary ({report.live_source} vs {report.baseline_source}):",
        f"  CRITICAL: {counts['CRITICAL']} | HIGH: {counts['HIGH']} | MEDIUM: {counts['MEDIUM']} | LOW: {counts['LOW']} | TOTAL: {counts['TOTAL']}",
        f"  Minimal Patch Operations: {len(report.patch)}",
    ]
    for finding in report.findings:
        lines.append(
            f"  [{finding.severity.value}] {finding.op.value.upper()} {finding.path or '/'} - {finding.reason}"
        )
    return "\n".join(lines)
