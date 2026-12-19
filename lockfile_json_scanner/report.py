from __future__ import annotations

import json
from collections import Counter
from datetime import datetime, timezone

from .models import SEVERITY_RANK, Finding

ICONS_UNICODE = {"critical": "\U0001F534", "warning": "\u26A0\uFE0F ", "info": "\u2139\uFE0F "}
ICONS_ASCII = {"critical": "[x]", "warning": "[!]", "info": "[i]"}
TOOL_NAME = "lockfile-json-scanner"
TOOL_TAGLINE = "Supply chain security scanner for npm lockfiles"


def _summary(findings: list[Finding]) -> dict:
    counts = Counter(f.severity for f in findings)
    return {sev: counts.get(sev, 0) for sev in sorted(SEVERITY_RANK, key=SEVERITY_RANK.get, reverse=True)}


def to_json(target: str, findings: list[Finding], package_count: int,
            baseline_created: bool = False) -> str:
    payload = {
        "target": target,
        "scanned_at": datetime.now(timezone.utc).isoformat(),
        "packages_scanned": package_count,
        "baseline_created": baseline_created,   # True on the first run: nothing was compared yet
        "summary": _summary(findings),
        "findings": [f.to_dict() for f in findings],
    }
    return json.dumps(payload, indent=2)


def _box(lines_of_text: list[str], unicode: bool) -> list[str]:
    """Draws a box sized to fit its longest line. Box contents are plain text
    on purpose: emoji are two columns wide on screen but one character to
    len(), which pushed the right border out of line."""
    h, v, tl, tr, bl, br = (("\u2500", "\u2502", "\u250C", "\u2510", "\u2514", "\u2518") if unicode
                            else ("-", "|", "+", "+", "+", "+"))
    width = max(len(line) for line in lines_of_text) + 2
    top = tl + h * width + tr
    bottom = bl + h * width + br
    body = [f"{v} {line.ljust(width - 1)}{v}" for line in lines_of_text]
    return [top, *body, bottom]


def to_terminal(target: str, findings: list[Finding], package_count: int, unicode: bool = True) -> str:
    """`unicode=False` gives a pure-ASCII rendering for terminals and pipes
    whose encoding can't represent the emoji and box characters."""
    icons = ICONS_UNICODE if unicode else ICONS_ASCII
    rule = ("\u2500" if unicode else "-") * 50
    summary = _summary(findings)
    lines = [*_box([TOOL_NAME, TOOL_TAGLINE], unicode), ""]

    ordered = sorted(findings, key=lambda f: SEVERITY_RANK[f.severity], reverse=True)
    current_severity = None
    for f in ordered:
        if f.severity != current_severity:
            current_severity = f.severity
            lines += ["", f"  {icons[f.severity]} {f.severity.upper()}", "  " + rule]
        lines.append(f"  {icons[f.severity]} {f.title}")
        lines.append(f"    {f.detail}")

    summary_lines = [f"{package_count} package(s) scanned"]
    if not findings:
        summary_lines.append("No issues found")
    else:
        for sev in ("critical", "warning", "info"):
            if summary[sev]:
                summary_lines.append(f"{summary[sev]} {sev}")

    lines += ["", *_box(summary_lines, unicode)]
    text = "\n".join(lines)
    return text if unicode else text.replace("\u2192", "->")
