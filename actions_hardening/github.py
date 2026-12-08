"""GitHub Actions workflow-command and step-summary integration."""

from __future__ import annotations

import os
from collections import Counter
from pathlib import Path
from typing import Iterable

from .models import Finding


def _escape_command(value: str) -> str:
    return (
        value.replace("%", "%25")
        .replace("\r", "%0D")
        .replace("\n", "%0A")
        .replace(":", "%3A")
        .replace(",", "%2C")
    )


def emit_annotations(findings: Iterable[Finding]) -> None:
    """Emit native workflow annotations for findings."""
    for item in findings:
        command = "error" if item.severity in {"critical", "high"} else "warning"
        title = _escape_command(item.rule_id)
        file_name = _escape_command(item.file)
        message = _escape_command(item.message)
        print(f"::{command} file={file_name},line={item.line},title={title}::{message}")


def write_step_summary(findings: Iterable[Finding]) -> None:
    """Append a compact Markdown report to GITHUB_STEP_SUMMARY."""
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return

    items = list(findings)
    counts = Counter(item.severity for item in items)
    lines = [
        "# Actions Hardening",
        "",
        f"**{len(items)} finding(s)**",
        "",
        "| Severity | Count |",
        "| --- | ---: |",
    ]
    for severity in ("critical", "high", "medium", "low"):
        if counts.get(severity):
            lines.append(f"| {severity.title()} | {counts[severity]} |")
    if items:
        lines.extend(["", "| File | Line | Rule | Finding |", "| --- | ---: | --- | --- |"])
        for item in items[:50]:
            safe_message = item.message.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {item.file} | {item.line} | {item.rule_id} | {safe_message} |")
    else:
        lines.extend(["", "No workflow security findings."])
    Path(summary_path).open("a", encoding="utf-8").write("\n".join(lines) + "\n")


def write_action_outputs(findings: Iterable[Finding], sarif_file: str | None) -> None:
    """Publish reusable composite-action outputs through GITHUB_OUTPUT."""
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    items = list(findings)
    with Path(output_path).open("a", encoding="utf-8") as stream:
        stream.write(f"findings-count={len(items)}\n")
        if sarif_file:
            stream.write(f"sarif-file={sarif_file}\n")
