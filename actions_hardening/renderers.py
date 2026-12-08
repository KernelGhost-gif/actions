"""Text, JSON, and SARIF output renderers."""

from __future__ import annotations

import json
from collections import Counter
from typing import Iterable

from .models import Finding


LEVELS = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def render_json(findings: Iterable[Finding]) -> str:
    items = list(findings)
    summary = dict(Counter(item.severity for item in items))
    payload = {
        "summary": {
            "total": len(items),
            "by_severity": summary,
        },
        "findings": [item.to_dict() for item in items],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_sarif(findings: Iterable[Finding]) -> str:
    items = list(findings)
    rules_by_id: dict[str, dict[str, str]] = {}
    results = []
    for item in items:
        rules_by_id[item.rule_id] = {
            "id": item.rule_id,
            "shortDescription": {"text": item.rule_id.replace("_", " ")},
            "fullDescription": {"text": item.recommendation},
            "defaultConfiguration": {"level": LEVELS.get(item.severity, "warning")},
        }
        results.append(
            {
                "ruleId": item.rule_id,
                "level": LEVELS.get(item.severity, "warning"),
                "message": {"text": item.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": item.file},
                            "region": {"startLine": item.line},
                        }
                    }
                ],
                "properties": {
                    "severity": item.severity,
                    "recommendation": item.recommendation,
                },
            }
        )

    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "actions-hardening",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/KernelGhost-gif/actions",
                        "rules": [rules_by_id[key] for key in sorted(rules_by_id)],
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2, sort_keys=True)


def render_text(findings: Iterable[Finding]) -> str:
    items = list(findings)
    if not items:
        return "No workflow security findings."

    rows = [
        (item.severity.upper(), item.rule_id, f"{item.file}:{item.line}", item.message)
        for item in items
    ]
    widths = [
        max(len("SEVERITY"), *(len(row[0]) for row in rows)),
        max(len("RULE"), *(len(row[1]) for row in rows)),
        max(len("LOCATION"), *(len(row[2]) for row in rows)),
    ]
    header = ("SEVERITY", "RULE", "LOCATION", "FINDING")
    output = [
        f"{header[0]:<{widths[0]}}  {header[1]:<{widths[1]}}  "
        f"{header[2]:<{widths[2]}}  {header[3]}",
        f"{'-' * widths[0]}  {'-' * widths[1]}  "
        f"{'-' * widths[2]}  {'-' * len(header[3])}",
    ]
    for severity, rule, location, message in rows:
        output.append(
            f"{severity:<{widths[0]}}  {rule:<{widths[1]}}  "
            f"{location:<{widths[2]}}  {message}"
        )
    output.append(f"\n{len(items)} finding(s).")
    return "\n".join(output)
