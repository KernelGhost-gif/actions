"""Command-line interface for actions-hardening."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .fixer import fix_paths
from .github import emit_annotations, write_action_outputs, write_step_summary
from .renderers import render_json, render_sarif, render_text
from .scanner import scan_paths


SEVERITY_ORDER = {"none": 99, "low": 1, "medium": 2, "high": 3, "critical": 4}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="actions-hardening",
        description="Audit GitHub Actions workflows for supply-chain and security risks.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="*",
        default=[".github/workflows"],
        help="workflow files or directories (default: .github/workflows)",
    )
    parser.add_argument("--github-annotations", action="store_true", help="emit GitHub Actions annotations")
    parser.add_argument("--github-summary", action="store_true", help="write a Markdown step summary")
    parser.add_argument("--github-output", action="store_true", help="write findings-count and sarif-file outputs")
    parser.add_argument(
        "--fix",
        action="store_true",
        help="pin action tags and apply safe token-permission remediations before scanning",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json", "sarif"),
        default="text",
        help="output format",
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="write output to a file instead of stdout",
    )
    parser.add_argument(
        "--fail-on",
        choices=tuple(SEVERITY_ORDER),
        default="high",
        help="return exit code 1 when a finding meets this severity (default: high)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.fix:
            report = fix_paths(args.paths)
            print(
                f"Remediated {len(report.changed_files)} workflow file(s): "
                f"{report.pinned_actions} action pin(s), "
                f"{report.permission_changes} permission change(s).",
                file=sys.stderr,
            )
            for manual_item in report.manual_items:
                print(f"MANUAL: {manual_item}", file=sys.stderr)
        findings = scan_paths(args.paths)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"actions-hardening: error: {exc}", file=sys.stderr)
        return 2

    renderer = {
        "text": render_text,
        "json": render_json,
        "sarif": render_sarif,
    }[args.format]
    output = renderer(findings) + "\n"

    if args.github_annotations:
        emit_annotations(findings)
    if args.github_summary:
        write_step_summary(findings)
    if args.github_output:
        write_action_outputs(findings, str(args.output) if args.output else None)

    if args.output:
        try:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"actions-hardening: error writing output: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)

    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER.get(item.severity, 0) >= threshold for item in findings):
        return 1
    return 0
