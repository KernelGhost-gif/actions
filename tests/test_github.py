"""Tests for native GitHub Actions integration output."""

from __future__ import annotations

import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from actions_hardening.github import (
    emit_annotations,
    write_action_outputs,
    write_step_summary,
)
from actions_hardening.models import Finding


class GitHubOutputTests(unittest.TestCase):
    def setUp(self) -> None:
        self.findings = [
            Finding(
                "github_context_script_injection",
                "high",
                "Unsafe expression: percent% and line\nbreak, comma",
                ".github/workflows/ci.yml",
                17,
                "Pass untrusted values through a quoted environment variable.",
            ),
            Finding(
                "action_ref_not_pinned",
                "medium",
                "Action is not pinned",
                ".github/workflows/release.yml",
                9,
                "Pin to a full commit SHA.",
            ),
        ]

    def test_annotations_emit_error_and_warning_commands(self) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            emit_annotations(self.findings)
        rendered = output.getvalue()
        self.assertIn("::error file=.github/workflows/ci.yml,line=17", rendered)
        self.assertIn("percent%25 and line%0Abreak%2C comma", rendered)
        self.assertIn("::warning file=.github/workflows/release.yml,line=9", rendered)

    def test_step_summary_contains_findings_and_counts(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            with patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": str(summary)}):
                write_step_summary(self.findings)
            content = summary.read_text(encoding="utf-8")
        self.assertIn("2 finding(s)", content)
        self.assertIn("High", content)
        self.assertIn("github_context_script_injection", content)

    def test_action_outputs_publish_count_and_sarif_path(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "github-output.txt"
            with patch.dict(os.environ, {"GITHUB_OUTPUT": str(output)}):
                write_action_outputs(self.findings, "out/report.sarif")
            content = output.read_text(encoding="utf-8")
        self.assertIn("findings-count=2", content)
        self.assertIn("sarif-file=out/report.sarif", content)

    def test_missing_github_environment_is_a_noop(self) -> None:
        with patch.dict(os.environ, {}, clear=True):
            write_step_summary(self.findings)
            write_action_outputs(self.findings, None)


if __name__ == "__main__":
    unittest.main()
