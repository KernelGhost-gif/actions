"""Command-line control-flow and output tests."""

from __future__ import annotations

import contextlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from actions_hardening.cli import main
from actions_hardening.fixer import FixReport
from actions_hardening.models import Finding


FINDING = Finding(
    "token_write_all",
    "high",
    "Workflow grants write-all.",
    ".github/workflows/release.yml",
    8,
    "Use the minimum required token permissions.",
)


class CliTests(unittest.TestCase):
    def test_text_output_with_no_findings_returns_success(self) -> None:
        output = __import__("io").StringIO()
        with patch("actions_hardening.cli.scan_paths", return_value=[]):
            with contextlib.redirect_stdout(output):
                status = main(["workflow.yml", "--format", "text"])
        self.assertEqual(status, 0)
        self.assertIn("No workflow security findings", output.getvalue())

    def test_sarif_file_is_written_and_high_finding_returns_failure(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output_file = Path(directory) / "findings.sarif"
            with patch("actions_hardening.cli.scan_paths", return_value=[FINDING]):
                status = main(
                    [
                        "workflow.yml",
                        "--format",
                        "sarif",
                        "--output",
                        str(output_file),
                        "--fail-on",
                        "high",
                    ]
                )
            content = output_file.read_text(encoding="utf-8")
        self.assertEqual(status, 1)
        self.assertIn('"version": "2.1.0"', content)

    def test_fail_on_none_never_fails_for_findings(self) -> None:
        output = __import__("io").StringIO()
        with patch("actions_hardening.cli.scan_paths", return_value=[FINDING]):
            with contextlib.redirect_stdout(output):
                status = main(["workflow.yml", "--format", "json", "--fail-on", "none"])
        self.assertEqual(status, 0)

    def test_scan_error_returns_two(self) -> None:
        error = __import__("io").StringIO()
        with patch("actions_hardening.cli.scan_paths", side_effect=FileNotFoundError("missing")):
            with contextlib.redirect_stderr(error):
                status = main(["missing.yml"])
        self.assertEqual(status, 2)
        self.assertIn("missing", error.getvalue())

    def test_output_write_error_returns_two(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            error = __import__("io").StringIO()
            with patch("actions_hardening.cli.scan_paths", return_value=[]):
                with contextlib.redirect_stderr(error):
                    status = main([directory, "--output", directory])
        self.assertEqual(status, 2)
        self.assertIn("error writing output", error.getvalue())

    def test_fix_mode_reports_remediation_to_stderr(self) -> None:
        output = __import__("io").StringIO()
        error = __import__("io").StringIO()
        report = FixReport(
            changed_files=["workflow.yml"],
            pinned_actions=2,
            permission_changes=1,
            manual_items=["Docker image needs digest"],
        )
        with patch("actions_hardening.cli.fix_paths", return_value=report):
            with patch("actions_hardening.cli.scan_paths", return_value=[]):
                with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                    status = main(["workflow.yml", "--fix"])
        self.assertEqual(status, 0)
        self.assertIn("2 action pin(s)", error.getvalue())
        self.assertIn("MANUAL:", error.getvalue())

    def test_fix_error_returns_two(self) -> None:
        error = __import__("io").StringIO()
        with patch("actions_hardening.cli.fix_paths", side_effect=RuntimeError("tag not found")):
            with contextlib.redirect_stderr(error):
                status = main(["workflow.yml", "--fix"])
        self.assertEqual(status, 2)
        self.assertIn("tag not found", error.getvalue())

    def test_github_output_flags_write_annotations_summary_and_outputs(self) -> None:
        import os

        with tempfile.TemporaryDirectory() as directory:
            summary = Path(directory) / "summary.md"
            output = Path(directory) / "github-output.txt"
            sarif = Path(directory) / "report.sarif"
            stdout = __import__("io").StringIO()
            env = {
                "GITHUB_STEP_SUMMARY": str(summary),
                "GITHUB_OUTPUT": str(output),
            }
            with patch.dict(os.environ, env):
                with patch("actions_hardening.cli.scan_paths", return_value=[FINDING]):
                    with contextlib.redirect_stdout(stdout):
                        status = main(
                            [
                                "workflow.yml",
                                "--format",
                                "sarif",
                                "--output",
                                str(sarif),
                                "--fail-on",
                                "none",
                                "--github-annotations",
                                "--github-summary",
                                "--github-output",
                            ]
                        )
            rendered = stdout.getvalue()
            summary_content = summary.read_text(encoding="utf-8")
            output_content = output.read_text(encoding="utf-8")
        self.assertEqual(status, 0)
        self.assertIn("::error", rendered)
        self.assertIn("Actions Hardening", summary_content)
        self.assertIn("findings-count=1", output_content)
        self.assertIn(str(sarif), output_content)


if __name__ == "__main__":
    unittest.main()
