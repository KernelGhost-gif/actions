"""Unit and CLI integration tests for workflow security analysis."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from actions_hardening.renderers import render_json, render_sarif, render_text
from actions_hardening.scanner import scan_paths, scan_workflow


FIXTURE = ROOT / "tests" / "fixtures" / "vulnerable_workflow.yml"


class ScannerTests(unittest.TestCase):
    def test_detects_supply_chain_and_execution_risks(self) -> None:
        findings = scan_workflow(FIXTURE)
        rule_ids = {item.rule_id for item in findings}

        self.assertIn("action_ref_not_pinned", rule_ids)
        self.assertIn("pull_request_target_checkout_untrusted", rule_ids)
        self.assertIn("token_write_all", rule_ids)
        self.assertIn("github_context_script_injection", rule_ids)
        self.assertIn("artifact_without_integrity_check", rule_ids)

    def test_reports_yaml_parse_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "broken.yml"
            path.write_text("name: [unterminated\n", encoding="utf-8")
            findings = scan_workflow(path)
        self.assertEqual(findings[0].rule_id, "workflow_invalid_yaml")
        self.assertGreaterEqual(findings[0].line, 1)

    def test_reports_missing_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.yml"
            path.write_text(
                "name: minimal\non: push\njobs:\n  test:\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            findings = scan_workflow(path)
        self.assertIn("token_permissions_not_declared", {f.rule_id for f in findings})

    def test_accepts_sha_pinned_action_and_least_privilege_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.yml"
            path.write_text(
                "name: hardened\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@"
                "0123456789abcdef0123456789abcdef01234567\n"
                "      - run: echo safe\n",
                encoding="utf-8",
            )
            findings = scan_workflow(path)
        self.assertNotIn("action_ref_not_pinned", {f.rule_id for f in findings})
        self.assertNotIn("token_permissions_not_declared", {f.rule_id for f in findings})

    def test_detects_job_level_write_permission(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.yml"
            path.write_text(
                "name: write\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  publish:\n    permissions:\n      packages: write\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo publish\n",
                encoding="utf-8",
            )
            findings = scan_workflow(path)
        self.assertIn("token_write_permission", {f.rule_id for f in findings})

    def test_flags_unverified_artifact_download(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "workflow.yml"
            path.write_text(
                "name: artifact\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  use:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: actions/download-artifact@v4\n"
                "      - run: bash artifact/install.sh\n",
                encoding="utf-8",
            )
            findings = scan_workflow(path)
        self.assertIn("artifact_without_integrity_check", {f.rule_id for f in findings})

    def test_scan_paths_discovers_nested_workflows(self) -> None:
        findings = scan_paths([FIXTURE.parent])
        self.assertTrue(any(item.file.endswith("vulnerable_workflow.yml") for item in findings))

    def test_json_and_sarif_output_are_valid(self) -> None:
        findings = scan_workflow(FIXTURE)
        parsed_json = json.loads(render_json(findings))
        parsed_sarif = json.loads(render_sarif(findings))
        self.assertEqual(parsed_json["summary"]["total"], len(findings))
        self.assertEqual(parsed_sarif["version"], "2.1.0")
        self.assertGreater(len(parsed_sarif["runs"][0]["results"]), 0)
        self.assertIn("FINDING", render_text(findings))

    def test_cli_emits_json_and_fails_on_high_findings(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-m",
                "actions_hardening",
                str(FIXTURE),
                "--format",
                "json",
                "--fail-on",
                "high",
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 1)
        self.assertIn("github_context_script_injection", result.stdout)


if __name__ == "__main__":
    unittest.main()
