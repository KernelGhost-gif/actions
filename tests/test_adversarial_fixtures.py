"""Tests for the checked-in malicious and malformed workflow fixtures."""

from __future__ import annotations

import unittest
from pathlib import Path

from actions_hardening.scanner import scan_workflow


ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"


class AdversarialFixtureTests(unittest.TestCase):
    def test_privileged_fork_fixture_exposes_checkout_and_token_risks(self) -> None:
        findings = scan_workflow(FIXTURES / "pull_request_target_fork.yml")
        rule_ids = {finding.rule_id for finding in findings}
        self.assertIn("pull_request_target_checkout_untrusted", rule_ids)
        self.assertIn("token_write_permission", rule_ids)
        self.assertIn("action_ref_not_pinned", rule_ids)

    def test_artifact_fixture_exposes_missing_integrity_validation(self) -> None:
        findings = scan_workflow(FIXTURES / "artifact_unverified.yml")
        self.assertIn(
            "artifact_without_integrity_check",
            {finding.rule_id for finding in findings},
        )

    def test_malformed_fixture_returns_parse_finding(self) -> None:
        findings = scan_workflow(FIXTURES / "malformed_workflow.yml")
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].rule_id, "workflow_invalid_yaml")
        self.assertGreaterEqual(findings[0].line, 1)


if __name__ == "__main__":
    unittest.main()
