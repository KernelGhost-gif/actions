"""Adversarial and branch-focused tests for the workflow scanner."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from actions_hardening.scanner import scan_paths, scan_workflow


class ScannerAdversarialTests(unittest.TestCase):
    def _scan(self, content: str):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "workflow.yml"
        path.write_text(content, encoding="utf-8")
        return scan_workflow(path)

    def _rules(self, findings) -> set[str]:
        return {finding.rule_id for finding in findings}

    def test_rejects_non_mapping_yaml_root(self) -> None:
        findings = self._scan("- one\n- two\n")
        self.assertIn("workflow_invalid_document", self._rules(findings))

    def test_detects_unpinned_action_without_ref(self) -> None:
        findings = self._scan(
            "name: unpinned\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: acme/action\n"
        )
        self.assertIn("action_ref_not_pinned", self._rules(findings))

    def test_accepts_local_action_reference(self) -> None:
        findings = self._scan(
            "name: local\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: ./actions/test\n"
        )
        self.assertNotIn("action_ref_not_pinned", self._rules(findings))

    def test_requires_docker_image_digest(self) -> None:
        findings = self._scan(
            "name: docker\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - uses: docker://alpine:latest\n"
        )
        self.assertIn("action_ref_not_pinned", self._rules(findings))

    def test_accepts_docker_image_digest(self) -> None:
        digest = "a" * 64
        findings = self._scan(
            "name: docker\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: docker://alpine@sha256:{digest}\n"
        )
        self.assertNotIn("action_ref_not_pinned", self._rules(findings))

    def test_detects_head_checkout_with_sequence_trigger(self) -> None:
        sha = "b" * 40
        ref = "$" + "{{ github.head_ref }}"
        findings = self._scan(
            "name: target\non: [push, pull_request_target]\n"
            "permissions:\n  contents: read\n"
            "jobs:\n  inspect:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: actions/checkout@{sha}\n"
            "        with:\n          ref: " + ref + "\n"
        )
        self.assertIn("pull_request_target_checkout_untrusted", self._rules(findings))

    def test_target_workflow_without_head_checkout_is_not_flagged(self) -> None:
        sha = "c" * 40
        findings = self._scan(
            "name: target\non:\n  pull_request_target:\npermissions:\n"
            "  contents: read\njobs:\n  inspect:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: actions/checkout@{sha}\n"
        )
        self.assertNotIn("pull_request_target_checkout_untrusted", self._rules(findings))

    def test_detects_artifact_without_checksum_and_accepts_checksum(self) -> None:
        sha = "d" * 40
        unsafe = self._scan(
            "name: artifact\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: actions/download-artifact@{sha}\n"
            "      - run: bash dist/install.sh\n"
        )
        safe = self._scan(
            "name: artifact\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            f"    steps:\n      - uses: actions/download-artifact@{sha}\n"
            "      - run: sha256sum -c SHA256SUMS\n"
        )
        self.assertIn("artifact_without_integrity_check", self._rules(unsafe))
        self.assertNotIn("artifact_without_integrity_check", self._rules(safe))

    def test_allows_environment_variable_for_untrusted_input(self) -> None:
        findings = self._scan(
            "name: env\non: pull_request\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
            "    steps:\n      - env:\n          TITLE: " + "$" + "{{ github.event.pull_request.title }}\n"
            "        run: printf '%s' \"$TITLE\"\n"
        )
        self.assertNotIn("github_context_script_injection", self._rules(findings))

    def test_reports_missing_permissions_when_some_jobs_inherit_defaults(self) -> None:
        findings = self._scan(
            "name: mixed\non: push\njobs:\n"
            "  one:\n    permissions:\n      contents: read\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo one\n"
            "  two:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo two\n"
        )
        self.assertIn("token_permissions_not_declared", self._rules(findings))

    def test_reports_write_all_at_job_scope(self) -> None:
        findings = self._scan(
            "name: scope\non: push\npermissions:\n  contents: read\n"
            "jobs:\n  test:\n    permissions: write-all\n"
            "    runs-on: ubuntu-latest\n    steps:\n      - run: echo test\n"
        )
        self.assertIn("token_write_all", self._rules(findings))

    def test_reports_scoped_write_at_workflow_scope(self) -> None:
        findings = self._scan(
            "name: scope\non: push\npermissions:\n  packages: write\n"
            "jobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo test\n"
        )
        self.assertIn("token_write_permission", self._rules(findings))

    def test_scan_paths_rejects_missing_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "missing"
            with self.assertRaises(FileNotFoundError):
                scan_paths([missing])

    def test_scan_paths_ignores_non_yaml_files(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "notes.txt"
            file.write_text("not a workflow", encoding="utf-8")
            self.assertEqual(scan_paths([file]), [])

    def test_scan_paths_accepts_single_yaml_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "workflow.yaml"
            file.write_text(
                "name: safe\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo ok\n",
                encoding="utf-8",
            )
            self.assertEqual(scan_paths([file]), [])


if __name__ == "__main__":
    unittest.main()
