"""Tests for GitHub Actions workflow auto-remediation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from actions_hardening.fixer import (
    fix_workflow_file,
    resolve_action_sha,
)


class FixerTests(unittest.TestCase):
    def _write(self, directory: str, content: str) -> Path:
        path = Path(directory) / "workflow.yml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_pins_action_and_preserves_version_comment(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: sha)
            result = path.read_text(encoding="utf-8")

        self.assertEqual(report.pinned_actions, 1)
        self.assertIn(f"actions/checkout@{sha} # v4", result)

    def test_resolves_annotated_tag_to_commit(self) -> None:
        tag_sha = "b" * 40
        commit_sha = "c" * 40

        def fake_request(url: str) -> dict:
            if "/git/ref/tags/v9" in url:
                return {"object": {"type": "tag", "sha": tag_sha}}
            if f"/git/tags/{tag_sha}" in url:
                return {"object": {"type": "commit", "sha": commit_sha}}
            raise AssertionError(url)

        with patch("actions_hardening.fixer._request_json", side_effect=fake_request):
            self.assertEqual(resolve_action_sha("acme/build", "v9"), commit_sha)

    def test_replaces_write_all_with_read_all(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non: push\npermissions: write-all\n"
                "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: echo ok\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "d" * 40)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.permission_changes, 1)
        self.assertIn("permissions: read-all", result)
        self.assertNotIn("write-all", result)

    def test_inserts_read_only_default_when_jobs_inherit_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non:\n  push:\njobs:\n  check:\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "e" * 40)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.permission_changes, 1)
        self.assertIn("permissions:\n  contents: read", result)

    def test_preserves_explicit_job_permissions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non: push\njobs:\n  check:\n"
                "    permissions:\n      contents: read\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "f" * 40)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.permission_changes, 0)
        self.assertNotIn("permissions:\n  contents: read\n", result)

    def test_docker_action_requires_manual_digest(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: docker://alpine:latest\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "1" * 40)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.pinned_actions, 0)
        self.assertTrue(any("OCI digest" in item for item in report.manual_items))
        self.assertIn("docker://alpine:latest", result)

    def test_pinned_actions_are_left_unchanged(self) -> None:
        sha = "2" * 40
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "name: test\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  check:\n    runs-on: ubuntu-latest\n"
                f"    steps:\n      - uses: acme/build@{sha}\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "3" * 40)
        self.assertEqual(report.pinned_actions, 0)
        self.assertEqual(report.changed_files, [])


if __name__ == "__main__":
    unittest.main()
