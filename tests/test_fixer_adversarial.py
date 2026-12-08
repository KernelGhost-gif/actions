"""Additional edge-case tests for automatic workflow remediation."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from actions_hardening.fixer import (
    fix_paths,
    fix_workflow_file,
    resolve_action_sha,
)


class FixerAdversarialTests(unittest.TestCase):
    def _write(self, directory: str, name: str, content: str) -> Path:
        path = Path(directory) / name
        path.write_text(content, encoding="utf-8")
        return path

    def test_preserves_quotes_and_existing_inline_comment(self) -> None:
        sha = "a" * 40
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "quoted.yml",
                "name: quoted\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: \"actions/checkout@v4\" # upstream action\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: sha)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.pinned_actions, 1)
        self.assertIn(f'uses: "actions/checkout@{sha}" # v4 # upstream action', result)

    def test_skips_local_actions_and_already_pinned_sha(self) -> None:
        sha = "b" * 40
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "local.yml",
                "name: local\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: ./local-action\n"
                f"      - uses: acme/action@{sha}\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "c" * 40)
        self.assertEqual(report.pinned_actions, 0)
        self.assertEqual(report.changed_files, [])

    def test_ref_without_repository_or_version_is_left_untouched(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "invalid-ref.yml",
                "name: test\non: push\npermissions:\n  contents: read\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: action\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "d" * 40)
        self.assertEqual(report.pinned_actions, 0)

    def test_scoped_write_permissions_are_preserved(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "release.yml",
                "name: release\non: push\npermissions:\n  contents: write\n"
                "jobs:\n  release:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - run: gh release create\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "e" * 40)
            result = path.read_text(encoding="utf-8")
        self.assertEqual(report.permission_changes, 0)
        self.assertIn("contents: write", result)

    def test_invalid_workflow_is_rejected_for_permission_remediation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(directory, "broken.yml", "name: [broken\n")
            with self.assertRaises(ValueError):
                fix_workflow_file(path, resolver=lambda repo, tag: "f" * 40)

    def test_workflow_without_on_block_reports_manual_permission_action(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = self._write(
                directory,
                "no-trigger.yml",
                "name: incomplete\njobs:\n  test:\n"
                "    runs-on: ubuntu-latest\n    steps:\n      - run: echo test\n",
            )
            report = fix_workflow_file(path, resolver=lambda repo, tag: "1" * 40)
        self.assertTrue(any("could not locate" in item for item in report.manual_items))

    def test_rejects_invalid_repository_name_for_tag_resolution(self) -> None:
        with self.assertRaises(ValueError):
            resolve_action_sha("not-a-repo", "v1")

    def test_rejects_tag_that_does_not_resolve_to_commit(self) -> None:
        with patch(
            "actions_hardening.fixer._request_json",
            return_value={"object": {"type": "tree", "sha": "2" * 40}},
        ):
            with self.assertRaises(ValueError):
                resolve_action_sha("acme/action", "v1")

    def test_rejects_tag_chain_that_exceeds_peeling_limit(self) -> None:
        def tag_object(url: str) -> dict:
            return {"object": {"type": "tag", "sha": "3" * 40}}

        with patch("actions_hardening.fixer._request_json", side_effect=tag_object):
            with self.assertRaises(ValueError):
                resolve_action_sha("acme/action", "v1")

    def test_fix_paths_scans_nested_directories(self) -> None:
        sha = "4" * 40
        with tempfile.TemporaryDirectory() as directory:
            folder = Path(directory) / ".github" / "workflows"
            folder.mkdir(parents=True)
            self._write(
                str(folder),
                "test.yml",
                "name: test\non: push\npermissions: write-all\n"
                "jobs:\n  test:\n    runs-on: ubuntu-latest\n"
                "    steps:\n      - uses: actions/checkout@v4\n",
            )
            report = fix_paths([Path(directory)], resolver=lambda repo, tag: sha)
        self.assertEqual(report.pinned_actions, 1)
        self.assertEqual(report.permission_changes, 1)
        self.assertEqual(len(report.changed_files), 1)

    def test_fix_paths_rejects_missing_directory(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileNotFoundError):
                fix_paths(
                    [Path(directory) / "does-not-exist"],
                    resolver=lambda repo, tag: "5" * 40,
                )


if __name__ == "__main__":
    unittest.main()
