"""Unit tests for the workflow validator."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from validate_workflows import validate_document  # noqa: E402


class ValidateDocumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.valid_workflow = {
            "name": "CI",
            "on": {"pull_request": {}},
            "permissions": {"contents": "read"},
            "jobs": {
                "test": {
                    "runs-on": "ubuntu-latest",
                    "steps": [
                        {"uses": "actions/checkout@v4"},
                        {"run": "python -m unittest discover -s tests"},
                    ],
                }
            },
        }

    def test_accepts_a_valid_workflow(self) -> None:
        self.assertEqual(validate_document(self.valid_workflow), [])

    def test_requires_explicit_permissions(self) -> None:
        document = dict(self.valid_workflow)
        document.pop("permissions")
        errors = validate_document(document)
        self.assertTrue(any("permissions" in error for error in errors))

    def test_rejects_floating_action_refs(self) -> None:
        document = {
            **self.valid_workflow,
            "jobs": {
                "test": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"uses": "actions/checkout@main"}],
                }
            },
        }
        errors = validate_document(document)
        self.assertTrue(any("floating ref" in error for error in errors))

    def test_requires_steps_to_run_or_use_an_action(self) -> None:
        document = {
            **self.valid_workflow,
            "jobs": {
                "test": {
                    "runs-on": "ubuntu-latest",
                    "steps": [{"name": "empty step"}],
                }
            },
        }
        errors = validate_document(document)
        self.assertTrue(any("needs either" in error for error in errors))

    def test_requires_a_job_runner(self) -> None:
        document = {
            **self.valid_workflow,
            "jobs": {"test": {"steps": [{"run": "echo hello"}]}},
        }
        errors = validate_document(document)
        self.assertTrue(any("runs-on" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
