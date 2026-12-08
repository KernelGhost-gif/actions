"""Regression tests for the reusable composite action metadata."""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


class ActionMetadataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.action = yaml.load(
            (ROOT / "action.yml").read_text(encoding="utf-8"),
            Loader=yaml.BaseLoader,
        )

    def test_action_is_composite(self) -> None:
        self.assertEqual(self.action["runs"]["using"], "composite")

    def test_input_bindings_are_live_github_expressions(self) -> None:
        step = self.action["runs"]["steps"][0]
        self.assertEqual(step["env"]["TARGET_PATH"], "${{ inputs.path }}")
        self.assertEqual(step["env"]["FAIL_ON"], "${{ inputs.fail-on }}")
        self.assertEqual(step["env"]["SARIF_FILE"], "${{ inputs.sarif-file }}")

    def test_outputs_reference_the_nested_step_outputs(self) -> None:
        outputs = self.action["outputs"]
        self.assertEqual(outputs["findings-count"]["value"], "${{ steps.scan.outputs.findings-count }}")
        self.assertEqual(outputs["sarif-file"]["value"], "${{ steps.scan.outputs.sarif-file }}")

    def test_composite_shell_command_consumes_inputs_as_environment_values(self) -> None:
        step = self.action["runs"]["steps"][0]
        command = step["run"]
        self.assertIn('"$TARGET_PATH"', command)
        self.assertIn('"$FAIL_ON"', command)
        self.assertIn('"$SARIF_FILE"', command)


if __name__ == "__main__":
    unittest.main()
