"""Empty-result and severity mapping tests for output renderers."""

from __future__ import annotations

import json
import unittest

from actions_hardening.models import Finding
from actions_hardening.renderers import render_json, render_sarif, render_text


class RendererEdgeTests(unittest.TestCase):
    def test_empty_json_and_sarif_are_valid(self) -> None:
        self.assertEqual(json.loads(render_json([]))["summary"]["total"], 0)
        sarif = json.loads(render_sarif([]))
        self.assertEqual(sarif["runs"][0]["results"], [])

    def test_empty_text_output_is_clear(self) -> None:
        self.assertEqual(render_text([]), "No workflow security findings.")

    def test_low_severity_maps_to_sarif_note(self) -> None:
        item = Finding(
            "informational",
            "low",
            "Informational finding.",
            "workflow.yml",
            1,
            "Review the workflow.",
        )
        sarif = json.loads(render_sarif([item]))
        result = sarif["runs"][0]["results"][0]
        self.assertEqual(result["level"], "note")
        self.assertEqual(result["locations"][0]["physicalLocation"]["region"]["startLine"], 1)


if __name__ == "__main__":
    unittest.main()
