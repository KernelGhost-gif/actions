"""Tests for CycloneDX SBOM generation."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from create_sbom import build_sbom, write_sbom  # noqa: E402
from actions_hardening import __version__  # noqa: E402


class SbomTests(unittest.TestCase):
    def test_document_is_cyclonedx_15_and_contains_direct_dependencies(self) -> None:
        document = build_sbom()
        self.assertEqual(document["bomFormat"], "CycloneDX")
        self.assertEqual(document["specVersion"], "1.5")
        self.assertTrue(document["serialNumber"].startswith("urn:uuid:"))
        components = {item["name"]: item for item in document["components"]}
        self.assertIn("actions-hardening", components)
        self.assertEqual(components["actions-hardening"]["version"], __version__)
        self.assertIn("PyYAML", components)
        self.assertIn("coverage", components)
        self.assertTrue(all(item.get("purl") for item in components.values()))

    def test_dependency_graph_references_known_components(self) -> None:
        document = build_sbom()
        refs = {item["bom-ref"] for item in document["components"]}
        for dependency in document["dependencies"]:
            self.assertIn(dependency["ref"], refs)
            self.assertTrue(set(dependency["dependsOn"]).issubset(refs))

    def test_write_sbom_creates_parent_directories_and_valid_json(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "generated" / "sbom.cdx.json"
            result = write_sbom(target)
            parsed = json.loads(result.read_text(encoding="utf-8"))
        self.assertEqual(result, target)
        self.assertEqual(parsed["specVersion"], "1.5")

    def test_standalone_script_runs_without_pythonpath_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "sbom.cdx.json"
            result = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "create_sbom.py"),
                    "--output",
                    str(target),
                ],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(target.is_file())
            self.assertEqual(json.loads(target.read_text(encoding="utf-8"))["specVersion"], "1.5")

    def test_missing_dependency_version_is_not_silently_omitted(self) -> None:
        with patch("create_sbom.version", side_effect=LookupError("missing package")):
            with self.assertRaises(LookupError):
                build_sbom()


if __name__ == "__main__":
    unittest.main()
