"""Tests for CI artifact SHA-256 manifest creation and verification."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

from artifact_manifest import build_manifest, verify_manifest  # noqa: E402


class ArtifactManifestTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp_directory = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_directory.name)
        (self.root / "build").mkdir()
        (self.root / "build" / "app.bin").write_bytes(b"test artifact")
        (self.root / "README.txt").write_text("build output", encoding="utf-8")
        self.manifest = build_manifest(self.root)

    def tearDown(self) -> None:
        self.temp_directory.cleanup()

    def test_manifest_round_trip(self) -> None:
        self.assertEqual(self.manifest["schema_version"], 1)
        self.assertEqual(self.manifest["algorithm"], "sha256")
        self.assertEqual(
            verify_manifest(self.root, self.manifest),
            [],
        )

    def test_detects_modified_artifact(self) -> None:
        (self.root / "build" / "app.bin").write_bytes(b"changed artifact")
        errors = verify_manifest(self.root, self.manifest)
        self.assertTrue(any("checksum mismatch" in error for error in errors))

    def test_detects_missing_artifact(self) -> None:
        (self.root / "README.txt").unlink()
        errors = verify_manifest(self.root, self.manifest)
        self.assertTrue(any("missing artifact file" in error for error in errors))

    def test_detects_unmanifested_nested_artifact(self) -> None:
        unexpected = self.root / "build" / "injected.sh"
        unexpected.write_text("echo untrusted payload", encoding="utf-8")

        errors = verify_manifest(self.root, self.manifest)

        self.assertIn("unmanifested artifact file: build/injected.sh", errors)

    def test_rejects_path_traversal(self) -> None:
        unsafe_manifest = {
            "schema_version": 1,
            "algorithm": "sha256",
            "files": {"../outside.txt": "0" * 64},
        }
        errors = verify_manifest(self.root, unsafe_manifest)
        self.assertTrue(any("unsafe path" in error for error in errors))

    def test_rejects_unsupported_schema(self) -> None:
        invalid_manifest = {
            "schema_version": 99,
            "algorithm": "sha256",
            "files": {},
        }
        errors = verify_manifest(self.root, invalid_manifest)
        self.assertTrue(any("unsupported schema_version" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
