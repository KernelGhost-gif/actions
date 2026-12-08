#!/usr/bin/env python3
"""Create and verify SHA-256 manifests for CI artifact directories."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path, PurePosixPath
from typing import Any


SCHEMA_VERSION = 1
SHA256_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path: Path) -> str:
    """Hash a file without reading the entire file into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(directory: Path) -> dict[str, Any]:
    """Return a deterministic manifest of regular files below directory."""
    root = directory.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"not a directory: {directory}")

    files: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symbolic links are not supported: {path}")
        if path.is_file():
            relative_path = path.relative_to(root).as_posix()
            files[relative_path] = sha256_file(path)

    return {
        "schema_version": SCHEMA_VERSION,
        "algorithm": "sha256",
        "files": files,
    }


def verify_manifest(directory: Path, manifest: Any) -> list[str]:
    """Return missing, unsafe, malformed, or mismatched manifest entries."""
    root = directory.resolve(strict=True)
    if not root.is_dir():
        raise ValueError(f"not a directory: {directory}")

    if not isinstance(manifest, dict):
        return ["manifest must be a JSON object"]
    if manifest.get("schema_version") != SCHEMA_VERSION:
        return [f"unsupported schema_version: {manifest.get('schema_version')!r}"]
    if manifest.get("algorithm") != "sha256":
        return [f"unsupported algorithm: {manifest.get('algorithm')!r}"]

    entries = manifest.get("files")
    if not isinstance(entries, dict):
        return ["manifest 'files' must be a JSON object"]

    errors: list[str] = []
    expected_files: set[str] = set()
    actual_files: set[str] = set()

    # Inventory the complete artifact tree before checking listed digests. A
    # manifest must authenticate the file set as well as the file contents.
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            errors.append(
                f"symbolic link is not supported in artifact directory: "
                f"{path.relative_to(root).as_posix()}"
            )
            continue
        if path.is_file():
            actual_files.add(path.relative_to(root).as_posix())

    for relative_name, expected_digest in sorted(entries.items()):
        if not isinstance(relative_name, str) or not relative_name:
            errors.append(f"invalid file path: {relative_name!r}")
            continue

        relative_path = PurePosixPath(relative_name)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            errors.append(f"unsafe path in manifest: {relative_name}")
            continue

        expected_files.add(relative_path.as_posix())
        candidate = root.joinpath(*relative_path.parts)
        try:
            candidate.resolve(strict=False).relative_to(root)
        except ValueError:
            errors.append(f"path escapes artifact directory: {relative_name}")
            continue

        if candidate.is_symlink():
            errors.append(f"symbolic link is not supported: {relative_name}")
            continue
        if not candidate.is_file():
            errors.append(f"missing artifact file: {relative_name}")
            continue
        if not isinstance(expected_digest, str) or not SHA256_PATTERN.fullmatch(
            expected_digest
        ):
            errors.append(f"invalid SHA-256 digest for {relative_name}")
            continue

        actual_digest = sha256_file(candidate)
        if actual_digest != expected_digest:
            errors.append(f"checksum mismatch: {relative_name}")

    for relative_name in sorted(actual_files - expected_files):
        errors.append(f"unmanifested artifact file: {relative_name}")

    return errors


def load_manifest(path: Path) -> Any:
    """Read a manifest from disk."""
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read manifest {path}: {exc}") from exc


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Create or verify SHA-256 manifests for CI artifacts."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_parser = subparsers.add_parser("create", help="create a manifest")
    create_parser.add_argument("directory", type=Path)
    create_parser.add_argument("--output", required=True, type=Path)

    verify_parser = subparsers.add_parser("verify", help="verify a manifest")
    verify_parser.add_argument("directory", type=Path)
    verify_parser.add_argument("manifest", type=Path)

    args = parser.parse_args()
    try:
        if args.command == "create":
            manifest = build_manifest(args.directory)
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(
                json.dumps(manifest, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            print(
                f"Created SHA-256 manifest for {len(manifest['files'])} file(s): "
                f"{args.output}"
            )
            return 0

        manifest = load_manifest(args.manifest)
        errors = verify_manifest(args.directory, manifest)
        if errors:
            print("\n".join(f"ERROR: {error}" for error in errors))
            return 1
        print(f"Verified {len(manifest['files'])} artifact file(s).")
        return 0
    except (OSError, ValueError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
