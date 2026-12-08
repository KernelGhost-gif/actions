# Actions Lab

A small, reusable test harness for GitHub Actions workflows and CI artifacts.

## Features

- Validate workflow structure, explicit permissions, and version-pinned actions.
- Run a Python unit-test suite on pushes, pull requests, and manual dispatches.
- Create and verify deterministic SHA-256 manifests for build artifacts.
- Detect missing files, modified files, and unsafe manifest paths.

## Development

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python scripts/validate_workflows.py
```

## Artifact integrity

Create a manifest for a build output directory:

```bash
python scripts/artifact_manifest.py create dist --output dist-manifest.json
```

Verify the files before publishing or consuming the artifact:

```bash
python scripts/artifact_manifest.py verify dist dist-manifest.json
```

The manifest records relative file paths and SHA-256 digests. Verification reports missing files, changed content, malformed hashes, and path traversal attempts. The manifest file itself should be stored outside the directory being hashed.

## Scope

This repository is intended for real CI checks and test-runner experiments. It does not manufacture contribution events or alter GitHub achievement records.
