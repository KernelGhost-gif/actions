# Actions Lab

A small, reusable test harness for GitHub Actions workflows and CI artifacts.

## Goals

- Validate workflow structure and basic safety conventions before changes merge.
- Keep CI checks reproducible with a small Python test suite.
- Provide reusable integrity checks for build artifacts.
- Keep workflow permissions explicit and minimal.

## Development

The first pull request adds the workflow validator and CI pipeline. Later utilities are kept independently testable under `scripts/`.

```bash
python -m pip install -r requirements-dev.txt
python -m unittest discover -s tests -v
python scripts/validate_workflows.py
```

## Scope

This repository is intended for real CI checks and test-runner experiments. It does not manufacture contribution events or alter GitHub achievement records.
