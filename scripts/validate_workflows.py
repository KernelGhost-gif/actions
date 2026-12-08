#!/usr/bin/env python3
"""Validate GitHub Actions workflow structure and basic safety conventions."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW_DIR = ROOT / ".github" / "workflows"


def validate_document(document: Any, source: str = "<memory>") -> list[str]:
    """Return actionable validation errors for one parsed workflow."""
    errors: list[str] = []

    if not isinstance(document, dict):
        return [f"{source}: workflow must be a YAML mapping"]

    if not isinstance(document.get("name"), str) or not document["name"].strip():
        errors.append(f"{source}: missing a non-empty workflow name")

    if not document.get("on"):
        errors.append(f"{source}: missing workflow trigger(s) under 'on'")

    permissions = document.get("permissions")
    if not isinstance(permissions, dict) or not permissions:
        errors.append(
            f"{source}: declare explicit, non-empty top-level permissions"
        )

    jobs = document.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        errors.append(f"{source}: define at least one job under 'jobs'")
        return errors

    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            errors.append(f"{source}: job '{job_name}' must be a mapping")
            continue

        if not job.get("runs-on"):
            errors.append(f"{source}: job '{job_name}' is missing 'runs-on'")

        steps = job.get("steps")
        if not isinstance(steps, list) or not steps:
            errors.append(f"{source}: job '{job_name}' must define non-empty steps")
            continue

        for index, step in enumerate(steps, start=1):
            prefix = f"{source}: job '{job_name}' step {index}"
            if not isinstance(step, dict):
                errors.append(f"{prefix} must be a mapping")
                continue

            if not step.get("run") and not step.get("uses"):
                errors.append(f"{prefix} needs either 'run' or 'uses'")

            action = step.get("uses")
            if action and not action.startswith("./"):
                if "@" not in action:
                    errors.append(f"{prefix} action '{action}' is not version-pinned")
                else:
                    ref = action.rsplit("@", maxsplit=1)[1].lower()
                    if ref in {"main", "master", "latest"}:
                        errors.append(
                            f"{prefix} action '{action}' uses a floating ref"
                        )

    return errors


def validate_workflow_file(path: Path) -> list[str]:
    """Parse and validate one workflow file."""
    try:
        # BaseLoader keeps the GitHub trigger key as a string. YAML 1.1
        # otherwise treats it as a boolean in some parsers.
        document = yaml.load(path.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)
    except (OSError, yaml.YAMLError) as exc:
        return [f"{path.relative_to(ROOT)}: cannot parse workflow: {exc}"]

    return validate_document(document, str(path.relative_to(ROOT)))


def main() -> int:
    workflow_files = sorted(
        [*WORKFLOW_DIR.rglob("*.yml"), *WORKFLOW_DIR.rglob("*.yaml")]
    )
    if not workflow_files:
        print("ERROR: no workflow YAML files found")
        return 1

    errors = [
        error
        for workflow_file in workflow_files
        for error in validate_workflow_file(workflow_file)
    ]

    if errors:
        print("\n".join(f"ERROR: {error}" for error in errors))
        return 1

    print(f"Validated {len(workflow_files)} workflow file(s) successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
