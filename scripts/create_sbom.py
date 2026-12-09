"""Generate a CycloneDX 1.5 SBOM for the Actions Hardening toolkit."""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from importlib.metadata import version
from pathlib import Path
from typing import Any

REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
if str(REPOSITORY_ROOT) not in sys.path:
    sys.path.insert(0, str(REPOSITORY_ROOT))

from actions_hardening import __version__


DEPENDENCIES = ("PyYAML", "coverage")


def build_sbom() -> dict[str, Any]:
    """Build a CycloneDX document from installed direct dependencies."""
    components: list[dict[str, str]] = []
    dependency_refs: list[str] = []

    toolkit_ref = f"pkg:generic/actions-hardening@{__version__}"
    components.append(
        {
            "type": "application",
            "bom-ref": toolkit_ref,
            "name": "actions-hardening",
            "version": __version__,
            "purl": toolkit_ref,
        }
    )

    for distribution in DEPENDENCIES:
        installed_version = version(distribution)
        normalized_name = distribution.lower().replace("_", "-")
        purl = f"pkg:pypi/{normalized_name}@{installed_version}"
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": distribution,
                "version": installed_version,
                "purl": purl,
            }
        )
        dependency_refs.append(purl)

    components.sort(key=lambda item: item["name"].lower())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application",
                "bom-ref": toolkit_ref,
                "name": "actions-hardening",
                "version": __version__,
                "purl": toolkit_ref,
            },
        },
        "components": components,
        "dependencies": [
            {
                "ref": toolkit_ref,
                "dependsOn": sorted(dependency_refs),
            },
            *[
                {"ref": dependency, "dependsOn": []}
                for dependency in sorted(dependency_refs)
            ],
        ],
    }


def write_sbom(output: str | Path) -> Path:
    """Write the SBOM as readable JSON."""
    destination = Path(output)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(
        json.dumps(build_sbom(), indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return destination


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate a CycloneDX SBOM.")
    parser.add_argument("--output", type=Path, default=Path("sbom.cdx.json"))
    args = parser.parse_args()
    try:
        destination = write_sbom(args.output)
    except (OSError, LookupError) as exc:
        parser.exit(2, f"ERROR: could not generate SBOM: {exc}\n")
    print(f"Generated CycloneDX SBOM: {destination}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
