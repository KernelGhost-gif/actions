"""Static security checks for GitHub Actions workflow YAML."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from .models import Finding


SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
DOCKER_DIGEST_RE = re.compile(r"@sha256:[0-9a-fA-F]{64}$")
INJECTION_RE = re.compile(
    r"\$\{\{\s*github\.(?:event(?:\.[A-Za-z_]\w*)+|head_ref|base_ref)\s*\}\}"
)
CHECKSUM_RE = re.compile(
    r"\b(?:sha256sum\s+-c|shasum\s+-a\s+256\s+-c|Get-FileHash|"
    r"certutil\s+-hashfile)\b",
    re.IGNORECASE,
)
CHECKOUT_RE = re.compile(r"(?:^|/)checkout(?:@|$)", re.IGNORECASE)
DOWNLOAD_ARTIFACT_RE = re.compile(r"(?:^|/)download-artifact(?:@|$)", re.IGNORECASE)


def _entries(node: Node | None) -> list[tuple[str, Node]]:
    if not isinstance(node, MappingNode):
        return []
    values: list[tuple[str, Node]] = []
    for key_node, value_node in node.value:
        if isinstance(key_node, ScalarNode):
            values.append((key_node.value, value_node))
    return values


def _get(node: Node | None, key: str) -> Node | None:
    for candidate, value in _entries(node):
        if candidate == key:
            return value
    return None


def _scalar(node: Node | None) -> str | None:
    if isinstance(node, ScalarNode):
        return node.value
    return None


def _line(node: Node | None, fallback: int = 1) -> int:
    if node is None:
        return fallback
    return node.start_mark.line + 1


def _finding(
    rule_id: str,
    severity: str,
    message: str,
    file: str,
    line: int,
    recommendation: str,
) -> Finding:
    return Finding(rule_id, severity, message, file, max(1, line), recommendation)


def _is_pinned(action: str) -> bool:
    if action.startswith("./"):
        return True
    if action.startswith("docker://"):
        return bool(DOCKER_DIGEST_RE.search(action))
    if "@" not in action:
        return False
    ref = action.rsplit("@", maxsplit=1)[1]
    return bool(SHA_RE.fullmatch(ref))


def _has_trigger(on_node: Node | None, trigger: str) -> bool:
    if isinstance(on_node, MappingNode):
        return any(key == trigger for key, _ in _entries(on_node))
    if isinstance(on_node, SequenceNode):
        return any(_scalar(item) == trigger for item in on_node.value)
    return False


def _permission_findings(
    permission_node: Node | None, file: str, scope: str
) -> list[Finding]:
    results: list[Finding] = []
    if isinstance(permission_node, ScalarNode):
        if permission_node.value.lower() == "write-all":
            results.append(
                _finding(
                    "token_write_all",
                    "high",
                    f"{scope} grants write-all permissions to GITHUB_TOKEN.",
                    file,
                    _line(permission_node),
                    "Replace write-all with the smallest explicit permission map required by the job.",
                )
            )
        return results

    for permission, value_node in _entries(permission_node):
        value = (_scalar(value_node) or "").lower()
        if value == "write":
            results.append(
                _finding(
                    "token_write_permission",
                    "medium",
                    f"{scope} grants {permission}: write.",
                    file,
                    _line(value_node),
                    "Grant write access only to the job that needs it, and keep unrelated scopes at none or read.",
                )
            )
    return results


def _step_nodes(job_node: Node) -> Iterable[Node]:
    steps_node = _get(job_node, "steps")
    if isinstance(steps_node, SequenceNode):
        yield from steps_node.value


def scan_workflow(path: str | Path) -> list[Finding]:
    """Analyze a single workflow file and return deterministic findings."""
    workflow_path = Path(path)
    source_name = workflow_path.as_posix()
    try:
        source = workflow_path.read_text(encoding="utf-8")
        root_node = yaml.compose(source, Loader=yaml.BaseLoader)
        document = yaml.load(source, Loader=yaml.BaseLoader)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        mark = getattr(exc, "problem_mark", None)
        line = mark.line + 1 if mark is not None else 1
        return [
            _finding(
                "workflow_invalid_yaml",
                "high",
                f"Workflow YAML could not be parsed: {exc}",
                source_name,
                line,
                "Fix the YAML syntax before relying on this workflow.",
            )
        ]

    if not isinstance(document, dict) or not isinstance(root_node, MappingNode):
        return [
            _finding(
                "workflow_invalid_document",
                "high",
                "Workflow root must be a YAML mapping.",
                source_name,
                1,
                "Use a mapping containing workflow triggers and a jobs mapping.",
            )
        ]

    findings: list[Finding] = []
    on_node = _get(root_node, "on")
    jobs_node = _get(root_node, "jobs")
    top_permissions = _get(root_node, "permissions")
    job_nodes = _entries(jobs_node)

    job_permissions = [_get(job_node, "permissions") for _, job_node in job_nodes]
    if top_permissions is None and not job_permissions or (
        top_permissions is None and any(item is None for item in job_permissions)
    ):
        findings.append(
            _finding(
                "token_permissions_not_declared",
                "medium",
                "Workflow does not declare explicit GITHUB_TOKEN permissions for every job.",
                source_name,
                _line(_get(root_node, "jobs") or root_node),
                "Declare top-level least-privilege permissions, then add narrower job-level permissions where needed.",
            )
        )
    findings.extend(_permission_findings(top_permissions, source_name, "Workflow"))
    for job_name, job_node in job_nodes:
        findings.extend(
            _permission_findings(
                _get(job_node, "permissions"), source_name, f"Job {job_name!r}"
            )
        )

    is_pull_request_target = _has_trigger(on_node, "pull_request_target")

    for job_name, job_node in job_nodes:
        steps = list(_step_nodes(job_node))
        has_download = False
        download_line = 1
        has_checksum_verification = False

        for step_node in steps:
            uses_node = _get(step_node, "uses")
            uses = _scalar(uses_node)
            if uses:
                if not _is_pinned(uses):
                    findings.append(
                        _finding(
                            "action_ref_not_pinned",
                            "medium",
                            f"Action reference {uses!r} is not pinned to an immutable commit SHA.",
                            source_name,
                            _line(uses_node),
                            "Pin the action to its full 40-character commit SHA and retain the upstream version in a comment.",
                        )
                    )

                if DOWNLOAD_ARTIFACT_RE.search(uses):
                    has_download = True
                    download_line = _line(uses_node)

                if is_pull_request_target and CHECKOUT_RE.search(uses):
                    with_node = _get(step_node, "with")
                    ref_node = _get(with_node, "ref")
                    ref_value = _scalar(ref_node) or ""
                    if re.search(
                        r"github\.(?:event\.pull_request\.head|head_ref)|refs/pull/",
                        ref_value,
                    ):
                        findings.append(
                            _finding(
                                "pull_request_target_checkout_untrusted",
                                "high",
                                f"Job {job_name!r} checks out pull-request-controlled code in a pull_request_target workflow.",
                                source_name,
                                _line(ref_node),
                                "Do not check out or execute the fork's head under pull_request_target. Use pull_request for untrusted code, or split privileged metadata work from an unprivileged build.",
                            )
                        )

            run_node = _get(step_node, "run")
            run_value = _scalar(run_node) or ""
            checksum_match = CHECKSUM_RE.search(run_value)
            if checksum_match:
                has_checksum_verification = True

            injection_match = INJECTION_RE.search(run_value)
            if injection_match:
                line = _line(run_node) + run_value[: injection_match.start()].count("\n")
                findings.append(
                    _finding(
                        "github_context_script_injection",
                        "high",
                        "A github.event or branch context is interpolated directly into a shell script.",
                        source_name,
                        line,
                        "Pass untrusted context through an intermediate environment variable and quote it as data; validate values before use.",
                    )
                )

        if has_download and not has_checksum_verification:
            findings.append(
                _finding(
                    "artifact_without_integrity_check",
                    "medium",
                    f"Job {job_name!r} downloads an artifact without a checksum verification step.",
                    source_name,
                    download_line,
                    "Publish a SHA-256 manifest with the artifact and verify it before consuming or executing downloaded files.",
                )
            )

    return sorted(
        findings,
        key=lambda item: (item.file, item.line, item.rule_id, item.message),
    )


def scan_paths(paths: Iterable[str | Path]) -> list[Finding]:
    """Scan workflow files in the supplied files or directories."""
    workflow_files: set[Path] = set()
    for item in paths:
        path = Path(item)
        if path.is_symlink():
            continue
        if path.is_file():
            if path.suffix.lower() in {".yml", ".yaml"}:
                workflow_files.add(path)
        elif path.is_dir():
            workflow_files.update(
                candidate
                for candidate in path.rglob("*")
                if not candidate.is_symlink()
                and candidate.is_file()
                and candidate.suffix.lower() in {".yml", ".yaml"}
            )
        else:
            raise FileNotFoundError(f"workflow path does not exist: {path}")

    findings: list[Finding] = []
    for workflow in sorted(workflow_files, key=lambda value: value.as_posix()):
        findings.extend(scan_workflow(workflow))
    return sorted(
        findings,
        key=lambda item: (item.file, item.line, item.rule_id, item.message),
    )
