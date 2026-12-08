"""Conservative workflow auto-remediation with immutable action pins."""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

import yaml
from yaml.nodes import MappingNode, Node, ScalarNode


SHA_RE = re.compile(r"^[0-9a-fA-F]{40}$")
USES_LINE_RE = re.compile(
    r"^(?P<prefix>\s*(?:-\s*)?uses:\s*)(?P<quote>['\"]?)"
    r"(?P<value>[^'\"\s#]+)(?P=quote)(?P<comment>\s+#.*)?"
    r"(?P<newline>\r?\n)?$"
)
WRITE_ALL_RE = re.compile(
    r"^(?P<prefix>\s*permissions:\s*)write-all(?P<tail>\s*(?:#.*)?)(?P<newline>\r?\n)?$"
)


def _request_json(url: str) -> dict:
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "actions-hardening",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, headers=headers)
    try:
        with urlopen(request, timeout=15) as response:
            return json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        raise RuntimeError(
            f"GitHub API returned HTTP {exc.code} while resolving {url}"
        ) from exc
    except (URLError, TimeoutError, UnicodeError, json.JSONDecodeError) as exc:
        raise RuntimeError(f"Could not resolve GitHub reference {url}: {exc}") from exc


def resolve_action_sha(repository: str, tag: str) -> str:
    """Resolve a Git tag, including annotated tags, to its immutable commit SHA."""
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
        raise ValueError(f"unsupported GitHub action repository: {repository!r}")

    encoded_tag = quote(tag, safe="")
    ref_url = (
        f"https://api.github.com/repos/{repository}/git/ref/tags/{encoded_tag}"
    )
    reference = _request_json(ref_url)
    target = reference.get("object", {})

    # GitHub annotated tags point at tag objects; peel them until a commit is found.
    for _ in range(5):
        object_type = target.get("type")
        object_sha = target.get("sha")
        if object_type == "commit" and isinstance(object_sha, str) and SHA_RE.fullmatch(object_sha):
            return object_sha.lower()
        if object_type != "tag" or not isinstance(object_sha, str):
            break
        target = _request_json(
            f"https://api.github.com/repos/{repository}/git/tags/{object_sha}"
        ).get("object", {})

    raise ValueError(
        f"Git ref {repository}@{tag} did not resolve to a commit after tag peeling"
    )


def _pin_action(action: str, resolver: Callable[[str, str], str]) -> tuple[str, str] | None:
    if action.startswith("./") or action.startswith("docker://"):
        return None
    action_path, separator, tag = action.rpartition("@")
    if not separator or not tag or SHA_RE.fullmatch(tag):
        return None

    parts = action_path.split("/")
    if len(parts) < 2:
        return None
    repository = "/".join(parts[:2])
    commit_sha = resolver(repository, tag)
    if not SHA_RE.fullmatch(commit_sha):
        raise ValueError(f"resolver returned an invalid commit SHA for {action!r}")
    return f"{action_path}@{commit_sha.lower()}", tag


def _mapping_entries(node: Node | None) -> list[tuple[str, Node]]:
    if not isinstance(node, MappingNode):
        return []
    return [
        (key.value, value)
        for key, value in node.value
        if isinstance(key, ScalarNode)
    ]


def _mapping_get(node: Node | None, key: str) -> Node | None:
    return next(
        (value for name, value in _mapping_entries(node) if name == key),
        None,
    )


def _requires_default_permissions(source: str) -> bool:
    try:
        root = yaml.compose(source, Loader=yaml.BaseLoader)
    except yaml.YAMLError as exc:
        raise ValueError(f"cannot auto-remediate invalid YAML: {exc}") from exc

    if not isinstance(root, MappingNode) or _mapping_get(root, "permissions") is not None:
        return False

    jobs = _mapping_get(root, "jobs")
    job_entries = _mapping_entries(jobs)
    if not job_entries:
        return False

    # A workflow-level read-only default is safe only when at least one job
    # currently inherits the repository's default token permissions.
    return any(_mapping_get(job, "permissions") is None for _, job in job_entries)


@dataclass(slots=True)
class FixReport:
    changed_files: list[str] = field(default_factory=list)
    pinned_actions: int = 0
    permission_changes: int = 0
    manual_items: list[str] = field(default_factory=list)


def fix_workflow_file(
    path: str | Path,
    resolver: Callable[[str, str], str] = resolve_action_sha,
) -> FixReport:
    """Pin action tags and apply safe, deterministic permission defaults."""
    workflow_path = Path(path)
    source = workflow_path.read_text(encoding="utf-8")
    original = source
    report = FixReport()

    updated_lines: list[str] = []
    for line_number, line in enumerate(source.splitlines(keepends=True), start=1):
        match = USES_LINE_RE.match(line)
        if not match:
            updated_lines.append(line)
            continue

        action = match.group("value")
        pinned = _pin_action(action, resolver)
        if pinned is None:
            if action.startswith("docker://") and "@sha256:" not in action:
                report.manual_items.append(
                    f"{workflow_path}:{line_number}: Docker action requires an OCI digest"
                )
            updated_lines.append(line)
            continue

        new_action, version_tag = pinned
        if new_action == action:
            updated_lines.append(line)
            continue

        prefix = match.group("prefix")
        quote_char = match.group("quote")
        comment = match.group("comment") or ""
        newline = match.group("newline") or ""
        preserved_comment = comment.strip()
        suffix = f" # {version_tag}"
        if preserved_comment and not preserved_comment.lower().startswith(
            f"# {version_tag}".lower()
        ):
            suffix += f" {preserved_comment}"
        updated_lines.append(
            f"{prefix}{quote_char}{new_action}{quote_char}{suffix}{newline}"
        )
        report.pinned_actions += 1

    source = "".join(updated_lines)

    # Downgrade only the unambiguous broad write-all shorthand. Scoped write
    # permissions are retained because a release/publish job may require them.
    permission_lines: list[str] = []
    for line in source.splitlines(keepends=True):
        match = WRITE_ALL_RE.match(line)
        if match:
            permission_lines.append(
                f"{match.group('prefix')}read-all{match.group('tail')}"
                f"{match.group('newline') or ''}"
            )
            report.permission_changes += 1
        else:
            permission_lines.append(line)
    source = "".join(permission_lines)

    if _requires_default_permissions(source):
        lines = source.splitlines(keepends=True)
        on_index = next(
            (index for index, line in enumerate(lines) if re.match(r"^on\s*:", line)),
            None,
        )
        if on_index is None:
            report.manual_items.append(
                f"{workflow_path}: could not locate the top-level on: block to add permissions"
            )
        else:
            insert_at = len(lines)
            for index in range(on_index + 1, len(lines)):
                candidate = lines[index]
                if candidate.strip() and not candidate.lstrip().startswith("#") and not candidate[0].isspace():
                    insert_at = index
                    break
            block = ["permissions:\n", "  contents: read\n", "\n"]
            lines[insert_at:insert_at] = block
            source = "".join(lines)
            report.permission_changes += 1

    if source != original:
        workflow_path.write_text(source, encoding="utf-8")
        report.changed_files.append(workflow_path.as_posix())
    return report


def fix_paths(
    paths: list[str | Path],
    resolver: Callable[[str, str], str] = resolve_action_sha,
) -> FixReport:
    """Apply fixes to workflow files, returning aggregate remediation counts."""
    files: set[Path] = set()
    for item in paths:
        path = Path(item)
        if path.is_symlink():
            continue
        if path.is_file() and path.suffix.lower() in {".yml", ".yaml"}:
            files.add(path)
        elif path.is_dir():
            files.update(
                candidate
                for candidate in path.rglob("*")
                if not candidate.is_symlink()
                and candidate.is_file()
                and candidate.suffix.lower() in {".yml", ".yaml"}
            )
        elif not path.exists():
            raise FileNotFoundError(f"workflow path does not exist: {path}")

    report = FixReport()
    for workflow in sorted(files, key=lambda value: value.as_posix()):
        item = fix_workflow_file(workflow, resolver=resolver)
        report.changed_files.extend(item.changed_files)
        report.pinned_actions += item.pinned_actions
        report.permission_changes += item.permission_changes
        report.manual_items.extend(item.manual_items)
    return report
