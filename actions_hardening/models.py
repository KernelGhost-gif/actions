"""Stable finding model shared by scanners and output formatters."""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    file: str
    line: int
    recommendation: str

    def to_dict(self) -> dict[str, str | int]:
        return asdict(self)
