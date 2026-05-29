"""Data models for drift findings, severity classification, and RFC 6902 JSON Patch operations."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Risk severity classification for configuration drift."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def rank(self) -> int:
        """Return numeric rank for sorting (lower is more severe)."""
        order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
        }
        return order[self]


class DriftOp(str, Enum):
    """RFC 6902-aligned operation type to restore live state back to baseline."""

    ADD = "add"
    REMOVE = "remove"
    REPLACE = "replace"


@dataclass(frozen=True, slots=True)
class JsonPatchOp:
    """Single RFC 6902 JSON Patch operation."""

    op: str
    path: str
    value: Any = None
    has_value: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize to standard RFC 6902 dictionary."""
        data: dict[str, Any] = {"op": self.op, "path": self.path}
        if self.op != "remove" and self.has_value:
            data["value"] = self.value
        return data

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> JsonPatchOp:
        """Deserialize from an RFC 6902 dictionary."""
        if "op" not in raw or "path" not in raw:
            raise ValueError(f"Invalid JSON Patch operation (missing 'op' or 'path'): {raw}")
        has_value = "value" in raw
        return cls(
            op=str(raw["op"]),
            path=str(raw["path"]),
            value=raw.get("value"),
            has_value=has_value,
        )


@dataclass(frozen=True, slots=True)
class DriftFinding:
    """Represents a single structural drift between baseline and live state."""

    path: str
    op: DriftOp
    severity: Severity
    reason: str
    baseline_value: Any = None
    live_value: Any = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding to JSON-compatible dictionary."""
        return {
            "path": self.path,
            "op": self.op.value,
            "severity": self.severity.value,
            "reason": self.reason,
            "baseline_value": self.baseline_value,
            "live_value": self.live_value,
        }

    def to_patch_op(self) -> JsonPatchOp:
        """Convert this finding into a minimal RFC 6902 operation restoring live -> baseline."""
        if self.op == DriftOp.REMOVE:
            return JsonPatchOp(op="remove", path=self.path, has_value=False)
        return JsonPatchOp(op=self.op.value, path=self.path, value=self.baseline_value, has_value=True)


@dataclass(slots=True)
class DriftReport:
    """Aggregated drift report with findings and minimal remediation patch."""

    baseline_source: str
    live_source: str
    findings: list[DriftFinding] = field(default_factory=list)
    patch: list[JsonPatchOp] = field(default_factory=list)

    @property
    def has_drift(self) -> bool:
        """Return True if any drift findings exist."""
        return len(self.findings) > 0

    def summary_counts(self) -> dict[str, int]:
        """Return counts of findings grouped by severity."""
        counts = {sev.value: 0 for sev in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        counts["TOTAL"] = len(self.findings)
        return counts

    def to_dict(self) -> dict[str, Any]:
        """Serialize full drift report to a JSON-compatible dictionary."""
        return {
            "baseline_source": self.baseline_source,
            "live_source": self.live_source,
            "summary": self.summary_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "patch_operations_count": len(self.patch),
        }
