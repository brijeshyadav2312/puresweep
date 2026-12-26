"""Small data structures shared by inspection, cleaning and the API."""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any, Iterable


# Finding actions
REMOVED = "removed"
KEPT = "kept"

# Severities
HIGH = "high"
MEDIUM = "medium"
LOW = "low"
PROTECTED = "protected"


@dataclass
class Finding:
    """One discoverable piece of metadata (or one protected technical item)."""

    group: str
    name: str
    detail: str = ""
    action: str = REMOVED
    severity: str = MEDIUM
    ai_signal: bool = False
    ai_labels: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Keep the wire format compact.
        if not d["ai_labels"]:
            del d["ai_labels"]
        return d


@dataclass
class Inspection:
    """Result of looking at a file without modifying it."""

    format: str = "Unknown"
    format_key: str = ""
    kind: str = "file"  # image | audio | file
    mime: str = "application/octet-stream"
    engine: str = "native"
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    supported: bool = True
    error: str = ""

    @property
    def removed(self) -> list[Finding]:
        return [f for f in self.findings if f.action == REMOVED]

    @property
    def kept(self) -> list[Finding]:
        return [f for f in self.findings if f.action == KEPT]

    @property
    def metadata_count(self) -> int:
        return len(self.removed)

    @property
    def ai_count(self) -> int:
        return sum(1 for f in self.removed if f.ai_signal)

    @property
    def kept_count(self) -> int:
        return len(self.kept)

    @property
    def already_clean(self) -> bool:
        return self.supported and not self.error and self.metadata_count == 0

    def groups(self) -> list[dict[str, Any]]:
        """Aggregate findings by group for compact UI badges."""
        grouped: dict[str, dict[str, Any]] = {}
        for f in self.findings:
            g = grouped.setdefault(
                f.group,
                {
                    "group": f.group,
                    "count": 0,
                    "removed": 0,
                    "kept": 0,
                    "ai": 0,
                    "high": 0,
                    "examples": [],
                },
            )
            g["count"] += 1
            if f.action == REMOVED:
                g["removed"] += 1
            else:
                g["kept"] += 1
            if f.ai_signal and f.action == REMOVED:
                g["ai"] += 1
            if f.severity == HIGH and f.action == REMOVED:
                g["high"] += 1
            if f.detail and len(g["examples"]) < 2:
                g["examples"].append({"name": f.name, "detail": f.detail})
        return list(grouped.values())

    def to_dict(self) -> dict[str, Any]:
        return {
            "format": self.format,
            "format_key": self.format_key,
            "kind": self.kind,
            "mime": self.mime,
            "engine": self.engine,
            "supported": self.supported,
            "error": self.error,
            "metadata_count": self.metadata_count,
            "ai_count": self.ai_count,
            "kept_count": self.kept_count,
            "already_clean": self.already_clean,
            "groups": self.groups(),
            "findings": [f.to_dict() for f in self.findings],
            "notes": list(self.notes),
        }

    @classmethod
    def from_findings(
        cls,
        *,
        fmt: str,
        format_key: str,
        kind: str,
        mime: str,
        findings: Iterable[Finding],
        engine: str = "native",
        notes: Iterable[str] = (),
    ) -> "Inspection":
        return cls(
            format=fmt,
            format_key=format_key,
            kind=kind,
            mime=mime,
            engine=engine,
            findings=list(findings),
            notes=list(notes),
        )


def finding(
    group: str,
    name: str,
    detail: str = "",
    *,
    action: str = REMOVED,
    severity: str = MEDIUM,
    ai: bool = False,
    ai_labels: list[str] | None = None,
) -> Finding:
    return Finding(
        group=group,
        name=name,
        detail=detail,
        action=action,
        severity=severity,
        ai_signal=bool(ai),
        ai_labels=list(ai_labels or []),
    )
