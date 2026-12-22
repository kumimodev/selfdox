"""Core data models and exit-code contract for selfdox v2."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum, IntEnum
from typing import Any

from . import __version__


class ExitCode(IntEnum):
    """Mode-independent exit-code contract.

    0 = clean (or below gate threshold)
    1 = findings detected
    2 = tool / configuration error
    """

    CLEAN = 0
    FINDINGS = 1
    TOOL_ERROR = 2


class Severity(str, Enum):
    """Normalized finding severity."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @classmethod
    def from_str(cls, value: str) -> "Severity":
        normalized = (value or "error").strip().lower()
        if normalized in ("warn", "warning"):
            return cls.WARNING
        if normalized in ("info", "note", "low"):
            return cls.INFO
        return cls.ERROR


@dataclass
class Finding:
    """A single security, brand-separation, or homelab-leak finding."""

    checker: str
    rule_id: str
    severity: str
    file_path: str
    line_number: int
    message: str
    snippet: str = ""
    column: int = 1
    metadata: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.severity = Severity.from_str(self.severity).value
        if len(self.snippet) > 160:
            self.snippet = self.snippet[:157] + "..."

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            checker=str(data.get("checker", "unknown")),
            rule_id=str(data.get("rule_id", "unknown")),
            severity=str(data.get("severity", "error")),
            file_path=str(data.get("file_path", "")),
            line_number=int(data.get("line_number", 1)),
            message=str(data.get("message", "")),
            snippet=str(data.get("snippet", "")),
            column=int(data.get("column", 1)),
            metadata=dict(data.get("metadata") or {}),
        )


@dataclass
class ScanStats:
    """Telemetry and summary counters for a scan execution."""

    mode: str
    effective_mode: str
    target: str
    files_considered: int = 0
    files_scanned: int = 0
    files_cached: int = 0
    files_skipped: int = 0
    imports_expanded: int = 0
    suppressed_count: int = 0
    duration_ms: float = 0.0
    drift_triggered: bool = False
    fallback_reason: str | None = None
    oss_tools_run: list[str] = field(default_factory=list)
    oss_tools_skipped: list[str] = field(default_factory=list)
    read_only: bool = False
    allowlisted_count: int = 0
    stage_timings_ns: dict[str, int] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)
    commits_scanned: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanStats":
        return cls(
            mode=str(data.get("mode", "diff")),
            effective_mode=str(data.get("effective_mode", "diff")),
            target=str(data.get("target", ".")),
            files_considered=int(data.get("files_considered", 0)),
            files_scanned=int(data.get("files_scanned", 0)),
            files_cached=int(data.get("files_cached", 0)),
            files_skipped=int(data.get("files_skipped", 0)),
            imports_expanded=int(data.get("imports_expanded", 0)),
            suppressed_count=int(data.get("suppressed_count", 0)),
            duration_ms=float(data.get("duration_ms", 0.0)),
            drift_triggered=bool(data.get("drift_triggered", False)),
            fallback_reason=data.get("fallback_reason"),
            oss_tools_run=list(data.get("oss_tools_run") or []),
            oss_tools_skipped=list(data.get("oss_tools_skipped") or []),
            read_only=bool(data.get("read_only", False)),
            allowlisted_count=int(data.get("allowlisted_count", 0)),
            stage_timings_ns={str(k): int(v) for k, v in (data.get("stage_timings_ns") or {}).items()},
            notes=list(data.get("notes") or []),
            commits_scanned=int(data.get("commits_scanned", 0)),
        )


@dataclass
class ScanResult:
    """Complete result of a selfdox scan."""

    findings: list[Finding] = field(default_factory=list)
    stats: ScanStats = field(
        default_factory=lambda: ScanStats(mode="diff", effective_mode="diff", target=".")
    )
    errors: list[str] = field(default_factory=list)
    config_path: str | None = None

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.ERROR.value)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.WARNING.value)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == Severity.INFO.value)

    def exit_code(self, fail_on: str = "error") -> ExitCode:
        if self.errors:
            return ExitCode.TOOL_ERROR
        threshold = (fail_on or "error").strip().lower()
        if threshold == "none":
            return ExitCode.CLEAN
        if threshold in ("warn", "warning"):
            if self.error_count > 0 or self.warning_count > 0:
                return ExitCode.FINDINGS
            return ExitCode.CLEAN
        if self.error_count > 0:
            return ExitCode.FINDINGS
        return ExitCode.CLEAN

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": "selfdox",
            "version": __version__,
            "config_path": self.config_path,
            "summary": {
                "total": len(self.findings),
                "errors": self.error_count,
                "warnings": self.warning_count,
                "info": self.info_count,
                "tool_errors": len(self.errors),
            },
            "stats": self.stats.to_dict(),
            "errors": list(self.errors),
            "findings": [f.to_dict() for f in self.findings],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "ScanResult":
        return cls(
            findings=[Finding.from_dict(item) for item in data.get("findings") or []],
            stats=ScanStats.from_dict(data.get("stats") or {}),
            errors=list(data.get("errors") or []),
            config_path=data.get("config_path"),
        )
