"""Schema-validated ``allowlist.yaml`` for false-positive triage.

Plain YAML, no DSL. Example::

    version: 1
    entries:
      - rule_id: homelab-private-ip
        path: "docs/**"
        pattern: "192\\\\.168\\\\.1\\\\.1"     # regex searched in the finding snippet
        reason: "Documentation example address"
        expires_at: 2027-06-30              # optional (YYYY-MM-DD)
      - rule_id: brand-leak
        path: "src/legacy.py"
        hash: "<sha256 of the finding snippet>"
        reason: "Reviewed in PR #12"

Each entry needs ``rule_id``, ``path``, ``reason`` and at least one of ``pattern`` / ``hash``.
Expired entries stop suppressing findings and are reported as warnings.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import yaml

from .models import Finding
from .rules_engine import matches_any_glob

ALLOWLIST_FILENAME = "allowlist.yaml"
SUPPORTED_VERSION = 1
_TOP_KEYS = {"version", "entries"}
_ENTRY_KEYS = {"rule_id", "path", "pattern", "hash", "reason", "expires_at"}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class AllowlistError(ValueError):
    """Raised when allowlist.yaml is malformed. Message lists every problem found."""


def snippet_hash(snippet: str) -> str:
    """Stable hash users put in ``hash:`` — sha256 of the stripped finding snippet."""
    return hashlib.sha256(snippet.strip().encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AllowlistEntry:
    rule_id: str
    path: str
    reason: str
    pattern: re.Pattern[str] | None = None
    hash: str | None = None
    expires_at: date | None = None

    def is_expired(self, today: date) -> bool:
        return self.expires_at is not None and self.expires_at < today

    def matches(self, finding: Finding) -> bool:
        if self.rule_id != finding.rule_id:
            return False
        if not matches_any_glob(finding.file_path, [self.path]):
            return False
        if self.hash is not None and snippet_hash(finding.snippet) == self.hash:
            return True
        return self.pattern is not None and self.pattern.search(finding.snippet) is not None


@dataclass
class Allowlist:
    entries: list[AllowlistEntry]
    source_path: str | None = None

    def apply(
        self, findings: list[Finding], today: date | None = None
    ) -> tuple[list[Finding], int, list[str]]:
        """Return (kept findings, suppressed count, warnings about expired entries)."""
        today = today or datetime.now(timezone.utc).date()
        active = [e for e in self.entries if not e.is_expired(today)]
        warnings = [
            f"allowlist entry expired {e.expires_at.isoformat()} and is ignored: "  # type: ignore[union-attr]
            f"rule_id={e.rule_id} path={e.path} ({e.reason})"
            for e in self.entries
            if e.is_expired(today)
        ]
        kept: list[Finding] = []
        suppressed = 0
        for f in findings:
            if any(e.matches(f) for e in active):
                suppressed += 1
            else:
                kept.append(f)
        return kept, suppressed, warnings


def _parse_date(value: Any) -> date:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        return date.fromisoformat(value.strip())  # raises ValueError
    raise ValueError("must be a YYYY-MM-DD date")


def parse_allowlist(data: Any, source: str = ALLOWLIST_FILENAME) -> Allowlist:
    errors: list[str] = []
    if not isinstance(data, dict):
        raise AllowlistError(f"{source}: top level must be a mapping with 'version' and 'entries'")
    for key in sorted(set(data) - _TOP_KEYS, key=str):
        errors.append(f"{source}: unknown top-level key '{key}' (allowed: version, entries)")
    if data.get("version") != SUPPORTED_VERSION:
        errors.append(
            f"{source}: 'version' must be {SUPPORTED_VERSION}, got {data.get('version')!r}"
        )
    raw_entries = data.get("entries", [])
    if raw_entries is None:
        raw_entries = []
    if not isinstance(raw_entries, list):
        raise AllowlistError(f"{source}: 'entries' must be a list")

    entries: list[AllowlistEntry] = []
    for i, raw in enumerate(raw_entries):
        where = f"{source}: entries[{i}]"
        if not isinstance(raw, dict):
            errors.append(f"{where}: must be a mapping")
            continue
        n_before = len(errors)
        for key in sorted(set(raw) - _ENTRY_KEYS, key=str):
            errors.append(f"{where}: unknown key '{key}' (allowed: {', '.join(sorted(_ENTRY_KEYS))})")
        for key in ("rule_id", "path", "reason"):
            val = raw.get(key)
            if not isinstance(val, str) or not val.strip():
                errors.append(f"{where}: '{key}' is required and must be a non-empty string")
        pattern_src, hash_val = raw.get("pattern"), raw.get("hash")
        if pattern_src is None and hash_val is None:
            errors.append(f"{where}: at least one of 'pattern' or 'hash' is required")
        compiled: re.Pattern[str] | None = None
        if pattern_src is not None:
            if not isinstance(pattern_src, str) or not pattern_src:
                errors.append(f"{where}: 'pattern' must be a non-empty regex string")
            else:
                try:
                    compiled = re.compile(pattern_src)
                except re.error as exc:
                    errors.append(f"{where}: 'pattern' is not a valid regex: {exc}")
        if hash_val is not None:
            if not isinstance(hash_val, str) or not _SHA256_RE.match(hash_val.lower()):
                errors.append(f"{where}: 'hash' must be a 64-char hex sha256")
            else:
                hash_val = hash_val.lower()
        expires: date | None = None
        if raw.get("expires_at") is not None:
            try:
                expires = _parse_date(raw["expires_at"])
            except ValueError:
                errors.append(
                    f"{where}: 'expires_at' must be a YYYY-MM-DD date, got {raw['expires_at']!r}"
                )
        if len(errors) == n_before:
            entries.append(
                AllowlistEntry(
                    rule_id=raw["rule_id"].strip(),
                    path=raw["path"].strip(),
                    reason=raw["reason"].strip(),
                    pattern=compiled,
                    hash=hash_val,
                    expires_at=expires,
                )
            )
    if errors:
        raise AllowlistError("Invalid allowlist:\n  - " + "\n  - ".join(errors))
    return Allowlist(entries=entries, source_path=source)


def load_allowlist(path: Path) -> Allowlist:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except OSError as exc:
        raise AllowlistError(f"{path}: cannot read allowlist: {exc}") from exc
    except yaml.YAMLError as exc:
        raise AllowlistError(f"{path}: invalid YAML: {exc}") from exc
    if data is None:
        data = {"version": SUPPORTED_VERSION, "entries": []}
    return parse_allowlist(data, source=str(path))


def find_allowlist(repo_root: Path, explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        return explicit
    candidate = repo_root / ALLOWLIST_FILENAME
    return candidate if candidate.is_file() else None
