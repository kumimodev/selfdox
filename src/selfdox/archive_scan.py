"""Optional trufflehog archive/binary scan stage (OSS-first: no custom archive parsing).

Runs ``trufflehog filesystem <paths> --json --no-update`` on archive and binary files only
(trufflehog unpacks archives itself) and maps results into ``Finding`` with
``metadata["source"] == "trufflehog"``. If the binary is absent the stage is skipped with an
info note and never fails the scan.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Callable

from .config import Config
from .models import Finding
from .oss_runners import _relativize, safe_redacted
from .rules_engine import is_archive_path, is_likely_binary

BINARY = "trufflehog"
SKIP_NOTE = "trufflehog not installed: archive/binary scan skipped"
STAGE_NAME = "trufflehog-archive"
HISTORY_STAGE_NAME = "trufflehog-history"
HISTORY_SKIP_NOTE = "trufflehog not installed: full-history scan skipped (NOT a clean pre-publish result)"


def archive_scan_config(config: Config) -> dict[str, Any]:
    return config.oss.get("trufflehog_archive") or {}


def is_enabled(config: Config) -> bool:
    """Toggle (default on); the stage still only runs when the binary is on PATH."""
    return bool(archive_scan_config(config).get("enabled", True))


def is_available() -> bool:
    return shutil.which(BINARY) is not None


def _is_candidate(repo_root: Path, rel: str) -> bool:
    path = repo_root / rel
    if not path.is_file():
        return False
    if is_archive_path(rel):
        return True
    try:
        with path.open("rb") as fh:
            return is_likely_binary(fh.read(8192))
    except OSError:
        return False


def parse_trufflehog_json(
    stdout: str,
    repo_root: Path,
    severity: str,
    is_suppressed: Callable[[str, str], bool] | None = None,
    *,
    history: bool = False,
) -> tuple[list[Finding], int]:
    """Map trufflehog JSONL output to findings. Returns (findings, suppressed_count)."""
    findings: list[Finding] = []
    suppressed = 0
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(item, dict) or "DetectorName" not in item:
            continue  # trufflehog log lines, not results
        data = (item.get("SourceMetadata") or {}).get("Data") or {}
        fs_meta = (data.get("Git") if history else data.get("Filesystem")) or {}
        rel = _relativize(str(fs_meta.get("file", "")), repo_root)
        extra: dict[str, Any] = {}
        if history:
            extra = {"commit": str(fs_meta.get("commit", "")), "scope": "history"}
        kind = "history" if history else "archive"
        detector = str(item.get("DetectorName") or "trufflehog-secret")
        snippet = safe_redacted(str(item.get("Redacted") or ""))
        if is_suppressed is not None and is_suppressed(rel, snippet):
            suppressed += 1
            continue
        findings.append(
            Finding(
                checker="trufflehog",
                rule_id=f"{kind}-{detector.lower().replace(' ', '-')}",
                severity=severity,
                file_path=rel,
                line_number=int(fs_meta.get("line", 1) or 1),
                message=f"Possible {detector} key or password in "
                + ("git history" if history else "an archive or binary file") + " (found by TruffleHog)",
                snippet=snippet,
                metadata={
                    "source": "trufflehog",
                    "verified": bool(item.get("Verified", False)),
                    "detector": detector,
                    **extra,
                },
            )
        )
    return findings, suppressed


def run_archive_scan(
    config: Config,
    repo_root: Path,
    files: list[str],
    is_suppressed: Callable[[str, str], bool] | None = None,
) -> tuple[list[Finding], int, str, str | None]:
    """Return (findings, suppressed_count, status, info_note).

    status is one of "disabled", "skipped", "ran". Never raises and never reports an error.
    """
    if not is_enabled(config):
        return [], 0, "disabled", None
    if not is_available():
        return [], 0, "skipped", SKIP_NOTE
    targets = [str(repo_root / f) for f in files if _is_candidate(repo_root, f)]
    if not targets:
        return [], 0, "ran", None
    cfg = archive_scan_config(config)
    cmd = [BINARY, "filesystem", *targets, "--json", "--no-update"]
    if cfg.get("only_verified", False):
        cmd.append("--only-verified")
    else:
        cmd.append("--no-verification")  # verification would send candidates to third-party APIs
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    except OSError as exc:
        return [], 0, "skipped", f"trufflehog archive scan skipped: {exc}"
    if proc.returncode not in (0, 183):
        return [], 0, "skipped", f"trufflehog archive scan skipped (exit {proc.returncode})"
    findings, suppressed = parse_trufflehog_json(
        proc.stdout, repo_root, str(cfg.get("severity", "error")), is_suppressed
    )
    return findings, suppressed, "ran", None


def run_history_scan(
    config: Config,
    repo_root: Path,
    is_suppressed: Callable[[str, str], bool] | None = None,
) -> tuple[list[Finding], int, str, str | None]:
    """Full-history scan: ``trufflehog git file://<repo> --json --no-update`` (all commits/refs).

    Explicit opt-in (``--history``), independent of the archive toggle. Returns
    (findings, suppressed_count, status, info_note); status is "skipped" or "ran".
    Never raises; a missing binary or crash is a non-fatal info note.
    """
    if not is_available():
        return [], 0, "skipped", HISTORY_SKIP_NOTE
    cfg = archive_scan_config(config)
    cmd = [BINARY, "git", f"file://{repo_root}", "--json", "--no-update"]
    if cfg.get("only_verified", False):
        cmd.append("--only-verified")
    else:
        cmd.append("--no-verification")  # verification would send candidates to third-party APIs
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    except OSError as exc:
        return [], 0, "skipped", f"trufflehog history scan skipped: {exc}"
    if proc.returncode not in (0, 183):
        return [], 0, "skipped", f"trufflehog history scan skipped (exit {proc.returncode})"
    findings, suppressed = parse_trufflehog_json(
        proc.stdout, repo_root, str(cfg.get("severity", "error")), is_suppressed, history=True
    )
    return findings, suppressed, "ran", None
