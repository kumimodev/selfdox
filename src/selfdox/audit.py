"""Bypass and hook execution audit trail stored in .git/selfdox-bypass.jsonl."""

from __future__ import annotations

import datetime as dt
import getpass
import json
import subprocess
from pathlib import Path
from typing import Any

from .git_diff import get_git_dir, get_head_commit


def _current_branch(repo_root: Path) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--abbrev-ref", "HEAD"],
        capture_output=True,
        text=True, encoding="utf-8", errors="replace",
        check=False,
    )
    return proc.stdout.strip() if proc.returncode == 0 else "unknown"


def get_audit_log_path(repo_root: Path) -> Path:
    git_dir = get_git_dir(repo_root)
    if git_dir is not None:
        return git_dir / "selfdox-bypass.jsonl"
    return repo_root / ".selfdox" / "selfdox-bypass.jsonl"


def append_audit_event(
    repo_root: Path,
    *,
    action: str = "commit",
    reason: str = "",
    bypassed: bool = False,
    findings_count: int = 0,
) -> dict[str, Any]:
    """Append a JSONL audit entry recording a hook execution or bypass."""
    log_path = get_audit_log_path(repo_root)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    entry: dict[str, Any] = {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "action": action,
        "bypassed": bypassed,
        "reason": reason,
        "findings_count": findings_count,
        "branch": _current_branch(repo_root),
        "head": get_head_commit(repo_root) or "unborn",
        "actor": getpass.getuser(),
    }
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
    return entry


def verify_audit_log(repo_root: Path) -> dict[str, Any]:
    """Verify JSONL integrity and summarize audit events."""
    log_path = get_audit_log_path(repo_root)
    if not log_path.exists():
        return {
            "exists": False,
            "path": str(log_path),
            "valid": True,
            "total_events": 0,
            "bypass_events": 0,
            "corrupted_lines": 0,
        }

    total = 0
    bypasses = 0
    corrupted = 0
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
            total += 1
            if obj.get("bypassed"):
                bypasses += 1
        except json.JSONDecodeError:
            corrupted += 1

    return {
        "exists": True,
        "path": str(log_path),
        "valid": corrupted == 0,
        "total_events": total,
        "bypass_events": bypasses,
        "corrupted_lines": corrupted,
    }
