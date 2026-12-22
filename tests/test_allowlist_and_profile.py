"""Tests for allowlist.yaml triage and per-stage timing output."""

from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest

from selfdox.allowlist import (
    AllowlistError,
    load_allowlist,
    parse_allowlist,
    snippet_hash,
)
from selfdox.cli import main
from selfdox.config import load_config
from selfdox.models import Finding, ScanResult, ScanStats
from selfdox.reporters import format_text
from selfdox.scanner import Scanner

SNIPPET = "host = 192.168.50.10"


def _finding(**kw) -> Finding:
    base = dict(
        checker="custom", rule_id="homelab-ip", severity="error",
        file_path="docs/net.md", line_number=3, message="leak", snippet=SNIPPET,
    )
    base.update(kw)
    return Finding(**base)


def _doc(**entry) -> dict:
    e = {"rule_id": "homelab-ip", "path": "docs/**", "pattern": r"192\.168", "reason": "example"}
    e.update(entry)
    return {"version": 1, "entries": [e]}


def test_valid_pattern_and_hash_entries_suppress() -> None:
    al = parse_allowlist({"version": 1, "entries": [
        {"rule_id": "homelab-ip", "path": "docs/**", "pattern": r"192\.168", "reason": "r"},
        {"rule_id": "other", "path": "a.py", "hash": snippet_hash(SNIPPET), "reason": "r"},
    ]})
    kept, n, warns = al.apply(
        [_finding(), _finding(rule_id="other", file_path="a.py"), _finding(file_path="src/x.py")]
    )
    assert n == 2 and warns == []
    assert [f.file_path for f in kept] == ["src/x.py"]  # path glob must match


def test_wrong_rule_or_pattern_not_suppressed() -> None:
    al = parse_allowlist(_doc(pattern="nomatch"))
    kept, n, _ = al.apply([_finding()])
    assert n == 0 and len(kept) == 1
    al = parse_allowlist(_doc())
    kept, n, _ = al.apply([_finding(rule_id="different")])
    assert n == 0


@pytest.mark.parametrize(
    "mutation, message",
    [
        ({"rule_id": ""}, "'rule_id' is required"),
        ({"path": None}, "'path' is required"),
        ({"reason": "  "}, "'reason' is required"),
        ({"pattern": "([", "hash": None}, "not a valid regex"),
        ({"hash": "abc"}, "64-char hex sha256"),
        ({"expires_at": "soon"}, "YYYY-MM-DD"),
        ({"bogus": 1}, "unknown key 'bogus'"),
    ],
)
def test_invalid_entries_have_clear_errors(mutation, message) -> None:
    doc = _doc(**mutation)
    doc["entries"][0] = {k: v for k, v in doc["entries"][0].items() if v is not None}
    with pytest.raises(AllowlistError) as exc:
        parse_allowlist(doc)
    assert message in str(exc.value)
    assert "entries[0]" in str(exc.value)


def test_requires_pattern_or_hash_and_valid_top_level() -> None:
    doc = _doc()
    del doc["entries"][0]["pattern"]
    with pytest.raises(AllowlistError, match="at least one of 'pattern' or 'hash'"):
        parse_allowlist(doc)
    with pytest.raises(AllowlistError, match="'version' must be 1"):
        parse_allowlist({"version": 2, "entries": []})
    with pytest.raises(AllowlistError, match="unknown top-level key 'extra'"):
        parse_allowlist({"version": 1, "extra": 1})
    with pytest.raises(AllowlistError, match="top level must be a mapping"):
        parse_allowlist(["x"])


def test_all_errors_reported_together() -> None:
    with pytest.raises(AllowlistError) as exc:
        parse_allowlist({"version": 1, "entries": [{}, {"rule_id": "a"}]})
    assert "entries[0]" in str(exc.value) and "entries[1]" in str(exc.value)


def test_expired_entry_does_not_suppress_and_warns() -> None:
    al = parse_allowlist(_doc(expires_at="2026-01-01"))
    kept, n, warns = al.apply([_finding()], today=date(2026, 6, 1))
    assert n == 0 and len(kept) == 1
    assert len(warns) == 1 and "expired 2026-01-01" in warns[0]
    # Not yet expired (and expiry day itself is still valid)
    kept, n, warns = al.apply([_finding()], today=date(2026, 1, 1))
    assert n == 1 and warns == []


def test_load_allowlist_yaml_date_and_bad_yaml(tmp_path: Path) -> None:
    p = tmp_path / "allowlist.yaml"
    p.write_text(
        "version: 1\nentries:\n  - rule_id: r\n    path: '*'\n    pattern: x\n"
        "    reason: why\n    expires_at: 2099-12-31\n",
        encoding="utf-8",
    )
    assert load_allowlist(p).entries[0].expires_at == date(2099, 12, 31)
    p.write_text("version: [", encoding="utf-8")
    with pytest.raises(AllowlistError, match="invalid YAML"):
        load_allowlist(p)


def _leaky_repo(tmp_path: Path) -> Path:
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs" / "net.md").write_text("server at 192.168.50.10\n", encoding="utf-8")
    return tmp_path


def _scan(root: Path, **kw) -> ScanResult:
    cfg = load_config(repo_root=root)
    scanner = Scanner(
        cfg, run_oss=False, use_cache=False, check_git_identity=False, **kw
    )
    return scanner.scan(root, mode="full")


def test_scanner_applies_allowlist_end_to_end(tmp_path: Path) -> None:
    root = _leaky_repo(tmp_path)
    baseline = _scan(root, use_allowlist=False)
    assert baseline.findings, "fixture should produce a homelab finding"
    rule_id = baseline.findings[0].rule_id
    (root / "allowlist.yaml").write_text(
        f"version: 1\nentries:\n  - rule_id: {rule_id}\n    path: 'docs/**'\n"
        "    pattern: '192\\.168'\n    reason: doc example\n",
        encoding="utf-8",
    )
    result = _scan(root)
    assert not [f for f in result.findings if f.rule_id == rule_id]
    assert result.stats.allowlisted_count >= 1
    assert result.errors == []


def test_scanner_reports_invalid_allowlist_as_tool_error(tmp_path: Path) -> None:
    root = _leaky_repo(tmp_path)
    (root / "allowlist.yaml").write_text("version: 1\nentries:\n  - {rule_id: x}\n", encoding="utf-8")
    result = _scan(root)
    assert result.errors and "entries[0]" in result.errors[0]
    assert result.exit_code().value == 2


def test_scanner_expired_entry_emits_warning_finding(tmp_path: Path) -> None:
    root = _leaky_repo(tmp_path)
    rule_id = _scan(root, use_allowlist=False).findings[0].rule_id
    (root / "allowlist.yaml").write_text(
        f"version: 1\nentries:\n  - rule_id: {rule_id}\n    path: 'docs/**'\n"
        "    pattern: '192'\n    reason: old\n    expires_at: 2020-01-01\n",
        encoding="utf-8",
    )
    result = _scan(root)
    assert any(f.rule_id == "allowlist-expired" and f.severity == "warning" for f in result.findings)
    assert any(f.rule_id == rule_id for f in result.findings)  # no longer suppressed


def test_stage_timings_recorded_and_formatted(tmp_path: Path) -> None:
    result = _scan(_leaky_repo(tmp_path))
    t = result.stats.stage_timings_ns
    assert {"file_selection", "custom_rules"} <= set(t)
    assert all(isinstance(v, int) and v >= 0 for v in t.values())
    assert "Stage timings" not in format_text(result)
    out = format_text(result, profile=True)
    assert "Stage timings (slowest first):" in out and "custom_rules" in out and "ms" in out
    assert "Stage timings" in format_text(result, verbose=True)


def test_stage_timings_roundtrip_json() -> None:
    stats = ScanStats(mode="full", effective_mode="full", target=".", stage_timings_ns={"a": 5})
    assert ScanStats.from_dict(stats.to_dict()).stage_timings_ns == {"a": 5}


def test_cli_profile_flag(tmp_path: Path, capsys) -> None:
    root = _leaky_repo(tmp_path)
    main(["scan", "--target", str(root), "--full", "--no-oss", "--no-cache",
          "--no-git-identity", "--profile"])
    assert "Stage timings (slowest first):" in capsys.readouterr().out
