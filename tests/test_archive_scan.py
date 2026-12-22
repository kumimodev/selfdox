"""Tests for the optional trufflehog archive/binary stage (mocked; no network, no binary)."""

from __future__ import annotations

import json
import subprocess
import zipfile
from pathlib import Path
from unittest.mock import patch

from selfdox import archive_scan
from selfdox.config import load_config
from selfdox.scanner import Scanner


def _completed(rc: int, out: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["trufflehog"], returncode=rc, stdout=out, stderr="")


def _result(path: str, detector: str = "AWS", redacted: str = "AKIA****") -> str:
    return json.dumps(
        {
            "DetectorName": detector,
            "Verified": False,
            "Redacted": redacted,
            "SourceMetadata": {"Data": {"Filesystem": {"file": path, "line": 3}}},
        }
    )


def _repo(tmp_path: Path) -> Path:
    with zipfile.ZipFile(tmp_path / "bundle.zip", "w") as z:
        z.writestr("inner.txt", "hello")
    (tmp_path / "notes.txt").write_text("plain text\n")
    return tmp_path


def _cfg(tmp_path: Path, extra: dict | None = None):
    cfg = load_config(None)
    if extra:
        cfg.raw["oss"]["trufflehog_archive"] = extra
    return cfg


def test_parse_maps_findings_with_source_and_skips_log_lines(tmp_path: Path) -> None:
    out = "\n".join(
        [
            json.dumps({"level": "info", "msg": "running source"}),
            "not json",
            _result(str(tmp_path / "bundle.zip")),
        ]
    )
    findings, sup = archive_scan.parse_trufflehog_json(out, tmp_path, "error")
    assert sup == 0 and len(findings) == 1
    f = findings[0]
    assert (f.checker, f.rule_id, f.file_path, f.line_number) == (
        "trufflehog",
        "archive-aws",
        "bundle.zip",
        3,
    )
    assert f.metadata["source"] == "trufflehog"


def test_missing_binary_is_skipped_with_note_not_error(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with patch("shutil.which", return_value=None):
        res = Scanner(
            _cfg(repo), run_custom=False, run_oss=True, strict_oss=False, use_cache=False, read_only=True
        ).scan(repo, mode="full")
    assert not res.errors
    assert "trufflehog-archive" in res.stats.oss_tools_skipped
    assert any("not installed" in n for n in res.stats.notes)


def test_disabled_toggle_never_runs(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with patch.object(archive_scan, "is_available", return_value=True), patch(
        "subprocess.run"
    ) as run:
        _, _, status, _ = archive_scan.run_archive_scan(
            _cfg(repo, {"enabled": False}), repo, ["bundle.zip"]
        )
    assert status == "disabled"
    run.assert_not_called()


def test_runs_only_on_archive_or_binary_candidates(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with patch.object(archive_scan, "is_available", return_value=True), patch(
        "subprocess.run", return_value=_completed(183, _result(str(repo / "bundle.zip")))
    ) as run:
        findings, _, status, note = archive_scan.run_archive_scan(
            _cfg(repo), repo, ["bundle.zip", "notes.txt"]
        )
    cmd = run.call_args.args[0]
    assert cmd[:2] == ["trufflehog", "filesystem"]
    assert "--json" in cmd and "--no-update" in cmd
    assert str(repo / "bundle.zip") in cmd and str(repo / "notes.txt") not in cmd
    assert status == "ran" and note is None and len(findings) == 1


def test_crash_exit_code_is_info_skip_not_error(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    with patch.object(archive_scan, "is_available", return_value=True), patch(
        "subprocess.run", return_value=_completed(2)
    ):
        findings, _, status, note = archive_scan.run_archive_scan(_cfg(repo), repo, ["bundle.zip"])
    assert findings == [] and status == "skipped" and "exit 2" in note


def test_scanner_integration_allowlist_and_suppression(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "skip").mkdir()
    with zipfile.ZipFile(repo / "skip" / "other.zip", "w") as z:
        z.writestr("a", "b")
    cfg = _cfg(repo)
    cfg.raw["general"]["exclude_globs"] = list(cfg.raw["general"]["exclude_globs"]) + ["skip/**"]
    out = "\n".join(
        [
            _result(str(repo / "bundle.zip")),
            _result(str(repo / "bundle.zip"), "Slack", "xoxb **** selfdox:ignore"),
            _result(str(repo / "skip" / "other.zip")),
        ]
    )
    with patch("shutil.which", return_value=None), patch.object(
        archive_scan, "is_available", return_value=True
    ), patch("subprocess.run", return_value=_completed(183, out)):
        result = Scanner(
            cfg, run_custom=False, run_oss=True, strict_oss=False, use_cache=False, read_only=True
        ).scan(repo, mode="full")
    tf = [f for f in result.findings if f.metadata.get("source") == "trufflehog"]
    assert [f.file_path for f in tf] == ["bundle.zip"]
    assert result.stats.suppressed_count == 2
    assert "trufflehog-archive" in result.stats.oss_tools_run
    assert not result.errors


def _git_result(path: str, commit: str = "abc123", detector: str = "AWS") -> str:
    return json.dumps(
        {
            "DetectorName": detector,
            "Verified": False,
            "Redacted": "AKIA****",
            "SourceMetadata": {"Data": {"Git": {"file": path, "commit": commit, "line": 7}}},
        }
    )


def test_history_command_and_parse(tmp_path: Path) -> None:
    with patch.object(archive_scan, "is_available", return_value=True), patch(
        "subprocess.run", return_value=_completed(183, _git_result("old/.env"))
    ) as run:
        findings, _, status, note = archive_scan.run_history_scan(_cfg(tmp_path), tmp_path)
    cmd = run.call_args.args[0]
    assert cmd[:3] == ["trufflehog", "git", f"file://{tmp_path}"]
    assert "--json" in cmd and "--no-update" in cmd
    assert status == "ran" and note is None and len(findings) == 1
    f = findings[0]
    assert (f.rule_id, f.file_path, f.line_number) == ("history-aws", "old/.env", 7)
    assert f.metadata["commit"] == "abc123" and f.metadata["source"] == "trufflehog"


def test_history_missing_binary_skips_gracefully(tmp_path: Path) -> None:
    with patch("shutil.which", return_value=None):
        findings, _, status, note = archive_scan.run_history_scan(_cfg(tmp_path), tmp_path)
    assert findings == [] and status == "skipped" and "not installed" in note


def _git_repo(tmp_path: Path) -> Path:
    for c in (["init", "-q"], ["config", "user.name", "T"], ["config", "user.email", "t@example.com"]):
        subprocess.run(["git", "-C", str(tmp_path), *c], check=True)
    (tmp_path / "a.txt").write_text("x\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-qm", "init"], check=True)
    return tmp_path


def test_scanner_history_flag_integration_and_default_off(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    kw = dict(run_custom=False, run_oss=True, strict_oss=False, use_cache=False, read_only=True)
    real_run = subprocess.run
    calls: list[list[str]] = []

    def fake(cmd, *a, **k):
        if cmd and cmd[0] == "trufflehog":
            calls.append(cmd)
            return _completed(183, _git_result("old/.env"))
        return real_run(cmd, *a, **k)

    with patch.object(archive_scan, "is_available", return_value=True), patch(
        "shutil.which", return_value=None
    ), patch("subprocess.run", side_effect=fake):
        off = Scanner(_cfg(repo), **kw).scan(repo, mode="full")
        assert not any(c[1] == "git" for c in calls)
        on = Scanner(_cfg(repo), history=True, **kw).scan(repo, mode="full")
    assert "trufflehog-history" not in off.stats.oss_tools_run
    assert "trufflehog-history" in on.stats.oss_tools_run
    assert [f.rule_id for f in on.findings if f.metadata.get("scope") == "history"] == ["history-aws"]


def test_scanner_history_missing_binary_note_no_error(tmp_path: Path) -> None:
    repo = _git_repo(tmp_path)
    with patch("shutil.which", return_value=None):
        res = Scanner(
            _cfg(repo), history=True, run_custom=False, run_oss=True, strict_oss=False,
            use_cache=False, read_only=True,
        ).scan(repo, mode="full")
    assert not res.errors
    assert "trufflehog-history" in res.stats.oss_tools_skipped
    assert any("full-history" in n for n in res.stats.notes)


def test_trufflehog_redacted_text_is_masked(tmp_path) -> None:
    """Benign unit-test mock: TruffleHog's Redacted field keeps the start of a private key."""
    import json as _json

    from selfdox import archive_scan

    item = {"DetectorName": "PrivateKey", "Verified": False,
            "Redacted": "-----BEGIN PRIVATE KEY-----\nMIIEvgIBADANBgkqhkiGmockmock",
            "SourceMetadata": {"Data": {"Filesystem": {"file": str(tmp_path / "k.pem"), "line": 1}}}}
    findings, _ = archive_scan.parse_trufflehog_json(_json.dumps(item), tmp_path, "error")
    assert findings[0].snippet == "-----BEGIN PRIVATE KEY----- ********"
