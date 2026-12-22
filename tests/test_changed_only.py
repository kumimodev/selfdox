"""Tests for `scan --changed-only` and the SHA-256 cache / `--no-cache` override via the CLI."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from selfdox.cli import build_parser, main

from .conftest import REPO_ROOT, TempGitRepo

CFG = str(REPO_ROOT / "tests" / "synthetic-rules.yaml")
LEAK = "host = 192.168.88.10\n"


def _scan(repo: TempGitRepo, tmp_path: Path, *extra: str) -> tuple[int, dict]:
    out = tmp_path / "report.json"
    rc = main(
        [
            "scan", "--no-oss", "--no-git-identity", "--config", CFG,
            "--target", str(repo.root), "--report-format", "json",
            "--output", str(out), "--quiet", *extra,
        ]
    )
    return rc, json.loads(out.read_text(encoding="utf-8"))


def _stats(report: dict) -> dict:
    return report["stats"]


@pytest.fixture
def repo(temp_git_repo: TempGitRepo) -> TempGitRepo:
    temp_git_repo.write("committed_leak.txt", LEAK)
    temp_git_repo.write("clean.py", "x = 1\n")
    temp_git_repo.stage("committed_leak.txt", "clean.py")
    temp_git_repo.commit("initial")
    return temp_git_repo


def test_changed_only_flag_is_mutually_exclusive_with_full() -> None:
    with pytest.raises(SystemExit):
        build_parser().parse_args(["scan", "--changed-only", "--full"])


def test_changed_only_scans_staged_unstaged_and_untracked(repo, tmp_path) -> None:
    repo.write("staged_leak.txt", LEAK)
    repo.stage("staged_leak.txt")
    repo.write("clean.py", "x = 2\n\nhost = 192.168.88.11\n")  # unstaged modification
    repo.write("untracked_leak.txt", "ip = 192.168.88.12\n")  # untracked

    rc, report = _scan(repo, tmp_path, "--changed-only", "--no-cache", "--no-drift-corrector")
    assert rc == 1
    assert _stats(report)["effective_mode"] == "diff"
    assert _stats(report)["files_considered"] == 3
    assert {f["file_path"] for f in report["findings"]} == {
        "staged_leak.txt", "clean.py", "untracked_leak.txt",
    }


def test_changed_only_skips_unchanged_committed_files(repo, tmp_path) -> None:
    repo.write("new_clean.py", "y = 1\n")
    rc, report = _scan(repo, tmp_path, "--changed-only", "--no-cache", "--no-drift-corrector")
    assert rc == 0
    assert _stats(report)["files_considered"] == 1
    assert report["findings"] == []  # committed_leak.txt is not scanned


def test_plain_diff_ignores_unstaged_but_changed_only_does_not(repo, tmp_path) -> None:
    repo.write("untracked_leak.txt", LEAK)
    _, diff_report = _scan(repo, tmp_path, "--diff", "--no-cache", "--no-drift-corrector")
    assert diff_report["findings"] == []
    _, changed_report = _scan(repo, tmp_path, "--changed-only", "--no-cache", "--no-drift-corrector")
    assert [f["file_path"] for f in changed_report["findings"]] == ["untracked_leak.txt"]


def test_changed_only_ignores_base_ref(repo, tmp_path) -> None:
    base = repo.git("rev-parse", "HEAD").stdout.strip()
    repo.write("untracked_leak.txt", LEAK)
    _, report = _scan(
        repo, tmp_path, "--changed-only", "--base", base, "--no-cache", "--no-drift-corrector"
    )
    assert [f["file_path"] for f in report["findings"]] == ["untracked_leak.txt"]


def test_cache_hit_on_second_run_and_invalidation_on_edit(repo, tmp_path) -> None:
    cache_dir = tmp_path / "cache"
    repo.write("untracked_leak.txt", LEAK)
    args = ("--changed-only", "--cache-dir", str(cache_dir), "--no-drift-corrector")

    _, first = _scan(repo, tmp_path, *args)
    assert _stats(first)["files_cached"] == 0
    assert (cache_dir / "cache.db").exists()

    _, second = _scan(repo, tmp_path, *args)
    assert _stats(second)["files_cached"] == 1  # unchanged -> cache hit
    assert second["findings"] == first["findings"]  # cached findings replayed faithfully

    repo.write("untracked_leak.txt", "ip = 192.168.88.99\n")  # content hash changes
    _, third = _scan(repo, tmp_path, *args)
    assert _stats(third)["files_cached"] == 0
    assert third["findings"][0]["file_path"] == "untracked_leak.txt"
    assert third["findings"] != first["findings"]


def test_no_cache_flag_forces_rescan_and_writes_no_cache(repo, tmp_path) -> None:
    cache_dir = tmp_path / "cache"
    repo.write("untracked_leak.txt", LEAK)
    base = ("--changed-only", "--cache-dir", str(cache_dir), "--no-drift-corrector")

    _scan(repo, tmp_path, *base)  # prime cache
    _, cached = _scan(repo, tmp_path, *base)
    assert _stats(cached)["files_cached"] == 1

    _, fresh = _scan(repo, tmp_path, *base, "--no-cache")
    assert _stats(fresh)["files_cached"] == 0
    assert fresh["findings"] == cached["findings"]


def test_no_cache_does_not_create_cache_db(repo, tmp_path) -> None:
    cache_dir = tmp_path / "cache"
    repo.write("untracked_leak.txt", LEAK)
    _scan(repo, tmp_path, "--changed-only", "--no-cache", "--cache-dir", str(cache_dir))
    assert not (cache_dir / "cache.db").exists()
