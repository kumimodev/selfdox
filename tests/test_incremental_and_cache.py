"""Unit tests for incremental git-diff mode, SQLite cache, drift corrector, and parity."""

from __future__ import annotations

import time

from selfdox.cache import ScanCache
from selfdox.config import load_config
from selfdox.scanner import Scanner

from .conftest import REPO_ROOT, TempGitRepo


def test_incremental_staged_diff_scans_only_staged_files(default_config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("clean.py", "x = 1\n")
    temp_git_repo.stage("clean.py")
    temp_git_repo.commit("initial commit")

    # Add an unstaged leak AND a staged clean file -> staged --diff must only scan staged file
    temp_git_repo.write("unstaged_leak.txt", "host = 192.168.88.10\n")
    temp_git_repo.write("staged_clean.py", "y = 2\n")
    temp_git_repo.stage("staged_clean.py")

    scanner = Scanner(default_config, run_oss=False)
    res_clean = scanner.scan(temp_git_repo.root, mode="diff")
    assert res_clean.stats.effective_mode == "diff"
    assert res_clean.stats.files_considered == 1
    assert res_clean.findings == []

    # Now stage the leak -> incremental diff catches it immediately
    temp_git_repo.stage("unstaged_leak.txt")
    res_leak = scanner.scan(temp_git_repo.root, mode="diff")
    assert res_leak.stats.effective_mode == "diff"
    assert len(res_leak.findings) == 1
    assert res_leak.findings[0].file_path == "unstaged_leak.txt"
    assert res_leak.findings[0].rule_id == "homelab-lan-ip"


def test_incremental_base_ref_range_scan_and_parity_with_full(
    default_config, temp_git_repo: TempGitRepo
) -> None:
    temp_git_repo.write("app.py", "VALUE = 42\n")
    temp_git_repo.stage("app.py")
    base_sha = temp_git_repo.commit("base clean commit")

    temp_git_repo.write("deploy.yaml", "endpoint: http://100.88.77.66:8080\n")
    temp_git_repo.write("brand.md", "Links: brand-alpha.example and brand-beta\n")
    temp_git_repo.stage("deploy.yaml", "brand.md")
    temp_git_repo.commit("add leaks")

    diff_scanner = Scanner(default_config, run_oss=False)
    diff_res = diff_scanner.scan(temp_git_repo.root, mode="diff", base_ref=base_sha)

    full_scanner = Scanner(default_config, run_oss=False, use_cache=False)
    full_res = full_scanner.scan(temp_git_repo.root, mode="full")

    # Parity guarantee: diff findings on newly introduced files match full scan exactly
    assert [f.to_dict() for f in diff_res.findings] == [f.to_dict() for f in full_res.findings]
    assert diff_res.stats.files_considered == 2
    assert full_res.stats.files_considered == 3


def test_sqlite_cache_hit_and_rules_fingerprint_invalidation(
    temp_git_repo: TempGitRepo,
) -> None:
    temp_git_repo.write("a.py", "host = '192.168.10.20'\n")
    temp_git_repo.write("b.py", "x = 123\n")
    temp_git_repo.stage("a.py", "b.py")
    temp_git_repo.commit("init")

    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    scanner = Scanner(cfg, run_oss=False, use_cache=True)

    first = scanner.scan(temp_git_repo.root, mode="full")
    assert first.stats.files_scanned == 2
    assert first.stats.files_cached == 0
    assert len(first.findings) == 1

    # Second identical full scan hits SQLite cache for both files and returns same finding
    second = scanner.scan(temp_git_repo.root, mode="full")
    assert second.stats.files_scanned == 0
    assert second.stats.files_cached == 2
    assert [f.to_dict() for f in second.findings] == [f.to_dict() for f in first.findings]

    # Changing a rule invalidates cache automatically via rules_fingerprint
    cfg.raw["homelab_leaks"]["enabled"] = False
    scanner_new = Scanner(cfg, run_oss=False, use_cache=True)
    third = scanner_new.scan(temp_git_repo.root, mode="full")
    assert third.stats.files_scanned == 2
    assert third.stats.files_cached == 0
    assert third.findings == []


def test_rename_across_brand_context_forces_rescan(
    default_config, temp_git_repo: TempGitRepo
) -> None:
    # Start with clean brand-alpha file in brand-alpha/
    temp_git_repo.write("brand-alpha/bio.md", "Author site: https://brand-alpha.example\n")
    temp_git_repo.stage("brand-alpha/bio.md")
    base_sha = temp_git_repo.commit("add brand-alpha bio")

    scanner = Scanner(default_config, run_oss=False, use_cache=True)
    first = scanner.scan(temp_git_repo.root, mode="full")
    assert first.findings == []

    # Rename file into brand-beta/ without editing bytes -> brand context changed!
    (temp_git_repo.root / "brand-beta").mkdir(exist_ok=True)
    temp_git_repo.git("mv", "brand-alpha/bio.md", "brand-beta/bio.md")
    temp_git_repo.commit("move into brand-beta")

    second = scanner.scan(temp_git_repo.root, mode="diff", base_ref=base_sha)
    assert len(second.findings) == 1
    assert second.findings[0].rule_id == "brand-wrong-context:brand-alpha"


def test_corrupted_cache_recovers_gracefully(default_config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("leak.txt", "tailnet = node.tail999.ts.net\n")
    temp_git_repo.stage("leak.txt")
    temp_git_repo.commit("add leak")

    cache_path = temp_git_repo.root / ".git" / "selfdox" / "cache.db"
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    cache_path.write_bytes(b"NOT A VALID SQLITE DATABASE!!!")

    scanner = Scanner(default_config, run_oss=False, use_cache=True)
    result = scanner.scan(temp_git_repo.root, mode="full")
    assert result.errors == []
    assert len(result.findings) == 1
    assert result.findings[0].rule_id == "homelab-tailnet-domain"


def test_drift_corrector_promotes_diff_to_full_scan(
    temp_git_repo: TempGitRepo,
) -> None:
    temp_git_repo.write("old_leak.txt", "192.168.22.33\n")
    temp_git_repo.stage("old_leak.txt")
    temp_git_repo.commit("commit 1")

    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    cfg.raw["general"]["drift_max_hours"] = 1.0
    scanner = Scanner(cfg, run_oss=False, use_cache=True)
    scanner.scan(temp_git_repo.root, mode="full")

    # Backdate last_full_scan_ts by 2 hours
    cache_path = temp_git_repo.root / ".git" / "selfdox" / "cache.db"
    with ScanCache(cache_path) as cache:
        cache.set_meta("last_full_scan_ts", str(time.time() - 7200))

    # Incremental diff with nothing staged should auto-promote to full scan via drift corrector
    res = scanner.scan(temp_git_repo.root, mode="diff")
    assert res.stats.drift_triggered is True
    assert res.stats.effective_mode == "full"
    assert len(res.findings) == 1


def test_read_only_mode_writes_nothing_to_target(default_config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("hello.py", "print('ok')\n")
    temp_git_repo.stage("hello.py")
    temp_git_repo.commit("init")

    scanner = Scanner(default_config, run_oss=False, read_only=True)
    res = scanner.scan(temp_git_repo.root, mode="full")
    assert res.stats.read_only is True
    assert not (temp_git_repo.root / ".selfdox").exists()


def test_depth1_import_propagation_python_and_js(
    default_config, temp_git_repo: TempGitRepo
) -> None:
    temp_git_repo.write("helper.py", "ENDPOINT = 'http://192.168.50.20:8080'\n")
    temp_git_repo.write("web/cfg.ts", "export const HOST = 'node.tail000000.ts.net';\n")
    temp_git_repo.stage("helper.py", "web/cfg.ts")
    temp_git_repo.commit("add helpers")

    # Stage clean caller files that import the leaky local modules
    temp_git_repo.write("caller.py", "from helper import ENDPOINT\nprint(ENDPOINT)\n")
    temp_git_repo.write("web/app.ts", "import { HOST } from './cfg';\nconsole.log(HOST);\n")
    temp_git_repo.stage("caller.py", "web/app.ts")

    scanner = Scanner(default_config, run_oss=False, use_cache=False)
    res_expanded = scanner.scan(temp_git_repo.root, mode="diff", expand_imports=True)
    assert res_expanded.stats.imports_expanded == 2
    found_files = {f.file_path for f in res_expanded.findings}
    assert found_files == {"helper.py", "web/cfg.ts"}

    # Disabling import expansion only scans the staged caller files
    res_no_expand = scanner.scan(temp_git_repo.root, mode="diff", expand_imports=False)
    assert res_no_expand.stats.imports_expanded == 0
    assert res_no_expand.findings == []


def test_staged_diff_on_unborn_head_initial_commit(
    default_config, temp_git_repo: TempGitRepo
) -> None:
    # No commits exist yet (unborn HEAD); stage one leaky file
    temp_git_repo.write("first.env", "TAILNET=node-a.tail000000.ts.net\n")
    temp_git_repo.stage("first.env")

    scanner = Scanner(default_config, run_oss=False, use_cache=False)
    res = scanner.scan(temp_git_repo.root, mode="diff")
    assert res.stats.effective_mode == "diff"
    assert len(res.findings) == 1
    assert res.findings[0].rule_id == "homelab-tailnet-domain"

