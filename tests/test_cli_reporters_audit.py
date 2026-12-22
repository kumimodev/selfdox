"""CLI end-to-end, reporter format (JSON/SARIF/GHA/Markdown), gate, audit-log, and hook tests."""

from __future__ import annotations

import json
from pathlib import Path

from selfdox.audit import get_audit_log_path
from selfdox.cli import main
from selfdox.models import ExitCode

from .conftest import FIXTURES_DIR, REPO_ROOT, TempGitRepo


def test_cli_scan_exit_codes_0_1_2(tmp_path: Path) -> None:
    cfg = str(REPO_ROOT / "tests" / "synthetic-rules.yaml")

    # 0 = clean
    rc_clean = main(
        [
            "scan",
            "--full",
            "--no-oss",
            "--read-only",
            "--target",
            str(FIXTURES_DIR / "clean"),
            "--config",
            cfg,
        ]
    )
    assert rc_clean == ExitCode.CLEAN

    # 1 = findings
    report_path = tmp_path / "report.json"
    rc_leak = main(
        [
            "scan",
            "--full",
            "--no-oss",
            "--read-only",
            "--target",
            str(FIXTURES_DIR / "leaks"),
            "--config",
            cfg,
            "--report-format",
            "json",
            "--output",
            str(report_path),
            "--quiet",
        ]
    )
    assert rc_leak == ExitCode.FINDINGS
    assert report_path.exists()

    # 2 = tool/config error
    rc_err = main(["scan", "--full", "--config", str(tmp_path / "does-not-exist.yaml")])
    assert rc_err == ExitCode.TOOL_ERROR


def test_cli_report_sarif_gha_markdown_and_gate(tmp_path: Path, capsys) -> None:
    report_json = tmp_path / "scan.json"
    sarif_out = tmp_path / "scan.sarif"
    main(
        [
            "scan",
            "--full",
            "--no-oss",
            "--read-only",
            "--target",
            str(FIXTURES_DIR / "leaks"),
            "--config",
            str(REPO_ROOT / "tests" / "synthetic-rules.yaml"),
            "--report-format",
            "json",
            "--output",
            str(report_json),
            "--quiet",
        ]
    )

    # SARIF 2.1.0 conversion
    rc_sarif = main(["report", "--input", str(report_json), "--format", "sarif", "--output", str(sarif_out)])
    assert rc_sarif == ExitCode.CLEAN
    sarif = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) >= 2

    # GitHub Actions annotations
    capsys.readouterr()
    rc_gha = main(
        [
            "report",
            "--input",
            str(report_json),
            "--format",
            "github-annotations",
            "--pr-number",
            "42",
        ]
    )
    assert rc_gha == ExitCode.CLEAN
    gha_out = capsys.readouterr().out
    assert "::error file=" in gha_out
    assert "PR #42" in gha_out

    # Gate blocks on errors, passes on --fail-on none
    assert main(["gate", "--input", str(report_json), "--fail-on", "error"]) == ExitCode.FINDINGS
    assert main(["gate", "--input", str(report_json), "--fail-on", "none"]) == ExitCode.CLEAN


def test_cli_audit_log_and_verification(temp_git_repo: TempGitRepo, capsys) -> None:
    temp_git_repo.write("init.txt", "ok\n")
    temp_git_repo.stage("init.txt")
    temp_git_repo.commit("init")

    assert main(["audit-log", "--target", str(temp_git_repo.root), "--action", "commit"]) == 0
    assert (
        main(
            [
                "audit-log",
                "--target",
                str(temp_git_repo.root),
                "--action",
                "bypass",
                "--reason",
                "emergency hotfix",
            ]
        )
        == 0
    )

    capsys.readouterr()
    rc = main(["audit-log", "--target", str(temp_git_repo.root), "--verify"])
    assert rc == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["valid"] is True
    assert summary["total_events"] == 2
    assert summary["bypass_events"] == 1

    # Corrupt audit log -> verify returns TOOL_ERROR (2)
    log_path = get_audit_log_path(temp_git_repo.root)
    with log_path.open("a", encoding="utf-8") as fh:
        fh.write("{corrupted json\n")
    assert main(["audit-log", "--target", str(temp_git_repo.root), "--verify"]) == ExitCode.TOOL_ERROR


def test_cli_install_and_uninstall_hooks(temp_git_repo: TempGitRepo) -> None:
    rc_inst = main(["install-hook", "--target", str(temp_git_repo.root), "--type", "pre-commit"])
    assert rc_inst == 0
    hook_file = temp_git_repo.root / ".git" / "hooks" / "pre-commit"
    assert hook_file.exists()
    assert "selfdox managed hook" in hook_file.read_text(encoding="utf-8")

    rc_uninst = main(["uninstall-hook", "--target", str(temp_git_repo.root), "--type", "pre-commit"])
    assert rc_uninst == 0
    assert not hook_file.exists()

    # Non-selfdox hook should NOT be overwritten without --force
    hook_file.write_text("#!/bin/sh\necho custom\n", encoding="utf-8")
    assert (
        main(["install-hook", "--target", str(temp_git_repo.root), "--type", "pre-commit"])
        == ExitCode.TOOL_ERROR
    )
    assert (
        main(["install-hook", "--target", str(temp_git_repo.root), "--type", "pre-commit", "--force"])
        == ExitCode.CLEAN
    )
