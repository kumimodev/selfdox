"""Unit tests for OSS tool wrappers (gitleaks, trufflehog, ruff, semgrep, biome)."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest.mock import patch

from selfdox.models import ExitCode
from selfdox.oss_runners import (
    BiomeRunner,
    GitleaksRunner,
    RuffRunner,
    SemgrepRunner,
    TrufflehogRunner,
)
from selfdox.scanner import Scanner


def _completed(returncode: int, stdout: str = "", stderr: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args=["tool"], returncode=returncode, stdout=stdout, stderr=stderr)


def test_gitleaks_runner_parses_json_findings(tmp_path: Path) -> None:
    payload = [
        {
            "RuleID": "aws-access-token",
            "Description": "AWS Access Token",
            "File": str(tmp_path / "src/config.py"),
            "StartLine": 12,
            "StartColumn": 5,
            "Match": "AKIAIOSFODNN7EXAMPLE",
            "Entropy": 4.2,
        }
    ]
    runner = GitleaksRunner({"enabled": True, "severity": "error"})
    with patch("subprocess.run", return_value=_completed(1, json.dumps(payload))):
        findings, err = runner.run(tmp_path, ["src/config.py"], mode="full")
    assert err is None
    assert len(findings) == 1
    assert findings[0].checker == "gitleaks"
    assert findings[0].rule_id == "aws-access-token"
    assert findings[0].file_path == "src/config.py"
    assert findings[0].line_number == 12


def test_ruff_runner_maps_security_rules_to_error(tmp_path: Path) -> None:
    py_file = tmp_path / "app.py"
    py_file.write_text("eval('1+1')\n", encoding="utf-8")
    payload = [
        {
            "code": "S307",
            "message": "Use of possibly insecure function `eval`",
            "filename": str(py_file),
            "location": {"row": 1, "column": 1},
        },
        {
            "code": "T201",
            "message": "`print` found",
            "filename": str(py_file),
            "location": {"row": 2, "column": 1},
        },
    ]
    runner = RuffRunner({"enabled": True, "severity": "warning", "select": ["S", "T20"], "error_prefixes": ["S"]})
    with patch("subprocess.run", return_value=_completed(1, json.dumps(payload))):
        findings, err = runner.run(tmp_path, ["app.py"], mode="diff")
    assert err is None
    assert len(findings) == 2
    assert findings[0].severity == "error"
    assert findings[1].severity == "warning"


def test_semgrep_trufflehog_biome_runners_parse_outputs(tmp_path: Path) -> None:
    js_file = tmp_path / "index.ts"
    js_file.write_text("const x = 1;\n", encoding="utf-8")

    semgrep_json = {
        "results": [
            {
                "check_id": "javascript.lang.security.audit.eval",
                "path": str(js_file),
                "start": {"line": 1, "col": 7},
                "extra": {"severity": "ERROR", "message": "Avoid eval()", "lines": "eval(input)"},
            }
        ]
    }
    with patch("subprocess.run", return_value=_completed(1, json.dumps(semgrep_json))):
        sg_findings, sg_err = SemgrepRunner({"enabled": True}).run(tmp_path, ["index.ts"], mode="diff")
    assert sg_err is None
    assert len(sg_findings) == 1
    assert sg_findings[0].severity == "error"

    th_line = json.dumps(
        {
            "DetectorName": "GitHub Token",
            "Verified": True,
            "Redacted": "ghp_***",
            "SourceMetadata": {"Data": {"Filesystem": {"file": str(js_file), "line": 3}}},
        }
    )
    with patch("subprocess.run", return_value=_completed(183, th_line + "\n")):
        th_findings, th_err = TrufflehogRunner({"enabled": True}).run(tmp_path, ["index.ts"], mode="diff")
    assert th_err is None
    assert len(th_findings) == 1
    assert th_findings[0].rule_id == "github-token"

    biome_json = {
        "diagnostics": [
            {
                "category": "lint/security/noDangerouslySetInnerHtml",
                "severity": "error",
                "description": "Avoid dangerouslySetInnerHTML",
                "location": {"path": {"file": str(js_file)}},
            }
        ]
    }
    with patch("subprocess.run", return_value=_completed(1, json.dumps(biome_json))):
        bi_findings, bi_err = BiomeRunner({"enabled": True}).run(tmp_path, ["index.ts"], mode="diff")
    assert bi_err is None
    assert len(bi_findings) == 1
    assert bi_findings[0].checker == "biome"


def test_missing_oss_tools_skip_gracefully_or_fail_in_strict_mode(
    default_config, tmp_path: Path
) -> None:
    (tmp_path / "clean.py").write_text("x = 1\n", encoding="utf-8")

    with patch("shutil.which", return_value=None):
        scanner = Scanner(default_config, run_oss=True, strict_oss=False, read_only=True)
        res = scanner.scan(tmp_path, mode="full")
        assert res.exit_code() == ExitCode.CLEAN
        assert "gitleaks" in res.stats.oss_tools_skipped

        strict_scanner = Scanner(default_config, run_oss=True, strict_oss=True, read_only=True)
        strict_res = strict_scanner.scan(tmp_path, mode="full")
        assert strict_res.exit_code() == ExitCode.TOOL_ERROR
        assert any("gitleaks" in err for err in strict_res.errors)
