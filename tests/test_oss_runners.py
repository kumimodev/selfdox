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


def test_unconfirmed_trufflehog_guess_warns_but_confirmed_key_blocks() -> None:
    """Benign unit-test mocks: TruffleHog runs unverified, so its lone guesses must not block."""
    from selfdox.models import Finding
    from selfdox.scanner import _merge_duplicate_secrets, _soften_unconfirmed_guesses

    guess = Finding(checker="trufflehog", rule_id="history-box", severity="error", file_path="nb.ipynb",
                    line_number=9, message="Possible Box key or password (found by TruffleHog)", metadata={"verified": False})
    hog = Finding(checker="trufflehog", rule_id="history-github", severity="error", file_path="a.py",
                  line_number=3, message="Possible Github key or password (found by TruffleHog)", metadata={"verified": False})
    builtin = Finding(checker="secrets", rule_id="secret-github-token", severity="error", file_path="a.py",
                      line_number=3, message="GitHub token")
    live = Finding(checker="trufflehog", rule_id="history-stripe", severity="error", file_path="b.py",
                   line_number=1, message="Possible Stripe key or password (found by TruffleHog)", metadata={"verified": True})
    out = _merge_duplicate_secrets(_soften_unconfirmed_guesses([guess, hog, builtin, live]))
    by_rule = {f.rule_id: f.severity for f in out}
    assert by_rule["history-box"] == "warning"
    assert "error" in {by_rule.get("history-github"), by_rule.get("secret-github-token")}
    assert by_rule["history-stripe"] == "error"


def test_scanner_wording_reads_plainly() -> None:
    from selfdox.oss_runners import plain_label

    assert plain_label("Detected a Generic API Key, potentially exposing access to various services") == "Possible API key or password"
    assert plain_label("Identified a Private Key, which may compromise cryptographic security") == "Private Key"
    assert plain_label("Uncovered a GitHub Personal Access Token") == "GitHub Personal Access Token"
    assert plain_label("") == "Possible key or password (found by gitleaks)"
