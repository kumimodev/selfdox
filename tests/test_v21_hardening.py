"""v2.1 hardening tests: templated subnets, traversal fixtures, git identity audit, private overlays."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

from selfdox import __version__
from selfdox.cli import main
from selfdox.config import ConfigError, load_config
from selfdox.git_identity import GitIdentityChecker
from selfdox.rules_engine import CustomRulesEngine
from selfdox.scanner import Scanner

from .conftest import REPO_ROOT, TempGitRepo


def _ids(findings) -> list[str]:
    return [f.rule_id for f in findings]


# --- templated private subnets -------------------------------------------------------------


@pytest.mark.parametrize(
    "line",
    [
        "ssh user@192.168.50.{host}",
        "ping 192.168.50.X",
        "ping 192.168.50.x",
        "curl http://192.168.50.${HOST}:8080/",
        "url = f'http://10.1.{subnet}.{host}/'",
        "addr=192.168.50.<ip>",
        "fmt = '192.168.50.%d'",
        "range 192.168.50.*",
        "tailscale 100.64.{{ octet }}.{{ host }}",
    ],
)
def test_templated_private_subnets_are_flagged(default_config, line: str) -> None:
    engine = CustomRulesEngine(default_config)
    findings, _ = engine.scan_text("docs/net.md", line + "\n")
    assert any(f.metadata.get("templated") for f in findings), line
    assert any(r.startswith("homelab-") and "ip" in r for r in _ids(findings))


@pytest.mark.parametrize(
    "line",
    [
        "ping 198.51.100.{host}",  # RFC 5737 documentation range
        "ping 203.0.113.X",
        "version 3.x.x.x",
        "use x.x.x.x as a placeholder",
        "Python 3.12.x",
        "see 1.2.3.4.5",
        "ping 8.8.8.{host}",  # public range
    ],
)
def test_templated_safe_or_non_ip_text_is_not_flagged(default_config, line: str) -> None:
    engine = CustomRulesEngine(default_config)
    findings, _ = engine.scan_text("docs/net.md", line + "\n")
    assert findings == []


def test_templated_subnet_respects_inline_suppression(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    findings, suppressed = engine.scan_text(
        "a.md", "ping 192.168.50.{host}  # selfdox:ignore homelab-lan-ip\n"
    )
    assert findings == [] and suppressed == 1


# --- path traversal security payloads ------------------------------------------------------


def test_traversal_payload_in_tests_is_not_flagged(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    text = 'assert reject("session/../../../etc/shadow")\n'
    for rel in ("tests/test_security.py", "pkg/tests/test_x.py", "src/foo.test.ts", "web/__tests__/a.ts"):
        findings, _ = engine.scan_text(rel, text)
        assert findings == [], rel


def test_traversal_payload_outside_tests_and_bare_paths_still_flagged(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    findings, _ = engine.scan_text("src/app.py", 'open("session/../../../etc/shadow")\n')
    assert "homelab-sensitive-path" in _ids(findings)
    findings, _ = engine.scan_text("tests/test_security.py", 'open("/etc/shadow")\n')
    assert "homelab-sensitive-path" in _ids(findings)


# --- git identity audit --------------------------------------------------------------------


def _commit_as(repo: TempGitRepo, name: str, email: str, message: str, fname: str) -> None:
    repo.git("config", "user.name", name)
    repo.git("config", "user.email", email)
    repo.write(fname, fname + "\n")
    repo.stage(fname)
    repo.commit(message)


def test_identity_flags_personal_email_local_domain_and_ai_trailer(default_config, temp_git_repo) -> None:
    _commit_as(temp_git_repo, "Dev", "dev@gmail.com", "feat: a", "a.txt")
    _commit_as(temp_git_repo, "Dev", "dev@workstation.local", "feat: b", "b.txt")
    _commit_as(temp_git_repo, "Dev", "dev@singlelabel", "feat: c", "c.txt")
    _commit_as(
        temp_git_repo, "Dev", "ok@example.com",
        "feat: d\n\nCo-Authored-By: Claude <noreply@anthropic.com>", "d.txt",
    )
    findings = GitIdentityChecker(default_config).check(temp_git_repo.root)
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["identity-personal-email"].severity == "error"
    assert by_rule["identity-ai-trailer"].severity == "warning"
    assert _ids(findings).count("identity-local-domain") == 2
    assert all(f.file_path.startswith("git:") for f in findings)
    assert not any("example.com" in f.snippet and f.rule_id != "identity-ai-trailer" for f in findings)


def test_identity_clean_history_has_no_findings(default_config, temp_git_repo) -> None:
    _commit_as(temp_git_repo, "Dev", "dev@example.com", "feat: clean", "a.txt")
    _commit_as(temp_git_repo, "Bot", "12345+dev@users.noreply.example.net", "feat: clean2", "b.txt")
    assert GitIdentityChecker(default_config).check(temp_git_repo.root) == []


def test_identity_cross_brand_with_repo_brand(temp_git_repo) -> None:
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", repo_brand_override="brand-alpha")
    _commit_as(temp_git_repo, "brand-beta", "1+brand-beta@users.noreply.example.net", "feat", "a.txt")
    findings = GitIdentityChecker(cfg).check(temp_git_repo.root)
    assert _ids(findings) == ["identity-cross-brand"]
    assert findings[0].metadata["foreign_brand"] == "brand-beta"


def test_identity_cross_brand_mixing_without_repo_brand(default_config, temp_git_repo) -> None:
    _commit_as(temp_git_repo, "brand-alpha", "a@example.com", "one", "a.txt")
    _commit_as(temp_git_repo, "brand-beta", "b@example.com", "two", "b.txt")
    findings = GitIdentityChecker(default_config).check(temp_git_repo.root)
    assert _ids(findings) == ["identity-cross-brand"]


def test_identity_blocked_pattern_and_disabled_flag(tmp_path: Path, temp_git_repo) -> None:
    overlay = tmp_path / "priv.yaml"
    overlay.write_text(yaml.safe_dump({"git_identity": {"blocked_patterns": ["secret-uid"]}}))
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", private_config=overlay)
    _commit_as(temp_git_repo, "Dev", "1+secret-uid@users.noreply.example.net", "feat", "a.txt")
    assert _ids(GitIdentityChecker(cfg).check(temp_git_repo.root)) == ["identity-blocked"]
    cfg.raw["git_identity"]["enabled"] = False
    assert GitIdentityChecker(cfg).check(temp_git_repo.root) == []


def test_identity_non_git_directory_returns_nothing(default_config, tmp_path: Path) -> None:
    assert GitIdentityChecker(default_config).check(tmp_path) == []


def test_scanner_full_scan_includes_identity_and_can_skip(default_config, temp_git_repo) -> None:
    _commit_as(temp_git_repo, "Dev", "dev@gmail.com", "feat", "a.txt")
    res = Scanner(default_config, run_oss=False, use_cache=False).scan(
        temp_git_repo.root, mode="full"
    )
    assert "identity-personal-email" in _ids(res.findings)
    res = Scanner(
        default_config, run_oss=False, use_cache=False, check_git_identity=False
    ).scan(temp_git_repo.root, mode="full")
    assert res.findings == []


def test_scanner_range_diff_limits_identity_to_new_commits(default_config, temp_git_repo) -> None:
    _commit_as(temp_git_repo, "Dev", "old@gmail.com", "old", "a.txt")
    base = temp_git_repo.git("rev-parse", "HEAD").stdout.strip()
    _commit_as(temp_git_repo, "Dev", "new@example.com", "new", "b.txt")
    res = Scanner(default_config, run_oss=False, use_cache=False).scan(
        temp_git_repo.root, mode="diff", base_ref=base
    )
    assert "identity-personal-email" not in _ids(res.findings)


# --- private / repo-local overlays ---------------------------------------------------------


def _private(tmp_path: Path) -> Path:
    p = tmp_path / "private-rules.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "homelab_leaks": {
                    "hostnames": [
                        {"rule_id": "homelab-node-hostname", "severity": "error",
                         "pattern": r"(?i)\bsecret-box\b", "message": "private host"}
                    ]
                },
                "brand_separation": {
                    "brands": {"brand-delta": {"display_name": "Delta", "patterns": [r"(?i)\bbrand-delta\b"]}}
                },
            }
        )
    )
    return p


def test_private_config_extends_defaults(tmp_path: Path) -> None:
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", private_config=_private(tmp_path))
    assert {"brand-alpha", "brand-delta"} <= set(cfg.brand_separation["brands"])
    assert len(cfg.homelab_leaks["hostnames"]) >= 4
    assert cfg.overlay_paths == [str((tmp_path / "private-rules.yaml").resolve())]
    engine = CustomRulesEngine(cfg)
    findings, _ = engine.scan_text("a.md", "host secret-box and node-a.tail000000.ts.net\n")
    assert {"homelab-node-hostname", "homelab-tailnet-domain"} <= set(_ids(findings))


def test_private_config_env_var_and_fingerprint(tmp_path: Path, monkeypatch) -> None:
    base = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    monkeypatch.setenv("SELFDOX_PRIVATE_CONFIG", str(_private(tmp_path)))
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    assert "brand-delta" in cfg.brand_separation["brands"]
    assert cfg.rules_fingerprint() != base.rules_fingerprint()


def test_private_config_replace_directive(tmp_path: Path) -> None:
    p = tmp_path / "p.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "replace": ["brand_separation.brands"],
                "brand_separation": {"brands": {"only-one": {"patterns": [r"\bonly-one\b"]}}},
            }
        )
    )
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", private_config=p)
    assert list(cfg.brand_separation["brands"]) == ["only-one"]


def test_missing_private_config_is_an_error(tmp_path: Path) -> None:
    with pytest.raises(ConfigError):
        load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", private_config=tmp_path / "nope.yaml")


def test_repo_local_overlay_extends_exclude_globs(tmp_path: Path) -> None:
    (tmp_path / ".selfdox.yaml").write_text(yaml.safe_dump({"general": {"exclude_globs": ["gen/**"]}}))
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", repo_root=tmp_path)
    assert "gen/**" in cfg.exclude_globs and ".git/**" in cfg.exclude_globs


def test_cli_private_config_flag_and_doctor(tmp_path: Path, capsys) -> None:
    priv = _private(tmp_path)
    target = tmp_path / "t"
    target.mkdir()
    (target / "n.md").write_text("see secret-box\n")
    rc = main(["scan", "--full", "--no-oss", "--read-only", "--target", str(target),
               "--config", str(REPO_ROOT / "tests" / "synthetic-rules.yaml"), "--private-config", str(priv)])
    assert rc == 1 and "secret-box" in capsys.readouterr().out
    rc = main(["scan", "--full", "--no-oss", "--read-only", "--target", str(target),
               "--config", str(REPO_ROOT / "tests" / "synthetic-rules.yaml")])
    assert rc == 0
    assert main(["doctor", "--json", "--config", str(REPO_ROOT / "tests" / "synthetic-rules.yaml"),
                 "--private-config", str(priv)]) == 0
    out = capsys.readouterr().out
    assert str(priv) in out or json.dumps(str(priv))[1:-1] in out


def test_version_matches_package_metadata() -> None:
    assert f'version = "{__version__}"' in (REPO_ROOT / "pyproject.toml").read_text()
