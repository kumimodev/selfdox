"""Unit tests for multi-brand separation custom rules."""

from __future__ import annotations

from selfdox.config import load_config
from selfdox.rules_engine import CustomRulesEngine
from selfdox.scanner import Scanner

from .conftest import FIXTURES_DIR, REPO_ROOT


def test_clean_fixtures_have_zero_findings(default_config) -> None:
    scanner = Scanner(
        default_config, run_oss=False, read_only=True, check_git_identity=False
    )
    result = scanner.scan(FIXTURES_DIR / "clean", mode="full")
    assert result.errors == []
    assert result.findings == [], f"Unexpected findings on clean fixtures: {result.findings}"
    assert result.stats.files_scanned == 4


def test_same_line_cross_brand_contamination(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    leak_file = FIXTURES_DIR / "leaks" / "brand_same_line.md"
    findings, suppressed, skipped = engine.scan_file(leak_file, "brand_same_line.md")
    assert not skipped
    assert suppressed == 0
    rule_ids = [f.rule_id for f in findings]
    assert rule_ids.count("brand-cross-contamination") == 2
    assert all(f.severity == "error" for f in findings)
    brands_sets = [set(f.metadata["brands"]) for f in findings]
    assert {"brand-alpha", "brand-beta"} in brands_sets
    assert {"brand-beta", "brand-gamma"} in brands_sets


def test_file_level_brand_mixing_across_distant_lines(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    leak_file = FIXTURES_DIR / "leaks" / "brand_file_mixing.md"
    findings, _, skipped = engine.scan_file(leak_file, "brand_file_mixing.md")
    assert not skipped
    rule_ids = [f.rule_id for f in findings]
    assert "brand-file-mixing" in rule_ids
    mixing = next(f for f in findings if f.rule_id == "brand-file-mixing")
    assert set(mixing.metadata["brands"]) == {"brand-alpha", "brand-gamma"}
    assert mixing.severity == "error"


def test_foreign_brand_in_path_inferred_context(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    leak_file = FIXTURES_DIR / "leaks" / "brand-beta" / "foreign_brand_alpha_ref.md"
    findings, _, skipped = engine.scan_file(leak_file, "brand-beta/foreign_brand_alpha_ref.md")
    assert not skipped
    rule_ids = [f.rule_id for f in findings]
    assert "brand-wrong-context:brand-alpha" in rule_ids


def test_explicit_repo_brand_override_catches_foreign_brand() -> None:
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml", repo_brand_override="brand-gamma")
    engine = CustomRulesEngine(cfg)
    findings, _ = engine.scan_text("README.md", "Welcome to Brand Gamma Studio!\nFollow @brand-beta for games.")
    rule_ids = [f.rule_id for f in findings]
    assert "brand-wrong-context:brand-beta" in rule_ids
    assert "brand-file-mixing" in rule_ids


def test_inline_ignore_suppresses_brand_finding(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    text = (
        "Cross-link brand-alpha.example and brand-beta  # selfdox:ignore brand-cross-contamination\n"
    )
    findings, suppressed = engine.scan_text("notes.md", text)
    assert suppressed == 1
    assert not any(f.rule_id == "brand-cross-contamination" for f in findings)


def test_allow_paths_exempts_multi_brand_policy_doc() -> None:
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    cfg.raw["brand_separation"]["allow_paths"] = ["docs/brand-policy.md"]
    engine = CustomRulesEngine(cfg)
    findings, _ = engine.scan_text(
        "docs/brand-policy.md",
        "Keep brand-alpha.example, brand-beta, and Brand Gamma (ブランドガンマ) separate.",
    )
    assert findings == []


def test_brand_messages_name_the_word_that_matched() -> None:
    """A brand can count because of a nickname; the warning says which word, so nobody hunts for the brand's name."""
    cfg = load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")
    engine = CustomRulesEngine(cfg)
    findings, _ = engine.scan_text("notes.md", "Thanks to brand-alpha.example and ブランドガンマ for the help.\n")
    msg = next(f.message for f in findings if f.rule_id == "brand-cross-contamination")
    assert "Brand Gamma (from 'ブランドガンマ')" in msg
    assert "Brand Alpha," in msg or msg.rstrip(")").endswith("Brand Alpha")  # its own name is not repeated


def _git(repo, *args, **env):
    import os
    import subprocess
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env={**os.environ, **env})


def _brand_repo(tmp_path, owner: str):
    """A benign unit-test mock repo under github.com/<owner>/, with synthetic brands only."""
    repo = tmp_path / "site"
    repo.mkdir(parents=True)
    _git(repo, "init", "-q")
    _git(repo, "remote", "add", "origin", f"https://github.com/{owner}/site.git")
    rules = (REPO_ROOT / "tests" / "synthetic-rules.yaml").read_text(encoding="utf-8")
    (repo / ".selfdox.yaml").write_text(rules, encoding="utf-8")
    return repo


def test_repo_brand_comes_from_the_owning_account(tmp_path) -> None:
    repo = _brand_repo(tmp_path, "brand-beta")
    assert load_config(repo_root=repo).brand_separation["repo_brand"] == "brand-beta"
    assert load_config(repo_root=_brand_repo(tmp_path / "x", "someone")).brand_separation["repo_brand"] is None
    assert load_config(repo_root=repo, repo_brand_override="none").brand_separation["repo_brand"] is None


def test_own_brand_address_is_not_blocked_but_a_personal_one_is(tmp_path) -> None:
    from selfdox.git_identity import GitIdentityChecker

    repo = _brand_repo(tmp_path, "brand-beta")
    (repo / "a.txt").write_text("a\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    cfg = load_config(repo_root=repo)
    cfg.raw["git_identity"]["blocked_patterns"] = [r"(?i)brand-beta"]
    for email in ("noreply@brand-beta.example", "123+brand-beta@users.noreply.github.com", "brand-beta.fan@gmail.com"):
        _git(repo, "commit", "-q", "--allow-empty", "-m", "benign mock commit", GIT_AUTHOR_NAME="Brand Beta",
             GIT_AUTHOR_EMAIL=email, GIT_COMMITTER_NAME="Brand Beta", GIT_COMMITTER_EMAIL=email)
    blocked = [f.snippet for f in GitIdentityChecker(cfg).check(repo) if f.rule_id == "identity-blocked"]
    assert blocked == ["Brand Beta <brand-beta.fan@gmail.com>"]


def test_commit_check_stops_a_wrong_author_before_the_commit_exists(tmp_path) -> None:
    """Benign unit-test mock: a staged commit by another brand's identity is blocked at commit time."""
    repo = _brand_repo(tmp_path, "brand-beta")
    (repo / "a.txt").write_text("hello\n", encoding="utf-8")
    _git(repo, "add", "a.txt")
    cfg = load_config(repo_root=repo)
    cfg.raw["brand_separation"]["brands"]["brand-alpha"]["patterns"].append(r"(?i)alpha-dev")
    scan = Scanner(cfg, run_oss=False)
    for email, blocked in (("1+alpha-dev@users.noreply.github.com", True), ("1+brand-beta@users.noreply.github.com", False)):
        _git(repo, "config", "user.name", "Someone")
        _git(repo, "config", "user.email", email)
        result = scan.scan(repo, mode="diff")
        hits = [f for f in result.findings if f.rule_id == "identity-cross-brand"]
        assert bool(hits) == blocked, email
        assert all(f.file_path == "git:the commit being made" for f in hits)
