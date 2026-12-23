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
