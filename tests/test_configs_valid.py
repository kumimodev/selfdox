"""The files other projects depend on must stay valid and in step with the code."""

from __future__ import annotations

import re
from pathlib import Path

import yaml

from selfdox import __version__
from selfdox.cli import build_parser
from selfdox.config import load_config

from .conftest import REPO_ROOT


def _yaml(name: str):
    return yaml.safe_load((REPO_ROOT / name).read_text(encoding="utf-8"))


def test_action_and_hook_definitions() -> None:
    action = _yaml("action.yml")
    scripts = [step["run"] for step in action["runs"]["steps"] if "run" in step]
    assert len(scripts) >= 3
    for script in scripts:
        assert "${{" not in script, "inputs must go through env, or they can inject shell commands"
    assert set(action["outputs"]) >= {"grade", "score", "errors", "warnings", "sarif-file"}
    # Actions used inside ours run in every user's workflow: pinned to a full commit, so they cannot change under them.
    for step in action["runs"]["steps"]:
        if "uses" in step:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
    (hook,) = _yaml(".pre-commit-hooks.yaml")
    args = build_parser().parse_args(hook["entry"].split()[1:])
    assert (args.command, args.hook_type) == ("hook", "pre-commit")
    assert "self-check" in _yaml(".github/workflows/ci.yml")["jobs"]


def test_example_rules_load() -> None:
    cfg = load_config(private_config=REPO_ROOT / "custom-rules.example.yaml")
    assert set(cfg.brand_separation["brands"]) == {"brand-alpha", "brand-beta"}


def test_documented_commands_exist() -> None:
    """Every `selfdox ...` line in the docs must parse."""
    parser = build_parser()
    seen = 0
    for doc in [REPO_ROOT / "README.md", *(REPO_ROOT / "docs").glob("*.md")]:
        for block in re.findall(r"```bash\n(.*?)```", doc.read_text(encoding="utf-8"), re.S):
            for line in block.splitlines():
                if line.startswith("selfdox "):
                    parser.parse_args(line.split("#")[0].split()[1:])
                    seen += 1
    assert seen >= 10


def test_docs_pin_the_current_version() -> None:
    for name in ("README.md", "docs/ci.md"):
        pins = re.findall(r"(?:selfdox@v|rev: v)([\d.]+)", (REPO_ROOT / name).read_text(encoding="utf-8"))
        assert pins and set(pins) == {__version__}


def test_detector_list_is_up_to_date() -> None:
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location("detectors_doc", root / "scripts" / "detectors_doc.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    assert (root / "docs" / "detectors.md").read_text(encoding="utf-8") == module.render(), (
        "Run python scripts/detectors_doc.py")
    source = "".join(p.read_text(encoding="utf-8") for p in (root / "src" / "selfdox").glob("*.py"))
    for _, rows in module.FIXED:
        for rule_id, _, _ in rows:
            assert rule_id.split("-", 1)[1] in source, f"{rule_id} is documented but not in the code"
