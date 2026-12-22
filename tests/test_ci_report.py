"""What `selfdox audit` writes for CI. Every leak below is a benign unit-test mock (made-up user, host and photo place)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from selfdox.cli import main

MOCK_LEAK = "rsync -a site/ /home/marjorie/backup/\nssh nas.tail1a2b3c.ts.net\n"  # benign unit-test mock


@pytest.fixture
def project(temp_git_repo, monkeypatch) -> Path:
    temp_git_repo.write("deploy.sh", MOCK_LEAK)
    temp_git_repo.write("notes.md", "Draft | with *markup* <b>and</b> `ticks`\n")
    temp_git_repo.stage(".")
    temp_git_repo.commit("first")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(temp_git_repo.root.parent))
    return temp_git_repo.root


def _run(project: Path, tmp_path: Path, *extra: str) -> tuple[int, str, str, dict[str, str]]:
    summary, outputs, sarif = tmp_path / "summary.md", tmp_path / "out.txt", tmp_path / "x.sarif"
    code = main(["audit", str(project), "--no-self", "--private-config", "none", "--fail-on", "none",
                 "--summary", str(summary), "--outputs", str(outputs), "--sarif", str(sarif), *extra])
    values = dict(line.split("=", 1) for line in outputs.read_text(encoding="utf-8").splitlines())
    return code, summary.read_text(encoding="utf-8"), sarif.read_text(encoding="utf-8"), values


def test_outputs_summary_and_sarif(project: Path, tmp_path: Path, capsys) -> None:
    code, summary, sarif, values = _run(project, tmp_path)
    assert code == 0
    assert values["grade"] in "BCDF" and int(values["score"]) < 95
    assert int(values["errors"]) >= 1 and int(values["warnings"]) >= 1
    assert "grade **" in summary and "How to fix" in summary
    assert summary.startswith("## 🔴")  # a problem to fix is red, whatever the letter
    assert "nas.tail1a2b3c.ts.net" in summary
    # Locations are relative: the runner's own folders never appear.
    assert str(tmp_path) not in summary
    # SARIF paths are relative to the workspace, so they land on the right file.
    uris = {r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            for run in json.loads(sarif)["runs"] for r in run["results"]}
    assert "repo/deploy.sh" in uris


def test_dossier_is_opt_in(project: Path, tmp_path: Path) -> None:
    _, summary, _, _ = _run(project, tmp_path)
    assert "What a stranger could write about you" not in summary
    assert "What a stranger can learn from this repository" not in summary
    assert "dossier: true" in summary  # says how to turn it on
    (tmp_path / "summary.md").unlink()
    (tmp_path / "out.txt").unlink()
    _, summary, _, _ = _run(project, tmp_path, "--dossier")
    assert "What a stranger can learn from this repository" in summary


def test_annotations_point_at_the_file(project: Path, capsys) -> None:
    assert main(["audit", str(project), "--no-self", "--private-config", "none", "--fail-on", "none",
                 "--annotations"]) == 0
    out = capsys.readouterr().out
    assert "::error file=repo/deploy.sh,line=2" in out
    assert "How to fix" in out


def test_scanned_text_cannot_inject_markdown() -> None:
    from selfdox.ci_report import _code, _md

    hostile = "a|b `x` <img src=x> [link](http://e.example) $math$ **bold**"
    text = _md(hostile)
    assert "<img" not in text and "|" not in text.replace("\\|", "")
    assert "[link]" not in text and "**" not in text
    assert "`" not in _code("a`b")[1:-1]


def test_json_report_carries_the_real_version(project: Path, capsys) -> None:
    from selfdox import __version__

    main(["audit", str(project), "--no-self", "--private-config", "none", "--fail-on", "none", "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["repositories"][0]["scan"]["version"] == __version__
