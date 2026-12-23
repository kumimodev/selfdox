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


class FakeGitHub:
    """Stands in for the GitHub API: no network in tests."""

    def __init__(self, comments=None, fail: int | None = None):
        self.comments = comments or []
        self.calls: list[tuple[str, str, object]] = []
        self.fail = fail

    def __call__(self, method, url, token, data=None):
        import urllib.error

        self.calls.append((method, url, data))
        if self.fail:
            raise urllib.error.HTTPError(url, self.fail, "no", None, None)
        if method == "GET":
            return self.comments
        return {}


@pytest.fixture
def pr_env(tmp_path: Path, monkeypatch):
    event = tmp_path / "event.json"
    event.write_text(json.dumps({"pull_request": {"number": 7}}), encoding="utf-8")
    for key, value in {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "owner/repo", "GITHUB_EVENT_PATH": str(event),
                       "GITHUB_RUN_ID": "42"}.items():
        monkeypatch.setenv(key, value)


def _comment(project: Path, monkeypatch, fake: FakeGitHub, capsys) -> str:
    from selfdox import ci_report

    monkeypatch.setattr(ci_report, "_request", fake)
    main(["audit", str(project), "--no-self", "--private-config", "none", "--fail-on", "none", "--json", "--pr-comment"])
    return capsys.readouterr().err


def test_pr_comment_added_then_updated(project: Path, pr_env, monkeypatch, capsys) -> None:
    fake = FakeGitHub()
    assert "comment added" in _comment(project, monkeypatch, fake, capsys)
    method, url, data = fake.calls[-1]
    assert method == "POST" and url.endswith("/repos/owner/repo/issues/7/comments")
    assert "How to fix" in data["body"] and "actions/runs/42" in data["body"]
    fake = FakeGitHub(comments=[{"id": 99, "body": "<!-- selfdox-pr-comment -->\nold"}])
    assert "comment updated" in _comment(project, monkeypatch, fake, capsys)
    assert fake.calls[-1][0] == "PATCH" and fake.calls[-1][1].endswith("/issues/comments/99")


def test_pr_comment_from_a_fork_does_not_fail(project: Path, pr_env, monkeypatch, capsys) -> None:
    assert "no permission to comment" in _comment(project, monkeypatch, FakeGitHub(fail=403), capsys)


def test_no_comment_outside_pull_requests(project: Path, monkeypatch, capsys) -> None:
    monkeypatch.delenv("GITHUB_EVENT_PATH", raising=False)
    fake = FakeGitHub()
    assert "not a pull request" in _comment(project, monkeypatch, fake, capsys)
    assert fake.calls == []


def test_clean_project_gets_no_new_comment(tmp_path: Path, pr_env, monkeypatch, capsys, temp_git_repo) -> None:
    temp_git_repo.write("README.md", "Hello\n")
    temp_git_repo.stage(".")
    temp_git_repo.commit("first")
    fake = FakeGitHub()
    assert "nothing found" in _comment(temp_git_repo.root, monkeypatch, fake, capsys)
    assert [c[0] for c in fake.calls] == ["GET"]


def test_summary_wording_without_git_or_errors(tmp_path: Path) -> None:
    folder = tmp_path / "plain folder"
    folder.mkdir()
    (folder / "a.sh").write_text("cd /home/marjorie/x\n", encoding="utf-8")  # benign unit-test mock
    summary = tmp_path / "s.md"
    main(["audit", str(folder), "--no-self", "--private-config", "none", "--fail-on", "none", "--summary", str(summary)])
    text = summary.read_text(encoding="utf-8")
    assert "Nothing that must be fixed" in text and "not a git repository" in text
    assert text.startswith("## 🟡")


def test_many_values_of_one_kind_share_a_row(temp_git_repo, tmp_path: Path, monkeypatch) -> None:
    lines = "".join(f"host{i} = 192.168.56.{i + 10}\n" for i in range(6))  # benign unit-test mock addresses
    temp_git_repo.write("inventory.ini", lines + "backup /home/marjorie/x\n")
    temp_git_repo.stage(".")
    temp_git_repo.commit("first")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(temp_git_repo.root.parent))
    summary = tmp_path / "s.md"
    main(["audit", str(temp_git_repo.root), "--no-self", "--private-config", "none", "--fail-on", "none",
          "--summary", str(summary)])
    text = summary.read_text(encoding="utf-8")
    rows = [line for line in text.splitlines() if "192.168.56." in line]
    assert len(rows) == 1 and "×6" in rows[0] and "more places" in rows[0]
    assert "/home/marjorie" in text  # other kinds keep their own row


def test_annotations_say_when_github_hides_some(temp_git_repo, monkeypatch, capsys) -> None:
    names = "marjorie quentin ottilie barnaby philippa ignatius wilhelmina cornelius araminta bartholomew rosalind ezekiel"
    lines = "".join(f"cd /home/{n}/x\n" for n in names.split())  # benign unit-test mock home folders
    temp_git_repo.write("paths.sh", lines)
    temp_git_repo.stage(".")
    temp_git_repo.commit("first")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(temp_git_repo.root.parent))
    main(["audit", str(temp_git_repo.root), "--no-self", "--private-config", "none", "--fail-on", "none", "--annotations"])
    out = capsys.readouterr().out.splitlines()
    assert sum(line.startswith("::warning ") for line in out) >= 11
    assert out[-1].startswith("::notice title=selfdox::") and "job summary lists every one" in out[-1]


def test_sarif_rules_have_plain_names_help_and_severity() -> None:
    import json as _json

    from selfdox.models import Finding, ScanResult
    from selfdox.reporters import format_sarif

    result = ScanResult()  # benign unit-test mock finding
    result.findings.append(Finding(checker="homelab-guard", rule_id="homelab-lan-ip", severity="warning",
                                   file_path="a.sh", line_number=2, message="Private network address: 192.0.2.4"))
    rule = _json.loads(format_sarif(result))["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["shortDescription"]["text"] == "Private network address"
    assert "192.0.2.4" not in _json.dumps(rule)
    assert rule["properties"]["security-severity"] == "5.0" and "security" in rule["properties"]["tags"]
    assert rule["help"]["text"].startswith("How to fix: ") and rule["helpUri"].endswith("docs/detectors.md")
