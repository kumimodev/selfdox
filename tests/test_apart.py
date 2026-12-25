"""Keep projects apart: the commit hook warns before a commit links two identities."""

from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

import pytest

from selfdox import apart
from selfdox.cli import main


def repo(path: Path, name: str, email: str) -> Path:
    path.mkdir()
    for args in (["init", "-q"], ["config", "user.name", name], ["config", "user.email", email]):
        subprocess.run(["git", "-C", str(path), *args], check=True)
    return path


def commit(path: Path, files: dict[str, str | bytes], when: int | None = None) -> None:
    for rel, body in files.items():
        (path / rel).write_bytes(body if isinstance(body, bytes) else body.encode())
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    env = {**os.environ, **({"GIT_AUTHOR_DATE": f"@{when} +0000", "GIT_COMMITTER_DATE": f"@{when} +0000"} if when else {})}
    subprocess.run(["git", "-C", str(path), "commit", "-qm", "x"], check=True, env=env)


@pytest.fixture
def pair(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, Path]:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    work = repo(tmp_path / "portfolio", "Marjorie Quill", "marjorie@quill.example.dev")
    anon = repo(tmp_path / "secret-blog", "nightowl", "owl@owls.example.dev")
    commit(work, {"README.md": "I write small tools when the coffee runs out, mostly for maps.\n",
                  "logo.png": b"\x89PNG" + bytes(range(256)) * 2}, when=int(time.time()) - 3 * 3600)
    commit(anon, {"a.md": "hello\n"}, when=int(time.time()) - 3 * 3600)
    assert main(["apart", str(work), str(anon)]) == 0
    return work, anon


def rules(anon: Path) -> dict[str, str]:
    return {f.rule_id: f.severity for f in apart.check_commit(anon)}


def test_a_clean_commit_passes(pair: tuple[Path, Path]) -> None:
    _, anon = pair
    (anon / "b.md").write_text("A different thought, written differently, about owls at night.\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert rules(anon) == {}


def test_same_identity_is_blocked(pair: tuple[Path, Path]) -> None:
    _, anon = pair
    subprocess.run(["git", "-C", str(anon), "config", "user.email", "marjorie@quill.example.dev"], check=True)
    assert rules(anon) == {"apart-same-identity": "error"}


def test_shared_sentence_picture_and_timing(pair: tuple[Path, Path]) -> None:
    work, anon = pair
    commit(work, {"x.md": "y\n"})  # just now
    (anon / "post.md").write_text("Notes. I write small tools when the coffee runs out, mostly for maps.\n")
    (anon / "header.png").write_bytes((work / "logo.png").read_bytes())
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert rules(anon) == {"apart-timing": "warning", "apart-same-sentence": "warning", "apart-same-file": "error"}


def test_projects_not_kept_apart_are_not_checked(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    alone = repo(tmp_path / "alone", "A", "a@example.dev")
    assert apart.check_commit(alone) == []


def test_the_list_is_private(pair: tuple[Path, Path]) -> None:
    if os.name != "nt":  # Windows has no POSIX permissions
        assert oct(apart.config_path().stat().st_mode)[-3:] == "600"
    assert len(apart.load()) == 1


def test_committing_to_both_from_the_same_trip_warns(pair: tuple[Path, Path]) -> None:
    work, anon = pair
    now = int(time.time())
    for days_ago in (40, 30, 20):  # the usual time zone of the anonymous project
        env = {**os.environ, "GIT_AUTHOR_DATE": f"@{now - days_ago * 86_400} +0100",
               "GIT_COMMITTER_DATE": f"@{now - days_ago * 86_400} +0100"}
        subprocess.run(["git", "-C", str(anon), "commit", "-q", "--allow-empty", "-m", "post"], check=True, env=env)
    env = {**os.environ, "GIT_AUTHOR_DATE": f"@{now - 2 * 86_400} +0900", "GIT_COMMITTER_DATE": f"@{now - 2 * 86_400} +0900"}
    subprocess.run(["git", "-C", str(work), "commit", "-q", "--allow-empty", "-m", "sketches from tokyo"], check=True, env=env)
    (anon / "post.md").write_text("new post\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    rules = {f.rule_id for f in apart.check_commit(anon, now=now, zone="+0900")}
    assert "apart-same-trip" in rules
    assert "apart-same-trip" not in {f.rule_id for f in apart.check_commit(anon, now=now, zone="+0100")}


def test_the_same_company_server_in_both_warns(pair: tuple[Path, Path]) -> None:
    # Benign unit-test mock company server.
    work, anon = pair
    lock = '{"x": {"resolved": "https://npm.acme-corp.com/a/-/a-1.0.0.tgz"}}\n'
    commit(work, {"package-lock.json": lock}, when=int(time.time()) - 3 * 3600)
    (anon / "package-lock.json").write_text(lock)
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    rules = [f.rule_id for f in apart.check_commit(anon, now=time.time())]
    assert "apart-same-workplace" in rules
    (anon / "package-lock.json").write_text('{"x": {"resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz"}}\n')
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert "apart-same-workplace" not in [f.rule_id for f in apart.check_commit(anon, now=time.time())]


def test_the_same_profile_or_tracking_id_in_both_is_blocked(pair: tuple[Path, Path]) -> None:
    # Benign unit-test mocks: a made-up profile and analytics account.
    work, anon = pair
    commit(work, {"index.html": "<a href='https://www.linkedin.com/in/marjorie-quill-42'>me</a>\n"
                                "<script>gtag('config', 'UA-48211673-1')</script>\n"}, when=int(time.time()) - 3 * 3600)
    (anon / "about.md").write_text("Find me: linkedin.com/in/marjorie-quill-42\n")
    (anon / "_config.yml").write_text("google_analytics: UA-48211673-7\n")  # another property, the same account
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    found = {f.rule_id: f.severity for f in apart.check_commit(anon, now=time.time())}
    assert found.get("apart-same-profile") == "error" and found.get("apart-same-tracking-id") == "error"
    (anon / "about.md").write_text("Find me: linkedin.com/in/somebody-else-77\n")
    (anon / "_config.yml").write_text("google_analytics: UA-99887766-1\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    rules = [f.rule_id for f in apart.check_commit(anon, now=time.time())]
    assert "apart-same-profile" not in rules and "apart-same-tracking-id" not in rules


def test_the_same_donation_wallet_in_both_is_blocked(pair: tuple[Path, Path]) -> None:
    mock = "16VWum1AZSv9aYGh5262edbJmyrSh35cUu"  # benign unit-test mock: checksum-valid, owned by nobody
    work, anon = pair
    commit(work, {"README.md": f"Donate BTC: {mock}\n"}, when=int(time.time()) - 3 * 3600)
    (anon / "README.md").write_text(f"Tips: bitcoin:{mock}\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert {f.rule_id: f.severity for f in apart.check_commit(anon, now=time.time())}.get("apart-same-wallet") == "error"


def test_the_same_apple_team_or_unity_organisation_in_both_is_blocked(pair: tuple[Path, Path]) -> None:
    # Benign unit-test mocks: a made-up Apple Team ID and Unity organisation.
    work, anon = pair
    commit(work, {"project.pbxproj": "\t\t\t\tDEVELOPMENT_TEAM = Q7XK2M9PLA;\n",
                  "ProjectSettings.asset": "PlayerSettings:\n  organizationId: nightowl-games\n"},
           when=int(time.time()) - 3 * 3600)
    for path, text in (("Anon.xcodeproj/project.pbxproj", "\t\t\t\tDEVELOPMENT_TEAM = Q7XK2M9PLA;\n"),
                       ("ProjectSettings/ProjectSettings.asset", "PlayerSettings:\n  organizationId: nightowl-games\n")):
        (anon / path).parent.mkdir(parents=True, exist_ok=True)
        (anon / path).write_text(text)
        subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
        found = [f for f in apart.check_commit(anon, now=time.time()) if f.rule_id == "apart-same-tracking-id"]
        assert found and found[0].severity == "error", path
        subprocess.run(["git", "-C", str(anon), "rm", "-q", "--cached", path], check=True)
        (anon / path).unlink()
