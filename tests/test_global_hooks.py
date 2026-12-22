"""install-hook --global changes git's global settings, so it runs against a throwaway home and git config."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

from selfdox.cli import main


@pytest.fixture
def machine(tmp_path: Path, monkeypatch) -> Path:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    monkeypatch.setenv("SELFDOX_PRIVATE_CONFIG", "none")
    (tmp_path / "home").mkdir()
    return tmp_path


def git(repo: Path, *args: str, check: bool = True, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@users.noreply.github.com",
           "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@users.noreply.github.com"}
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=check, env=env, input=stdin)


def test_every_repository_is_checked_and_own_hooks_still_run(machine: Path) -> None:
    assert main(["install-hook", "--global"]) == 0
    repo = machine / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    own = repo / ".git" / "hooks" / "pre-commit"
    own.write_text("#!/bin/sh\necho ran >> \"$(git rev-parse --git-dir)/own-hook-ran\"\n")
    own.chmod(0o755)
    (repo / "a.md").write_text("hello\n")
    git(repo, "add", "a.md")
    git(repo, "commit", "-qm", "clean")
    assert (repo / ".git" / "own-hook-ran").read_text() == "ran\n"

    (repo / "b.sh").write_text("ssh nas.tail1a2b3c.ts.net\n")
    git(repo, "add", "b.sh")
    blocked = git(repo, "commit", "-qm", "leak", check=False)
    assert blocked.returncode != 0 and "Tailscale hostname" in blocked.stdout + blocked.stderr

    # A leak committed with --no-verify is still caught on push, and the push hook still gets its input.
    git(repo, "commit", "-qm", "leak", "--no-verify")
    subprocess.run(["git", "init", "-q", "--bare", str(machine / "remote.git")], check=True)
    git(repo, "remote", "add", "origin", str(machine / "remote.git"))
    pushed = git(repo, "push", "-q", "origin", "main", check=False)
    assert pushed.returncode != 0 and "Tailscale hostname" in pushed.stdout + pushed.stderr

    assert main(["uninstall-hook", "--global"]) == 0
    assert git(repo, "config", "--global", "--get", "core.hooksPath", check=False).stdout == ""
    assert git(repo, "push", "-q", "origin", "main", check=False).returncode == 0


def test_an_existing_global_setting_is_not_replaced(machine: Path, capsys) -> None:
    subprocess.run(["git", "config", "--global", "core.hooksPath", "/somewhere/else"], check=True)
    assert main(["install-hook", "--global"]) == 2
    assert "--force" in capsys.readouterr().err
    assert main(["uninstall-hook", "--global"]) == 0
    out = subprocess.run(["git", "config", "--global", "core.hooksPath"], capture_output=True, text=True).stdout
    assert out.strip() == "/somewhere/else"


def test_a_commit_message_that_names_your_machine_is_stopped(machine: Path) -> None:
    # Benign unit-test mock hostname. Git's own comment lines in the message are not read.
    repo = machine / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    assert main(["install-hook", "--target", str(repo)]) == 0
    assert (repo / ".git" / "hooks" / "commit-msg").exists()
    (repo / "a.md").write_text("hello\n")
    git(repo, "add", "a.md")
    blocked = git(repo, "commit", "-qm", "deployed to nas.tail1a2b3c.ts.net", check=False)
    assert blocked.returncode != 0 and "Tailscale hostname" in blocked.stdout + blocked.stderr
    # With -F git keeps `#` lines, so they are read; in the editor git strips them, so they are not.
    assert git(repo, "commit", "-q", "-F", "-", stdin="add greeting\n# ssh nas.tail1a2b3c.ts.net\n",
               check=False).returncode != 0
    editor = machine / "editor.sh"
    editor.write_text("#!/bin/sh\n{ echo 'add greeting'; cat \"$1\"; echo '# ssh nas.tail1a2b3c.ts.net'; } > \"$1.new\"\n"
                      "mv \"$1.new\" \"$1\"\n")
    editor.chmod(0o755)
    env = {**os.environ, "GIT_EDITOR": f'sh "{editor.as_posix()}"',  # git's own sh needs forward slashes on Windows
           "GIT_AUTHOR_NAME": "T", "GIT_AUTHOR_EMAIL": "t@users.noreply.github.com",
           "GIT_COMMITTER_NAME": "T", "GIT_COMMITTER_EMAIL": "t@users.noreply.github.com"}
    subprocess.run(["git", "-C", str(repo), "commit", "-q"], check=True, env=env, capture_output=True)
    assert git(repo, "log", "--format=%B").stdout.strip() == "add greeting"


def test_the_global_install_checks_commit_messages_too(machine: Path) -> None:
    assert main(["install-hook", "--global"]) == 0
    repo = machine / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    (repo / "a.md").write_text("hello\n")
    git(repo, "add", "a.md")
    blocked = git(repo, "commit", "-qm", "works on nas.tail1a2b3c.ts.net", check=False)
    assert blocked.returncode != 0 and "Tailscale hostname" in blocked.stdout + blocked.stderr
    assert git(repo, "commit", "-qm", "add greeting", check=False).returncode == 0


def test_hooks_from_before_the_message_check_get_a_reminder(machine: Path) -> None:
    from selfdox.cli import _hooks_installed

    repo = machine / "repo"
    subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
    assert main(["install-hook", "--target", str(repo), "--type", "pre-commit"]) == 0
    assert not _hooks_installed([repo])  # no commit-msg check yet: the audit suggests installing again
    assert main(["install-hook", "--target", str(repo)]) == 0
    assert _hooks_installed([repo])
