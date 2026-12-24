"""Shared pytest fixtures for selfdox v2."""

from __future__ import annotations

import subprocess
from dataclasses import dataclass
from pathlib import Path

import pytest

from selfdox.config import Config, load_config

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


@dataclass
class TempGitRepo:
    root: Path

    def git(self, *args: str) -> subprocess.CompletedProcess[str]:
        proc = subprocess.run(
            ["git", "-C", str(self.root), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"git {args} failed: {proc.stderr}"
        return proc

    def write(self, rel_path: str, content: str) -> Path:
        p = self.root / rel_path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content, encoding="utf-8")
        return p

    def stage(self, *rel_paths: str) -> None:
        self.git("add", *rel_paths)

    def commit(self, message: str) -> str:
        self.git("commit", "-m", message)
        return self.git("rev-parse", "HEAD").stdout.strip()


@pytest.fixture
def default_config() -> Config:
    return load_config(explicit_path=REPO_ROOT / "tests" / "synthetic-rules.yaml")


@pytest.fixture
def temp_git_repo(tmp_path: Path) -> TempGitRepo:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    repo = TempGitRepo(root=repo_dir)
    repo.git("init", "-b", "main")
    repo.git("config", "user.name", "Test Engineer")
    repo.git("config", "user.email", "test@example.com")
    return repo


@pytest.fixture(autouse=True)
def isolated_machine(tmp_path_factory, monkeypatch) -> None:
    """Results must not depend on who runs the tests, or on their private rules file."""
    from selfdox import whoami

    home = str(tmp_path_factory.mktemp("home"))
    monkeypatch.setenv("HOME", home)
    monkeypatch.setenv("USERPROFILE", home)  # Windows reads the home folder from here
    monkeypatch.delenv("SELFDOX_PRIVATE_CONFIG", raising=False)
    monkeypatch.setenv("SELFDOX_DEBUG", "1")  # a bug must fail the test, not turn into a note on one file
    monkeypatch.setattr(whoami, "quick_identity", lambda: whoami.Identity())
