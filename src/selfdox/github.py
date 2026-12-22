"""Audit everything your own GitHub account shows the public: repositories, gists and profile.

Uses the GitHub CLI and its login, and only ever lists the signed-in account.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from .ssh_keys import find_keys


class GitHubError(RuntimeError):
    pass


@dataclass
class Account:
    login: str
    user_id: str
    profile: dict[str, str] = field(default_factory=dict)
    gpg_emails: list[str] = field(default_factory=list)
    ssh_keys: list[str] = field(default_factory=list)  # fingerprints of the public keys GitHub shows for the account
    pgp_keys: list[str] = field(default_factory=list)  # long key IDs of the account's GPG keys and subkeys
    repos: list[str] = field(default_factory=list)
    gists: list[str] = field(default_factory=list)
    # (email, name, repository) of your commits in other people's repositories
    elsewhere: list[tuple[str, str, str]] = field(default_factory=list)


def _gh(*args: str) -> str:
    if not shutil.which("gh"):
        raise GitHubError("Install the GitHub CLI (https://cli.github.com) and run `gh auth login` first.")
    proc = subprocess.run(["gh", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if proc.returncode != 0:
        raise GitHubError(proc.stderr.strip() or "gh failed")
    return proc.stdout


def ssh_fingerprints(keys: list[dict[str, object]]) -> list[str]:
    out = []
    for entry in keys:
        for key in find_keys(str(entry.get("key") or "")):
            out.append(key.fingerprint)
    return sorted(set(out))


def load_account(*, include_private: bool = False) -> Account:
    user = json.loads(_gh("api", "user"))
    account = Account(login=user["login"], user_id=str(user["id"]))
    account.profile = {k: str(user[k]) for k in ("name", "email", "blog", "location", "company", "twitter_username")
                       if user.get(k)}
    keys = json.loads(_gh("api", f"users/{account.login}/gpg_keys"))
    account.gpg_emails = sorted({e["email"] for key in keys for e in key.get("emails") or []})
    account.ssh_keys = ssh_fingerprints(
        (json.loads(_gh("api", f"users/{account.login}/keys") or "[]") or [])
        + (json.loads(_gh("api", f"users/{account.login}/ssh_signing_keys") or "[]") or []))
    account.pgp_keys = sorted({str(k.get("key_id") or "").upper() for key in keys for k in [key, *(key.get("subkeys") or [])]}
                              - {""})
    listing = json.loads(_gh("repo", "list", "--limit", "1000", "--source", "--json", "nameWithOwner,visibility,isEmpty"))
    account.repos = [r["nameWithOwner"] for r in listing
                     if not r["isEmpty"] and (include_private or r["visibility"] == "PUBLIC")]
    account.gists = [g["id"] for g in json.loads(_gh("api", "gists?per_page=100")) if g.get("public")]
    account.elsewhere = _commits_elsewhere(account.login)
    return account


def _commits_elsewhere(login: str, pages: int = 3) -> list[tuple[str, str, str]]:
    """Your commits in repositories you do not own. A repository scan never sees these."""
    seen: set[tuple[str, str, str]] = set()
    for page in range(1, pages + 1):
        try:
            data = json.loads(_gh("api", f"search/commits?q=author:{login}&per_page=100&page={page}"))
        except GitHubError:
            break  # search is rate limited; what was found so far still counts
        for item in data.get("items") or []:
            repo = item.get("repository") or {}
            if (repo.get("owner") or {}).get("login", "").lower() == login.lower():
                continue
            author = (item.get("commit") or {}).get("author") or {}
            seen.add((str(author.get("email", "")).lower(), str(author.get("name", "")), str(repo.get("full_name", ""))))
        if len(data.get("items") or []) < 100:
            break
    return sorted(seen)


def clone_all(account: Account, into: Path, progress: Callable[[str], None]) -> tuple[list[tuple[str, Path]], list[str]]:
    """Clone with full history. Returns (name, path) pairs and the names that failed."""
    jobs = [(name.split("/")[1], into / "repos" / name.split("/")[1], ["gh", "repo", "clone", name])
            for name in account.repos]
    jobs += [(f"gist {gist[:8]}", into / "gists" / gist, ["gh", "gist", "clone", gist]) for gist in account.gists]

    def clone(job: tuple[str, Path, list[str]]) -> tuple[str, Path, bool]:
        name, path, cmd = job
        path.parent.mkdir(parents=True, exist_ok=True)
        proc = subprocess.run([*cmd, str(path), "--", "--quiet"], capture_output=True, check=False)
        progress(name)
        return name, path, proc.returncode == 0

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(clone, jobs))
    return [(n, p) for n, p, ok in results if ok], [n for n, _, ok in results if not ok]
