"""SSH public keys identify their owner. Every key here is built at test time from fixed bytes: benign unit-test mocks."""

from __future__ import annotations

import base64
import struct
import subprocess
import time
from pathlib import Path

import pytest

from selfdox import apart, dossier, exposure
from selfdox.config import load_config
from selfdox.models import ScanResult
from selfdox.rules_engine import CustomRulesEngine
from selfdox.ssh_keys import find_keys


def engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


def mock_key(seed: int = 1, kind: str = "ssh-ed25519") -> str:
    blob = struct.pack(">I", len(kind)) + kind.encode() + struct.pack(">I", 32) + bytes((seed + i) % 256 for i in range(32))
    return f"{kind} {base64.b64encode(blob).decode()}"


def rules(text: str) -> list[tuple[str, str]]:
    return [(f.rule_id, f.severity) for f in engine().scan_bytes("cloud-init.yaml", text.encode())[0]]


def test_a_labelled_key_names_the_user_and_machine() -> None:
    found = engine().scan_bytes("cloud-init.yaml", f"  - {mock_key()} mquill@quills-mbp\n".encode())[0]
    assert [(f.rule_id, f.severity, f.metadata["ssh_user"], f.metadata["ssh_host"]) for f in found] == [
        ("ssh-public-key", "warning", "mquill", "quills-mbp")]
    assert found[0].metadata["fingerprint"].startswith("SHA256:")


def test_an_unlabelled_or_generic_key_is_a_note() -> None:
    assert rules(f"{mock_key()}\n") == [("ssh-public-key", "info")]
    assert rules(f"{mock_key()} root@localhost\n") == [("ssh-public-key", "info")]


@pytest.mark.parametrize("line", [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAA... you@example.com",
    "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ<your key here>",
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx me@host",
    "ssh-ed25519 AAAAB3NzaC1yc2EAAAADAQABAAABAQDdummydummydummydummydummydummy",  # type name does not match
])
def test_placeholders_are_not_keys(line: str) -> None:
    assert list(find_keys(line)) == []


def test_vagrants_public_insecure_key_is_ignored() -> None:
    vagrant = ("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN1YdxBpNlzxDqfJyw/QKow1F+wvG9hXGoqiysfJOn5Y "
               "vagrant insecure public key")
    assert list(find_keys(vagrant)) == []


def test_the_same_key_links_two_projects_and_the_dossier_says_so(tmp_path: Path) -> None:
    repos = []
    for name, extra in (("work", " mquill@quills-mbp"), ("anon", "")):
        r = exposure.RepoExposure(name=name, path=tmp_path, result=ScanResult())
        exposure.add_facts(r.facts, engine().scan_bytes("a.yaml", f"{mock_key()}{extra}\n".encode())[0])
        repos.append(r)
    links = [x for x in exposure.find_links(repos) if x.kind == "sshkey"]
    assert len(links) == 1 and links[0].strong
    text = " ".join(line.text for line in dossier.write(repos))
    assert "Uses the SSH key" in text and "the same SSH key" in text


def test_apart_blocks_adding_the_other_projects_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    made = []
    for name, email in (("work", "m@quill.example.dev"), ("anon", "owl@owls.example.dev")):
        r = tmp_path / name
        r.mkdir()
        for args in (["init", "-q"], ["config", "user.name", name], ["config", "user.email", email]):
            subprocess.run(["git", "-C", str(r), *args], check=True)
        made.append(r)
    work, anon = made
    (work / "keys.txt").write_text(f"{mock_key()} mquill@quills-mbp\n")
    old = int(time.time()) - 3 * 3600
    env = {"GIT_AUTHOR_DATE": f"@{old} +0000", "GIT_COMMITTER_DATE": f"@{old} +0000"}
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-qm", "k"], check=True, env={**__import__("os").environ, **env})
    apart.add([work, anon])
    (anon / "cloud-init.yaml").write_text(f"keys:\n  - {mock_key()}\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert "apart-same-key" in [f.rule_id for f in apart.check_commit(anon, now=time.time())]
    (anon / "cloud-init.yaml").write_text(f"keys:\n  - {mock_key(seed=99)}\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert "apart-same-key" not in [f.rule_id for f in apart.check_commit(anon, now=time.time())]


def test_a_repo_with_a_key_from_your_github_account_is_linked_to_it(tmp_path: Path) -> None:
    from selfdox.github import ssh_fingerprints

    keys = ssh_fingerprints([{"id": 1, "key": mock_key()}, {"id": 2, "key": "not a key"}])
    profile = exposure.profile_exposure("nightowl", "77", {}, [], ssh_keys=keys)
    repo = exposure.RepoExposure(name="anon", path=tmp_path, result=ScanResult())
    exposure.add_facts(repo.facts, engine().scan_bytes("a.yaml", f"{mock_key()}\n".encode())[0])
    links = [x for x in exposure.find_links([profile, repo]) if x.kind == "sshkey"]
    assert len(keys) == 1 and [x.repos for x in links] == [["GitHub profile", "anon"]]


def test_fix_drops_the_label_but_keeps_the_key(tmp_path: Path) -> None:
    from selfdox.cli import main

    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    line = f"      - {mock_key()} mquill@quills-mbp"
    (repo / "cloud-init.yaml").write_text(f"users:\n  - ssh_authorized_keys:\n{line}\n")
    assert main(["fix", "--all", "--write", "--private-config", "none", "--no-self", str(repo)]) == 0
    text = (repo / "cloud-init.yaml").read_text()
    assert mock_key() in text and "mquill" not in text and "user@host" in text
