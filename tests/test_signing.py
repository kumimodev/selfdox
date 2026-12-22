"""Keys that signed your commits link projects. Keys here are throwaway, made in a temp folder for the test."""

from __future__ import annotations

import base64
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from selfdox import dossier, exposure
from selfdox.models import ScanResult
from selfdox.signing import _GITHUB_WEB_FLOW, pgp_signer, signing_keys, ssh_signer


def _pgp_armor(key_id: bytes, *, fingerprint: bool) -> str:
    sub = (bytes([22, 33, 4]) + b"\x11" * 12 + key_id) if fingerprint else (bytes([9, 16]) + key_id)
    hashed = sub if fingerprint else b""
    unhashed = b"" if fingerprint else sub
    body = bytes([4, 0, 1, 8]) + struct.pack(">H", len(hashed)) + hashed + struct.pack(">H", len(unhashed)) + unhashed
    body += b"\x00\x00" + b"\x01\x00\x01\x02"  # hash prefix and a stub MPI: never checked here
    packet = bytes([0xC2, len(body)]) + body
    return "-----BEGIN PGP SIGNATURE-----\n\n" + base64.b64encode(packet).decode() + "\n=abcd\n-----END PGP SIGNATURE-----"


def test_pgp_key_id_from_fingerprint_or_issuer() -> None:
    assert pgp_signer(_pgp_armor(bytes.fromhex("0123456789ABCDEF"), fingerprint=True)) == "0123456789ABCDEF"
    assert pgp_signer(_pgp_armor(bytes.fromhex("FEDCBA9876543210"), fingerprint=False)) == "FEDCBA9876543210"


@pytest.mark.parametrize("junk", ["", "-----BEGIN PGP SIGNATURE-----\n\n!!!\n-----END PGP SIGNATURE-----",
                                  "-----BEGIN PGP SIGNATURE-----\n\nwsBc\n-----END PGP SIGNATURE-----",
                                  "-----BEGIN SSH SIGNATURE-----\nU1NIU0lHAAAAAQ==\n-----END SSH SIGNATURE-----"])
def test_damaged_signatures_are_skipped(junk: str) -> None:
    assert pgp_signer(junk) is None and ssh_signer(junk) is None


def test_githubs_own_web_key_is_known() -> None:
    assert "B5690EEEBB952194" in _GITHUB_WEB_FLOW


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_one_ssh_signing_key_links_two_projects(tmp_path: Path) -> None:
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", str(key)], check=True)
    expected = subprocess.run(["ssh-keygen", "-lf", f"{key}.pub"], capture_output=True, text=True,
                              check=True).stdout.split()[1]
    repos = []
    for name, email in (("work", "m@quill.example.dev"), ("anon", "owl@owls.example.dev")):
        r = tmp_path / name
        r.mkdir()
        for args in (["init", "-q"], ["config", "user.name", name], ["config", "user.email", email],
                     ["config", "gpg.format", "ssh"], ["config", "user.signingkey", f"{key}.pub"]):
            subprocess.run(["git", "-C", str(r), *args], check=True)
        (r / "a.txt").write_text("hello\n")
        subprocess.run(["git", "-C", str(r), "add", "."], check=True)
        subprocess.run(["git", "-C", str(r), "commit", "-q", "-S", "-m", "x"], check=True)
        assert signing_keys(r, {email})[0] == {expected: 1}
        assert signing_keys(r, {"somebody@else.example"})[0] == {}
        repos.append(exposure.collect(name, r, ScanResult()))
    links = [x for x in exposure.find_links(repos) if x.kind == "sshkey"]
    assert [(x.value, x.strong) for x in links] == [(expected, True)]
    assert "the same SSH key" in " ".join(line.text for line in dossier.write(repos))


@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_apart_blocks_signing_with_the_other_projects_key(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from selfdox import apart

    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    keys = {}
    for k in ("one", "two"):
        keys[k] = tmp_path / k
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "throwaway", "-f", str(keys[k])], check=True)
    repos = {}
    for name, email in (("work", "m@quill.example.dev"), ("anon", "owl@owls.example.dev")):
        r = tmp_path / name
        r.mkdir()
        for args in (["init", "-q"], ["config", "user.name", name], ["config", "user.email", email],
                     ["config", "gpg.format", "ssh"], ["config", "user.signingkey", str(keys["one"])],
                     ["config", "commit.gpgsign", "true"]):
            subprocess.run(["git", "-C", str(r), *args], check=True)
        repos[name] = r
    work, anon = repos["work"], repos["anon"]
    (work / "a.txt").write_text("hello\n")
    subprocess.run(["git", "-C", str(work), "add", "."], check=True)
    subprocess.run(["git", "-C", str(work), "commit", "-q", "-m", "x",
                    "--date", "2026-01-01T00:00:00Z"], check=True,
                   env={**__import__("os").environ, "GIT_COMMITTER_DATE": "2026-01-01T00:00:00Z"})
    apart.add([work, anon])
    (anon / "b.txt").write_text("other words entirely\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    assert "apart-same-signing-key" in [f.rule_id for f in apart.check_commit(anon)]
    subprocess.run(["git", "-C", str(anon), "config", "user.signingkey", f"{keys['two']}.pub"], check=True)
    assert "apart-same-signing-key" not in [f.rule_id for f in apart.check_commit(anon)]


@pytest.mark.skipif(not shutil.which("gpg"), reason="needs gpg")
def test_a_published_pgp_key_links_to_commits_it_signed(tmp_path: Path) -> None:
    import os

    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    home = tmp_path / "gnupg"
    home.mkdir(mode=0o700)
    env = {**os.environ, "GNUPGHOME": str(home)}
    made = subprocess.run(["gpg", "-q", "--batch", "--passphrase", "", "--quick-gen-key",
                           "Marjorie Quill <marjorie@quill.example.dev>", "ed25519", "sign", "never"],
                          check=False, env=env, capture_output=True)  # throwaway key, made for this test
    if made.returncode != 0:
        pytest.skip("this machine's gpg cannot make a throwaway key")
    block = subprocess.run(["gpg", "--armor", "--export"], check=True, env=env, capture_output=True, text=True).stdout
    found = CustomRulesEngine(load_config(private_config="none", detect_self=False)).scan_bytes(
        "README.md", f"# Keys\n\n{block}".encode())[0]
    assert [(f.rule_id, f.severity) for f in found] == [("pgp-public-key", "warning")]

    docs = exposure.RepoExposure(name="dotfiles", path=tmp_path, result=ScanResult())
    exposure.add_facts(docs.facts, found)
    assert docs.facts["email"] == {"marjorie@quill.example.dev": 1}

    anon = tmp_path / "anon"
    anon.mkdir()
    fpr = next(line.split(":")[9] for line in subprocess.run(
        ["gpg", "--list-keys", "--with-colons"], check=True, env=env, capture_output=True, text=True).stdout.splitlines()
        if line.startswith("fpr"))
    for args in (["init", "-q"], ["config", "user.name", "nightowl"], ["config", "user.email", "owl@owls.example.dev"],
                 ["config", "user.signingkey", fpr]):
        subprocess.run(["git", "-C", str(anon), *args], check=True)
    (anon / "a.txt").write_text("hello\n")
    subprocess.run(["git", "-C", str(anon), "add", "."], check=True)
    subprocess.run(["git", "-C", str(anon), "commit", "-q", "-S", "-m", "x"], check=True, env=env)
    signed = exposure.collect("anon", anon, ScanResult())
    links = [x for x in exposure.find_links([docs, signed]) if x.kind == "pgpkey"]
    assert len(links) == 1 and links[0].strong
