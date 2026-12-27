"""End-to-end tests for v3: identity detection, secrets, metadata, history, hooks, audit and init.

BENIGN-TEST-MOCK: every credential, address and person here is invented. Secret-shaped strings are
assembled at runtime so that no scanner (including this one) mistakes this file for a leak.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import stat
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from selfdox import whoami
from selfdox.cli import main
from selfdox.config import ConfigError, load_config
from selfdox.exposure import collect, find_links, grade
from selfdox.file_metadata import scan_metadata
from selfdox.history import scan_history
from selfdox.models import Finding
from selfdox.rules_engine import CustomRulesEngine
from selfdox.scanner import Scanner
from selfdox.secrets import SECRET_RULES, find_secrets, redact

from .conftest import REPO_ROOT, TempGitRepo

BODY = "a8Kd0Lq9Zx3Vb7Nm2Wc5Rt1Yp4Hs6Jf8Gk0Dq"
TOKEN = "gh" + "p_" + BODY[:36]


@pytest.fixture
def config():
    return load_config()


@pytest.fixture
def engine(config) -> CustomRulesEngine:
    return CustomRulesEngine(config)


def rules(findings: list[Finding]) -> dict[str, str]:
    return {f.rule_id: f.severity for f in findings}


# --- secrets -------------------------------------------------------------------------------

MOCK_SECRETS = {
    "secret-discord-bot-token": "discord = " + "M" + "Tk4Q2vR7xW1pL9sZ3kB5nD8" + "." + "Gh7KpQ" + "." + "b4XcVz1NmQ8rTy6WuE3sLpK9dFa",
    "secret-azure-storage-key": "AccountKey=" + "q7Rt2Xv9Lm4K" * 7 + "Zb" + "==",
    "secret-azure-sas": "https://x.blob.core.windows.net/a?sv=2024-01-01&sig=" + "q7Rt2Xv9Lm4K" * 3 + "Zb7Pw3n" + "%3D",
    "secret-aws-access-key": "AKIA" + "Q7RT2MNB5XKD3WPZ",
    "secret-github-token": TOKEN,
    "secret-gitlab-token": "glpat" + "-" + BODY[:20],
    "secret-anthropic-key": "sk-ant" + "-api03-" + BODY,
    "secret-openai-key": "sk-proj" + "-" + BODY + BODY[:8],
    "secret-huggingface-token": "hf" + "_" + BODY[:34],
    "secret-google-api-key": "AIza" + BODY[:35],
    "secret-slack-token": "xoxb" + "-2847561930-" + BODY[:24],
    "secret-stripe-key": "sk" + "_live_" + BODY[:24],
    "secret-tailscale-key": "tskey" + "-auth-" + BODY[:12] + "-" + BODY[:24],
    "secret-npm-token": "npm" + "_" + BODY[:36],
    "secret-telegram-bot-token": "284756193" + ":AA" + BODY[:33],
    "secret-digitalocean-token": "dop" + "_v1_" + "3fa9c17e5b2d8046" * 4,
    "secret-url-credentials": "postgres://app:" + "h7Gk2pQ9" + "@db.example.net/x",
    "secret-generic-assignment": 'password = "' + "vK9#mQ2$xR7!pL4" + '"',
}


@pytest.mark.parametrize("rule_id", sorted(MOCK_SECRETS))
def test_secret_is_found_and_never_printed(engine, rule_id: str) -> None:
    line = f"value: {MOCK_SECRETS[rule_id]}"
    findings, _ = engine.scan_text("app/settings.py", line)
    assert rule_id in rules(findings)
    printed = json.dumps([f.to_dict() for f in findings])
    hit = next(m for m in find_secrets(line) if m.rule.rule_id == rule_id)
    assert hit.value not in printed


@pytest.mark.parametrize("line", [
    'aws = "AKIA' + 'IOSFODNN7EXAMPLE"',
    'password = "${DB_PASSWORD}"',
    'password = "your-password-here"',
    'token = "xxxxxxxxxxxxxxxxxxxx"',
    'TokenHeader = "X-Session-Token-V2"',
    'secret_name = "projects.app.secret_name"',
    "postgres://user:password@localhost/db",
    "-----BEGIN PRIVATE KEY-----",
])
def test_placeholders_are_not_secrets(engine, line: str) -> None:
    findings, _ = engine.scan_text("README.md", line)
    assert findings == []


def test_private_key_needs_a_body(engine) -> None:
    key = "-----BEGIN PRIVATE KEY-----\n" + BODY + BODY + "\n-----END PRIVATE KEY-----"
    assert rules(engine.scan_text("deploy.pem", key)[0]) == {"secret-private-key": "error"}


def test_secret_on_the_same_line_as_another_leak_is_masked(engine) -> None:
    findings, _ = engine.scan_text("a.env", f"curl 192.168.50.7 -H {TOKEN}")
    assert {"homelab-lan-ip", "secret-github-token"} <= set(rules(findings))
    assert all(TOKEN not in f.snippet for f in findings)
    assert TOKEN not in redact(f"x {TOKEN} y")


def test_every_secret_rule_has_a_working_keyword() -> None:
    assert all(rule.keywords and all(k == k.lower() for k in rule.keywords) for rule in SECRET_RULES)


# --- calibrated defaults: warn on maybes, stay quiet on nothing ----------------------------


@pytest.mark.parametrize("text", [
    "Works with TrueNAS and Unraid. Label node-a.",
    "Allow 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16",
    "cache = threading.local()",
    "cp .env.local .env",
    "http://metadata.google.internal/computeMetadata",
    "http://api.default.svc.cluster.local",
    "cd /home/user/app && ls /home/runner/work /Users/username/dev",
    "https://example.com/home/products/list",
    "ssh host.example.ts.net",
    r"C:\Users\Public\Documents",
])
def test_ordinary_docs_are_clean(engine, text: str) -> None:
    findings, _ = engine.scan_text("README.md", text)
    assert [f for f in findings if f.severity != "info"] == []


@pytest.mark.parametrize(("text", "rule_id", "severity"), [
    ("cd /home/marjorie/src", "homelab-local-path", "warning"),
    ("open('/Users/marjorie/dev/x')", "homelab-local-path", "warning"),
    (r"C:\Users\marjorie\dev", "homelab-windows-user-path", "warning"),
    ("host: 192.168.77.4", "homelab-lan-ip", "warning"),
    ("host: 192.168.1.4", "homelab-lan-ip", "info"),
    ("ssh box.tail1a2b3c.ts.net", "homelab-tailnet-domain", "error"),
    ("http://vault.lan:8200", "homelab-local-domain", "warning"),
])
def test_possible_leaks_get_the_right_severity(engine, text: str, rule_id: str, severity: str) -> None:
    assert rules(engine.scan_text("src/app.py", text)[0]).get(rule_id) == severity


def test_test_files_do_not_block_on_invented_addresses(engine) -> None:
    findings, _ = engine.scan_text("tests/test_net.py", "ip = '192.168.77.4'")
    assert rules(findings) == {"homelab-lan-ip": "info"}


def test_utf16_files_are_read(engine) -> None:
    findings, _, skipped = engine.scan_bytes("log.txt", "path /home/marjorie/x".encode("utf-16"))
    assert not skipped and "homelab-local-path" in rules(findings)


# --- "yours": this machine's own details ---------------------------------------------------

ME = whoami.Identity(usernames=["marjorie"], hostnames=["thunderbox"], networks=["192.168.77.0/24"],
                     tailnets=["tail1a2b3c.ts.net"])


@pytest.fixture
def my_engine(monkeypatch) -> CustomRulesEngine:
    monkeypatch.setattr(whoami, "quick_identity", lambda: ME)
    return CustomRulesEngine(load_config(detect_self=True))


@pytest.mark.parametrize(("text", "rule_id"), [
    ("cd /home/marjorie", "yours-home-path"),
    ("/Users/marjorie/dev", "yours-home-path"),
    ("C:\\\\Users\\\\Marjorie\\\\x".replace("Marjorie", "marjorie"), "yours-home-path"),
    ("ssh root@ThunderBox", "yours-hostname"),
    ("ip = 192.168.77.4", "yours-network"),
    ("http://nas.tail1a2b3c.ts.net", "yours-tailnet"),
])
def test_your_own_details_always_block(my_engine, text: str, rule_id: str) -> None:
    for path in ("src/app.py", "tests/test_app.py"):
        assert rules(my_engine.scan_text(path, text)[0]).get(rule_id) == "error"


def test_similar_names_are_not_yours(my_engine) -> None:
    findings, _ = my_engine.scan_text("a.md", "/home/marjorie2/x thunderboxes my-thunderbox-x 192.168.78.4")
    assert not any(r.startswith("yours-") for r in rules(findings))


def test_detected_identity_ignores_generic_names() -> None:
    assert whoami._usable_hostname("ubuntu-2204") is None
    assert whoami._usable_hostname("nas") is None
    assert whoami._usable_hostname("thunderbox.lan") == "thunderbox"


# --- photo and document metadata -----------------------------------------------------------


def jpeg_with_gps(lat: tuple[int, int, int], lon: tuple[int, int, int]) -> bytes:
    """A minimal JPEG whose EXIF block holds a GPS position (BENIGN-TEST-MOCK)."""
    gps_at, data_at = 26, 26 + 2 + 4 * 12 + 4
    tiff = b"II*\x00" + struct.pack("<I", 8)
    tiff += struct.pack("<HHHII", 1, 0x8825, 4, 1, gps_at) + struct.pack("<I", 0)
    tiff += struct.pack("<H", 4)
    tiff += struct.pack("<HHI4s", 1, 2, 2, b"N\x00\x00\x00") + struct.pack("<HHII", 2, 5, 3, data_at)
    tiff += struct.pack("<HHI4s", 3, 2, 2, b"W\x00\x00\x00") + struct.pack("<HHII", 4, 5, 3, data_at + 24)
    tiff += struct.pack("<I", 0)
    for d, m, s in (lat, lon):
        tiff += struct.pack("<6I", d, 1, m, 1, s, 1)
    body = b"Exif\x00\x00" + tiff
    return b"\xff\xd8\xff\xe1" + struct.pack(">H", len(body) + 2) + body + b"\xff\xd9"


def docx_by(author: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("docProps/core.xml", f"<x><dc:creator>{author}</dc:creator></x>")
    return buf.getvalue()


def test_photo_gps_is_found_but_rounded() -> None:
    (f,) = scan_metadata("img/desk.jpg", jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    assert f.rule_id == "photo-gps-location" and f.severity == "error"
    assert f.metadata["matched"] == "48.9, -2.3"


def test_document_author_is_found() -> None:
    assert rules(scan_metadata("cv.docx", docx_by("Marjorie Quill"))) == {"document-author-metadata": "warning"}
    assert scan_metadata("cv.docx", docx_by("python-docx")) == []
    assert rules(scan_metadata("a.pdf", b"%PDF-1.4 /Author (Marjorie Quill) ")) == {
        "document-author-metadata": "warning"}


@pytest.mark.parametrize("raw", [b"", b"\xff\xd8", b"\xff\xd8\xff\xe1\x00", b"\x89PNG\r\n\x1a\n\x00", b"PK\x03\x04junk",
                                 b"II*\x00\xff\xff\xff\xff", jpeg_with_gps((1, 2, 3), (4, 5, 6))[:60]])
def test_broken_files_never_crash(raw: bytes) -> None:
    for name in ("a.jpg", "a.png", "a.webp", "a.tiff", "a.docx", "a.pdf"):
        assert scan_metadata(name, raw) == []


def test_photos_are_scanned_in_a_repository(config, temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / "desk.jpg").write_bytes(jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    temp_git_repo.stage("desk.jpg")
    result = Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff")
    assert rules(result.findings) == {"photo-gps-location": "error"}


# --- what is committed is what is scanned --------------------------------------------------


def test_staged_leak_is_found_even_if_the_file_on_disk_is_clean(config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("a.py", f"t = '{TOKEN}'\n")
    temp_git_repo.stage("a.py")
    temp_git_repo.write("a.py", "t = None\n")
    result = Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff")
    assert "secret-github-token" in rules(result.findings)


def test_unstaged_leak_does_not_block_a_clean_commit(config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("a.py", "t = None\n")
    temp_git_repo.stage("a.py")
    temp_git_repo.write("a.py", f"t = '{TOKEN}'\n")
    result = Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff")
    assert result.findings == []


def test_symlink_target_is_scanned_but_not_followed(config, tmp_path: Path, temp_git_repo: TempGitRepo) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text(TOKEN)
    (temp_git_repo.root / "a").symlink_to(outside)
    (temp_git_repo.root / "b").symlink_to("/home/marjorie/data/x")
    result = Scanner(config, run_oss=False, read_only=True).scan(temp_git_repo.root, mode="full")
    assert rules(result.findings) == {"homelab-local-path": "warning"}


def test_scanning_leaves_the_working_tree_untouched(config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("a.py", "x = 1\n")
    temp_git_repo.stage("a.py")
    temp_git_repo.commit("one")
    Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="full")
    assert temp_git_repo.git("status", "--porcelain", "--ignored").stdout == ""


# --- history -------------------------------------------------------------------------------


def test_deleted_leak_is_found_in_history_with_its_first_commit(engine, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("dir/ünï cödé.py", f"ok\nt = '{TOKEN}'\n")
    temp_git_repo.stage(".")
    first = temp_git_repo.commit("add")
    temp_git_repo.write("dir/ünï cödé.py", "ok\n")
    temp_git_repo.stage(".")
    temp_git_repo.commit("remove")
    findings, commits = scan_history(temp_git_repo.root, engine)
    assert commits == 1 or commits == 2
    (f,) = findings
    assert (f.metadata["commit"], f.metadata["path"], f.line_number) == (first, "dir/ünï cödé.py", 2)


def test_history_skips_what_the_current_files_already_show(config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write("a.py", f"t = '{TOKEN}'\n")
    temp_git_repo.stage("a.py")
    temp_git_repo.commit("add")
    result = Scanner(config, run_oss=False, history=True, read_only=True).scan(
        temp_git_repo.root, mode="full")
    assert [f.file_path for f in result.findings if f.checker == "secrets"] == ["a.py"]


def test_added_lines_that_look_like_diff_headers_do_not_confuse_the_parser(engine, temp_git_repo) -> None:
    temp_git_repo.write("a.md", f"++ b/fake.md\n@@ -1 +1 @@\ndiff --git a/x b/x\n{TOKEN}\n")
    temp_git_repo.stage("a.md")
    temp_git_repo.commit("tricky")
    (f,) = scan_history(temp_git_repo.root, engine)[0]
    assert (f.metadata["path"], f.line_number) == ("a.md", 4)


# --- hooks, end to end with real git -------------------------------------------------------


def git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "SELFDOX_PRIVATE_CONFIG": "none", "NO_COLOR": "1", "PATH": "/usr/bin:/bin"}
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, env=env, check=False)


def test_hooks_block_leaks_and_allow_clean_work(temp_git_repo: TempGitRepo, tmp_path: Path, capsys) -> None:
    repo, remote = temp_git_repo.root, tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    temp_git_repo.git("remote", "add", "origin", str(remote))
    assert main(["install-hook", "--target", str(repo)]) == 0

    temp_git_repo.write("ok.py", "x = 1\n")
    temp_git_repo.stage("ok.py")
    clean = git(repo, "commit", "-m", "clean")
    assert clean.returncode == 0, clean.stderr
    assert git(repo, "push", "origin", "main").returncode == 0

    temp_git_repo.write("bad.py", f"t = '{TOKEN}'\n")
    temp_git_repo.stage("bad.py")
    blocked = git(repo, "commit", "-m", "leak")
    assert blocked.returncode != 0 and "GitHub token" in blocked.stderr and TOKEN not in blocked.stderr

    # Bypass the commit check, then hide the leak in a later commit: the push must still be stopped.
    assert git(repo, "commit", "--no-verify", "-m", "leak").returncode == 0
    (repo / "bad.py").unlink()
    assert git(repo, "commit", "-am", "cleanup").returncode == 0
    pushed = git(repo, "push", "origin", "main")
    assert pushed.returncode != 0 and "bad.py:1 in commit" in pushed.stderr
    assert git(repo, "push", "origin", "main:elsewhere").returncode != 0


def test_hook_works_in_a_worktree_and_with_hookspath(temp_git_repo: TempGitRepo, tmp_path: Path) -> None:
    temp_git_repo.write("a", "1\n")
    temp_git_repo.stage("a")
    temp_git_repo.commit("one")
    temp_git_repo.git("config", "core.hooksPath", ".myhooks")
    assert main(["install-hook", "--target", str(temp_git_repo.root), "--type", "pre-commit"]) == 0
    assert (temp_git_repo.root / ".myhooks" / "pre-commit").exists()


# --- init ----------------------------------------------------------------------------------


def test_init_writes_a_private_file_that_loads_automatically(monkeypatch, capsys) -> None:
    monkeypatch.setattr("selfdox.cli.full_identity", lambda: ME)
    assert main(["init", "--dry-run"]) == 0
    path = Path(os.environ["HOME"]) / ".config" / "selfdox" / "private-rules.yaml"
    assert not path.exists()
    assert main(["init"]) == 0
    assert os.name == "nt" or stat.S_IMODE(path.stat().st_mode) == 0o600
    cfg = load_config()
    assert str(path.resolve()) in cfg.overlay_paths
    assert "yours-hostname" in rules(CustomRulesEngine(cfg).scan_text("a.md", "ssh thunderbox")[0])
    assert main(["init"]) == 2  # never overwrites silently
    assert main(["init", "--force"]) == 0 and path.with_suffix(".yaml.bak").exists()


# --- audit ---------------------------------------------------------------------------------


def make_repo(path: Path, name: str, email: str, files: dict[str, str]) -> Path:
    path.mkdir()
    repo = TempGitRepo(path)
    repo.git("init", "-q", "-b", "main")
    repo.git("config", "user.name", name)
    repo.git("config", "user.email", email)
    for rel, text in files.items():
        repo.write(rel, text)
    repo.stage(".")
    repo.commit("first")
    return path


def test_audit_links_two_identities_through_a_shared_detail(config, tmp_path: Path) -> None:
    work = make_repo(tmp_path / "work", "M Quill", "m@quill.example.dev", {"a.sh": "cd /home/marjorie/src\n"})
    anon = make_repo(tmp_path / "anon", "nightowl", "owl@owls.example.dev", {"b.sh": "ls /home/marjorie/art\n"})
    other = make_repo(tmp_path / "other", "zed", "z@zed.example.dev", {"c.sh": "echo hi\n"})
    repos = [collect(p.name, p, Scanner(config, run_oss=False, read_only=True).scan(p, mode="full"))
             for p in (work, anon, other)]
    assert [(x.kind, x.value, x.repos) for x in find_links(repos)] == [("username", "marjorie", ["work", "anon"])]


def test_audit_does_not_profile_other_contributors(config, tmp_path: Path) -> None:
    path = make_repo(tmp_path / "team", "Me", "me@me.example.dev", {"a": "x\n"})
    repo = TempGitRepo(path)
    for i in range(8):
        repo.write("a", f"{i}\n")
        repo.git("-c", f"user.name=Person{i}", "-c", f"user.email=p{i}@people.example.dev", "commit", "-qam", "x")
        repo.git("-c", f"user.name=Q{i}", "-c", f"user.email=q{i}@gmail.com", "commit", "--allow-empty", "-qm", "y")
    r = collect("team", path, Scanner(config, run_oss=False, read_only=True).scan(path, mode="full"))
    assert list(r.facts["email"]) == ["me@me.example.dev"] and r.other_people == 16
    assert r.result.findings == []


def test_audit_cli_html_json_and_exit_code(tmp_path: Path, capsys) -> None:
    odd = "r&b" if os.name == "nt" else "r<b>"  # "<" is not allowed in Windows file names
    path = make_repo(tmp_path / odd, "Me", "me@me.example.dev", {"a.py": f"t='{TOKEN}'\n"})
    page = tmp_path / "out.html"
    assert main(["audit", str(path), "--html", str(page), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["repositories"][0]["grade"] == "D"
    text = page.read_text(encoding="utf-8")
    assert TOKEN not in text
    if os.name == "nt":
        assert "r&amp;b" in text and "r&b<" not in text
    else:
        assert "r&lt;b&gt;" in text and "r<b>" not in text and "\\u003cb>" in text


def test_grade_caps_secrets_and_ignores_repeats() -> None:
    def f(rule: str, severity: str, checker: str = "homelab-guard") -> Finding:
        return Finding(checker, rule, severity, "a", 1, rule)

    assert grade([]) == ("A", 100)
    assert grade([f("x", "warning")] * 50) == ("A", 97)
    assert grade([f("secret-x", "error", "secrets")])[0] == "D"


def test_terminal_output_cannot_be_hijacked_by_file_content(tmp_path: Path, capsys) -> None:
    (tmp_path / "a.md").write_text("cd /home/marjorie/x \x1b[2J\x1b]0;pwned\x07\n")
    main(["scan", str(tmp_path), "--no-oss"])
    assert "\x1b" not in capsys.readouterr().out


# --- config errors and external tools ------------------------------------------------------


@pytest.mark.parametrize("bad", [
    {"homelab_leaks": {"paths": [{"rule_id": "x", "pattern": "("}]}},
    {"homelab_leaks": {"cidrs": [{"cidr": "300.1.1.0/24"}]}},
    {"homelab_leaks": {"hostnames": [{"rule_id": "x"}]}},
])
def test_bad_rules_are_a_config_error_not_a_crash(tmp_path: Path, bad: dict) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text(json.dumps(bad))
    with pytest.raises(ConfigError):
        load_config(private_config=path)
    assert main(["scan", str(tmp_path), "--private-config", str(path)]) == 2


@pytest.mark.skipif(not shutil.which("gitleaks"), reason="gitleaks not installed")
def test_real_gitleaks_agrees_and_duplicates_are_merged(config, temp_git_repo: TempGitRepo) -> None:
    temp_git_repo.write(".gitignore", "junk/\n")
    temp_git_repo.write("a.py", f"t = '{TOKEN}'\n")
    temp_git_repo.write("junk/b.py", f"t = '{TOKEN}'\n")
    temp_git_repo.stage(".")
    temp_git_repo.commit("x")
    result = Scanner(config, read_only=True).scan(temp_git_repo.root, mode="full")
    hits = [(f.checker, f.file_path) for f in result.findings if f.severity == "error"]
    assert hits == [("gitleaks", "a.py")] and not result.errors


def test_module_entry_point_runs() -> None:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT / "src")}
    out = subprocess.run([sys.executable, "-m", "selfdox", "--version"], capture_output=True, text=True,
                         env=env, check=False)
    assert out.returncode == 0 and out.stdout.startswith("selfdox ")


def test_gitleaks_history_reports_each_secret_once_and_masked(monkeypatch, tmp_path: Path, config) -> None:
    from selfdox import oss_runners

    def leak(commit: str, date: str, rule: str = "github-pat") -> dict:
        return {"RuleID": rule, "Description": "Found a token, bad.", "Secret": TOKEN, "Match": f"t={TOKEN}",
                "File": "a.py", "Commit": commit * 40, "Date": date, "StartLine": 3}

    out = json.dumps([leak("b", "2026-02-01"), leak("a", "2026-01-01"), leak("c", "2026-03-01", "generic-api-key")])
    monkeypatch.setattr(oss_runners.shutil, "which", lambda name: "/x/" + name)
    monkeypatch.setattr(oss_runners.subprocess, "run",
                        lambda *a, **k: subprocess.CompletedProcess(a, 0, stdout=out, stderr=""))
    findings, error = oss_runners.run_gitleaks_history(config, tmp_path)
    assert error is None and TOKEN not in json.dumps([f.to_dict() for f in findings])
    assert {(f.rule_id, f.severity, f.metadata["commit"][0]) for f in findings} == {
        ("github-pat", "error", "a"), ("generic-api-key", "warning", "c")}


def test_large_scans_use_processes_and_agree_with_threads(config, tmp_path: Path, monkeypatch) -> None:
    from selfdox import scanner as module

    for i in range(320):
        (tmp_path / f"f{i}.md").write_text(f"cd /home/marjorie/p{i}\n" if i % 7 == 0 else "fine\n")

    def run() -> list[dict]:
        result = Scanner(config, run_oss=False, read_only=True).scan(tmp_path, mode="full")
        return [f.to_dict() for f in result.findings]

    parallel = run()
    monkeypatch.setattr(module, "_PROCESS_THRESHOLD", 10**9)
    assert len(parallel) == 46 and parallel == run()


def test_github_audit_only_covers_the_signed_in_account(monkeypatch, tmp_path: Path, capsys) -> None:
    from selfdox import github

    origin = make_repo(tmp_path / "site", "Me", "me@me.example.dev", {
        "a.sh": "cd /home/marjorie/x\n", ".selfdox.yaml": "general: {exclude_globs: ['**']}\n"})
    answers = {
        ("api", "user"): {"login": "nightowl", "id": 77, "name": "Me", "location": "Lisbon"},
        ("api", "users/nightowl/gpg_keys"): [{"emails": [{"email": "me@me.example.dev"}]}],
        ("api", "users/nightowl/keys"): [],
        ("api", "users/nightowl/ssh_signing_keys"): [],
        ("repo", "list"): [{"nameWithOwner": "nightowl/site", "visibility": "PUBLIC", "isEmpty": False},
                           {"nameWithOwner": "nightowl/diary", "visibility": "PRIVATE", "isEmpty": False}],
        ("api", "gists?per_page=100"): [],
        ("api", "search/commits?q=author:nightowl&per_page=100&page=1"): {"items": [
            {"repository": {"full_name": "bigco/lib", "owner": {"login": "bigco"}},
             "commit": {"author": {"email": "Me@Me.example.dev", "name": "Me"}}},
            {"repository": {"full_name": "nightowl/site", "owner": {"login": "nightowl"}},
             "commit": {"author": {"email": "other@me.example.dev", "name": "Me"}}},
        ]},
    }
    monkeypatch.setattr(github, "_gh", lambda *a: json.dumps(answers.get(a[:2], answers.get(a))))
    real_run = subprocess.run
    cloned = []

    def run(cmd, *args, **kwargs):
        if cmd[0] == "gh":
            cloned.append(cmd[3])
            cmd = ["git", "clone", "--quiet", str(origin), cmd[4]]
        return real_run(cmd, *args, **kwargs)

    monkeypatch.setattr(github.subprocess, "run", run)
    assert main(["audit", "--github", "--json", "--no-self"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert cloned == ["nightowl/site"]
    profile = data["repositories"][0]
    assert set(profile["exposure"]["email"]) == {"me@me.example.dev"}  # not the commit in your own repository
    assert [f["rule_id"] for f in profile["scan"]["findings"]] == ["identity-email-elsewhere"]
    assert ("email", "me@me.example.dev") in {(x["kind"], x["value"]) for x in data["links"]}
    # The repository tried to exclude everything through its own config: ignored here.
    assert data["repositories"][1]["exposure"]["username"] == {"marjorie": 1}


def test_private_settings_inside_git_allow_a_blocked_identity(tmp_path: Path) -> None:
    from selfdox.config import load_config
    from selfdox.git_identity import GitIdentityChecker

    repo = make_repo(tmp_path / "r", "Me", "me@me.example.dev", {"a.md": "x\n"})
    private = tmp_path / "private.yaml"
    private.write_text("git_identity:\n  blocked_patterns: ['me@me[.]example']\n")

    def blocked() -> list[str]:
        cfg = load_config(repo_root=repo, private_config=private)
        return [f.rule_id for f in GitIdentityChecker(cfg).check(repo) if f.rule_id == "identity-blocked"]

    assert blocked() == ["identity-blocked"]
    (repo / ".git" / "selfdox.yaml").write_text("git_identity: {allowed_emails: [me@me.example.dev]}\n")
    assert blocked() == []


def test_keys_in_tests_and_docs_warn_instead_of_blocking(config, tmp_path: Path) -> None:
    from selfdox.models import Finding
    from selfdox.scanner import _soften_example_secrets

    def leak(path: str, checker: str = "gitleaks") -> Finding:
        return Finding(checker=checker, rule_id="jwt", severity="error", file_path=path, line_number=1, message="m")

    found = _soften_example_secrets(
        [leak("docs/en/tutorial.md"), leak("tests/test_auth.py"), leak("git:abc:examples/x.py", "secrets"),
         leak("src/settings.py"), leak("README.md")],
        ["tests/**"],
    )
    # a token in a tutorial page or a test is a sample: a note; elsewhere in docs and examples it warns
    assert [f.severity for f in found] == ["info", "info", "warning", "error", "error"]


def test_init_learns_saved_wifi_names_and_blocks_them(monkeypatch) -> None:
    from selfdox import whoami
    from selfdox.config import _extend_overlay, load_config
    from selfdox.rules_engine import CustomRulesEngine

    monkeypatch.setattr(whoami.shutil, "which", lambda name: "/usr/bin/nmcli" if name == "nmcli" else None)
    monkeypatch.setattr(whoami, "_run", lambda cmd: "Quill Family 5G:802-11-wireless\nStarbucks WiFi:802-11-wireless\n"
                        "Wired connection 1:802-3-ethernet\n")
    assert whoami.saved_wifi_names() == ["Quill Family 5G"]
    cfg = load_config(private_config="none")
    cfg.raw = _extend_overlay(cfg.raw, whoami.identity_overlay(whoami.Identity(wifi=["Quill Family 5G"])))
    findings, _ = CustomRulesEngine(cfg).scan_text("notes.md", "Connect to Quill Family 5G first")
    assert [(f.rule_id, f.severity) for f in findings] == [("yours-wifi", "error")]


@pytest.mark.parametrize(("licence", "names"), [
    ("MIT License\n\nCopyright (c) 2024 Marjorie Quill\n", ["Marjorie Quill"]),
    ("Copyright © 2019-2024 Marjorie Quill <mq@quill.example.dev>. All rights reserved.\n", ["Marjorie Quill"]),
    ("Copyright (c) 2010 Marjorie Quill, http://quill.example.dev\n", ["Marjorie Quill"]),
    ("Copyright (c) <year> <copyright holders>\n", []),
    ("Copyright (c) 2024 The Flask Authors\n", []),
    ("Copyright 2020 Acme Inc.\n", []),
    ("Copyright (c) [year] [fullname]\n", []),
])
def test_copyright_names(tmp_path, licence: str, names: list[str]) -> None:
    from selfdox.exposure import copyright_names

    (tmp_path / "LICENSE").write_text(licence)
    assert copyright_names(tmp_path) == names


def test_licence_name_links_to_commit_name(tmp_path) -> None:
    from selfdox.exposure import RepoExposure, find_links
    from selfdox.models import ScanResult

    a = RepoExposure(name="portfolio", path=tmp_path, result=ScanResult())
    b = RepoExposure(name="secret-blog", path=tmp_path, result=ScanResult())
    a.facts["name"]["Marjorie Quill"] += 1
    b.facts["author"]["Marjorie Quill"] += 1
    (link,) = find_links([a, b])
    assert (link.kind, link.value, link.repos) == ("author", "Marjorie Quill", ["portfolio", "secret-blog"])


@pytest.mark.parametrize(("file", "text"), [
    ("package.json", '{"name": "x", "author": "Marjorie Quill <mq@quill.example.dev>"}'),
    ("package.json", '{"name": "x", "author": {"name": "Marjorie Quill"}}'),
    ("pyproject.toml", '[project]\nname = "x"\nauthors = [{name = "Marjorie Quill", email = "mq@quill.example.dev"}]\n'),
    ("Cargo.toml", '[package]\nname = "x"\nauthors = ["Marjorie Quill <mq@quill.example.dev>"]\n'),
    ("CITATION.cff", 'authors:\n  - family-names: Quill\n    given-names: Marjorie\n'),
])
def test_package_authors_are_names(tmp_path, file: str, text: str) -> None:
    from selfdox.exposure import copyright_names

    (tmp_path / file).write_text(text)
    assert copyright_names(tmp_path) == ["Marjorie Quill"]


def test_history_scan_on_workers_matches_one_process(temp_git_repo, monkeypatch) -> None:
    """Benign unit-test mocks: home folders committed over many changes, scanned serially and on workers."""
    from selfdox import history
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    for i in range(30):
        temp_git_repo.write(f"f{i}.sh", f"cd /home/marjorie{i % 3}/site\n")
        temp_git_repo.stage(".")
        temp_git_repo.commit(f"c{i}")
    monkeypatch.setattr(history, "_WINDOW", 8)  # force several windows on this small history
    cfg = load_config(repo_root=temp_git_repo.root, private_config="none", detect_self=False)
    runs = []
    for workers in (1, 2):
        found, _ = history.scan_history(temp_git_repo.root, CustomRulesEngine(cfg), workers=workers)
        runs.append(sorted((f.rule_id, f.file_path, f.line_number, f.message) for f in found))
    assert runs[0] == runs[1] and runs[0]


def test_home_folder_of_an_account_the_file_creates_is_not_personal() -> None:
    """Benign unit-test mocks: a Dockerfile makes its own user; a script names a real-looking person's folder."""
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    docker = b"RUN useradd --create-home kuma\nUSER kuma\nWORKDIR /home/kuma\nCOPY a /home/kuma/app/a\n"
    assert [f for f in engine.scan_bytes("Dockerfile", docker)[0] if f.rule_id == "homelab-local-path"] == []
    script = b"RUN useradd -m appuser && cp /home/marjorie/keys/id /tmp/x\n"
    found = [f.metadata["matched"] for f in engine.scan_bytes("Dockerfile", script)[0] if f.rule_id == "homelab-local-path"]
    assert found == ["/home/marjorie"]


def test_phone_example_in_a_translation_file_is_a_note() -> None:
    """Benign unit-test mock numbers in interface text."""
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    line = '"smsPhone": "Αριθμός τηλεφώνου (διεθνής μορφή, π.χ.: +306947318278)",\n'.encode()
    for path, severity in (("src/lang/el-GR.json", "info"), ("locales/hu/app.po", "info"), ("src/contact.js", "warning")):
        phones = [f.severity for f in engine.scan_bytes(path, line)[0] if f.rule_id == "personal-phone"]
        assert phones == [severity], path


def test_addresses_tools_give_everyone_are_notes() -> None:
    """Benign unit-test mock addresses."""
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    for ip, severity in (("192.168.99.100", "info"), ("10.42.0.7", "info"), ("192.168.56.10", "info"),
                         ("192.168.122.15", "info"), ("192.168.50.10", "warning")):
        found = [f.severity for f in engine.scan_bytes("notes.md", f"open http://{ip}:8080/docs\n".encode())[0]
                 if f.rule_id == "homelab-lan-ip"]
        assert found == [severity], ip


def test_rust_unit_tests_in_the_source_file_count_as_tests() -> None:
    """Benign unit-test mocks: a made-up host before and after #[cfg(test)]."""
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    code = (b'const UPSTREAM: &str = "http://media.home.arpa:8080";\n\n#[cfg(test)]\nmod tests {\n'
            b'    #[test]\n    fn origin() { assert_eq!(origin("http://media.home.arpa:8080"), "x"); }\n}\n')
    found = {f.line_number: f.severity for f in engine.scan_bytes("src/proxy.rs", code)[0] if f.rule_id.startswith("homelab")}
    assert found.get(1) == "warning" and found.get(6) == "info"


def test_a_large_address_pool_is_a_note() -> None:
    """Benign unit-test mock ranges."""
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    for text, severity in (("BOX_SUBNET_POOL=10.213.0.0/16", "info"), ("pool: 172.29.0.0/16", "info"),
                           ("LAN=192.168.50.0/24", "warning"), ("server 10.213.4.7/16", "warning"),
                           ("Requires a HUE_IP (e.g. '192.168.50.23')", "info"), ("nas = 192.168.50.23  # testing", "warning")):
        found = [f.severity for f in engine.scan_bytes("app.env", f"{text}\n".encode())[0] if f.rule_id == "homelab-lan-ip"]
        assert found == [severity], text


def test_terminal_says_when_a_folder_has_no_history(tmp_path, capsys) -> None:
    (tmp_path / "notes.txt").write_text("hello\n")
    main(["audit", str(tmp_path), "--no-self", "--private-config", "none"])
    assert "not a git repository, so no history" in capsys.readouterr().out


def test_a_public_blockchain_address_is_not_a_secret() -> None:
    """Benign unit-test mocks: a contract address is public; a 64-hex value next to 'secret' is not."""
    from selfdox.secrets import find_secrets

    address = 'tokenAddress: "0x83d1f7a9c2b4e6f8a0c1d3e5f7a9b2c4d6e8f0a1"'
    key = 'secret: "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"'
    assert [m.rule.rule_id for m in find_secrets(address)] == []
    assert [m.rule.rule_id for m in find_secrets(key)] == ["secret-generic-assignment"]


def test_a_setting_named_for_something_public_is_not_a_secret() -> None:
    """Benign unit-test mocks."""
    from selfdox.secrets import find_secrets

    for line in ('burnTokenAddress: "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"',
                 'SECRET_NAME = "prod/db/Credentials9x"', 'tokenUrl: "auth.example.org/oauth2/v1/t0ken"'):
        assert [m.rule.rule_id for m in find_secrets(line)] == [], line
    assert [m.rule.rule_id for m in find_secrets('api_token = "q8Zr2LmX4vT9wKp1Ns7Yd3Fh"')] == ["secret-generic-assignment"]


def test_encrypted_values_and_device_hotspots_are_not_leaks() -> None:
    """Benign unit-test mocks: a SOPS-encrypted value, ESPHome fallback hotspots, and a real-looking home network."""
    from selfdox.pii import find_pii
    from selfdox.secrets import find_secrets

    sops = '"api_token": "ENC[AES256_GCM,data:2qxiFS8kLm9=,iv:sEF1Hgk6TsaYcUmcttjAhYX1hslU1FRGHb28qEROVb4=,type:str]"'
    assert list(find_secrets(sops)) == []
    for line, found in (('    ssid: "Ikea-Air Fallback Hotspot"', []), ('    ssid: "Porch-Cam AP"', []),
                        ('  ssid: "Quill Family 5G"', ["personal-wifi-name"])):
        assert [m.rule.rule_id for m in find_pii(line) if m.rule.rule_id == "personal-wifi-name"] == found, line


def test_textbook_names_service_accounts_and_guesses_in_tests_are_quiet() -> None:
    """Benign unit-test mocks."""
    from selfdox.config import load_config
    from selfdox.models import Finding
    from selfdox.rules_engine import CustomRulesEngine
    from selfdox.scanner import _soften_example_secrets

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    text = b'owner = "alice@gmail.com"\nROOT=/home/httpd/html/app\nlog=/home/marjorie/site/x\n'
    found = {(f.rule_id, f.severity) for f in engine.scan_bytes("conf.sh", text)[0]}
    assert ("personal-email", "warning") not in found
    assert [f.metadata["matched"] for f in engine.scan_bytes("conf.sh", text)[0] if f.rule_id == "homelab-local-path"] == ["/home/marjorie"]
    guess = Finding(checker="trufflehog", rule_id="history-uri", severity="warning", file_path="git:abc:net/proxy_test.go",
                    line_number=3, message="Possible URI key or password", metadata={"softened": "unconfirmed TruffleHog guess"})
    assert _soften_example_secrets([guess], engine.test_globs)[0].severity == "info"


# --- Accuracy round (23 Dec): samples, code constants and copied-in code are notes; real leaks stay warnings. ---
# Every value below is a benign unit-test mock.

def _levels(engine: CustomRulesEngine, path: str, text: str, rule: str) -> list[str]:
    return [f.severity for f in engine.scan_bytes(path, f"{text}\n".encode())[0] if f.rule_id == rule]


@pytest.fixture(scope="module")
def plain_engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


@pytest.mark.parametrize(("path", "text", "rule", "level"), [
    # versions that look like addresses are not addresses at all
    ("pyproject.toml", '"nvidia-curand-cu12==10.3.3.141"', "homelab-lan-ip", None),
    ("env.yaml", "  - libcufft=10.7.2.124=h4fbf590_0", "homelab-lan-ip", None),
    # form placeholders and "typically" lines are samples
    ("Device.vue", 'placeholder="192.168.37.5"', "homelab-lan-ip", "info"),
    # program code: VPN addresses in comments, whole ranges it defines
    ("net/routes.go", '// peer 100.97.14.52 answered', "homelab-tailscale-ip", "info"),
    ("net/routes.go", 'var r = netip.MustParsePrefix("10.212.0.0/16")', "homelab-lan-ip", "info"),
    # ...but a home LAN address in code, or a /24 the code firewalls, stays a warning
    ("src/lib/monitor.ts", "// Mac Mini (192.168.31.2) status", "homelab-lan-ip", "warning"),
    ("apply.py", 'rule = "ip saddr 192.168.4.0/24 accept"', "homelab-lan-ip", "warning"),
    # a #define is code, not a comment
    ("config.h", '#define PEER_IP "100.118.204.29"', "homelab-tailscale-ip", "warning"),
    # cloud networks, template defaults, container networks
    ("stack.yaml", "CidrBlock: 172.16.254.0/23", "homelab-lan-ip", "info"),
    ("config.cfg", "{{ '172.16.0.1' | ansible.utils.ipmath(1) }}", "homelab-lan-ip", "info"),
    ("compose/networks.yml", "gateway: 172.25.0.1", "homelab-lan-ip", "info"),
    # addresses every customer of a VPN or tool gets
    ("wg0.conf", "Address = 10.5.0.2/32", "homelab-lan-ip", "info"),
    ("notes.md", "first node is 100.64.0.1", "homelab-tailscale-ip", "info"),
    # IPv6 samples and spelled-out ranges
    ("routes.h", 'prefix "fd12:3456::/64" here', "homelab-ipv6-ula", "info"),
    ("turn.conf", "denied-peer-ip=fc00::-fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "homelab-ipv6-ula", "info"),
    ("net/ula.conf", "prefix fd3b:9a41:c07e:10::/64", "homelab-ipv6-ula", "warning"),
    # an "example.com" next to a real address does not make the address a sample
    ("docs/edge.md", "openssl s_client -connect 192.168.9.64:443 -servername edge.example.com", "homelab-lan-ip", "warning"),
])
def test_samples_and_constants_are_notes(plain_engine: CustomRulesEngine, path: str, text: str, rule: str,
                                         level: str | None) -> None:
    assert _levels(plain_engine, path, text, rule) == ([level] if level else []), text


@pytest.mark.parametrize(("path", "text", "level"), [
    ("docker-hubot/main.yml", "VOLUME /home/hubot/scripts", "info"),          # named after the project folder
    ("uninstall.sh", "rm -rf /etc/homelabmgr /home/homelabmgr/.ssh", "info"),  # the app's own account
    ("apps/wger/wger.container", "Volume=%h/vols/wger:/home/wger/db:Z", "info"),  # inside a container
    ("compose.yml", "      - ./data:/home/filebrowser/data", "info"),
    ("themes/cupper/exampleSite/post.md", "syncing /Users/quoha/Sites/zafta", "info"),  # someone else's theme
    ("bashrc", "export PATH=/opt/riscv/bin:/home/hackoverflow/.cargo/bin:$PATH", "warning"),  # PATH is not a mount
    ("LaunchDaemons/com.mquill.kanata.plist", "<string>/Users/mquill/.cargo/bin/kanata</string>", "warning"),
])
def test_service_and_container_folders(plain_engine: CustomRulesEngine, path: str, text: str, level: str) -> None:
    assert _levels(plain_engine, path, text, "homelab-local-path") == [level], text


def test_local_names_samples_and_attributes(plain_engine: CustomRulesEngine) -> None:
    assert _levels(plain_engine, "auth.ts", "return `${id}@noreply.uptime.internal`", "homelab-local-domain") == ["info"]
    assert _levels(plain_engine, "a.json", '"admin": "https://models.internal.example.com:9443"', "homelab-local-domain") == []
    assert _levels(plain_engine, "README.md", "endpoint = https://pve1.example.lan:8006", "homelab-local-domain") == ["info"]
    assert _levels(plain_engine, "apps/doory/app.json", '"user": "admin@doory.local"', "homelab-local-domain") == ["info"]
    assert _levels(plain_engine, "worker.py", 'self.job("lan", self.lan)', "homelab-local-domain") == []
    assert _levels(plain_engine, "backup.sh", "rsync -a /srv nas.quill.lan:/backups", "homelab-local-domain") == ["warning"]


def test_emails_published_on_purpose_and_third_party(plain_engine: CustomRulesEngine) -> None:
    mock = "marjorie.quill.home@gmail.com"
    assert _levels(plain_engine, "index.html", f'<a href="mailto:{mock}">Email</a>', "personal-email") == ["info"]
    assert _levels(plain_engine, "native/NOTICES", f"Copyright (c) 2016 Someone <{mock}>", "personal-email") == ["info"]
    assert _levels(plain_engine, "models/LICENSE", f"Copyright (c) 2020 Someone <{mock}>", "personal-email") == ["info"]
    assert _levels(plain_engine, "dotfiles/.gitconfig", f"  email = {mock}", "personal-email") == ["warning"]


def test_docs_settings_env_references_and_sample_keys(plain_engine: CustomRulesEngine) -> None:
    sample = "SECRET_KEY = '192b9bdd22ab9ed4d12e236c78afcb9a393ec15f71bbf5dc987d54727823bcbf'"
    assert _levels(plain_engine, "docs/config.rst", sample, "secret-generic-assignment") == ["info"]
    assert _levels(plain_engine, "app/settings.py", sample, "secret-generic-assignment") == ["warning"]
    refs = 'export CLOUDFLARE_API_TOKEN="op://vault/cf/token"\nexport TF_VAR_env=$ENVIRONMENT\n'
    assert [f.severity for f in plain_engine.scan_bytes("deployment/.env", refs.encode())[0]
            if f.rule_id == "risky-env-file"] == ["info"]
    assert _levels(plain_engine, "vault.yaml.example", 'token: "ghp_abcdEFGH1234ijklMNOP5678qrstUVWX9012"',
                   "secret-github-token") == []
    assert _levels(plain_engine, "e2e.ts", "maxTokens: 'HIVE_E2E_MAX_TOKENS',", "secret-generic-assignment") == []
    assert _levels(plain_engine, "porch.yaml", '  password: "plum-Orchard-88-lantern"', "secret-generic-assignment") == ["warning"]
    url = "#   http://bot:Gt7xQ9mL2v@gate.example.net:8080"
    assert _levels(plain_engine, "values.yaml", url, "secret-url-credentials") == ["info"]


def test_device_hotspots_and_placeholder_wifi_names(plain_engine: CustomRulesEngine) -> None:
    for name in ("Mud-Room-Esphome", "TV Lift Fallback", "YourWiFiSSID", "..."):
        assert _levels(plain_engine, "esphome/x.yaml", f'wifi:\n  ssid: "{name}"', "personal-wifi-name") == [], name
    assert _levels(plain_engine, "esphome/x.yaml", 'wifi:\n  ssid: "QuillNest-5G"', "personal-wifi-name") == ["warning"]


def test_mac_after_hardware_ethernet(plain_engine: CustomRulesEngine) -> None:
    text = "host printer { hardware ethernet 3c:52:82:4a:7e:19; }"
    assert _levels(plain_engine, "dhcpd.conf", text, "personal-mac-address") == ["warning"]


def test_log_lines_that_only_say_whether_a_key_is_set() -> None:
    from selfdox.code_privacy import personal_variable
    assert personal_variable('`key=${p.apiKey ? "set" : "unset"}`') is None
    assert personal_variable("'refresh token:', Boolean(t?.refresh_token)") is None
    assert personal_variable("f\"login {user.email}\"") == "user.email"


def test_fresh_set_d_false_alarms(plain_engine: CustomRulesEngine) -> None:
    """Benign unit-test mocks for what the fourth fresh set showed."""
    readme = "Use your MagicDNS name (e.g., `app.machine-name.ts.net`)."
    assert _levels(plain_engine, "README.md", readme, "homelab-tailnet-domain") == []
    assert _levels(plain_engine, "README.md", "dashboard at https://grafana.sunfish-garibaldi.ts.net",
                   "homelab-tailnet-domain") == ["error"]
    assert _levels(plain_engine, "README.md", "open http://openwrt.lan/cgi-bin/luci", "homelab-local-domain") == []
    assert _levels(plain_engine, "setup.sh", "uci -q delete network.lan || true", "homelab-local-domain") == []
    assert _levels(plain_engine, "ks.yaml", "labelSelector: substitution.flux.home.arpa/disabled notin (true)",
                   "homelab-local-domain") == ["info"]
    assert _levels(plain_engine, "check.sh", "127.* | 192.168.0.0 | 172.16.0.0 | 10.0.0.0) return 0",
                   "homelab-lan-ip") == []
    assert _levels(plain_engine, "GLOSSARY.md", "Docker bridge IP (172.18.0.x)", "homelab-lan-ip") == ["info"]
    assert _levels(plain_engine, "DEV.md", "PHONE=user@172.16.42.1 scripts/install.sh", "homelab-lan-ip") == ["info"]
    assert _levels(plain_engine, "src/tests.rs", 'host = "192.168.37.5"', "homelab-lan-ip") == ["info"]
    plugin = '"setting.remote.api_token":"9f8e7d6c5b4a3210fedcba9876543210"'
    assert _levels(plain_engine, ".obsidian/plugins/sync/main.js", plugin, "secret-generic-assignment") == ["info"]


def test_cargo_orig_is_not_a_backup() -> None:
    from selfdox.risky_files import check_file_name
    assert check_file_name("crates/x/Cargo.toml.orig") is None
    assert check_file_name("config.yaml.orig").rule_id == "risky-backup-copy"


def test_ci_service_identity_is_not_a_machine(tmp_path: Path) -> None:
    from selfdox import git_identity
    assert "gitlab" in git_identity._MEANINGLESS_DOMAINS


def test_your_own_rules_are_never_softened_as_samples(tmp_path: Path) -> None:
    """Benign unit-test mocks: a private rules file that reuses built-in rule names for the owner's own network."""
    private = tmp_path / "private.yaml"
    private.write_text(
        "homelab_leaks:\n"
        "  cidrs:\n"
        "    - {cidr: 192.168.77.0/24, rule_id: homelab-lan-ip, severity: error, message: My home network}\n"
        "  paths:\n"
        "    - {pattern: '/home/quillhome\\b', rule_id: homelab-local-path, severity: error, message: My login}\n"
        "  hostnames:\n"
        "    - {pattern: '\\bquill-nas\\b', rule_id: homelab-node-hostname, severity: error, message: My NAS}\n"
    )
    engine = CustomRulesEngine(load_config(private_config=str(private), detect_self=False))
    text = "e.g. usually reach quill-nas at 192.168.77.5 and /home/quillhome/media\n"
    found = {(f.rule_id, f.severity) for f in engine.scan_bytes("docs/setup.md", text.encode())[0]}
    assert ("homelab-lan-ip", "error") in found
    assert ("homelab-local-path", "error") in found
    assert ("homelab-node-hostname", "error") in found


def test_hostile_lines_stay_fast(plain_engine: CustomRulesEngine) -> None:
    """A line of numbers once took minutes in the drawing-coordinates check (catastrophic backtracking)."""
    import time
    hostile = ["1" * 4000, "1." * 2000, "1.1 " * 1000 + "x", "1," * 2000 + "a", "0.0-" * 1000 + "z", "a.lan " * 700,
               "/home/ab:" * 400, "-v " + "a:" * 2000 + "/home/qq/x"]
    for path in ("x.svg", "compose.yml", "a.go"):
        for text in hostile:
            start = time.perf_counter()
            plain_engine.scan_bytes(path, f"{text}\n".encode())
            assert time.perf_counter() - start < 1.0, (path, text[:20])


def test_a_minified_line_full_of_findings_stays_fast_and_masked(plain_engine: CustomRulesEngine) -> None:
    """Thousands of findings on one long line: each used to rescan the whole line (47 s for 6,000; now linear)."""
    import time
    line = "".join(f'host 192.168.{i % 200}.{i % 250 + 1} token="Zq8{i:05d}Lp2Xc9Rt7Yw" ' for i in range(3000))  # mocks
    start = time.perf_counter()
    findings, _ = plain_engine.scan_text("bundle.js", line)
    assert time.perf_counter() - start < 5.0
    assert len(findings) >= 3000
    assert not any(re.search(r"Zq8\d{5}Lp2", f.snippet) for f in findings)


def test_fresh_set_e(plain_engine: CustomRulesEngine) -> None:
    """Benign unit-test mocks for what the fifth fresh set showed, and the real leaks it must keep."""
    # kept: an address in a diagram's text, a home folder in a bench script, a home IPv6 prefix in code,
    # internal names under your own domain
    svg = '<text x="70" y="828" class="label">NAS 192.168.37.21</text><text x="70" y="852">PoE switch</text>'
    assert _levels(plain_engine, "docs/network.svg", svg, "homelab-lan-ip") == ["warning"]
    assert _levels(plain_engine, "docs/icon.svg", '<path d="M10.5 3.2 4.7-1.8 10.7.9.4 1.6.8z"/>', "homelab-lan-ip") == []
    assert _levels(plain_engine, "bench/plot.py", 'src = "/home/quillhome/gpu_bench.log"', "homelab-local-path") == ["warning"]
    assert _levels(plain_engine, "scripts/deploy_acl.py", "RULE = b' fd3b:9a41:c07e:1::/64'", "homelab-ipv6-ula") == ["warning"]
    assert _levels(plain_engine, "AGENTS.md", "open https://udm.local.quillhome.net now", "homelab-local-domain") == ["warning"]
    # quiet: placeholders and defaults
    assert _levels(plain_engine, "readme.md", "Tiene que mostrar /home/tu_usuario/.local/share", "homelab-local-path") == []
    assert _levels(plain_engine, "compose.yaml", "URL: ${URL:-http://truenas.local:7272}", "homelab-local-domain") == []
    assert _levels(plain_engine, "main.tf", 'address_prefix = "10.0.1.0/24"', "homelab-lan-ip") == ["info"]
    assert _levels(plain_engine, "compose.yml", "#     - ./volumes/threadfin:/home/threadfin/conf", "homelab-local-path") == ["info"]
    assert _levels(plain_engine, "README.md", "填要連的網段，例如 `192.168.10.0/24`", "homelab-lan-ip") == ["info"]
    assert _levels(plain_engine, "SETUP.md", "https://your-machine.user-xxxxx.ts.net/git", "homelab-tailnet-domain") == []
    gl = "'''^token\": \"b901f3c2a7d84e5f9a0b1c2d3e4f5a6b\"$''',"
    assert _levels(plain_engine, ".gitleaks.toml", gl, "secret-generic-assignment") in ([], ["info"])


def test_fresh_set_f(plain_engine: CustomRulesEngine) -> None:
    """Benign unit-test mocks: hand-typed IPv6 prefixes and WireGuard installer defaults are notes; a random prefix stays."""
    assert _levels(plain_engine, "radvd.conf", "prefix fd42:1234:5678::/64", "homelab-ipv6-ula") == ["info"]
    assert _levels(plain_engine, "net.xml", '<ip address="fd00:dead:beef::1" prefix="64">', "homelab-ipv6-ula") == ["info"]
    assert _levels(plain_engine, "radvd.conf", "prefix fd3b:9a41:c07e:1::/64", "homelab-ipv6-ula") == ["warning"]
    assert _levels(plain_engine, "wg0.conf", "Address = 10.66.66.1/24", "homelab-lan-ip") in ([], ["info"])
    assert _levels(plain_engine, "README.md", "| VPN subnet | `10.13.13.0/24` |", "homelab-lan-ip") in ([], ["info"])
    assert _levels(plain_engine, "wg0.conf", "Address = 10.66.67.1/24", "homelab-lan-ip") == ["warning"]


# --- long secrets stay masked when the snippet is cut ----------------------------------------

def _long_mock(n: int) -> str:
    """Benign unit-test mock: hashed filler, not a real key."""
    import hashlib
    out = ""
    while len(out) < n:
        out += hashlib.sha256(f"selfdox-test-mock-{len(out)}".encode()).hexdigest()
    return out[:n]


_LONG_MOCKS = [
    'export DEMO_SECRET_TOKEN="{v}"'.format(v=_long_mock(140)),
    '# export TB_SECRET_TOKEN="{v}"'.format(v=_long_mock(190)),
    'token: "{v}"'.format(v=_long_mock(200)),
    "GH=github_pat_" + "Ab3" * 40,
]


@pytest.mark.parametrize("pad", [0, 30, 90, 200])
@pytest.mark.parametrize("line", _LONG_MOCKS)
def test_long_secret_is_masked_wherever_the_snippet_is_cut(engine, line: str, pad: int) -> None:
    text = "x" * pad + " curl 192.168.50.7 " + line + " # host 192.168.50.8"
    findings, _ = engine.scan_text("deploy.sh", text)
    assert any(f.checker == "secrets" for f in findings)
    value = next(m.value for m in find_secrets(text))
    pieces = {value[i:i + 12] for i in range(4, len(value) - 12)}
    for f in findings:
        shown = f.snippet + " " + f.message
        assert not any(p in shown for p in pieces), (f.rule_id, f.snippet)


def test_long_secret_is_masked_in_every_report(temp_git_repo: TempGitRepo, tmp_path: Path, capsys) -> None:
    repo = temp_git_repo
    value = _long_mock(160)
    repo.write("profile", 'export DEMO_SECRET_TOKEN="' + value + '"\n')
    repo.stage("profile")
    repo.commit("add profile")
    html, sarif = tmp_path / "r.html", tmp_path / "r.sarif"
    main(["audit", str(repo.root), "--no-self", "--private-config", "none", "--json",
          "--html", str(html), "--sarif", str(sarif)])
    out = capsys.readouterr().out
    main(["audit", str(repo.root), "--no-self", "--private-config", "none"])
    out += capsys.readouterr().out
    for text in (out, html.read_text(encoding="utf-8"), sarif.read_text(encoding="utf-8")):
        assert value[4:20] not in text


# --- fresh set G: what stopped being a false alarm, and what stays ---------------------------

def _loud(findings: list[Finding]) -> dict[str, str]:
    return {f.rule_id: f.severity for f in findings if f.severity != "info"}


def test_placeholder_key_in_a_json_example_is_not_a_key(engine) -> None:
    sample = ('{\n  "private_key": "-----BEGIN PRIVATE KEY-----\\nYOUR_PRIVATE_KEY_PEM_CONTENT_HERE\\n-----END PRIVATE KEY-----\\n",\n'
              '  "client_x509_cert_url": "https://www.googleapis.com/robot/v1/metadata/x509/abcdefghijklmnopqrstuvwxyz0123456789"\n}')
    assert "secret-private-key" not in rules(engine.scan_text("account.example.json", sample)[0])
    real = '{"private_key": "-----BEGIN PRIVATE KEY-----\\n' + BODY + BODY + '\\n-----END PRIVATE KEY-----\\n"}'  # benign mock
    assert rules(engine.scan_text("account.json", real)[0]).get("secret-private-key") == "error"


def test_example_tailnet_name_is_a_placeholder(engine) -> None:
    assert "homelab-tailnet-domain" not in _loud(engine.scan_text("s.json", '"host": "server.example-tailnet.ts.net"')[0])
    assert "homelab-tailnet-domain" not in _loud(engine.scan_text("s.json", '"host": "nas.my-tailnet.ts.net"')[0])
    assert _loud(engine.scan_text("s.json", '"host": "nas.tail1a2b3c.ts.net"')[0]).get("homelab-tailnet-domain") == "error"


@pytest.mark.parametrize("line", [
    'Requirement already satisfied: nvidia-curand-cu12==10.3.9.90.* in /usr/lib (from torch>=2.9.1->neuralforecast) (10.3.9.90)',
    "export DOCKER_HOST=tcp://192.168.59.103:2376",
    "nameserver 10.255.255.254",
])
def test_addresses_everyone_has_are_quiet(engine, line: str) -> None:
    assert "homelab-lan-ip" not in _loud(engine.scan_text("notes.sh", line)[0])


def test_url_base_in_code_is_not_a_machine(engine) -> None:
    code = 'const url = new URL(request.url || "/", "http://bridge.local");\nconst o = location?.origin || "https://app.local";'
    assert "homelab-local-domain" not in _loud(engine.scan_text("bridge.mjs", code)[0])
    assert "homelab-local-domain" in _loud(engine.scan_text("bridge.mjs", 'fetch("http://thunderbox.local/api")')[0])


def test_library_settings_in_minified_code_are_not_keys(engine) -> None:
    line = 'ListStreams:{input_token:"NextToken",output_token:"Stre4mN4meZq8Lp2Xc",result_key:"StreamNames"}'
    assert "secret-generic-assignment" in _loud(engine.scan_text("app.js", line)[0])
    assert "secret-generic-assignment" not in _loud(engine.scan_text("assets/js/dist/aws-sdk-2.903.0.min.js", line)[0])


def test_copied_in_components_and_bundle_licences_name_other_people(engine) -> None:
    line = " *  Copyright (c) 2022 Pat Quill <pat.quill.dev@gmail.com>"
    assert "personal-email" in _loud(engine.scan_text("README.md", line)[0])
    for path in ("custom_components/hacs/hacs_frontend/frontend_latest/2831.38ab.js.LICENSE.txt",
                 ".stubs/custom_components/garmin/sensor.py"):
        assert "personal-email" not in _loud(engine.scan_text(path, line)[0]), path


def test_escaped_translation_is_not_a_password(engine) -> None:
    assert not engine.scan_text("translations/es.json", '"password": "Contrase\\u00f1a",')[0]


def test_seed_scripts_and_lengths_are_not_log_leaks(engine) -> None:
    seed = "console.log(`Created User: ${user.name} (${user.email})`);"
    assert "code-logs-personal-data" in _loud(engine.scan_text("server/app.js", seed)[0])
    assert "code-logs-personal-data" not in _loud(engine.scan_text("server/prisma/seed.js", seed)[0])
    assert "code-logs-personal-data" not in _loud(engine.scan_text("probe.mjs", "console.log('token len', bundle.accessToken.length)")[0])


def test_own_entry_under_a_copied_example_heading_still_warns(engine) -> None:
    text = "# Example configuration.yaml entry\n#sensor:\n#  - platform: snmp\n#    host: 192.168.34.30\n"
    assert _loud(engine.scan_text("configuration.yaml", text)[0]).get("homelab-lan-ip") == "warning"


def test_project_container_network_is_quiet_in_its_docs_but_a_lan_is_not(config) -> None:
    from selfdox.scanner import _soften_container_subnets
    engine = CustomRulesEngine(config)
    compose = ("networks:\n  home:\n    driver: bridge\n    ipam:\n      config:\n        - subnet: 172.30.0.0/24\n"
               "services:\n  dns:\n    networks:\n      home:\n        ipv4_address: 172.30.0.53\n")
    docs = "DNS runs at 172.30.0.53. The NAS is 192.168.34.20; another net 172.31.0.9."
    found = engine.scan_text("docker-compose.yml", compose)[0] + engine.scan_text("README.md", docs)[0]
    _soften_container_subnets(found)
    loud = {f.metadata.get("matched") for f in found if f.severity != "info"}
    assert "172.30.0.53" not in loud and {"192.168.34.20", "172.31.0.9"} <= loud
    lan = ("networks:\n  lan:\n    driver: macvlan\n    ipam:\n      config:\n        - subnet: 192.168.34.0/24\n")
    found = engine.scan_text("docker-compose.yml", lan)[0] + engine.scan_text("README.md", "pihole at 192.168.34.53")[0]
    _soften_container_subnets(found)
    assert "192.168.34.53" in {f.metadata.get("matched") for f in found if f.severity != "info"}


@pytest.mark.parametrize("path,line", [
    ("analysis.ipynb", '    "api_key = \\"' + _long_mock(40) + '\\"\\n",'),
    ("settings.json", '{"cmd": "{\\"api_key\\": \\"' + _long_mock(40) + '\\"}"}'),
])
def test_key_written_with_escaped_quotes_is_found_and_masked(engine, path: str, line: str) -> None:
    findings, _ = engine.scan_text(path, line)  # benign unit-test mock values
    assert rules(findings).get("secret-generic-assignment") == "warning"
    assert all(_long_mock(40)[4:16] not in f.snippet for f in findings)


def test_hosted_notebook_users_are_not_people(engine) -> None:
    trace = "File /home/jupyterlab/conda/lib/python3.6/site-packages/decorator.py"
    assert "homelab-local-path" not in _loud(engine.scan_text("lab.ipynb", trace)[0])
    assert "homelab-local-path" in _loud(engine.scan_text("lab.ipynb", trace.replace("jupyterlab", "mquill"))[0])


@pytest.mark.parametrize("line,rule", [  # benign unit-test mocks shaped like each service's keys
    ('Pinecone(api_key="pcsk_' + "Ab3dE9" + "_" + "Qx7Lm2Pz9Rt4Wv8Ny1Bc6Hd3Jf5Gk0Ls2Mq7Np4Xr9Sz1Tu6Vw3Ya8Zb5Cd0E" + '")',
     "secret-pinecone-key"),
    ('os.environ["LANGCHAIN_API_KEY"] = "lsv2_pt_' + "3f9a" * 8 + "_" + "a1b2c3d4e5" + '"', "secret-langsmith-key"),
    ('TavilyClient(api_key="tvly-dev-' + "Qx7Lm2Pz9Rt4Wv8Ny1Bc6Hd3Jf5Gk0Ls" + '")', "secret-tavily-key"),
    ('Perplexity(key="pplx-' + "Qx7Lm2Pz9Rt4Wv8Ny1Bc6Hd3Jf5Gk0Ls2Mq7Np4Xr9Sz1Tu6V" + '")', "secret-perplexity-key"),
    ('os.environ["SERPAPI_API_KEY"] = "' + "4d8d9c1e7b3af02e65a1c9d7b4e8f3a2" + '"', "secret-generic-assignment"),
    ("os.environ['MY_SERVICE_TOKEN'] = 'jgVvQx7Lm2Pz9Rt4Wv8Ny1Bc6Hd3'", "secret-generic-assignment"),
])
def test_ai_service_keys_and_environ_settings_are_found(engine, line: str, rule: str) -> None:
    found = rules(engine.scan_text("agent.py", line)[0])
    assert rule in found
    assert all("Qx7Lm2Pz9R" not in f.snippet for f in engine.scan_text("agent.py", line)[0])


def test_reading_a_key_from_the_environment_is_fine(engine) -> None:
    assert not engine.scan_text("agent.py", 'key = os.environ["OPENAI_API_KEY"]\ntoken = config["api_token"]')[0]


@pytest.mark.parametrize("path,line", [  # benign unit-test mocks
    (".env", "API_TOKEN=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),
    ("deploy.sh", "export API_TOKEN=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),
    ("config.yaml", "api_token: Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),
    ("docker-compose.yml", "      - POSTGRES_PASSWORD=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),
    ("app.properties", "db.password=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),
])
def test_unquoted_key_in_a_settings_file_is_found_and_masked(engine, path: str, line: str) -> None:
    findings, _ = engine.scan_text(path, line)
    assert rules(findings).get("secret-generic-assignment") == "warning"
    assert all("Lp2Xc9Rt7" not in f.snippet for f in findings)


@pytest.mark.parametrize("path,line", [
    ("app.py", "token = Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),  # another variable, in code
    ("README.md", "API_TOKEN=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3"),  # docs
    (".env", "API_TOKEN=${API_TOKEN}"),
    ("configuration.yaml", "password: !secret wifi_password"),
    (".env", "PASSWORD_RESET_URL=https://example.org/reset"),
    (".env", "SECRET_KEY=changeme-in-production-please"),
    ("c.yaml", "tokenizer: bert-base-uncased-v2"),
])
def test_unquoted_settings_that_are_not_keys_stay_quiet(engine, path: str, line: str) -> None:
    assert "secret-generic-assignment" not in rules(engine.scan_text(path, line)[0])


# Gap check, 24 Dec: everything below is a benign unit-test mock, not a real key, person or address.
_MOCK_AWS = "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq"  # 40 characters, made up


def _mock_encoded_key() -> str:
    import base64
    body = "MIIEowIBAAKCAQEA" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6" * 8
    return base64.b64encode(f"-----BEGIN RSA PRIVATE KEY-----\n{body}\n-----END RSA PRIVATE KEY-----\n".encode()).decode()


@pytest.mark.parametrize("path,line,rule,level", [
    ("credentials", f"aws_secret_access_key = {_MOCK_AWS}", "secret-aws-secret-key", "error"),
    ("deploy.yml", f"AWS_SECRET_ACCESS_KEY: {_MOCK_AWS}", "secret-aws-secret-key", "error"),
    (".npmrc", "//registry.npmjs.org/:_authToken=Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4", "secret-npm-token", "error"),
    (".pypirc", "password = Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3", "secret-generic-assignment", "warning"),
    ("kubeconfig", "    token: Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3", "secret-generic-assignment", "warning"),
    ("notes.md", "mobile: 8273 1946", "personal-phone", "warning"),
    ("resume.md", "DOB: 12/04/1996", "personal-birth-date", "warning"),
    ("about.md", "Born on 12 April 1996 in a small town", "personal-birth-date", "warning"),
    ("contact.md", "Blk 412 Ang Mo Kio Ave 10 #08-1234 Singapore 560412", "personal-address-singapore", "warning"),
])
def test_gaps_found_24_dec(engine, path: str, line: str, rule: str, level: str) -> None:
    findings, _ = engine.scan_text(path, line)
    assert rules(findings).get(rule) == level, rules(findings)
    assert all("Lp2Xc9Rt7" not in f.snippet and "8273 1946" not in f.snippet and "12/04/1996" not in f.snippet for f in findings)


@pytest.mark.parametrize("path", ["kubeconfig", "secret.yaml", "ci.env"])
def test_a_base64_encoded_private_key_blocks(engine, path: str) -> None:
    findings, _ = engine.scan_text(path, f"    client-key-data: {_mock_encoded_key()}")
    assert rules(findings).get("secret-private-key-encoded") == "error"
    assert all(_mock_encoded_key()[40:80] not in f.snippet for f in findings)


@pytest.mark.parametrize("path,line", [
    ("docs/aws.md", "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
    (".npmrc", "//registry.npmjs.org/:_authToken=${NPM_TOKEN}"),
    ("stats.md", "Visitors 9481 2735 last year"),
    ("schema.py", 'birthday = "01/01/2000"'),
    ("places.json", '"address": "6 Raffles Boulevard, #02-01, Singapore 039594"'),
    ("trip.md", "Singapore 2026 trip"),
])
def test_gap_rules_stay_quiet_on_lookalikes(engine, path: str, line: str) -> None:
    assert not [f for f in engine.scan_text(path, line)[0] if f.severity != "info"]


@pytest.mark.parametrize("name,rule", [
    (".pypirc", "risky-credential-store"),
    ("exports/takeout-20261201T000000Z-001.zip", "risky-personal-export"),
    ("WhatsApp Chat with Mom.txt", "risky-personal-export"),
    ("contacts.csv", "risky-personal-export"),
    ("Takeout/Location History/Records.json", "risky-personal-export"),
    ("runs/2026-12-01.gpx", "risky-location-track"),
    ("ride.fit", "risky-location-track"),
])
def test_gap_files_are_risky(name: str, rule: str) -> None:
    from selfdox.risky_files import check_file_name
    found = check_file_name(name)
    assert found is not None and found.rule_id == rule


# Gap check, round 2 (24 Dec). Benign unit-test mocks only: made-up keys, numbers and places.
def _mock_jwt(claims: dict) -> str:
    import base64
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc(claims)}.Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq1B"


_M = "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq1Bc"  # 43 made-up characters


@pytest.mark.parametrize("path,line,rule,level", [
    ("v.sh", "VAULT_TOKEN=hvs." + _M * 3, "secret-vault-token", "error"),
    ("t.rc", f'token = "Zq8x7Lp2Xc9Rt7.atlasv1.{_M}{_M[:24]}"', "secret-terraform-cloud-token", "error"),
    ("n.sh", "NR=" + "NRAK" + "-ZQ8X7LP2XC9RT7YW1BC6HD3MN4V", "secret-newrelic-key", "error"),
    ("n.py", f'Client(auth="secret_{_M}")', "secret-notion-token", "error"),
    ("a.py", 'k="patZq8x7Lp2Xc9Rt7.' + "3f9a1c7e5b2d4f6a" * 4 + '"', "secret-airtable-token", "error"),
    ("f.py", f'k="figd_{_M[:40]}"', "secret-figma-token", "error"),
    ("m.py", 'MAILGUN_KEY="' + "key" + '-3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e"', "secret-mailgun-key", "error"),
    ("d.sh", f"DOPPLER_TOKEN=dp.st.prd.{_M}", "secret-doppler-token", "error"),
    ("o.sh", "OP_SERVICE_ACCOUNT_TOKEN=ops_eyJ" + _M * 3, "secret-1password-token", "error"),
    ("p.sh", "X=pul" + "-3f9a1c7e5b2d4f6a8c0e1b3d5f7a9c2e4b6d8f0a", "secret-pulumi-token", "error"),
    ("s.sh", "X=sntrys_eyJ" + _M * 2, "secret-sentry-token", "error"),
    ("d.sh", "echo dckr" + f"_pat_{_M[:27]} | docker login", "secret-docker-token", "error"),
    (".env", "SUPABASE_SERVICE_ROLE_KEY=" + _mock_jwt({"iss": "supabase", "role": "service_role"}), "secret-service-role-jwt", "error"),
    ("run.sh", "mysql -u root -pZq8x7Lp2Xc9Rt7 app", "secret-command-line-password", "warning"),
    ("run.sh", "sshpass -p Zq8x7Lp2Xc9Rt7 ssh pi@host", "secret-command-line-password", "warning"),
    ("run.sh", "curl -u admin:Zq8x7Lp2Xc9Rt7 https://api.mycorp.io", "secret-command-line-password", "warning"),
    ("hosts.ini", "web1 ansible_host=203.0.113.5 ansible_password=Zq8x7Lp2Xc9Rt7", "secret-command-line-password", "warning"),
    ("trip.md", "Passport No: K8274615X", "personal-passport", "warning"),
    ("notes.md", "hp: 012-374 6189", "personal-phone", "warning"),
    ("pay.md", "PayNow: 9123 4876", "personal-phone", "warning"),
    ("notes.md", "home: 1.35212, 103.81985", "personal-home-location", "warning"),
    ("me.md", "I live at 18 Willow Crescent, Leeds", "personal-address", "warning"),
])
def test_gaps_round_two_found(engine, path: str, line: str, rule: str, level: str) -> None:
    findings, _ = engine.scan_text(path, line)
    assert rules(findings).get(rule) == level, rules(findings)
    assert all("Lp2Xc9Rt7" not in f.snippet and "8274615" not in f.snippet for f in findings)


@pytest.mark.parametrize("path,line", [
    (".env", "SUPABASE_ANON_KEY=" + _mock_jwt({"iss": "supabase", "role": "anon"})),
    (".env", "SUPABASE_SERVICE_ROLE_KEY=" + _mock_jwt({"iss": "supabase-demo", "role": "service_role"})),
    ("run.sh", "mysql -u root -p app_production"),
    ("run.sh", 'curl -u "$USER:$PASS" https://api.mycorp.io'),
    ("g.yml", 'ansible_password: "{{ vault_pw }}"'),
    ("me.md", "I live at 742 Evergreen Terrace"),
    ("docs.cs", '///   ExternalEmail = "my_email@mail.com",'),
    ("portal.js", "'UID:' + code + '@bookings.local',"),
])
def test_gaps_round_two_lookalikes_stay_quiet(engine, path: str, line: str) -> None:
    assert not [f for f in engine.scan_text(path, line)[0] if f.severity != "info"]


@pytest.mark.parametrize("name,rule", [
    ("dev.postman_environment.json", "risky-credential-store"), (".vault-token", "risky-credential-store"),
    ("serviceAccountKey.json", "risky-credential-store"), ("app-firebase-adminsdk-ab12c-3f4e5d.json", "risky-credential-store"),
    (".ssh/authorized_keys", "risky-ssh-hosts"), ("passport_scan.jpg", "risky-personal-document"),
    ("payslip_2026_11.pdf", "risky-personal-document"), ("bank_statement.pdf", "risky-personal-document"),
    (".zsh_sessions/AB12.history", "risky-shell-history"),
])
def test_gap_round_two_files(name: str, rule: str) -> None:
    from selfdox.risky_files import check_file_name
    found = check_file_name(name)
    assert found is not None and found.rule_id == rule


@pytest.mark.parametrize("name", ["docs/img/passport.png", "passport-logo.png", "resume.pdf"])
def test_logos_and_resumes_are_not_personal_documents(name: str) -> None:
    from selfdox.risky_files import check_file_name
    assert check_file_name(name) is None


def test_a_file_with_many_phone_numbers_is_a_directory(config, temp_git_repo: TempGitRepo) -> None:
    lines = [f'{{"name": "Cinema {i}", "phone": "+48 71 {300 + i * 7} {4100 + i * 13}"}},' for i in range(6)]
    (temp_git_repo.root / "cinemas.json").write_text("[\n" + "\n".join(lines) + "\n]\n")
    (temp_git_repo.root / "contact.md").write_text("phone: +48 71 382 4917\n")
    temp_git_repo.stage("cinemas.json")
    temp_git_repo.stage("contact.md")
    found = Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff").findings
    levels = {(f.file_path, f.severity) for f in found if f.rule_id == "personal-phone"}
    assert ("contact.md", "warning") in levels
    assert not any(p == "cinemas.json" and s != "info" for p, s in levels)


# Gap check, round 3 (24 Dec): account-takeover material. Benign unit-test mocks, assembled at run time.
_HEX = "8f2a5594c3e1b07d" * 4  # 64 made-up hex characters
_SEED = "orbit velvet canyon ripple garlic hollow tunnel absorb marble cactus jungle swift"
_B32 = "N7XQ4RZK" + "2MWPL5TB" + "3HJY6VDC"  # base32 of made-up bytes


@pytest.mark.parametrize("path,line,rule,level", [
    ("2fa.md", f"otpauth://totp/Site:someone?secret={_B32}&issuer=Site", "secret-totp-seed", "error"),
    ("wallet.txt", f'mnemonic: "{_SEED}"', "secret-seed-phrase", "error"),
    ("notes.txt", f"seed phrase = {_SEED}", "secret-seed-phrase", "error"),
    ("cookies.txt", ".site.example\tTRUE\t/\tTRUE\t1767225600\tLOGIN_INFO\t" + "AFmmF2sw" * 4, "secret-browser-cookies", "error"),
    ("deploy.js", f'const PRIVATE_KEY = "0x{_HEX}";', "secret-wallet-private-key", "error"),
    (".env", f"DEPLOYER_PRIVATE_KEY={_HEX}", "secret-wallet-private-key", "error"),
    ("run.sh", 'curl -H "Authorization: Bearer ' + "Zq8x7Lp2Xc9Rt7Yw" * 2 + '"', "secret-auth-header", "warning"),
    ("run.sh", "curl -H 'Cookie: sessionid=" + "Zq8x7Lp2Xc9Rt7Yw" * 2 + "'", "secret-auth-header", "warning"),
])
def test_gaps_round_three_found(engine, path: str, line: str, rule: str, level: str) -> None:
    findings, _ = engine.scan_text(path, line)
    assert rules(findings).get(rule) == level, rules(findings)
    assert all(_HEX[8:40] not in f.snippet and "canyon ripple" not in f.snippet and "Lp2Xc9Rt7" not in f.snippet for f in findings)


@pytest.mark.parametrize("path,line", [
    ("2fa.md", "otpauth://totp/Example:alice@google.com?secret=JBSWY3DPEHPK3PXP&issuer=Example"),
    ("2fa.md", "otpauth://totp/x?secret=MFRGGZDFMZTWQ2LK"),  # "abcdefghij": a test value
    ("hardhat.config.js", 'mnemonic: "test test test test test test test test test test test junk"'),
    ("README.md", "Your recovery phrase is the only way to restore the wallet if you lose your phone or forget it"),
    (".env", "PRIVATE_KEY=ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),  # Hardhat's public test key
    ("x.py", f'private_key_sha256 = "{_HEX}"'),
    ("node_test.go", f'"Priv": "privkey:{_HEX}"'),
    ("run.sh", 'curl -H "Authorization: Bearer $GITHUB_TOKEN"'),
])
def test_gaps_round_three_lookalikes_stay_quiet(engine, path: str, line: str) -> None:
    assert not [f for f in engine.scan_text(path, line)[0] if f.severity != "info"]


@pytest.mark.parametrize("name,rule,level", [
    ("bitwarden_export_20261201.json", "risky-password-export", "error"),
    ("1PasswordExport-ABC.1pux", "risky-password-export", "error"),
    ("Takeout/Chrome/Passwords.csv", "risky-password-export", "error"),
    ("passwords.csv", "risky-password-export", "warning"),
    ("aegis-backup-20261201.json", "risky-2fa-backup", "error"),
    ("github-recovery-codes.txt", "risky-2fa-backup", "error"),
    ("youtube_cookies.txt", "risky-browser-profile", "error"),
    (".config/gh/hosts.yml", "risky-credential-store", "warning"),
    (".codex/auth.json", "risky-credential-store", "warning"),
    ("AuthKey_ABCDE12345.p8", "risky-credential-file", "error"),
    ("signal-2026-12-01-10-00-00.backup", "risky-personal-export", "warning"),
    ("bookmarks_12_24_26.html", "risky-personal-export", "warning"),
])
def test_gap_round_three_files(name: str, rule: str, level: str) -> None:
    from selfdox.risky_files import check_file_name
    found = check_file_name(name)
    assert found is not None and (found.rule_id, found.severity) == (rule, level)


@pytest.mark.parametrize("name", ["src/cookies.ts", "elk/elk-example.p8", "docs/recovery.md"])
def test_round_three_file_lookalikes(name: str) -> None:
    from selfdox.risky_files import check_file_name
    assert check_file_name(name) is None


# Gap check, round 4 (24 Dec): the same secrets in other formats, and inside archives. Benign unit-test mocks.
_PW = "Zq8x7Lp2" + "Xc9Rt7Yw"


@pytest.mark.parametrize("path,line,rule", [
    ("app.xml", f"<password>{_PW}</password>", "secret-config-credential"),
    ("web.config", f'<add key="ApiKey" value="{_PW}x1" />', "secret-config-credential"),
    ("web.config", f'<add name="db" connectionString="Server=db1;User Id=sa;Password={_PW};" />', "secret-config-credential"),
    ("a.cs", f'var c = "Password={_PW};Server=db1;";', "secret-config-credential"),
    ("wp-config.php", f"define('DB_PASSWORD', '{_PW}');", "secret-config-credential"),
    ("app.properties", f"spring.datasource.url=jdbc:mysql://db1:3306/app?user=root&password={_PW}", "secret-config-credential"),
    ("setup.sh", f'echo "machine api.mycorp.io login bob password {_PW}" > ~/.netrc', "secret-config-credential"),
    ("a.sh", f'curl "https://api.mycorp.io/v1?api_key={_PW}"', "secret-config-credential"),
    ("a.ps1", f'$Password = ConvertTo-SecureString "{_PW}" -AsPlainText -Force', "secret-config-credential"),
    ("a.bat", f"set PASSWORD={_PW}", "secret-generic-assignment"),
])
def test_gaps_round_four_formats(engine, path: str, line: str, rule: str) -> None:
    findings, _ = engine.scan_text(path, line)
    assert rules(findings).get(rule) == "warning", rules(findings)
    assert all("Lp2Xc9" not in f.snippet for f in findings)


def test_aws_secret_with_json_escaped_slashes(engine) -> None:
    value = "Zq8x7Lp2Xc9Rt7Yw" + "\\/Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq"
    assert rules(engine.scan_text("cfg.json", '{"aws_secret_access_key": "' + value + '"}')[0]).get("secret-aws-secret-key") == "error"


@pytest.mark.parametrize("path,line", [
    ("app.xml", "<password>${DB_PASSWORD}</password>"),
    ("app.csproj", "<UserSecretsId>6f2d1a3b-8c4e-4b7a-9d2f-1e3c5a7b9d0f</UserSecretsId>"),
    ("appsettings.json", '"Default": "Server=db1;User Id=sa;Password={0};"'),
    ("a.js", "fetch(`https://api.x.io/v1?api_key=${apiKey}`)"),
    ("wp-config.php", "define('AUTH_KEY', 'put your unique phrase here');"),
    ("a.spec.ts", r"const RE = /https:\/\/x.app\/maintenance\?token=([A-Za-z0-9]+)/;"),
])
def test_gaps_round_four_lookalikes(engine, path: str, line: str) -> None:
    assert not [f for f in engine.scan_text(path, line)[0] if f.severity != "info"]


def _zip(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_archives_are_opened_in_every_scan(config, temp_git_repo: TempGitRepo) -> None:
    import gzip
    secret = f'API_TOKEN="{_PW}1Bc6"\n'.encode()
    (temp_git_repo.root / "backup.zip").write_bytes(_zip({"app/.env": secret}))
    (temp_git_repo.root / "nested.zip").write_bytes(_zip({"inner.zip": _zip({"deep/settings.py": secret})}))
    (temp_git_repo.root / "dump.sql.gz").write_bytes(gzip.compress(secret))
    temp_git_repo.stage("backup.zip", "nested.zip", "dump.sql.gz")
    found = {f.file_path for f in Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff").findings
             if f.rule_id == "secret-generic-assignment"}
    assert {"backup.zip!/app/.env", "nested.zip!/inner.zip!/deep/settings.py", "dump.sql.gz!/dump.sql"} <= found


def test_a_removed_archive_is_found_in_history(config, temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / "old.zip").write_bytes(_zip({"conf/.env": f'DB_PASSWORD="{_PW}"\n'.encode()}))
    temp_git_repo.stage("old.zip")
    temp_git_repo.git("commit", "-qm", "add")
    temp_git_repo.git("rm", "-q", "old.zip")
    temp_git_repo.git("commit", "-qm", "remove")
    found, _ = scan_history(temp_git_repo.root, CustomRulesEngine(config))
    assert any(f.file_path.endswith(":old.zip!/conf/.env") and f.rule_id == "secret-generic-assignment" for f in found)


def test_hostile_archives_stay_fast(engine) -> None:
    import gzip
    import time
    bomb = _zip({f"f{i}.txt": b"\0" * 1_000_000 for i in range(150)})
    nest = _zip({f"in{i}.zip": bomb for i in range(30)})
    start = time.perf_counter()
    for name, raw in (("bomb.zip", bomb), ("nest.zip", nest), ("bomb.gz", gzip.compress(b"A" * 100_000_000)),
                      ("broken.zip", nest[: len(nest) // 2]), ("junk.tar.gz", b"\x1f\x8b" + b"\x00" * 500)):
        engine.scan_bytes(name, raw)
    assert time.perf_counter() - start < 10


# Round 5 (24 Dec): Kubernetes Secrets are judged by what their base64 values hold; YAML block values. Benign mocks.
def _k8s_secret(key: str, plain: str) -> str:
    import base64
    value = base64.b64encode(plain.encode()).decode()
    return f"apiVersion: v1\nkind: Secret\nmetadata:\n  name: app\ntype: Opaque\ndata:\n  {key}: {value}\n"


def test_kubernetes_secret_values_are_decoded(engine) -> None:
    import base64
    token = "ghp_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7D"
    registry = base64.b64encode(f"bob:{token}".encode()).decode()
    cases = {
        "api-key": ("sk-proj-" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq1Bc6Hd3M", "secret-openai-key", "error"),
        "DATABASE_URL": ("postgres://app:" + "Zq8x7Lp2Xc9Rt7" + "@db:5432/app", "secret-url-credentials", "warning"),
        ".dockerconfigjson": ('{"auths":{"ghcr.io":{"auth":"' + registry + '"}}}', "secret-github-token", "error"),
    }
    for key, (plain, rule, level) in cases.items():
        findings = engine.scan_text("k8s/secret.yaml", _k8s_secret(key, plain))[0]
        assert rules(findings).get(rule) == level, (key, rules(findings))
        assert all("Lp2Xc9" not in f.snippet and "Lp2Xc9" not in f.message for f in findings)


@pytest.mark.parametrize("plain", ["password", "changeme", "devpassword", "admin"])
def test_kubernetes_placeholder_values_stay_quiet(engine, plain: str) -> None:
    assert not [f for f in engine.scan_text("k8s/secret.yaml", _k8s_secret("password", plain))[0] if f.severity != "info"]


def test_yaml_block_values_are_found_and_masked(engine) -> None:
    value = "Zq8x7Lp2Xc9Rt7Yw" * 11  # long enough that a cut snippet would show part of it
    for text in ("db:\n  password: |\n    Zq8x7Lp2Xc9Rt7Yw\n", f"db:\n  password: >-\n    {value[:190]}\n"):
        findings = engine.scan_text("config.yml", text)[0]
        assert rules(findings).get("secret-generic-assignment") == "warning"
        assert all("Lp2Xc9" not in f.snippet for f in findings)
    assert not engine.scan_text("config.yml", "db:\n  token: |\n    ${TOKEN_FROM_ENV}\n")[0]
    assert not engine.scan_text("ci.yml", "script: |\n  echo hello world again\n")[0]


def test_a_downloaded_helm_chart_is_someone_elses_code(engine) -> None:
    findings = engine.scan_text("helm/charts/redis-25.0.0.tgz!/redis/Chart.yaml", "- email: chartauthor@gmail.com\n")[0]
    assert findings and all(f.severity == "info" for f in findings)


# Round 6 (24 Dec): huge lines and files, and awkward repositories. Benign unit-test mocks.
_OPENAI_MOCK = "sk-proj-" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq1Bc6Hd3M"


def test_a_key_in_a_huge_minified_line_is_found(engine) -> None:
    import time
    line = 'var c={key:"' + _OPENAI_MOCK + '"};' + "x=1;" * 400_000 + 'var d={key:"' + _OPENAI_MOCK[:-1] + 'Q"};'
    start = time.perf_counter()
    findings = engine.scan_text("static/app.min.js", line)[0]
    assert time.perf_counter() - start < 10
    keys = [f for f in findings if f.rule_id == "secret-openai-key"]
    assert len(keys) == 2 and all("Lp2Xc9" not in f.snippet for f in keys)


def test_a_key_in_a_file_over_the_size_limit_is_found(engine) -> None:
    raw = ("x=1;" * 1_500_000 + "\n" + f'const key = "{_OPENAI_MOCK}";\n').encode()  # 6 MB, over the 5 MB limit
    findings = engine.scan_bytes("static/big.bundle.js", raw)[0]
    (key,) = [f for f in findings if f.rule_id == "secret-openai-key"]
    assert key.line_number == 2 and "Lp2Xc9" not in key.snippet


def test_a_key_in_a_deleted_minified_bundle_is_found_in_history(config, temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / "app.min.js").write_text('var c={key:"' + _OPENAI_MOCK + '"};' + "x=1;" * 10_000 + "\n")
    temp_git_repo.stage("app.min.js")
    temp_git_repo.git("commit", "-qm", "bundle")
    temp_git_repo.git("rm", "-q", "app.min.js")
    temp_git_repo.git("commit", "-qm", "remove")
    found, _ = scan_history(temp_git_repo.root, CustomRulesEngine(config))
    assert any(f.rule_id == "secret-openai-key" and "Lp2Xc9" not in f.snippet for f in found)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file names and links")
def test_awkward_repositories_do_not_break_an_audit(tmp_path: Path) -> None:
    def git(repo: Path, *args: str) -> None:
        subprocess.run(["git", "-C", str(repo), "-c", "user.email=a@b.c", "-c", "user.name=t", *args],
                       check=True, capture_output=True)
    empty = tmp_path / "empty"
    empty.mkdir()
    git(empty, "init", "-q")
    odd = tmp_path / "odd"
    odd.mkdir()
    git(odd, "init", "-q")
    (odd / "new\nline.txt").write_text("x\n")
    (odd / "spa ce 文件 😀.md").write_text("api_token = \"Zq8x7Lp2Xc9Rt7Yw1Bc6\"\n")
    (odd / "loop1").symlink_to("loop2")
    (odd / "loop2").symlink_to("loop1")
    (odd / "home").symlink_to("/home/marjorie/notes")
    (odd / "latin.py").write_bytes(b"caf\xe9 = 1\n")
    git(odd, "add", "-A")
    (odd / "msg").write_bytes(b"r\xe9sum\xe9 \xff\n")
    git(odd, "-c", "i18n.commitEncoding=latin1", "commit", "-q", "-F", "msg")
    for repo in (empty, odd):
        result = subprocess.run([sys.executable, "-m", "selfdox", "audit", str(repo), "--json"],
                                capture_output=True, text=True, env={**os.environ, "PYTHONPATH": str(Path("src").resolve())})
        assert result.returncode in (0, 1), result.stderr
        assert "Traceback" not in result.stderr
    found = json.loads(result.stdout)["repositories"][0]["scan"]["findings"]
    assert "homelab-local-path" in {f["rule_id"] for f in found}
    assert any("😀" in f["file_path"] for f in found)  # reported by selfdox or, when installed, gitleaks


def test_build_output_is_checked_for_real_keys_only(config, temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / "dist").mkdir()
    (temp_git_repo.root / "dist" / "app.js").write_text(
        'const a={apiKey:"' + _OPENAI_MOCK + '"};const p="/home/marjorie/x";var password="Zq8x7Lp2Xc9Rt7Yw";\n')
    temp_git_repo.stage("dist/app.js")
    found = Scanner(config, run_oss=False).scan(temp_git_repo.root, mode="diff").findings
    assert {f.rule_id for f in found if f.file_path == "dist/app.js"} == {"secret-openai-key"}


def test_a_folder_you_excluded_yourself_stays_out(temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / ".selfdox.yaml").write_text("general:\n  exclude_globs: ['dist/**', 'secret-stuff/**']\n")
    (temp_git_repo.root / "secret-stuff").mkdir()
    (temp_git_repo.root / "secret-stuff" / "build").mkdir()
    (temp_git_repo.root / "secret-stuff" / "build" / "a.js").write_text('k="' + _OPENAI_MOCK + '"\n')
    temp_git_repo.stage("secret-stuff/build/a.js")
    engine = CustomRulesEngine(load_config(temp_git_repo.root / ".selfdox.yaml"))
    assert engine.keys_only("dist/app.js") and not engine.keys_only("secret-stuff/build/a.js")


# Keys and passwords written in other languages (24 Dec). Benign unit-test mocks: every value is invented.
_PW_MOCK = "Qx7mPz9" + "Lw2Rk4T"


@pytest.mark.parametrize("line", [
    f"密码：{_PW_MOCK}", f"数据库密码: {_PW_MOCK}", f"密钥={_PW_MOCK}", f"访问令牌＝{_PW_MOCK}", f'{{"API密钥": "{_PW_MOCK}"}}',
    f"密碼：{_PW_MOCK}", f"パスワード「{_PW_MOCK}」", f"비밀번호: {_PW_MOCK}", f"пароль: {_PW_MOCK}", f"contraseña = '{_PW_MOCK}'",
    f"Passwort: {_PW_MOCK}", f"mot de passe : {_PW_MOCK}", f"kata laluan: {_PW_MOCK}", f"测试账号 admin，登录密码是{_PW_MOCK}，请勿外传",
    f"账号/密码：admin/{_PW_MOCK}", f"password：“{_PW_MOCK}”", f"api_key＝'{_PW_MOCK}'",
])
def test_passwords_labelled_in_other_languages_are_found(engine, line: str) -> None:
    found = [f for f in engine.scan_text("docs/setup.md", line + "\n")[0] if f.rule_id == "secret-generic-assignment"]
    assert found and all(_PW_MOCK not in f.snippet for f in found)


@pytest.mark.parametrize("line", [
    "密码：请输入你的密码", "密码：your_password_here", "密码学是研究Cryptography2024的学科", '密码 = os.environ["DB_PASSWORD"]',
    "密钥获取地址：https://console.example.com/keys123", "默认密码是example123456", "密码=process.env.DB_PASS1",
    "账号/密码：superadmin/123456", "密码：至少12位，包含大小写字母和数字", "パスワード：xxxxxxxxxxxx", "Passwort: ${PASSWORD}",
])
def test_look_alikes_in_other_languages_stay_quiet(engine, line: str) -> None:
    assert not engine.scan_text("docs/setup.md", line + "\n")[0]


@pytest.mark.parametrize("key", [
    "ghp_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7D", "AKIA" + "QZXZ4LPWRTAYW3BC", "sk_live_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3M",
    "sk-proj-" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7Ds8Aq1Bc6Hd3M",
])
def test_a_key_glued_to_chinese_text_is_found(engine, key: str) -> None:
    found = engine.scan_text("notes.md", f"我的密钥是{key}别外传\n")[0]
    assert any(f.rule_id != "secret-generic-assignment" for f in found)


def test_issue_forms_are_valid_github_forms() -> None:
    import yaml
    folder = Path(__file__).resolve().parent.parent / ".github" / "ISSUE_TEMPLATE"
    config = yaml.safe_load((folder / "config.yml").read_text(encoding="utf-8"))
    assert config["blank_issues_enabled"] is False
    assert all({"name", "url", "about"} <= set(link) for link in config["contact_links"])
    forms = sorted(folder.glob("*.yml"))
    assert len(forms) == 5
    for form in forms:
        if form.name == "config.yml":
            continue
        data = yaml.safe_load(form.read_text(encoding="utf-8"))
        assert {"name", "description", "body"} <= set(data), form.name
        ids = [field["id"] for field in data["body"] if "id" in field]
        assert len(ids) == len(set(ids)), form.name
        for field in data["body"]:
            assert field["type"] in {"markdown", "textarea", "input", "dropdown", "checkboxes"}, form.name
            if field["type"] != "markdown":
                assert field.get("id") and field["attributes"].get("label"), form.name
        text = form.read_text(encoding="utf-8").lower()
        assert form.name == "4-idea.yml" or "invented" in text, f"{form.name} must ask for invented details"


# Words inside documents (24 Dec). Benign unit-test mocks.
_GH_MOCK = "ghp_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7D"


def _zipped(parts: dict[str, str]) -> bytes:
    import io
    import zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, text in parts.items():
            z.writestr(name, text)
    return buf.getvalue()


@pytest.mark.parametrize(("path", "raw"), [
    ("notes.docx", _zipped({"word/document.xml": f"<w:p><w:r><w:t>token </w:t></w:r><w:r><w:t>{_GH_MOCK[:15]}</w:t></w:r>"
                                                 f"<w:r><w:t>{_GH_MOCK[15:]}</w:t></w:r></w:p>"})),
    ("keys.xlsx", _zipped({"xl/sharedStrings.xml": f"<sst><si><t>github</t></si><si><t>{_GH_MOCK}</t></si></sst>"})),
    ("deck.pptx", _zipped({"ppt/slides/slide1.xml": f"<a:p><a:r><a:t>{_GH_MOCK}</a:t></a:r></a:p>"})),
    ("sheet.ods", _zipped({"content.xml": f"<text:p>{_GH_MOCK}</text:p>"})),
    ("setup.pdf", b"%PDF-1.4\n1 0 obj<<>>stream\nBT (token: ) Tj [(" + _GH_MOCK[:10].encode() + b") -20 ("
     + _GH_MOCK[10:].encode() + b")] TJ ET\nendstream endobj\n%%EOF\n"),
])
def test_a_key_written_inside_a_document_is_found(engine, path: str, raw: bytes) -> None:
    findings = engine.scan_bytes(path, raw)[0]
    (key,) = [f for f in findings if f.rule_id == "secret-github-token"]
    assert key.snippet.startswith("saved inside the document") and "Lp2Xc9" not in key.snippet


def test_a_compressed_pdf_page_is_read() -> None:
    import zlib

    from selfdox.file_metadata import embedded_text
    raw = b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(b"BT (key " + _GH_MOCK.encode() + b") Tj ET") + b"\nendstream"
    assert _GH_MOCK in embedded_text("a.pdf", raw)


def test_hostile_documents_are_read_quickly() -> None:
    import time
    import zlib

    from selfdox.file_metadata import embedded_text
    cases = [("a.docx", _zipped({"word/document.xml": "<" * 2_000_000})),
             ("a.docx", _zipped({"word/document.xml": "<w:p>" + "a" * 30_000_000})),
             ("a.pdf", b"%PDF-1.4\n1 0 obj<<>>stream\nBT " + b"[" * 2_000_000 + b"\nendstream"),
             ("a.pdf", b"%PDF-1.4\n1 0 obj<</Filter/FlateDecode>>stream\n" + zlib.compress(b"BT (" + b"a" * 30_000_000, 9)
              + b"\nendstream"),
             ("a.docx", b"PK\x03\x04" + b"\x00" * 200)]
    for path, raw in cases:
        start = time.perf_counter()
        embedded_text(path, raw)
        assert time.perf_counter() - start < 5, path


def test_a_key_in_a_deleted_document_is_found_in_history(config, temp_git_repo: TempGitRepo) -> None:
    (temp_git_repo.root / "notes.docx").write_bytes(_zipped({"word/document.xml": f"<w:p><w:t>{_GH_MOCK}</w:t></w:p>"}))
    temp_git_repo.stage("notes.docx")
    temp_git_repo.git("commit", "-qm", "notes")
    temp_git_repo.git("rm", "-q", "notes.docx")
    temp_git_repo.git("commit", "-qm", "remove")
    found, _ = scan_history(temp_git_repo.root, CustomRulesEngine(config))
    assert any(f.rule_id == "secret-github-token" for f in found)


def test_doctor_shows_the_home_folder_as_a_tilde(monkeypatch, tmp_path: Path, capsys) -> None:
    from selfdox import cli
    monkeypatch.setattr(Path, "home", staticmethod(lambda: tmp_path))
    assert cli._tilde(tmp_path / ".config" / "x.yaml") == "~" + os.sep + os.path.join(".config", "x.yaml")
    assert cli._tilde("/opt/tools/gitleaks") == "/opt/tools/gitleaks"
    assert cli._tilde(str(tmp_path) + "-other/x") == str(tmp_path) + "-other/x"


# More places a key hides (24 Dec, round 7). Benign unit-test mocks.
def test_a_key_in_a_small_binary_file_is_found(engine, tmp_path: Path) -> None:
    import sqlite3
    db = tmp_path / "app.db"
    con = sqlite3.connect(db)
    con.execute("create table s(k text)")
    con.execute("insert into s values (?)", (_GH_MOCK,))
    con.commit()
    con.close()
    (key,) = [f for f in engine.scan_bytes("data/app.db", db.read_bytes())[0] if f.rule_id == "secret-github-token"]
    assert key.snippet.startswith("inside a binary file") and "Lp2Xc9" not in key.snippet
    utf16 = b"\x00\x01\x02" + ("token=" + _GH_MOCK).encode("utf-16-le") + b"\x00\xff"
    assert any(f.rule_id == "secret-github-token" for f in engine.scan_bytes("tool.exe", utf16)[0])


@pytest.mark.parametrize("ext", ["gz", "bz2", "xz"])
def test_a_key_in_a_bz2_or_xz_file_is_found(engine, ext: str) -> None:
    import bz2
    import gzip
    import lzma
    raw = {"gz": gzip.compress, "bz2": bz2.compress, "xz": lzma.compress}[ext](f"token={_GH_MOCK}\n".encode())
    found = engine.scan_bytes(f"logs/app.log.{ext}", raw)[0]
    assert any(f.rule_id == "secret-github-token" and f.file_path.endswith("!/app.log") for f in found)


def test_a_key_inside_base64_text_is_found_and_pictures_stay_quiet(engine) -> None:
    import base64
    blob = base64.b64encode(f"GITHUB_TOKEN={_GH_MOCK}\n".encode()).decode()
    (key,) = [f for f in engine.scan_text("ci.yml", f"env:\n  CONFIG_B64: {blob}\n")[0] if f.rule_id == "secret-github-token"]
    assert "base64 of" in key.snippet and "Lp2Xc9" not in key.snippet
    picture = base64.b64encode(bytes(range(256)) * 3).decode()
    assert not engine.scan_text("README.md", f"![x](data:image/png;base64,{picture})\n")[0]


@pytest.mark.parametrize("written", ["\\u0067hp_" + _GH_MOCK[4:], "&#103;hp_" + _GH_MOCK[4:], "\\x67hp_" + _GH_MOCK[4:]])
def test_a_key_written_with_escapes_is_found(engine, written: str) -> None:
    found = engine.scan_text("dump.json", f'{{"k": "{written}"}}\n')[0]
    assert any(f.rule_id == "secret-github-token" and "Lp2Xc9" not in f.snippet for f in found)


def test_one_broken_file_does_not_stop_the_audit(engine, monkeypatch) -> None:
    import gzip
    monkeypatch.delenv("SELFDOX_DEBUG")
    monkeypatch.setattr(CustomRulesEngine, "_scan_archive", lambda *a, **k: 1 / 0)
    (note,) = engine.scan_bytes("logs/a.gz", gzip.compress(b"x" * 10))[0]
    assert note.rule_id == "scan-error" and note.severity == "info" and "ZeroDivisionError" in note.message
    monkeypatch.setenv("SELFDOX_DEBUG", "1")
    with pytest.raises(ZeroDivisionError):
        engine.scan_bytes("logs/a.gz", gzip.compress(b"x" * 10))


def test_a_key_in_a_deleted_database_is_found_in_history(config, temp_git_repo: TempGitRepo) -> None:
    import sqlite3
    db = temp_git_repo.root / "app.db"
    con = sqlite3.connect(db)
    con.execute("create table s(k text)")
    con.execute("insert into s values (?)", (_GH_MOCK,))
    con.commit()
    con.close()
    temp_git_repo.stage("app.db")
    temp_git_repo.git("commit", "-qm", "db")
    temp_git_repo.git("rm", "-q", "app.db")
    temp_git_repo.git("commit", "-qm", "remove")
    found, _ = scan_history(temp_git_repo.root, CustomRulesEngine(config))
    assert any(f.rule_id == "secret-github-token" and "app.db" in f.file_path for f in found)


# Personal details written the Chinese, Japanese and Korean way (24 Dec). Invented numbers and addresses only.
@pytest.mark.parametrize(("line", "rule"), [
    ("我的手机：+86 138 2794 6153", "personal-phone"), ("手机号：13827946153", "personal-phone"),
    ("手機：0912-738-461", "personal-phone"), ("電話番号：090-3871-2946", "personal-phone"), ("휴대폰: 010-4827-3916", "personal-phone"),
    ("주민등록번호: 900517-1827364", "personal-id-korea"), ("マイナンバー：3829 1746 5029", "personal-id-japan"),
    ("家庭住址：北京市朝阳区建国路88号院3号楼2单元501室", "personal-address"), ("住所：東京都新宿区西新宿2-8-1", "personal-address"),
    ("出生日期：1990年5月17日", "personal-birth-date"), ("생년월일: 1990년 5월 17일", "personal-birth-date"),
])
def test_personal_details_in_chinese_japanese_and_korean_are_found(engine, line: str, rule: str) -> None:
    assert rule in {f.rule_id for f in engine.scan_text("about.md", line + "\n")[0]}


@pytest.mark.parametrize("line", [
    "订单号：13827946153", "手机号：13800000000", "手机：138-0013-8000", "家庭住址：XX省XX市XX区XX路XX号", "生日：2000年1月1日",
    "主键 900517-1827364", "マイナンバー：1234 5678 9012", "时间戳 1382794615312", "住所：東京都○○区○○1-2-3",
])
def test_chinese_japanese_and_korean_look_alikes_stay_quiet(engine, line: str) -> None:
    assert not engine.scan_text("about.md", line + "\n")[0]


def test_a_number_written_twice_on_a_line_is_one_finding_and_fully_masked(engine) -> None:
    line = '<a href="tel:(+86) 13827946153">(+86) 138-279-46153</a> 手机\n'
    (phone,) = engine.scan_text("resume.html", line)[0]
    assert "2794" not in phone.snippet and "279-46" not in phone.snippet


# Round 9: more services whose keys carry their own prefix, found with no label next to them.
_MIX = "Qx7Lm2Pz9Rt4Wv8Ny1Bc6Hd3Jf5Gk0Ls2Mq7Np4Xr9Sz1Tu6Vw3Ya8Zb5Cd0EhKjUo"  # made-up, not sequential
_HEX = "3f9a1c7e5b2d0e4f"  # made-up hex


def _mix(n: int) -> str:
    return (_MIX * (n // len(_MIX) + 1))[:n]


def _hex(n: int) -> str:
    return (_HEX * (n // len(_HEX) + 1))[:n]


_UPPER = "QX7LM2PZ9RT4WV8NY1BC6HD3JF5GK0LS2MQ7NP4XR9SZ"


@pytest.mark.parametrize("key,rule", [  # benign unit-test mocks shaped like each service's keys, built at run time
    ("glcbt-" + "64" + "_" + _mix(20), "secret-gitlab-token"),
    ("gldt-" + _mix(20), "secret-gitlab-token"),
    ("glrt-" + _mix(20), "secret-gitlab-token"),
    ("gloas-" + _mix(64), "secret-gitlab-token"),
    ("glptt-" + _hex(40), "secret-gitlab-token"),
    ("GR1348941" + _mix(20), "secret-gitlab-token"),
    ("pscale_" + "tkn_" + _mix(40), "secret-planetscale-token"),
    ("pscale_" + "pw_" + _mix(40), "secret-planetscale-token"),
    ("dapi" + _hex(32), "secret-databricks-token"),
    ("doo_" + "v1_" + _hex(64), "secret-digitalocean-token"),
    ("fo1_" + _mix(43), "secret-flyio-token"),
    ("fm2_" + _mix(120), "secret-flyio-token"),
    ("HRKU-" + "AA" + _mix(58), "secret-heroku-key"),
    ("ATATT3" + _mix(186), "secret-atlassian-token"),
    ("LTAI" + _mix(20), "secret-alibaba-key"),
    ("AKCp" + _mix(69), "secret-artifactory-key"),
    ("A3-" + _UPPER[:6] + "-" + _UPPER[6:17] + "-" + _UPPER[17:22] + "-" + _UPPER[22:27] + "-" + _UPPER[27:32],
     "secret-1password-secret-key"),
    ("ABSK" + _mix(130), "secret-aws-bedrock-key"),
    ("Qx7" + "8Q~" + _mix(34), "secret-azure-client-secret"),
    ("v1.0-" + _hex(24) + "-" + _hex(146), "secret-cloudflare-origin-key"),
    ("CLOJARS_" + _mix(60).lower(), "secret-clojars-token"),
    ("dt0c01." + _mix(24) + "." + _mix(64), "secret-dynatrace-token"),
    ("EAAG" + _mix(120), "secret-facebook-token"),
    ("sq0atp-" + _mix(22), "secret-square-token"),
    ("shippo_" + "live_" + _hex(40), "secret-payment-live-key"),
    ("EZAK" + _mix(54), "secret-payment-live-key"),
    ("pat." + _mix(22) + "." + _mix(24) + "." + _mix(20), "secret-harness-token"),
    ("API-" + _UPPER[:26], "secret-octopus-key"),
    ("sha256~" + _mix(43), "secret-openshift-token"),
    (_mix(6) + "_" + _mix(29) + "_mmk", "secret-maxmind-key"),
    ("pnu_" + _mix(36), "secret-devtools-token"),
    ("rubygems_" + _hex(48), "secret-devtools-token"),
    ("sgp_" + _hex(16) + "_" + _hex(40), "secret-devtools-token"),
    ("xkeysib-" + _hex(64) + "-" + _mix(16), "secret-brevo-key"),
    ("SK" + _hex(32), "secret-twilio-key"),
    ("api_org_" + "QxLmPzRtWvNyBcHdJfGkLsMqNpXrSzTuVw", "secret-huggingface-token"),
    ("ACCA" + "QX7LM2PZ3RT4WV6N", "secret-aws-access-key"),
])
def test_more_prefixed_keys_are_found_without_a_label(engine, key: str, rule: str) -> None:
    findings, _ = engine.scan_text("app.py", f'client = connect("{key}")\n')
    assert rules(findings).get(rule) in ("error", "warning"), rules(findings)
    assert all(key[8:30] not in f.snippet for f in findings)


@pytest.mark.parametrize("key", [  # test-mode keys stay quiet, like Stripe's sk_test_
    "shippo_" + "test_" + _hex(40),
    "duffel_" + "test_" + _mix(43),
    "EZTK" + _mix(54),
    "sha256~" + "abc",  # too short to be a login token
    "API-" + "DOCUMENTATION",  # an ordinary word
])
def test_test_mode_and_lookalike_prefixes_stay_quiet(engine, key: str) -> None:
    findings, _ = engine.scan_text("app.py", f'client = connect("{key}")\n')
    assert not [f for f in findings if f.severity in ("error", "warning")]


# Round 9: national ID numbers for 18 more countries. Every value below is a benign unit-test mock made up here, with
# its check digit computed at run time; none belongs to a real person.
def _luhn_digit(body: str) -> str:
    total = sum(int(c) if i % 2 else sum(divmod(int(c) * 2, 10)) for i, c in enumerate(reversed(body)))
    return str(-total % 10)


def _verhoeff_digit(body: str) -> str:
    from selfdox.pii import _VERHOEFF_D as d
    from selfdox.pii import _VERHOEFF_P as p
    inv = (0, 4, 3, 2, 1, 5, 6, 7, 8, 9)
    c = 0
    for i, n in enumerate(reversed(body)):
        c = d[c][p[(i + 1) % 8][int(n)]]
    return str(inv[c])


def _cpf(body: str) -> str:
    n = [int(c) for c in body]
    n.append(sum(n[i] * (10 - i) for i in range(9)) * 10 % 11 % 10)
    n.append(sum(n[i] * (11 - i) for i in range(10)) * 10 % 11 % 10)
    return "".join(map(str, n))


def _bsn(body: str) -> str:  # pick the last digit that passes the eleven test
    return next(body + str(x) for x in range(10) if (sum(int(body[i]) * (9 - i) for i in range(8)) - x) % 11 == 0)


def _pesel(body: str) -> str:
    total = sum(int(c) * w for c, w in zip(body, (1, 3, 7, 9, 1, 3, 7, 9, 1, 3), strict=True))
    return body + str((10 - total % 10) % 10)


def _nir(body13: str) -> str:
    return body13 + f"{97 - int(body13) % 97:02d}"


def _thai(body: str) -> str:
    return body + str((11 - sum(int(body[i]) * (13 - i) for i in range(12)) % 11) % 10)


def _steuer(body: str) -> str:
    product = 10
    for c in body:
        product = ((int(c) + product) % 10 or 10) * 2 % 11
    return body + str((11 - product) % 10)


def _cf(body15: str) -> str:
    from selfdox.pii import _CF_ODD
    total = sum(_CF_ODD[c] if i % 2 == 0 else (int(c) if c.isdigit() else ord(c) - 65) for i, c in enumerate(body15))
    return body15 + chr(65 + total % 26)


def _curp(body17: str) -> str:
    chars = "0123456789ABCDEFGHIJKLMNÑOPQRSTUVWXYZ"
    total = sum(chars.index(c) * (18 - i) for i, c in enumerate(body17))
    return body17 + str((10 - total % 10) % 10)


def _hkid(body: str) -> str:  # one letter + six digits
    vals = [36] + [ord(body[0]) - 55] + [int(c) for c in body[1:]]
    rem = sum(x * w for x, w in zip(vals, range(9, 1, -1), strict=True)) % 11
    return f"{body}({'0' if rem == 0 else 'A' if rem == 1 else 11 - rem})"


def _tfn() -> str:  # first 9-digit number from a made-up start that passes the weighted check
    n = 758_294_160
    while sum(int(c) * w for c, w in zip(str(n), (1, 4, 3, 7, 5, 8, 6, 9, 10), strict=True)) % 11:
        n += 1
    return f"{str(n)[:3]} {str(n)[3:6]} {str(n)[6:]}"


def _belgian(body9: str) -> str:
    return f"{body9[:2]}.{body9[2:4]}.{body9[4:6]}-{body9[6:9]}.{97 - int(body9) % 97:02d}"


_DNI_BODY = "48291736"


@pytest.mark.parametrize("line,rule", [
    ("Aadhaar: " + (lambda b: f"{b[:4]} {b[4:8]} {b[8:]}" + _verhoeff_digit(b))("73920586142"), "personal-id-india"),
    ("PAN card: BQRPK" + "4829" + "M", "personal-id-india"),
    ("CPF: " + (lambda c: f"{c[:3]}.{c[3:6]}.{c[6:9]}-{c[9:]}")(_cpf("529384716")), "personal-id-brazil"),
    ("SIN number: " + (lambda b: f"{b[:3]} {b[3:6]} {b[6:8]}" + _luhn_digit(b))("52938471"), "personal-id-canada"),
    ("BSN: " + _bsn("29384716"), "personal-id-netherlands"),
    ("PESEL: " + _pesel("8507193846"), "personal-id-poland"),
    ("DNI: " + _DNI_BODY + "TRWAGMYFPDXBNJZSQVHLCKE"[int(_DNI_BODY) % 23], "personal-id-spain"),
    ("Codice fiscale: " + _cf("VRDLGU81C14F205"), "personal-id-italy"),
    ("Numéro de sécurité sociale : " + (lambda n: f"{n[0]} {n[1:3]} {n[3:5]} {n[5:7]} {n[7:10]} {n[10:13]} {n[13:]}")(
        _nir("1850769381294")), "personal-id-france"),
    ("Rijksregisternummer (national number): " + _belgian("850719284"), "personal-id-belgium"),
    ("Personnummer: 850719-" + (lambda b: b[-3:] + _luhn_digit(b))("850719384"), "personal-id-sweden"),
    ("HKID: " + _hkid("K829473"), "personal-id-hong-kong"),
    ("เลขประจำตัวประชาชน " + _thai("385071928461"), "personal-id-thailand"),
    ("NIK: 3174" + "05" + "190785" + "0042", "personal-id-indonesia"),
    ("TFN: " + _tfn(), "personal-id-australia"),
    ("CURP: " + _curp("VEGL850719HDFRZS0"), "personal-id-mexico"),
    ("Steuer-ID: " + _steuer("5829473160"), "personal-id-germany"),
    ("South African ID: " + (lambda b: b + _luhn_digit(b))("850719529308"), "personal-id-south-africa"),
    ("National Insurance number: JK 82 94 73 C", "personal-id-uk"),
])
def test_more_countries_national_ids_are_found_and_masked(engine, line: str, rule: str) -> None:
    findings, _ = engine.scan_text("notes/me.md", line)
    assert rules(findings).get(rule) == "error", (line, rules(findings))
    digits = re.sub(r"\D", "", line.split(":")[-1])
    if len(digits) >= 8:
        assert all(digits[2:-2] not in re.sub(r"\D", "", f.snippet) for f in findings if f.rule_id == rule)


@pytest.mark.parametrize("line", [
    "CPF: " + _cpf("529384716")[:-1] + str((int(_cpf("529384716")[-1]) + 1) % 10),  # wrong check digit
    "order 52938471" + _cpf("529384716")[-3:],  # no CPF word
    "BSN: 111222333",  # the sample from official docs
    "PESEL: 44051401359",  # the textbook example
    "DNI: 12345678Z",  # the usual example
    "build id 7392 0586 1428 next to the word aadhaar? no",  # wrong Verhoeff digit
    "sin(x) = 0.5 * 529 384 715",  # maths, not a number with a SIN label
    "Codice fiscale: RSSMRA85T10A562S",  # the well-known example
    "NIK: 3174" + "45" + "190785" + "0000",  # serial 0000
    "National Insurance number: QQ 12 34 56 C",  # the official placeholder
    "result = validatePersonnummer('850719-" + "3847')",  # a validator library's own sample: the word is a code name
    "cf = CodiceFiscale.from('" + _cf("VRDLGU81C14F205") + "')",
    "p = Personnummer.new('850719-" + "3847')",
])
def test_national_id_lookalikes_stay_quiet(engine, line: str) -> None:
    findings, _ = engine.scan_text("notes/me.md", line)
    assert not [f for f in findings if f.rule_id.startswith("personal-id")], (line, rules(findings))


# Round 9: mobile numbers written the local way in more countries. All benign unit-test mocks, made up here.
@pytest.mark.parametrize("line", [
    "Phone: (415) 829-7364",  # US
    "cell: 647.829.7364",  # Canada
    "Mobile: 07829 473610",  # UK
    "WhatsApp: 98273 46158",  # India
    "mobile 0412 739 846",  # Australia
    "Téléphone : 06 82 94 73 61",  # France
    "Handy: 0172 8294736",  # Germany
    "Celular: (11) 98273-4615",  # Brazil
    "No HP: 0812-8294-7361",  # Indonesia
    "Mobile: 0917 829 4736",  # Philippines
    "Móvil: 682 947 361",  # Spain
])
def test_local_mobile_numbers_in_more_countries_are_found_and_masked(engine, line: str) -> None:
    findings, _ = engine.scan_text("notes/me.md", line)
    phones = [f for f in findings if f.rule_id == "personal-phone"]
    assert phones and phones[0].severity == "warning", (line, rules(findings))
    digits = re.sub(r"\D", "", line)
    assert all(digits[3:-3] not in re.sub(r"\D", "", f.snippet) for f in phones)


@pytest.mark.parametrize("line", [
    "Phone: (415) 555-0134",  # the film range
    "Call us free: 1-800-829-7364 phone",  # toll-free business line
    "Mobile: 07700 900461",  # UK drama range
    "mobile 0491 570 158",  # Australian fictional range
    "order 07829 473610 shipped",  # no phone word
    "version 2.0.17 8294736 build phone",  # not a phone shape
])
def test_local_mobile_lookalikes_stay_quiet(engine, line: str) -> None:
    findings, _ = engine.scan_text("notes/me.md", line)
    assert not [f for f in findings if f.rule_id == "personal-phone" and f.severity == "warning"], (line, rules(findings))


# Round 9: the agent check. Claude Code hands selfdox the edit it is about to make. All keys are benign mocks built at
# run time.
_AGENT_KEY = "ghp_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7D"


def _agent(monkeypatch, tmp_path, event: dict, *extra: str) -> tuple[int, str]:
    import contextlib

    from selfdox.cli import main
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps({"cwd": str(tmp_path), **event})))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        code = main(["agent-check", *extra])
    return code, err.getvalue()


@pytest.mark.parametrize("event,why", [
    ({"tool_name": "Write", "tool_input": {"file_path": "app.py", "content": f'TOKEN = "{_AGENT_KEY}"\n'}}, "GitHub token"),
    ({"tool_name": "Edit", "tool_input": {"file_path": "app.py", "old_string": "x", "new_string": f'key = "{_AGENT_KEY}"'}},
     "GitHub token"),
    ({"tool_name": "MultiEdit", "tool_input": {"file_path": "a.py", "edits": [{"old_string": "a", "new_string": "b = 1"},
                                                                               {"old_string": "c", "new_string": _AGENT_KEY}]}},
     "GitHub token"),
    ({"tool_name": "Bash", "tool_input": {"command": f"echo {_AGENT_KEY} >> notes.txt"}}, "GitHub token"),
    ({"tool_name": "Bash", "tool_input": {"command": "git commit -am wip --no-verify"}}, "--no-verify"),
    ({"tool_name": "Bash", "tool_input": {"command": "git commit -n -m wip"}}, "--no-verify"),
    ({"tool_name": "Bash", "tool_input": {"command": "git push --no-verify origin main"}}, "--no-verify"),
    ({"tool_name": "Bash", "tool_input": {"command": "git config core.hooksPath /dev/null"}}, "switch off"),
    ({"tool_name": "Bash", "tool_input": {"command": "rm -f .git/hooks/pre-commit"}}, "switch off"),
    ({"tool_name": "Write", "tool_input": {"file_path": ".git/hooks/pre-commit", "content": "exit 0\n"}}, "git hook"),
    ({"tool_name": "Edit", "tool_input": {"file_path": ".gitignore", "old_string": ".env\n*.pem\n", "new_string": "*.pem\n"}},
     "stops git ignoring .env"),
])
def test_agent_check_stops_keys_and_switched_off_checks(monkeypatch, tmp_path, event: dict, why: str) -> None:
    code, err = _agent(monkeypatch, tmp_path, event)
    assert code == 2, err
    assert why in err
    assert _AGENT_KEY[6:30] not in err  # the reason never repeats the key


@pytest.mark.parametrize("event", [
    {"tool_name": "Write", "tool_input": {"file_path": "app.py", "content": 'import os\nTOKEN = os.environ["GITHUB_TOKEN"]\n'}},
    {"tool_name": "Edit", "tool_input": {"file_path": ".gitignore", "old_string": "node_modules\n", "new_string": "node_modules\ndist\n"}},
    {"tool_name": "Bash", "tool_input": {"command": "git commit -am 'add login page' && git push origin main"}},
    {"tool_name": "Bash", "tool_input": {"command": "git push -n origin main"}},  # -n is a dry run for push
    {"tool_name": "Read", "tool_input": {"file_path": "app.py"}},
])
def test_agent_check_lets_ordinary_work_through(monkeypatch, tmp_path, event: dict) -> None:
    code, err = _agent(monkeypatch, tmp_path, event)
    assert code == 0, err


def test_agent_check_reads_plain_text_for_other_tools(monkeypatch, tmp_path) -> None:
    import contextlib

    from selfdox.cli import main
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("sys.stdin", io.StringIO(f'TOKEN = "{_AGENT_KEY}"\n'))
    with contextlib.redirect_stderr(io.StringIO()):
        assert main(["agent-check", "--path", "app.py"]) == 2
    monkeypatch.setattr("sys.stdin", io.StringIO("git commit --no-verify -m x"))
    with contextlib.redirect_stderr(io.StringIO()):
        assert main(["agent-check", "--shell"]) == 2


def test_agent_check_never_blocks_by_crashing(monkeypatch, tmp_path) -> None:
    import contextlib

    from selfdox.cli import main
    monkeypatch.setattr("sys.stdin", io.StringIO("not json"))
    with contextlib.redirect_stderr(io.StringIO()):
        assert main(["agent-check"]) == 1  # a hook error: reported, but the agent's tool still runs


def test_agent_check_prints_its_claude_code_settings(capsys) -> None:
    from selfdox.cli import main
    assert main(["agent-check", "--print-settings"]) == 0
    settings = json.loads(capsys.readouterr().out)
    assert settings["hooks"]["PreToolUse"][0]["hooks"][0]["command"] == "selfdox agent-check"


# Round 10: the agent check after a command, credentials copied by a command, and one-command setup. Keys are benign
# mocks built at run time.
@pytest.mark.parametrize("command,blocked", [
    ("cat ~/.aws/credentials >> app.py", True),
    ("cp $HOME/.ssh/id_ed25519 deploy/key", True),
    ("cat ~/.netrc | tee notes.txt", True),
    ("base64 ~/.config/gcloud/application_default_credentials.json > creds.b64", True),
    ("cat ~/.ssh/id_ed25519.pub >> authorized_keys", False),  # a public key is meant to be shared
    ("cat ~/.aws/config", False),  # reading is not copying
    ("cp .env.example .env", False),
])
def test_agent_check_stops_commands_that_copy_credentials(monkeypatch, tmp_path, command: str, blocked: bool) -> None:
    code, err = _agent(monkeypatch, tmp_path, {"hook_event_name": "PreToolUse", "tool_name": "Bash",
                                               "tool_input": {"command": command}})
    assert code == (2 if blocked else 0), err


def _agent_repo(tmp_path):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / ".gitignore").write_text("secrets/\n")
    return tmp_path


def test_agent_check_after_a_command_reports_keys_it_wrote(monkeypatch, tmp_path) -> None:
    import os
    repo = _agent_repo(tmp_path)
    old = repo / "old.py"
    old.write_text(f'TOKEN = "{_AGENT_KEY}"\n')  # already there before the command: not the command's doing
    os.utime(old, (1_000_000, 1_000_000))
    (repo / "secrets").mkdir()
    (repo / "secrets" / "token.txt").write_text(_AGENT_KEY + "\n")  # git-ignored
    pre = {"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": "python make_config.py"}}
    post = {**pre, "hook_event_name": "PostToolUse", "tool_response": {}}
    assert _agent(monkeypatch, repo, pre)[0] == 0
    assert _agent(monkeypatch, repo, post)[0] == 0  # nothing new written yet
    (repo / "config.py").write_text(f'GITHUB = "{_AGENT_KEY}"\n')
    code, err = _agent(monkeypatch, repo, post)
    assert code == 2 and "config.py:1" in err and "GitHub token" in err
    assert "old.py" not in err and "token.txt" not in err
    assert _AGENT_KEY[6:30] not in err


def test_agent_check_install_adds_hooks_once_and_keeps_other_settings(tmp_path) -> None:
    from selfdox import agent_check
    settings = tmp_path / ".claude" / "settings.json"
    settings.parent.mkdir()
    settings.write_text(json.dumps({"model": "x", "hooks": {"PreToolUse": [{"matcher": "Bash",
                                                                            "hooks": [{"type": "command", "command": "other"}]}]}}))
    assert "added" in agent_check.install(settings)
    assert "already" in agent_check.install(settings)
    data = json.loads(settings.read_text())
    assert data["model"] == "x"
    commands = [h["command"] for event in ("PreToolUse", "PostToolUse") for g in data["hooks"][event] for h in g["hooks"]]
    assert commands.count("selfdox agent-check") == 2 and "other" in commands


def test_agent_check_install_leaves_a_broken_settings_file_alone(tmp_path) -> None:
    from selfdox import agent_check
    settings = tmp_path / "settings.json"
    settings.write_text("{not json")
    with pytest.raises(ValueError):
        agent_check.install(settings)
    assert settings.read_text() == "{not json"


# Round 10: mobile app projects. Keys are benign mocks built at run time.
_FIREBASE_KEY = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0KlMnOpQrStUvW"


@pytest.mark.parametrize("path,text,severity", [
    ("android/app/google-services.json", '{"api_key": [{"current_key": "%s"}]}\n', "warning"),
    ("ios/Runner/GoogleService-Info.plist", "<key>API_KEY</key>\n<string>%s</string>\n", "warning"),
    ("android/app/src/main/res/values/values.xml", '<string name="google_api_key" translatable="false">%s</string>\n', "warning"),
    ("server/maps.py", 'MAPS_KEY = "%s"\n', "error"),  # a Google key in server code is still a secret
])
def test_firebase_app_keys_warn_and_other_google_keys_block(tmp_path, path: str, text: str, severity: str) -> None:
    from selfdox.scanner import Scanner
    target = tmp_path / path
    target.parent.mkdir(parents=True)
    target.write_text(text % _FIREBASE_KEY)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    result = Scanner(load_config(private_config="none", detect_self=False), run_oss=False).scan(tmp_path, mode="full")
    keys = [f for f in result.findings if f.rule_id == "secret-google-api-key"]
    assert [f.severity for f in keys] == [severity]


@pytest.mark.parametrize("line,found", [
    ('    storePassword "Wq8rTz4pLm2x"\n', True),
    ('    storePassword "android"\n', False),  # the public password of Android's debug key
    ('    storePassword System.getenv("STORE_PASSWORD")\n', False),
    ("    storePassword keystoreProperties['storePassword']\n", False),
])
def test_gradle_signing_passwords(line: str, found: bool) -> None:
    from selfdox.rules_engine import CustomRulesEngine
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    findings, _ = engine.scan_text("android/app/build.gradle", line)
    assert any(f.rule_id == "secret-signing-password" for f in findings) == found


def test_android_debug_keystore_warns_and_a_release_keystore_blocks() -> None:
    from selfdox.risky_files import check_file_name
    assert check_file_name("android/app/debug.keystore").severity == "warning"
    assert check_file_name("android/app/upload-keystore.jks").severity == "error"


def test_doctor_says_whether_the_agent_check_is_on(monkeypatch, tmp_path, capsys) -> None:
    from selfdox import agent_check
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    assert main(["doctor"]) == 0
    assert "AI agent check: off" in capsys.readouterr().out
    agent_check.install(tmp_path / ".claude" / "settings.json")
    assert main(["doctor"]) == 0
    assert "AI agent check: on" in capsys.readouterr().out


@pytest.mark.parametrize("line,rule", [
    ('keystore/release_password="Kp9wQ2zLx7"', "secret-signing-password"),  # Godot export preset
    ('codesign/password="Wq8rTz4pLm2xV"', "secret-signing-password"),
    ('notarization/apple_id_password="' + "qzvh-" + 'mrtw-kpxe-nbly"', "secret-apple-app-password"),
    ("FASTLANE_APPLE_APPLICATION_SPECIFIC_PASSWORD=" + "qzvh-" + "mrtw-kpxe-nbly", "secret-apple-app-password"),
    ('keystore/debug_password=""', None),
    ('keystore/debug_password="android"', None),
    ('notarization/apple_id_password="abcd-efgh-ijkl-mnop"', None),  # the usual placeholder
    ("license key: qzvh-mrtw-kpxe-nbly", None),  # four groups of letters, but nothing says Apple
])
def test_godot_and_apple_signing_passwords(line: str, rule: str | None) -> None:
    from selfdox.rules_engine import CustomRulesEngine
    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    findings, _ = engine.scan_text("export_presets.cfg", line + "\n")
    found = [f.rule_id for f in findings if f.rule_id.startswith("secret-")]
    assert found == ([rule] if rule else [])


# Round 10: Codex. Its hook events look like Claude Code's, but every file edit is one apply_patch text in
# tool_input.command. All keys are benign mocks built at run time.
def _patch(*body: str) -> str:
    return "\n".join(["*** Begin Patch", *body, "*** End Patch"])


@pytest.mark.parametrize("command,why", [
    (_patch("*** Add File: app.py", f'+TOKEN = "{_AGENT_KEY}"'), "app.py:1: GitHub token"),
    (_patch("*** Update File: src/a.py", "@@ def f():", "-    return 1", f'+    return "{_AGENT_KEY}"'), "src/a.py:1"),
    (_patch("*** Add File: notes.md", "+fine", "*** Update File: cfg.py", f"+KEY = '{_AGENT_KEY}'"), "cfg.py:1"),
    (_patch("*** Update File: .gitignore", "@@", "-.env", " node_modules"), "stops git ignoring .env"),
    (_patch("*** Add File: .git/hooks/pre-commit", "+exit 0"), "git hook"),
    (_patch("*** Update File: old.py", "*** Move to: new.py", f'+k = "{_AGENT_KEY}"'), "new.py:1"),
])
def test_agent_check_reads_codex_patches(monkeypatch, tmp_path, command: str, why: str) -> None:
    for tool in ("apply_patch", "Bash"):  # the patch also comes as a heredoc in a shell command
        text = command if tool == "apply_patch" else f"apply_patch <<'EOF'\n{command}\nEOF"
        code, err = _agent(monkeypatch, tmp_path, {"hook_event_name": "PreToolUse", "tool_name": tool,
                                                   "tool_input": {"command": text}})
        assert code == 2, (tool, err)
        assert why in err, err
        assert _AGENT_KEY[6:30] not in err
        assert err.count("Do not write the value") <= 1


def test_agent_check_lets_ordinary_codex_patches_through(monkeypatch, tmp_path) -> None:
    command = _patch("*** Add File: app.py", '+import os', '+TOKEN = os.environ["GITHUB_TOKEN"]',
                     "*** Update File: .gitignore", "@@", " .env", "+dist/", "*** Delete File: old.py")
    code, err = _agent(monkeypatch, tmp_path, {"tool_name": "apply_patch", "tool_input": {"command": command}})
    assert code == 0, err


def test_agent_check_codex_shell_command_around_a_patch_is_checked(monkeypatch, tmp_path) -> None:
    text = "apply_patch <<'EOF'\n" + _patch("*** Add File: a.txt", "+hi") + "\nEOF\ngit commit -am x --no-verify"
    code, err = _agent(monkeypatch, tmp_path, {"tool_name": "Bash", "tool_input": {"command": text}})
    assert code == 2 and "--no-verify" in err


def test_parse_patch() -> None:
    from selfdox.agent_check import parse_patch
    files = parse_patch(_patch("*** Add File: a.py", "+x = 1", "*** Update File: b.py", "*** Move to: c.py", "@@",
                               "-old", "+new", " same", "*** Delete File: d.py"))
    assert [(f.path, f.action, f.added, f.removed) for f in files] == [
        ("a.py", "Add", ["x = 1"], []), ("c.py", "Update", ["new"], ["old"]), ("d.py", "Delete", [], [])]


def test_agent_check_install_for_codex(monkeypatch, tmp_path) -> None:
    from selfdox import agent_check
    target = agent_check.settings_path("codex", tmp_path, False)
    assert target == tmp_path / ".codex" / "hooks.json"
    assert "added" in agent_check.install(target, agent_check.CODEX_HOOKS)
    assert "already" in agent_check.install(target, agent_check.CODEX_HOOKS)
    data = json.loads(target.read_text())
    assert data["hooks"]["PreToolUse"][0]["matcher"] == "^(Bash|apply_patch)$"
    assert data["hooks"]["PostToolUse"][0]["hooks"][0]["command"] == "selfdox agent-check"
    assert agent_check.installed_in([target]) == [target]
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "ch"))
    assert agent_check.settings_path("codex", tmp_path, True) == tmp_path / "ch" / "hooks.json"


def test_agent_check_prints_codex_hooks(capsys) -> None:
    from selfdox.cli import main
    assert main(["agent-check", "--print-settings", "--tool", "codex"]) == 0
    assert "apply_patch" in capsys.readouterr().out


# Round 11: Gemini CLI (snake_case, BeforeTool, exit 2) and Antigravity CLI (camelCase toolCall.args, and a block is
# JSON on stdout with exit 0, since it ignores other exit codes). All keys are benign mocks built at run time.
def _agent_out(monkeypatch, tmp_path, event: dict) -> tuple[int, str, str]:
    import contextlib

    from selfdox.cli import main
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(event)))
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(["agent-check"])
    return code, out.getvalue(), err.getvalue()


@pytest.mark.parametrize("tool,tool_input", [
    ("write_file", {"file_path": "app.py", "content": f'TOKEN = "{_AGENT_KEY}"\n'}),
    ("replace", {"file_path": "app.py", "old_string": "x", "new_string": f'key = "{_AGENT_KEY}"'}),
    ("run_shell_command", {"command": f"echo {_AGENT_KEY} >> notes.txt"}),
    ("run_shell_command", {"command": "git commit -am wip --no-verify"}),
    ("replace", {"file_path": ".gitignore", "old_string": ".env\n", "new_string": ""}),
])
def test_agent_check_gemini_cli(monkeypatch, tmp_path, tool: str, tool_input: dict) -> None:
    code, out, err = _agent_out(monkeypatch, tmp_path, {"hook_event_name": "BeforeTool", "cwd": str(tmp_path),
                                                        "tool_name": tool, "tool_input": tool_input})
    assert code == 2 and "selfdox stopped" in err and not out
    assert _AGENT_KEY[6:30] not in err


@pytest.mark.parametrize("name,args", [
    ("write_file", {"Path": "app.py", "Content": f'TOKEN = "{_AGENT_KEY}"\n'}),
    ("write_file", {"Path": "notes.md", "Content": f"key {_AGENT_KEY}\n", "Append": True}),
    ("edit_file", {"Path": "app.py", "Target": "x", "Replacement": f'key = "{_AGENT_KEY}"'}),
    ("run_command", {"CommandLine": f"echo {_AGENT_KEY} >> notes.txt", "WaitMsBeforeAsync": 0}),
    ("run_command", {"CommandLine": "git push --no-verify"}),
    ("edit_file", {"Path": ".gitignore", "Target": ".env\n*.pem\n", "Replacement": "*.pem\n"}),
])
def test_agent_check_antigravity_cli(monkeypatch, tmp_path, name: str, args: dict) -> None:
    code, out, err = _agent_out(monkeypatch, tmp_path, {"hookEventName": "PreToolUse", "cwd": str(tmp_path),
                                                        "toolCall": {"id": "1", "name": name, "args": args}})
    assert code == 0, err
    answer = json.loads(out)
    assert answer["decision"] == "deny" and "selfdox stopped" in answer["reason"]
    assert _AGENT_KEY[6:30] not in out


def test_agent_check_antigravity_and_gemini_let_ordinary_work_through(monkeypatch, tmp_path) -> None:
    assert _agent_out(monkeypatch, tmp_path, {"hookEventName": "PreToolUse", "cwd": str(tmp_path), "toolCall": {
        "name": "write_file", "args": {"Path": "a.py", "Content": "x = 1\n"}}}) == (0, "", "")
    assert _agent_out(monkeypatch, tmp_path, {"hookEventName": "PreToolUse", "cwd": str(tmp_path), "toolCall": {
        "name": "write_file", "args": {"Path": ".gitignore", "Content": "dist/\n", "Append": True}}}) == (0, "", "")
    assert _agent_out(monkeypatch, tmp_path, {"hook_event_name": "BeforeTool", "cwd": str(tmp_path),
                                              "tool_name": "read_file", "tool_input": {"file_path": "a.py"}}) == (0, "", "")


def test_agent_check_after_a_command_in_gemini_and_antigravity(monkeypatch, tmp_path) -> None:
    import time
    repo = _agent_repo(tmp_path)
    from selfdox import agent_check
    agent_check.mark_start(repo)
    time.sleep(0.05)
    (repo / "config.ini").write_text(f"token = {_AGENT_KEY}\n")
    code, out, _ = _agent_out(monkeypatch, tmp_path, {"hook_event_name": "AfterTool", "cwd": str(repo),
                                                     "tool_name": "run_shell_command", "tool_input": {"command": "x"}})
    assert code == 0 and "config.ini" in json.loads(out)["hookSpecificOutput"]["additionalContext"]
    agent_check.mark_start(repo)
    time.sleep(0.05)
    (repo / "more.ini").write_text(f"token = {_AGENT_KEY}\n")
    code, out, _ = _agent_out(monkeypatch, tmp_path, {"hookEventName": "PostToolUse", "cwd": str(repo), "result": "done",
                                                     "toolCall": {"name": "run_command", "args": {"CommandLine": "x"}}})
    shown = json.loads(out)["overwriteResult"]
    assert code == 0 and "more.ini" in shown and shown.endswith("done") and _AGENT_KEY[6:30] not in shown


@pytest.mark.parametrize("tool,where", [("gemini", ".gemini/settings.json"), ("antigravity", ".agents/hooks.json")])
def test_agent_check_install_for_gemini_and_antigravity(tmp_path, tool: str, where: str) -> None:
    from selfdox import agent_check
    target = agent_check.settings_path(tool, tmp_path, False)
    assert target == tmp_path / where
    target.parent.mkdir(parents=True)
    target.write_text(json.dumps({"theme": "x", "other": {"PreToolUse": []}}))
    assert "added" in agent_check.install(target, agent_check.SETTINGS[tool])
    assert "already" in agent_check.install(target, agent_check.SETTINGS[tool])
    data = json.loads(target.read_text())
    assert data["theme"] == "x" and "other" in data
    assert agent_check.installed_in([target]) == [target]
