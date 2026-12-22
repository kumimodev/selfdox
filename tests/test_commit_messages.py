"""Commit messages are read for leaks too. Every name, path and address here is a benign unit-test mock."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from selfdox import exposure
from selfdox.config import load_config
from selfdox.fixer import write_history_plan
from selfdox.history import scan_history
from selfdox.rules_engine import CustomRulesEngine
from selfdox.scanner import Scanner
from selfdox.ui import Style


def repo_with(tmp_path: Path, *messages: str) -> Path:
    repo = tmp_path / "r"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for i, message in enumerate(messages):
        (repo / f"f{i}.txt").write_text(f"line {i}\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "-c", "user.name=Mock", "-c", "user.email=mock@example.com",
                        "commit", "-q", "-m", message], check=True)
    return repo


def engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


def test_pasted_error_output_in_a_message_is_found(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, "fix crash\n\nTraceback:\n  File \"/home/mquill/projects/app/main.py\", line 3")
    found, _ = scan_history(repo, engine())
    said = [f for f in found if f.metadata.get("scope") == "message"]
    assert [f.rule_id for f in said] == ["homelab-local-path"]
    assert said[0].metadata["matched"] == "/home/mquill" and said[0].line_number == 4


def test_trailers_and_plain_messages_are_left_alone(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, "add login page", "tidy\n\nSigned-off-by: Marjorie Quill <marjorie.quill@gmail.com>",
                     "pair work\n\nCo-Authored By: Marjorie Quill <marjorie.quill@gmail.com>",
                     "import\n\nAuthor: Marjorie Quill <marjorie.quill@gmail.com>")
    found, _ = scan_history(repo, engine())
    assert [f for f in found if f.metadata.get("scope") == "message"] == []


def test_the_same_leak_in_two_messages_is_one_finding_from_the_oldest_commit(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, "deploy to nas.tail1a2b3c.ts.net", "again: nas.tail1a2b3c.ts.net")  # selfdox:ignore
    found, _ = scan_history(repo, engine())
    said = [f for f in found if f.metadata.get("scope") == "message"]
    oldest = subprocess.run(["git", "-C", str(repo), "rev-list", "--max-parents=0", "HEAD"], capture_output=True,
                            text=True, check=True).stdout.strip()
    assert len(said) == 1 and said[0].metadata["commit"] == oldest


def test_the_audit_shows_messages_under_their_own_heading(tmp_path: Path) -> None:
    repo = repo_with(tmp_path, "works on /home/mquill/dev now")
    config = load_config(private_config="none", detect_self=False)
    result = Scanner(config, run_oss=False, use_cache=False, read_only=True, history=True).scan(repo, mode="full")
    text = exposure.render_text([exposure.collect("r", repo, result)], Style(False))
    assert "In your commit messages, which stay public for ever" in text
    assert "message of commit" in text and "Deleted, but still" not in text


def test_the_cleanup_plan_fixes_messages_too(tmp_path: Path) -> None:
    command = write_history_plan(tmp_path / "plan.txt", tmp_path / "repo", {"/home/mquill": "/home/user"}, [])
    assert "--replace-text" in command and "--replace-message" in command


def test_old_leaks_say_whether_they_were_pushed(tmp_path: Path) -> None:
    from selfdox.ui import location

    # The same path in a later message too: the report must still name the oldest commit, even when a pushed
    # branch points at it and git would otherwise list it early (commits made in the same second).
    repo = repo_with(tmp_path, "works on /home/mquill/dev now", "and again /home/mquill/other")
    found, _ = scan_history(repo, engine())
    assert found and all("not pushed" not in location(f) and f.metadata.get("date") for f in found)  # no remote: unknown

    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(remote)], check=True)
    subprocess.run(["git", "-C", str(repo), "push", "-q", "origin", "HEAD~1:refs/heads/main"], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], check=True)
    (repo / "x.txt").write_text("x\n")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=Mock", "-c", "user.email=mock@example.com",
                    "commit", "-q", "-m", "ssh to nas.tail1a2b3c.ts.net"], check=True)  # selfdox:ignore
    found, _ = scan_history(repo, engine())
    by_rule = {f.rule_id: location(f) for f in found}
    assert "(pushed, " in by_rule["homelab-local-path"]
    assert "not pushed yet" in by_rule["homelab-tailnet-domain"]



def test_the_dossier_says_how_long_a_leak_has_been_public(tmp_path: Path) -> None:
    from selfdox.dossier import write

    repo = repo_with(tmp_path, "works on /home/mquill/dev now")
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(remote)], check=True)
    subprocess.run(["git", "-C", str(repo), "push", "-q", "origin", "HEAD:refs/heads/main"], check=True)
    subprocess.run(["git", "-C", str(repo), "fetch", "-q", "origin"], check=True)
    config = load_config(private_config="none", detect_self=False)
    result = Scanner(config, run_oss=False, use_cache=False, read_only=True, history=True).scan(repo, mode="full")
    text = " ".join(line.text for line in write([exposure.collect("r", repo, result)]))
    assert "has been public since ⟦" in text


@pytest.mark.parametrize(("line", "found"), [
    ("mquill@quills-mbp:~/code$ ls", "mquill@quills-mbp"),
    ("marjorie@nightowl-desktop:/srv/app# whoami", "marjorie@nightowl-desktop"),
    ("mquill@Quills-MacBook-Pro ~ % ls", "mquill@Quills-MacBook-Pro"),
    ("mquill@quills-mbp:~/code% ls", "mquill@quills-mbp"),
    ("root@3f4e5a6b7c8d:/app# ls", None),  # a container
    ("user@hostname:~$ ls", None),
    ("pi@raspberrypi:~ $ ls", None),
    ("ubuntu@ip-10-0-0-1:~$ ls", None),
    ("alice@laptop:~$ make", None),
    ("git clone git@github.com:me/repo.git", None),
    ("scp notes.txt mquill@nas:/backup/", None),
    ("50% off for mquill@shop today", None),
])
def test_pasted_shell_prompts(line: str, found: str | None) -> None:
    # Benign unit-test mock names.
    hits, _, _ = engine().scan_bytes("README.md", (line + "\n").encode())
    assert [f.metadata["matched"] for f in hits if f.rule_id == "homelab-shell-prompt"] == ([found] if found else [])


def test_a_prompt_tells_the_login_and_the_machine() -> None:
    from collections import Counter, defaultdict

    hits, _, _ = engine().scan_bytes("README.md", b"mquill@quills-mbp:~/code$ ls\n")
    facts: dict = defaultdict(Counter)
    exposure.add_facts(facts, hits)
    assert facts["username"] == Counter({"mquill": 1}) and facts["host"] == Counter({"quills-mbp": 1})


@pytest.mark.parametrize("piece", ["a@a:~", "a@a:/", "a@a ~", "a@a "])
def test_a_crafted_line_cannot_slow_the_prompt_check(piece: str) -> None:
    import time

    line = piece * (20_000 // len(piece))
    start = time.perf_counter()
    engine().scan_text("README.md", line)
    assert time.perf_counter() - start < 0.5


def test_release_tags_and_other_branches_are_read_for_identities(tmp_path: Path) -> None:
    # Benign unit-test mock identities.
    from selfdox.git_identity import GitIdentityChecker

    repo = repo_with(tmp_path, "first")
    run = ["git", "-C", str(repo), "-c", "user.name=Marjorie Quill", "-c", "user.email=marjorie.quill@gmail.com"]
    subprocess.run([*run, "tag", "-a", "v1.0", "-m", "first release"], check=True)
    checker = GitIdentityChecker(load_config(private_config="none", detect_self=False))
    assert [f.rule_id for f in checker.check(repo)] == ["identity-personal-email"]

    (tmp_path / "o").mkdir()
    other = repo_with(tmp_path / "o", "first")
    subprocess.run(["git", "-C", str(other), "checkout", "-q", "-b", "side"], check=True)
    (other / "s.txt").write_text("s\n")
    subprocess.run(["git", "-C", str(other), "add", "."], check=True)
    subprocess.run(["git", "-C", str(other), "-c", "user.name=Marjorie Quill", "-c", "user.email=marjorie.quill@gmail.com",
                    "commit", "-q", "-m", "side work"], check=True)
    subprocess.run(["git", "-C", str(other), "checkout", "-q", "-"], check=True)
    assert [f.rule_id for f in checker.check(other)] == ["identity-personal-email"]

    facts = exposure.collect("r", repo, Scanner(load_config(private_config="none", detect_self=False), run_oss=False,
                                                use_cache=False, read_only=True).scan(repo, mode="full")).facts
    assert "marjorie.quill@gmail.com" in facts["email"]


def test_words_saved_inside_pictures_are_read_now_and_in_old_commits(tmp_path: Path) -> None:
    # Benign unit-test mock path, saved by an image editor into the PNG's text.
    import io

    from PIL import Image, PngImagePlugin

    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "exported from /home/mquill/Pictures/map.xcf")
    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "PNG", pnginfo=info)
    found, _, _ = engine().scan_bytes("docs/map.png", buf.getvalue())
    assert [(f.rule_id, f.metadata["matched"]) for f in found] == [("homelab-local-path", "/home/mquill")]

    repo = repo_with(tmp_path, "first")
    (repo / "map.png").write_bytes(buf.getvalue())
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=M", "-c", "user.email=m@example.com", "commit", "-qm", "map"],
                   check=True)
    subprocess.run(["git", "-C", str(repo), "rm", "-q", "map.png"], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=M", "-c", "user.email=m@example.com", "commit", "-qm", "rm"],
                   check=True)
    old, _ = scan_history(repo, engine())
    assert [f.metadata.get("path") for f in old if f.rule_id == "homelab-local-path"] == ["map.png"]


def test_a_picture_packed_with_compressed_text_stays_fast() -> None:
    import struct
    import time
    import zlib

    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    bomb = zlib.compress(b"a_a " * 250_000, 9)
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0))
           + b"".join(chunk(b"zTXt", f"k{i}".encode() + b"\0\0" + bomb) for i in range(64)) + chunk(b"IEND", b""))
    start = time.perf_counter()
    engine().scan_bytes("bomb.png", png)
    assert time.perf_counter() - start < 2.0


def test_a_pdf_title_that_is_the_original_path_is_found() -> None:
    # Benign unit-test mock PDF: Word saved the path of the original as the title.
    pdf = (b"%PDF-1.4\n1 0 obj << /Title (C:\\\\Users\\\\mquill\\\\Documents\\\\cv.docx) "
           b"/Creator <FEFF004D006900630072006F0073006F0066007400AE00200057006F00720064> >> endobj\n%%EOF")
    found, _, _ = engine().scan_bytes("cv.pdf", pdf)
    assert [(f.rule_id, f.metadata["matched"]) for f in found] == [("homelab-windows-user-path", "C:\\Users\\mquill")]
    assert found[0].snippet.startswith("saved inside the document: title:")
    plain = b"%PDF-1.4\n1 0 obj << /Title (Microsoft Word - report.docx) /Creator (LaTeX with hyperref) >> endobj"
    assert engine().scan_bytes("report.pdf", plain)[0] == []


def test_fix_blanks_who_wrote_a_pdf_without_moving_a_byte(tmp_path: Path) -> None:
    # Benign unit-test mock PDF with a made-up author, title path and XMP creator.
    from selfdox.strip import CannotStrip, strip_metadata

    pdf = (b"%PDF-1.4\n1 0 obj << /Title (C:\\\\Users\\\\mquill\\\\Documents\\\\cv.docx) /Author <FEFF004D0051> "
           b"/Producer (pdfTeX) >> endobj\n<x:xmpmeta><rdf:li>Marjorie Quill</rdf:li></x:xmpmeta>\n%%EOF")
    clean = strip_metadata("cv.pdf", pdf)
    assert len(clean) == len(pdf)
    assert b"mquill" not in clean and b"Marjorie" not in clean and b"004D0051" not in clean
    assert b"/Producer (pdfTeX)" in clean
    with pytest.raises(CannotStrip, match="exiftool"):
        strip_metadata("a.heic", b"\x00\x00\x00\x18ftypheic")


def test_options_before_a_path_still_pick_the_command(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    import json

    from selfdox.cli import main

    pdf = tmp_path / "cv.pdf"  # benign unit-test mock with a made-up author
    pdf.write_bytes(b"%PDF-1.4\n1 0 obj << /Author (Marjorie Quill) >> endobj\n%%EOF")
    assert main(["--json", "--private-config", "none", "--no-self", str(pdf)]) == 0
    data = json.loads(capsys.readouterr().out)
    assert [f["rule_id"] for f in data["findings"]] == ["document-author-metadata"]
    assert main(["--private-config", "none", "--no-self", "--no-history", str(tmp_path)]) in (0, 1)
    assert "privacy score" in capsys.readouterr().out


def test_fix_all_cleans_text_hidden_in_pictures_and_pdfs(tmp_path: Path) -> None:
    # Benign unit-test mocks: a made-up home folder saved inside a PNG and a PDF title.
    import io

    from PIL import Image, PngImagePlugin

    from selfdox.cli import main

    repo = repo_with(tmp_path, "first")
    info = PngImagePlugin.PngInfo()
    info.add_text("Comment", "exported from /home/mquill/Pictures/map.xcf")
    buf = io.BytesIO()
    Image.new("RGB", (8, 8)).save(buf, "PNG", pnginfo=info)
    (repo / "map.png").write_bytes(buf.getvalue())
    pdf = b"%PDF-1.4\n1 0 obj << /Title (C:\\\\Users\\\\mquill\\\\Documents\\\\cv.docx) >> endobj\n%%EOF"
    (repo / "cv.pdf").write_bytes(pdf)
    assert main(["fix", "--all", "--write", "--private-config", "none", "--no-self", str(repo)]) == 0
    assert Image.open(repo / "map.png").text == {}
    assert b"mquill" not in (repo / "cv.pdf").read_bytes() and len((repo / "cv.pdf").read_bytes()) == len(pdf)
    from selfdox.fixer import history_plan
    from selfdox.models import ScanResult

    found = engine().scan_bytes("map.png", buf.getvalue())[0]
    replace, drop, _ = history_plan(ScanResult(findings=found), include_warnings=True)
    assert drop == ["map.png"] and replace == {}
