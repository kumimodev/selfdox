"""The fix command changes files, so it is tested on real pictures and real git repositories."""

from __future__ import annotations

import io
import os
import struct
import zipfile
import zlib
from pathlib import Path

import pytest

from selfdox.cli import main
from selfdox.file_metadata import scan_metadata
from selfdox.strip import CannotStrip, _orientation, strip_metadata

from .conftest import TempGitRepo
from .test_v3 import TOKEN, docx_by, jpeg_with_gps


def fix(repo: TempGitRepo, *flags: str) -> int:
    return main(["fix", str(repo.root), "--private-config", "none", "--no-self", *flags])


def test_preview_changes_nothing_then_write_fixes_everything(temp_git_repo: TempGitRepo, capsys) -> None:
    repo = temp_git_repo
    text = "ssh me@nas.tail1a2b3c.ts.net\r\nping nas.tail1a2b3c.ts.net and pi.tail1a2b3c.ts.net\r\nlast line, no newline"
    (repo.root / "a.md").write_bytes(text.encode())
    (repo.root / "me.jpg").write_bytes(jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    repo.write("up.sh", "cp x /home/marjorie/backup/\n")
    repo.write("conf.yml", "a: 192.168.77.4\nb: 192.168.77.9\nc: 10.9.8.7\npath: /home/marjorie/data/x\n")
    repo.stage(".")
    repo.commit("x")
    assert fix(repo, "--all") == 1
    assert repo.git("status", "--porcelain").stdout == "" and "Preview only" in capsys.readouterr().out
    assert fix(repo, "--all", "--write") == 0
    assert (repo.root / "a.md").read_bytes().decode() == (
        "ssh me@server1.example.ts.net\r\nping server1.example.ts.net and server2.example.ts.net\r\nlast line, no newline")
    assert (repo.root / "up.sh").read_text() == "cp x $HOME/backup/\n"
    assert (repo.root / "conf.yml").read_text() == (
        "a: 192.0.2.4\nb: 192.0.2.9\nc: 198.51.100.7\npath: /home/user/data/x\n")
    assert main(["scan", str(repo.root), "--no-self", "--fail-on", "warning"]) == 0


def test_secrets_are_left_for_the_owner(temp_git_repo: TempGitRepo, capsys) -> None:
    temp_git_repo.write("a.py", f"t = '{TOKEN}'\n")
    assert fix(temp_git_repo, "--write") == 1
    assert TOKEN in (temp_git_repo.root / "a.py").read_text()
    out = capsys.readouterr().out
    assert "Needs you" in out and TOKEN not in out


def test_risky_files_are_untracked_but_kept(temp_git_repo: TempGitRepo) -> None:
    repo = temp_git_repo
    repo.write(".gitignore", "x")
    repo.write("sub/.bash_history", "ls\n")
    repo.stage(".")
    repo.commit("x")
    assert fix(repo, "--write") == 0
    assert (repo.root / "sub/.bash_history").exists()
    assert "sub/.bash_history" not in repo.git("ls-files").stdout
    assert (repo.root / ".gitignore").read_text() == "x\n/sub/.bash_history\n"


def test_symlinks_are_never_written_through(temp_git_repo: TempGitRepo, tmp_path: Path) -> None:
    outside = tmp_path / "outside.md"
    outside.write_text("cd /home/marjorie/x")
    (temp_git_repo.root / "link.md").symlink_to(outside)
    fix(temp_git_repo, "--all", "--write")
    assert outside.read_text() == "cd /home/marjorie/x"


def png(*extra: tuple[bytes, bytes]) -> bytes:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))

    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + b"".join(chunk(k, d) for k, d in extra)
            + chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + chunk(b"IEND", b""))


def test_png_and_office_files_are_cleaned() -> None:
    tiff = jpeg_with_gps((1, 2, 3), (4, 5, 6)).split(b"Exif\x00\x00")[1]
    dirty = png((b"eXIf", tiff), (b"tEXt", b"Author\x00Marjorie"))
    assert scan_metadata("a.png", dirty) and strip_metadata("a.png", dirty) == png()
    clean = strip_metadata("cv.docx", docx_by("Marjorie Quill"))
    assert b"Marjorie" not in zipfile.ZipFile(io.BytesIO(clean)).read("docProps/core.xml")


@pytest.mark.parametrize("progressive", [False, True])
def test_real_photo_keeps_its_pixels_and_rotation(progressive: bool) -> None:
    image = pytest.importorskip("PIL.Image")
    picture = image.effect_noise((64, 48), 90).convert("RGB")
    exif = image.Exif()
    exif[0x0112] = 6
    exif[0x013B] = "Marjorie Quill"
    exif.get_ifd(0x8825).update({1: "N", 2: (48.0, 51.0, 29.0), 3: "E", 4: (2.0, 17.0, 40.0)})
    buf = io.BytesIO()
    picture.save(buf, "JPEG", exif=exif, progressive=progressive, comment=b"by Marjorie")
    dirty = buf.getvalue() + b"trailing video data by Marjorie"
    assert {f.rule_id for f in scan_metadata("a.jpg", dirty)} == {"photo-gps-location", "photo-owner-metadata"}
    clean = strip_metadata("a.jpg", dirty)
    assert b"Marjorie" not in clean and _orientation(clean) == 6
    assert image.open(io.BytesIO(clean)).tobytes() == image.open(io.BytesIO(dirty)).tobytes()
    webp = io.BytesIO()
    picture.save(webp, "WEBP", exif=exif, lossless=True)
    clean = strip_metadata("a.webp", webp.getvalue())
    assert image.open(io.BytesIO(clean)).convert("RGB").tobytes() == picture.tobytes()


def test_unsupported_and_damaged_files_are_refused() -> None:
    for name, raw in (("a.heic", b"\x00\x00\x00\x18ftypheic"), ("a.jpg", b"\xff\xd8\x00\x00\x00\x00\x00"), ("a.docx", b"PK")):
        with pytest.raises(CannotStrip):
            strip_metadata(name, raw)


def test_originals_are_backed_up(temp_git_repo: TempGitRepo) -> None:
    photo = jpeg_with_gps((48, 51, 29), (2, 17, 40))
    (temp_git_repo.root / "sub").mkdir()
    (temp_git_repo.root / "sub/me.jpg").write_bytes(photo)  # never committed
    assert fix(temp_git_repo, "--write") == 0
    (saved,) = (Path.home() / ".cache/selfdox/backups").glob("*/sub/me.jpg")
    assert saved.read_bytes() == photo
    assert os.name == "nt" or saved.parents[1].stat().st_mode & 0o077 == 0  # Windows has no POSIX permissions


def test_history_plan_for_git_filter_repo(temp_git_repo: TempGitRepo, tmp_path: Path, capsys) -> None:
    repo = temp_git_repo
    repo.write("old.sh", "ssh nas.tail1a2b3c.ts.net\n")
    repo.write("me.jpg", "x")
    (repo.root / "me.jpg").write_bytes(jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    repo.stage(".")
    repo.commit("leak")
    repo.git("rm", "-q", "old.sh", "me.jpg")
    repo.commit("deleted, but still in history")
    assert fix(repo, "--history", str(repo.root / "plan.txt")) == 2  # never inside the repository
    out = tmp_path / "plan.txt"
    assert fix(repo, "--history", str(out)) == 1
    assert out.read_text() == "nas.tail1a2b3c.ts.net==>server1.example.ts.net\n"
    assert os.name == "nt" or out.stat().st_mode & 0o077 == 0
    assert "--invert-paths --path me.jpg" in capsys.readouterr().out


def test_damaged_files_never_crash_a_scan_or_a_fix() -> None:
    """A fixed-seed fuzz pass. The longer version found real crashes on damaged Word files."""
    import random

    rng = random.Random(11)
    seeds = {"a.jpg": jpeg_with_gps((1, 2, 3), (4, 5, 6)), "a.docx": docx_by("Marjorie Quill"),
             "a.mov": b"\x00\x00\x00\x14ftypqt  moov\xa9xyz\x00\x12\x15\xc7+48.8583+002.2945/"}
    for _ in range(3000):
        name, raw = rng.choice(sorted(seeds.items()))
        data = bytearray(raw)
        for _ in range(rng.randint(1, 8)):
            i = rng.randrange(len(data))
            if rng.random() < 0.7:
                data[i] = rng.randrange(256)
            else:
                del data[i : i + rng.randint(1, 30)]
            data = data or bytearray(b"\x00")
        scan_metadata(name, bytes(data))
        try:
            strip_metadata(name, bytes(data))
        except CannotStrip:
            pass


def test_first_run_friendliness(tmp_path: Path, capsys) -> None:
    (tmp_path / "notes.md").write_text("cd /home/marjorie/x\n")
    assert main(["fix", str(tmp_path), "--no-self", "--private-config", "none"]) == 0
    assert "1 warning can be changed too: selfdox fix --all" in capsys.readouterr().out
    assert main(["audti"]) == 2
    assert "Did you mean `selfdox audit`?" in capsys.readouterr().err
    assert main([str(tmp_path), "--no-self", "--private-config", "none"]) == 0  # a folder means "audit it"
    out = capsys.readouterr().out
    assert "marjorie" in out and "selfdox fix" in out


def test_old_commit_files_name_their_commit(temp_git_repo: TempGitRepo) -> None:
    from selfdox.config import load_config
    from selfdox.history import _scan_history_files
    from selfdox.rules_engine import CustomRulesEngine

    repo = temp_git_repo
    repo.write("vim/.netrwhist", "x")
    repo.stage(".")
    repo.commit("add")
    sha = repo.git("rev-parse", "HEAD").stdout.strip()
    (f,) = _scan_history_files(repo.root, CustomRulesEngine(load_config(private_config="none")), ["--all"], None)
    assert f.metadata["commit"] == sha and f.file_path == f"git:{sha[:12]}:vim/.netrwhist"


def test_photos_inside_documents() -> None:
    import zipfile

    photo = jpeg_with_gps((48, 51, 29), (2, 17, 40))
    buf = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(docx_by("Nobody"))) as src, zipfile.ZipFile(buf, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        dst.writestr("word/media/image1.jpeg", photo)
    cv = buf.getvalue()
    (f,) = [f for f in scan_metadata("cv.docx", cv) if f.rule_id == "photo-gps-location"]
    assert "photo inside this document" in f.message
    clean = strip_metadata("cv.docx", cv)
    assert not scan_metadata("cv.docx", clean)
    pdf = b"%PDF-1.4\n1 0 obj <</Subtype/Image/Filter/DCTDecode>> stream\n" + photo + b"\nendstream"
    assert [f.rule_id for f in scan_metadata("cv.pdf", pdf)] == ["photo-gps-location"]


def test_next_steps_warn_about_the_email_the_next_commit_will_use(temp_git_repo: TempGitRepo, capsys) -> None:
    repo = temp_git_repo
    repo.git("config", "user.email", "marjorie.quill@gmail.com")
    main(["audit", str(repo.root), "--no-self", "--private-config", "none"])
    assert "your next commit would publish your personal email" in capsys.readouterr().out


def test_single_photo_check_and_fix(tmp_path, capsys, monkeypatch) -> None:
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))
    photo = tmp_path / "holiday.jpg"
    photo.write_bytes(jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    assert main([str(photo), "--no-self", "--private-config", "none"]) == 1
    out = capsys.readouterr().out
    assert "GPS" in out and "selfdox fix" in out
    assert main(["fix", str(photo)]) == 1 and scan_metadata("holiday.jpg", photo.read_bytes())
    assert main(["fix", str(photo), "--write"]) == 0
    assert not scan_metadata("holiday.jpg", photo.read_bytes())
    assert list((tmp_path / "home" / ".cache" / "selfdox" / "backups").rglob("*holiday.jpg"))


def test_github_annotations_for_old_commits_do_not_point_at_missing_files() -> None:
    from selfdox.models import Finding, ScanResult
    from selfdox.reporters import format_github_annotations

    result = ScanResult(findings=[Finding(checker="secrets", rule_id="secret-github-token", severity="error",
                                          file_path="git:5b6372dbff33:bot.py", line_number=1, message="GitHub token")])
    first = format_github_annotations(result).splitlines()[0]
    assert first == "::error title=secrets/secret-github-token::GitHub token in bot.py (commit 5b6372dbff33, still in the history)"


def test_one_key_found_by_gitleaks_and_trufflehog_counts_once() -> None:
    from selfdox.models import Finding
    from selfdox.scanner import _merge_duplicate_secrets

    def f(checker: str, path: str, **meta: object) -> Finding:
        return Finding(checker=checker, rule_id="x", severity="error", file_path=path, line_number=1, message="m",
                       metadata={"path": "bot.py", **meta})

    kept = _merge_duplicate_secrets([f("gitleaks", "git:5b6372dbff33:bot.py"), f("trufflehog", "bot.py")])
    assert [x.checker for x in kept] == ["gitleaks"]
    kept = _merge_duplicate_secrets([f("gitleaks", "git:5b6372dbff33:bot.py"), f("trufflehog", "bot.py", verified=True)])
    assert [x.checker for x in kept] == ["trufflehog"]


def test_one_leak_is_one_finding() -> None:
    from selfdox.models import Finding
    from selfdox.scanner import _merge_same_spot

    def f(rule: str, severity: str, column: int, matched: str) -> Finding:
        return Finding(checker="homelab-guard", rule_id=rule, severity=severity, file_path="a.sh", line_number=3,
                       column=column, message="m", metadata={"matched": matched})

    kept = _merge_same_spot([f("homelab-local-path", "warning", 5, "/home/mq"), f("yours-home-path", "error", 5, "/home/mq"),
                             f("homelab-tailnet-domain", "error", 30, "nas.tail1a2b3c.ts.net"),
                             f("homelab-real-tailnet", "error", 34, "tail1a2b3c.ts.net"),
                             f("homelab-node-hostname", "error", 60, "nas")])
    assert [x.rule_id for x in kept] == ["yours-home-path", "homelab-real-tailnet", "homelab-node-hostname"]


@pytest.mark.parametrize(("line", "matched", "checker", "severity", "expected"), [
    ('_PRIVATE = re.compile(r"proxmox|homelab|nas-01|rtx|tailnet", re.I)', "nas-01", "homelab-guard", "error", "warning"),
    ('[/nas-01/g, "pet-nas"], [/vm100/g, "pet-vm"]', "nas-01", "homelab-guard", "error", "warning"),
    ('"nas-01": "a", "vm100": "b", "x": "c", "y": "d",', "nas-01", "homelab-guard", "error", "warning"),
    ('url: "http://<nas-01>:8080/v1"', "nas-01", "homelab-guard", "error", "warning"),
    ('FAKE_KEY = "fk-test-123456789"', "fk-test-123456789", "gitleaks", "warning", "info"),
    ('ssh nas-01 uptime', "nas-01", "homelab-guard", "error", "error"),
])
def test_lists_placeholders_and_fake_keys(line: str, matched: str, checker: str, severity: str, expected: str) -> None:
    from selfdox.models import Finding
    from selfdox.scanner import _soften_lists_and_placeholders

    f = Finding(checker=checker, rule_id="x", severity=severity, file_path="a", line_number=1, message="m",
                snippet=line, metadata={"matched": matched})
    assert _soften_lists_and_placeholders([f])[0].severity == expected


def test_files_not_committed_yet_are_labelled(temp_git_repo: TempGitRepo, capsys) -> None:
    repo = temp_git_repo
    repo.write("a.md", "ok\n")
    repo.stage(".")
    repo.commit("a")
    repo.write("NOTES.md", "ssh nas.tail1a2b3c.ts.net\n")
    main(["audit", str(repo.root), "--no-self", "--private-config", "none"])
    out = capsys.readouterr().out
    assert "NOTES.md:1  (not committed yet: `git add .` would publish it)" in out
    assert ".git/info/exclude" in out


def test_hand_made_map_files_warn_and_recorded_tracks_block() -> None:
    drawn = b'<kml><Placemark><Point><coordinates>2.29,48.85</coordinates></Point></Placemark></kml>'
    ride = (b'<gpx><trk><trkseg>' + b''.join(b'<trkpt lat="48.85" lon="2.29"><time>2026-01-01T08:0%dZ</time></trkpt>' % i
                                            for i in range(5)) + b'</trkseg></trk></gpx>')
    assert [f.severity for f in scan_metadata("places.kml", drawn)] == ["warning"]
    assert [f.severity for f in scan_metadata("ride.gpx", ride)] == ["error"]


def test_firebase_web_keys_and_aws_metadata_address(tmp_path) -> None:
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine
    from selfdox.scanner import _soften_lists_and_placeholders

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    key = "AIza" + "SyQ7f2Kd9Lm3Xp8Rt1Vw6Zb4Nc0Hg5Js2Ea"  # BENIGN-TEST-MOCK, not a real key
    found, _ = engine.scan_text("web/app.js", f"const cfg = {{ projectId: 'demo', apiKey: '{key}' }};")
    (f,) = [f for f in found if f.rule_id == "secret-google-api-key"]
    assert _soften_lists_and_placeholders([f])[0].severity == "warning"
    found, _ = engine.scan_text("ssrf.py", 'BLOCK = ["fd00:ec2::254"]')
    assert not [f for f in found if f.rule_id.startswith("homelab")]


def test_method_calls_named_local_are_not_hostnames() -> None:
    from selfdox.config import load_config
    from selfdox.rules_engine import CustomRulesEngine

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    found, _ = engine.scan_text("cal.rb", "cursor = @time.local(date.year, date.month, date.day) + 1.day")
    assert not [f for f in found if f.rule_id == "homelab-local-domain"]
    found, _ = engine.scan_text("cfg.yml", "url: http://pumpkin-nas.local:5000")
    assert [f for f in found if f.rule_id == "homelab-local-domain"]
