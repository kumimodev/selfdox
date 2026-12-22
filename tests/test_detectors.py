"""Personal data, risky files, media locations and binaries.

BENIGN-TEST-MOCK: IDs are generated here from made-up digits with a valid checksum; none was looked up.
"""

from __future__ import annotations

import time

import pytest

from selfdox.config import load_config
from selfdox.file_metadata import scan_metadata
from selfdox.pii import PII_RULES, valid_mykad, valid_nric
from selfdox.rules_engine import CustomRulesEngine, excerpt
from selfdox.secrets import SECRET_RULES


@pytest.fixture(scope="module")
def engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none"))


def ids(engine: CustomRulesEngine, text: str, path: str = "notes.md") -> dict[str, str]:
    return {f.rule_id: f.severity for f in engine.scan_text(path, text)[0]}


def nric(prefix: str = "S", digits: str = "8274913") -> str:
    return next(prefix + digits + c for c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ" if valid_nric(prefix + digits + c))


def china_id(body: str = "11010519870214372") -> str:
    from selfdox.pii import valid_china_id

    return next(body + c for c in "0123456789X" if valid_china_id(body + c))


VALID = {
    "personal-id-singapore": f"NRIC {nric()}",
    "personal-id-malaysia": "870214-14-" + "5731",
    "personal-id-china": china_id(),
    "personal-id-us-ssn": "SSN: 219-" + "47-8163",
    "personal-phone": "Mobile +65 " + "9182 7364",
    "personal-mac-address": "wifi bssid a4:83:" + "e7:2b:91:5c",
}


@pytest.mark.parametrize("rule_id", sorted(VALID))
def test_personal_data_is_found_and_masked(engine, rule_id: str) -> None:
    findings, _ = engine.scan_text("notes.md", VALID[rule_id])
    hit = next(f for f in findings if f.rule_id == rule_id)
    value = VALID[rule_id].split(" ", 1)[-1]
    assert value not in hit.message + hit.snippet


@pytest.mark.parametrize("text", [
    "S1234567D", "NRIC " + nric()[:-1] + ("A" if nric()[-1] != "A" else "B"),  # placeholder, wrong check letter
    "991332-14-5731",  # month 13
    "order 219-47-8163",  # looks like an SSN, says nothing about one
    "phone: +1 555 010 9999", "phone e.g. +65 9182 7364",
    "sha 4539148803436467 build", "mac 00:11:22:33:44:55", "ether 02:42:ac:11:00:02",
    "110105198702143721",  # wrong check digit
])
def test_lookalikes_stay_quiet(engine, text: str) -> None:
    assert not {r: s for r, s in ids(engine, text).items() if s != "info"}


def test_mykad_place_codes() -> None:
    assert valid_mykad("870214-14-5731") and not valid_mykad("870214-17-5731")


@pytest.mark.parametrize(("path", "rule_id"), [
    ("home/.bash_history", "risky-shell-history"),
    ("vim/.netrwhist", "risky-editor-history"),
    (".aider.chat.history.md", "risky-ai-chat-log"),
    (".claude/settings.local.json", "risky-ai-local-settings"),
    ("keys/id_ed25519", "risky-credential-file"),
    (".env", "risky-env-file"),
    ("img/.DS_Store", "risky-folder-metadata"),
    ("CLAUDE.md.bak-20261220-pre-intro", "risky-backup-copy"),
    ("config.yaml.orig", "risky-backup-copy"),
    ("notes.txt~", "risky-backup-copy"),
    ("backup/Chrome/Default/Login Data", "risky-browser-profile"),
    ("firefox/logins.json", "risky-browser-profile"),
    ("debug/session.har", "risky-browser-recording"),
    ("wifi-debug.pcapng", "risky-network-capture"),
    ("infra/terraform.tfstate", "risky-terraform-state"),
    ("home/.kube/config", "risky-kubeconfig"),
])
def test_risky_file_names(engine, path: str, rule_id: str) -> None:
    findings, _, skipped = engine.scan_bytes(path, b"x\n")
    assert not skipped and rule_id in {f.rule_id for f in findings}


@pytest.mark.parametrize("path", [".env.example", "id_rsa.pub", "docs/history.md", "src/env.py", ".claude/settings.json"])
def test_similar_file_names_are_fine(engine, path: str) -> None:
    assert engine.scan_bytes(path, b"x\n")[0] == []


def test_home_path_inside_a_compiled_program(engine) -> None:
    raw = b"\x7fELF\x00\x01\x02" + b"\x00" * 50 + b"/Users/marjorie/dev/app/main.go\x00\xff"
    findings, _, skipped = engine.scan_bytes("bin/app", raw)
    assert not skipped and [f.metadata["matched"] for f in findings] == ["/Users/marjorie"]


def test_source_maps_and_svg_exports_are_read(engine) -> None:
    line = '{"sources":["' + "x" * 5000 + '/home/marjorie/app/src/a.ts"]}'
    findings, _, _ = engine.scan_bytes("dist2/app.js.map", line.replace("x/home", '","/home').encode())
    assert findings and len(findings[0].snippet) <= 160 and "marjorie" in findings[0].snippet
    assert engine.scan_bytes("logo.svg", b'<svg inkscape:export-filename="/home/marjorie/logo.png"/>')[0]


@pytest.mark.parametrize(("name", "raw"), [
    ("clip.mov", b"\x00\x00\x00\x14ftypqt  moov\xa9xyz\x00\x12\x15\xc7+48.8583+002.2945/"),
    ("run.gpx", b'<gpx><trk><trkseg><trkpt lat="48.8583" lon="2.2945">'),
    ("map.kml", b"<kml><coordinates>2.2945,48.8583,0</coordinates>"),
    ("edited.jpg", b'\xff\xd8\xff\xd9<x exif:GPSLatitude="48,51.498N" exif:GPSLongitude="2,17.67E"/>'),
])
def test_locations_in_other_media(name: str, raw: bytes) -> None:
    (f,) = scan_metadata(name, raw)
    assert (f.rule_id, f.metadata["matched"]) == ("photo-gps-location", "48.9, 2.3")


def test_excerpt_keeps_the_match_in_view() -> None:
    assert "NEEDLE" in excerpt("a" * 9000 + "NEEDLE" + "b" * 9000, 9000)


@pytest.mark.parametrize("unit", ["1-", "1 ", "a.", "a@", "=\"", "password=", "://a:", "/home/", "192.168.", "aa:", "A1 ", "{", "-----BEGIN ", "\\", "eyJhIjoi", "x-"])
def test_hostile_lines_cannot_hang_a_scan(engine, unit: str) -> None:
    """A single 300 KB line of the worst repeating input must finish quickly (guards against regex blow-ups)."""
    line = unit * (300_000 // len(unit))
    start = time.perf_counter()
    engine.scan_text("a.txt", line)
    for rule in SECRET_RULES:
        rule.pattern.search(line)
    for rule in PII_RULES:
        rule.pattern.search(line)
    assert time.perf_counter() - start < 8


@pytest.mark.parametrize(("text", "expected"), [
    ('network={\n  ssid="Quill Family 5G"\n  psk="tangerine-otter-42"\n}', {"personal-wifi-name", "secret-wifi-password"}),
    ("wifi_ssid: AtticNet\n", {"personal-wifi-name"}),
    ('ssid="your_ssid"\npsk="YOUR_PASSWORD"\n', set()),
    ("ssid: ${WIFI_SSID}\npsk: ${WIFI_PSK}\n", set()),
    ("ssid=MyNetwork\n", set()),
    ("psk=" + "a3" * 32 + "\n", set()),  # the hashed form
    # Benign unit-test mocks: the text a guest Wi-Fi QR code holds.
    ('qr: "WIFI:T:WPA;S:QuillHome;P:corvid-lantern-88;;"\n', {"personal-wifi-name", "secret-wifi-password"}),
    ("WIFI:S:Guest;T:WPA;P:hunter2hunter2;H:false;;\n", {"secret-wifi-password"}),  # "Guest" names nobody
    ("WIFI:T:WPA;S:MyNetwork;P:yourpassword;;\n", set()),
    ("WIFI:T:WPA;S:Net;P:${WIFI_PASSWORD};;\n", set()),
    ("WIFI:T:nopass;S:Atticus Cafe;;\n", {"personal-wifi-name"}),
])
def test_wifi(engine, text: str, expected: set[str]) -> None:
    found = {f.rule_id for f in engine.scan_text("wpa_supplicant.conf", text)[0] if f.severity != "info"}
    assert found == expected


def test_camera_serial_links_photos() -> None:
    image = pytest.importorskip("PIL.Image")
    exif = image.Exif()
    exif[0x0110] = "Pixel 9"
    exif.get_ifd(0x8769)[0xA431] = "3A7F19C02B"
    buf = __import__("io").BytesIO()
    image.new("RGB", (8, 8)).save(buf, "JPEG", exif=exif)
    (f,) = scan_metadata("a.jpg", buf.getvalue())
    assert (f.rule_id, f.metadata["matched"]) == ("photo-camera-serial", "Pixel 9 #3A7F19C02B")


def test_activity_clock() -> None:
    from collections import Counter

    from selfdox.exposure import sleep_window

    night_owl = Counter({h: 6 for h in (*range(10, 24), 0, 1)})
    assert sleep_window(night_owl) == (2, 8)
    assert sleep_window(Counter({h: 3 for h in range(24)})) is None
    assert sleep_window(Counter({23: 5})) is None  # too few commits to say


def test_package_command_looks_inside_archives(tmp_path, capsys) -> None:
    import io
    import tarfile
    import zipfile

    from selfdox.cli import main

    from .test_v3 import jpeg_with_gps

    dist = tmp_path / "dist"
    dist.mkdir()
    with zipfile.ZipFile(dist / "app-1.0-py3-none-any.whl", "w") as z:
        z.writestr("app/app.js.map", '{"sources":["/home/marjorie/dev/a.ts"]}')
        z.writestr("app/.env", "TOKEN=x")
        z.writestr("app/logo.jpg", jpeg_with_gps((48, 51, 29), (2, 17, 40)))
        z.writestr("app/_native.so", b"\x7fELF\x00\x01" + b"\x00" * 40 + b"/home/marjorie/build/x.c\x00")
    with tarfile.open(dist / "app-1.0.tar.gz", "w:gz") as t:
        data = b"ssh nas.tail1a2b3c.ts.net\n"
        info = tarfile.TarInfo("app-1.0/deploy.sh")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    assert main(["package", str(dist), "--no-self", "--private-config", "none"]) == 1
    out = capsys.readouterr().out
    for expected in ("app.js.map", "app/.env", "GPS", "_native.so", "Tailscale hostname"):
        assert expected in out, expected


@pytest.mark.parametrize(("host", "blocks"), [
    ("nas.tail1a2b3c.ts.net", True), ("pi.cat-crocodile.ts.net", True), ("x.tail0e61f9.ts.net", True),
    ("host.tail-scale.ts.net", False), ("tail1234.ts.net", False), ("example.tail1234.ts.net", False),
    ("acme-corp.ts.net", False), ("db.tails-scales.ts.net", False), ("x.taildeadbeef.ts.net", False),
])
def test_placeholder_tailnets_do_not_block(engine, host: str, blocks: bool) -> None:
    assert ("error" in {f.severity for f in engine.scan_text("a.md", f"ssh {host}")[0]}) == blocks


@pytest.mark.parametrize(("text", "found"), [
    ("Contact: marjorie.quill@gmail.com", True), ("mail me: owl_42@proton.me", True),
    ("you@gmail.com", False), ("john.doe@gmail.com", False), ("ops@acme-corp.com", False),
    ("git@github.com:me/repo.git", False), ("user123@gmail.com", False),
])
def test_personal_emails_in_files(engine, text: str, found: bool) -> None:
    assert ("personal-email" in {f.rule_id for f in engine.scan_text("README.md", text)[0]}) == found


@pytest.mark.parametrize(("text", "severity"), [
    ("Sample addresses use `10.0.0.x` only.", "info"),
    ("fallback on 192.168.8.x when on battery", "warning"),
])
def test_templated_default_subnets_are_generic(engine, text: str, severity: str) -> None:
    (f,) = [f for f in engine.scan_text("README.md", text)[0] if f.rule_id == "homelab-lan-ip"]
    assert f.severity == severity
