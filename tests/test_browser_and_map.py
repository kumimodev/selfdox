"""The web page entry points and the identity map data."""

from __future__ import annotations

import json
from pathlib import Path

from selfdox import browser
from selfdox.exposure import RepoExposure, profile_exposure
from selfdox.models import ScanResult
from selfdox.report_html import map_data, render_html

from .test_v3 import jpeg_with_gps


def test_browser_scan_and_clean() -> None:
    raw = jpeg_with_gps((48, 51, 29), (2, 17, 40))
    (hit,) = json.loads(browser.scan("a.jpg", raw))
    assert hit["cleanable"] and hit["severity"] == "error"
    assert json.loads(browser.scan("a.jpg", browser.clean("a.jpg", raw))) == []


def test_notebook_output_is_read() -> None:
    cell = {"cells": [{"outputs": [{"text": ["FileNotFoundError: /home/marjorie/data.csv\\n"]}]}]}
    assert "/home/marjorie" in browser.scan("a.ipynb", json.dumps(cell).encode())


def repo(repo_name: str, /, **facts: str) -> RepoExposure:
    exposure = RepoExposure(name=repo_name, path=Path(repo_name), result=ScanResult())
    for kind, value in facts.items():
        exposure.facts[kind][value] += 1
    return exposure


def test_map_joins_repositories_through_shared_details() -> None:
    data = map_data([repo("a", username="mquill", name="M"), repo("b", username="mquill")])
    shared = [n for n in data["nodes"] if n["type"] == "shared"]
    assert [n["label"] for n in shared] == ["mquill"]
    assert sum(e[1] == shared[0]["id"] for e in data["edges"]) == 2


def test_report_cannot_be_broken_out_of() -> None:
    page = render_html([repo("</script><img src=x onerror=alert(1)>", name="<b>x</b>")])
    assert "<img src=x" not in page and "<b>x</b>" not in page


def test_profile_becomes_part_of_the_map() -> None:
    profile = profile_exposure("nightowl", "77", {"email": "Me@Quill.example.dev"}, [])
    data = map_data([profile, repo("a", email="me@quill.example.dev")])
    assert any(n["type"] == "shared" for n in data["nodes"])
    assert "as a stranger sees it" in render_html([profile])


def test_badge_holds_only_the_grade(tmp_path: Path) -> None:
    import subprocess

    from selfdox.cli import main
    repo = tmp_path / "r"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "a.sh").write_text("ssh nas.tail1a2b3c.ts.net\n")
    main(["audit", str(repo), "--no-self", "--private-config", "none", "--badge", str(tmp_path / "b.svg")])
    svg = (tmp_path / "b.svg").read_text()
    assert "selfdox privacy: B" in svg and "tail1a2b3c" not in svg


def test_browser_links_dropped_folders() -> None:
    browser.reset()
    browser.scan("portfolio/deploy.sh", b"rsync -a /home/mquill/site/ web:/srv\n")
    browser.scan("secret-blog/backup.sh", b"tar czf /home/mquill/b.tgz .\nssid=\"Quill Family 5G\"\n")
    browser.scan("secret-blog/wifi.conf", b'ssid="Quill Family 5G"\n')
    browser.scan("portfolio/net.conf", b'ssid="Quill Family 5G"\n')
    found = {(x["kind"], x["value"]): x["folders"] for x in json.loads(browser.links())}
    assert found[("Computer usernames", "mquill")] == ["portfolio", "secret-blog"]
    assert ("Wi-Fi networks", "Quill Family 5G") in found


def test_html_report_lists_next_steps() -> None:
    page = render_html([repo("x")], [("selfdox fix", "preview safe replacements, then add --write")])
    assert "What to do next" in page and "<code class=cmd>selfdox fix</code>" in page
    assert "What to do next" not in render_html([repo("x")])


def test_browser_writes_a_dossier() -> None:
    browser.reset()
    browser.scan("portfolio/LICENSE", b"MIT License\n\nCopyright (c) 2026 Marjorie Quill\n")
    browser.scan("secret-blog/backup.sh", b"tar czf /home/mquill/b.tgz .\n")
    browser.scan("holiday.txt", b"ssid=\"Quill Family 5G\"\n")
    lines = {x["text"] for x in json.loads(browser.dossier())}
    assert "Goes by ⟦Marjorie Quill⟧." in lines
    assert "Logs in to the computer as ⟦mquill⟧." in lines
    assert any("Quill Family 5G" in x for x in lines)
    assert all(x["folders"] != ["your files"] for x in json.loads(browser.links()))
