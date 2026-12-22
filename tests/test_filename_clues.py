"""File names alone give away the phone, computer, apps and language. All names are made up for the tests."""

from __future__ import annotations

import subprocess
import time
from pathlib import Path

import pytest

from selfdox import dossier, exposure
from selfdox.filename_clues import clues
from selfdox.models import ScanResult


@pytest.mark.parametrize(("name", "device", "language"), [
    ("PXL_20250314_094122123.jpg", "a Google Pixel phone", None),
    ("photos/PXL_20250314_094122123_1234.xmp", "a Google Pixel phone", None),
    ("IMG_1234.HEIC", "an iPhone", None),
    ("IMG_20250314_094122.jpg", "an Android phone", None),
    ("Screenshot_20250314_094122_com.example.app.jpg", "an Android phone", None),
    ("Screenshot 2025-03-14 at 9.41.22\u202fPM.png", "a Mac", None),
    ("Screen Shot 2021-03-14 at 9.41.22 AM.png", "a Mac", None),
    ("Screenshot 2025-03-14 094122.png", "a Windows PC", None),
    ("Screenshot from 2025-03-14 09-41-22.png", "a Linux desktop", None),
    ("WhatsApp Image 2025-03-14 at 09.41.22 (2).jpeg", "WhatsApp", None),
    ("signal-2025-03-14-094122_002.jpg", "Signal", None),
    ("photo_2025-03-14_09-41-22.jpg", "Telegram", None),
    ("Bildschirmfoto 2025-03-14 um 09.41.22.png", None, "German"),
    ("スクリーンショット 2025-03-14 9.41.22.png", None, "Japanese"),
    ("Capture d’écran 2025-03-14 à 09.41.22.png", None, "French"),
    ("screenshot.png", None, None), ("docs/screenshot-1.png", None, None), ("IMG_1234.JPG", None, None),
    ("Screenshot 2025-03-14 09.41.22.png", None, None),
])
def test_names(name: str, device: str | None, language: str | None) -> None:
    devices, languages = clues([name])
    assert list(devices) == ([device] if device else [])
    assert list(languages) == ([language] if language else [])


def test_long_hostile_names_stay_fast() -> None:
    start = time.perf_counter()
    clues(["PXL_20250314_094122123" + "(" * 170 + "!"] * 2000)
    assert time.perf_counter() - start < 1.0


def test_the_dossier_says_which_phone_and_language(tmp_path: Path) -> None:
    repo = tmp_path / "blog"
    repo.mkdir()
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for name in ("PXL_20250314_094122123.jpg", "WhatsApp Image 2025-03-14 at 09.41.22.jpeg",
                 "Bildschirmfoto 2025-03-14 um 09.41.22.png"):
        (repo / name).write_bytes(b"benign unit-test mock")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
    subprocess.run(["git", "-C", str(repo), "-c", "user.name=M", "-c", "user.email=m@example.com", "commit", "-qm", "x"],
                   check=True)
    exp = exposure.collect("blog", repo, ScanResult())
    text = " ".join(line.text for line in dossier.write([exp]))
    assert "Uses ⟦a Google Pixel phone⟧ and ⟦WhatsApp⟧" in text
    assert "set to ⟦German⟧" in text
    assert not [link for link in exposure.find_links([exp, exp]) if link.kind in ("gadget", "ui_language")]
