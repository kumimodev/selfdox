#!/usr/bin/env python3
"""Build the browser demo into build/site: python scripts/build_site.py [pyodide.tgz]

Everything is served from one place, so the page can forbid all other connections. Pyodide is downloaded from npm
at a pinned version and checked against a pinned hash.

BENIGN-TEST-MOCK: the example files describe an invented person, and the token in them is not real.
"""

from __future__ import annotations

import base64
import hashlib
import io
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "build" / "site"
PYODIDE = "https://registry.npmjs.org/pyodide/-/pyodide-314.0.8.tgz"
PYODIDE_SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
RUNTIME = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json", "README.md")

sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from tests.test_v3 import TOKEN, jpeg_with_gps  # noqa: E402


def add_runtime(archive: bytes) -> None:
    digest = base64.b64encode(hashlib.sha512(archive).digest()).decode()
    if digest != PYODIDE_SHA512:
        raise SystemExit("Pyodide download does not match its pinned hash")
    (OUT / "pyodide").mkdir()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        for name in RUNTIME:
            member = tar.extractfile(f"package/{name}")
            if member is None:
                raise SystemExit(f"{name} is missing from the Pyodide package")
            (OUT / "pyodide" / name).write_bytes(member.read())


def add_engine() -> None:
    with zipfile.ZipFile(OUT / "engine.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for package in (ROOT / "src" / "selfdox", Path(yaml.__file__).parent):
            for path in sorted(package.glob("*.py")):
                z.write(path, f"{package.name}/{path.name}")


def add_samples() -> None:
    from PIL import Image

    (OUT / "sample" / "portfolio").mkdir(parents=True)
    (OUT / "sample" / "secret-blog").mkdir()
    (OUT / "sample" / "portfolio" / "deploy.sh").write_text("rsync -a /home/mquill/site/ web:/srv\n")  # selfdox:ignore
    (OUT / "sample" / "portfolio" / "LICENSE").write_text("MIT License\n\nCopyright (c) 2026 Marjorie Quill\n")
    (OUT / "sample" / "portfolio" / "README.md").write_text("# Marjorie Quill\n\nPortfolio of a designer.\n")
    (OUT / "sample" / "portfolio" / "package-lock.json").write_text(  # her employer's server, a reserved .example name
        '{"packages": {"node_modules/leaflet": {"resolved": "https://npm.northwind.example/leaflet/-/leaflet-1.9.4.tgz"}}}\n')  # selfdox:ignore
    # One made-up SSH key (fixed bytes, not a real key) in both folders: a key is one person.
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(101, 133))
    key = "ssh-ed25519 " + base64.b64encode(blob).decode()
    (OUT / "sample" / "portfolio" / "authorized_keys").write_text(f"{key} mquill@quills-mbp\n")
    (OUT / "sample" / "secret-blog" / "cloud-init.yaml").write_text(
        f"users:\n  - name: owl\n    ssh_authorized_keys:\n      - {key}\n")
    # One made-up Google Analytics account: two properties of it, one per site.
    (OUT / "sample" / "portfolio" / "_config.yml").write_text("title: Marjorie Quill\ngoogle_analytics: UA-48211673-1\n")
    (OUT / "sample" / "secret-blog" / "_config.yml").write_text("title: Night Owl\ngoogle_analytics: UA-48211673-2\n")
    buf = io.BytesIO()
    Image.linear_gradient("L").convert("RGB").resize((320, 200)).save(buf, "JPEG")
    exif = jpeg_with_gps((48, 51, 29), (2, 17, 40))
    header_end = 4 + int.from_bytes(exif[4:6], "big")
    pixel = "PXL_20260216_212233456.jpg"  # the way a Google Pixel names photos
    (OUT / "sample" / "secret-blog" / pixel).write_bytes(exif[:header_end] + buf.getvalue()[2:])
    (OUT / "sample" / "secret-blog" / "backup.sh").write_text("tar czf /home/mquill/backup.tgz .\nscp backup.tgz nas.tail1a2b3c.ts.net:\n")  # selfdox:ignore
    (OUT / "sample" / "secret-blog" / "notes.md").write_text(f"# Notes\n\nDeploy key: {TOKEN}\nCall the landlord, mobile +65 9182 7364\n")  # selfdox:ignore


def main() -> None:
    if OUT.exists():
        shutil.rmtree(OUT)
    shutil.copytree(ROOT / "site", OUT)
    for name in ("map-light.svg", "map-dark.svg"):
        shutil.copy(ROOT / "docs" / name, OUT)
    if len(sys.argv) > 1:
        archive = Path(sys.argv[1]).read_bytes()
    else:
        with urllib.request.urlopen(PYODIDE, timeout=60) as response:
            archive = response.read()
    add_runtime(archive)
    add_engine()
    add_samples()
    size = sum(p.stat().st_size for p in OUT.rglob("*") if p.is_file())
    print(f"Built {OUT} ({size / 1e6:.1f} MB). Try it: python -m http.server -d {OUT}")


if __name__ == "__main__":
    main()
