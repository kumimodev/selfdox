#!/usr/bin/env python3
"""Rebuild docs/demo.svg from real tool output on two invented repositories.

BENIGN-TEST-MOCK: every person, address, photo position and token below is made up.
"""

from __future__ import annotations

import base64
import html
import os
import random
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "src")]
from tests.test_v3 import TOKEN, jpeg_with_gps  # noqa: E402

COLORS = {"31": "#ff7b72", "32": "#56d364", "33": "#e3b341", "36": "#79c0ff", "90": "#6e7681", "2": "#8b949e"}


def build(base: Path) -> None:
    """Two made-up projects by one made-up person: one under her name, one anonymous."""
    rng = random.Random(7)  # noqa: S311 - made-up demo data

    def git(repo: Path, *args: str, when: int = 1_772_491_260, zone: str = "+0100") -> None:
        stamp = f"@{when} {zone}"
        env = {**os.environ, "GIT_AUTHOR_DATE": stamp, "GIT_COMMITTER_DATE": stamp}
        subprocess.run(["git", "-C", str(repo), *args], check=True, env=env, capture_output=True)

    def repo(name: str, who: str, email: str) -> Path:
        path = base / name
        path.mkdir(parents=True)
        git(path, "init", "-q", "-b", "main")
        git(path, "config", "user.name", who)
        git(path, "config", "user.email", email)
        return path

    def commit(path: Path, message: str, when: int, zone: str = "+0100") -> None:
        git(path, "add", ".")
        git(path, "commit", "-qm", message, when=when, zone=zone)

    # Evenings in February and March 2026, Paris time: the same person, so the same routine.
    evenings = [1_769_900_000 + day * 86_400 + rng.randint(19 * 3600, 23 * 3600) for day in range(40) if rng.random() < 0.55]
    work = repo("portfolio", "Marjorie Quill", "marjorie@quill.example.dev")
    (work / "README.md").write_text("# Marjorie Quill\n\nI draw maps for a living. I write small tools when the coffee runs out.\n")
    (work / "deploy.sh").write_text("rsync -a /home/mquill/site/ web:/srv\n")
    # Started on her work laptop, so the lock file records her employer's package server (a reserved .example name).
    (work / "package-lock.json").write_text('{\n  "packages": {\n    "node_modules/leaflet": {\n      "resolved": '
                                            '"https://npm.northwind.example/leaflet/-/leaflet-1.9.4.tgz"\n    }\n  }\n}\n')
    # Things shared on purpose that still belong to one person: an SSH key (made-up bytes) and an analytics account.
    key = "ssh-ed25519 " + base64.b64encode(b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes(range(101, 133))).decode()
    (work / "authorized_keys").write_text(f"{key} mquill@quills-mbp\n")
    (work / "_config.yml").write_text("title: Marjorie Quill\ngoogle_analytics: UA-48211673-1\n")
    commit(work, "site", evenings[0])
    for i, t in enumerate(evenings[1:]):
        (work / "log.md").write_text(f"update {i}\n")
        commit(work, f"update gallery {i}", t)
    anon = repo("secret-blog", "nightowl", "owl@owls.example.dev")
    (anon / "bot.py").write_text(f'GITHUB = "{TOKEN}"\n')
    commit(anon, "bot", evenings[1] + 300)
    (anon / "bot.py").write_text('import os\nGITHUB = os.environ["GITHUB"]\n')
    (anon / "backup.sh").write_text("tar czf /home/mquill/backup.tgz .\nscp backup.tgz nas.tail1a2b3c.ts.net:\n")
    (anon / "my-desk.jpg").write_bytes(jpeg_with_gps((48, 51, 29), (2, 17, 40)))
    (anon / "about.md").write_text("Anonymous notes. I write small tools when the coffee runs out.\n")
    (anon / "cloud-init.yaml").write_text(f"users:\n  - name: owl\n    ssh_authorized_keys:\n      - {key}\n")
    (anon / "_config.yml").write_text("title: Night Owl\ngoogle_analytics: UA-48211673-2\n")
    commit(anon, "clean up", evenings[2] + 420)
    for i, t in enumerate(evenings[3::2]):
        (anon / "posts.md").write_text(f"post {i}\n")
        commit(anon, f"new post {i}", t + rng.randint(120, 600))
    # A week in Tokyo in March: the commit times keep the time zone of the laptop.
    for i, day in enumerate((43, 45, 48)):
        (work / "log.md").write_text(f"tokyo {i}\n")
        commit(work, f"sketches from the trip {i}", 1_769_900_000 + day * 86_400 + 12 * 3600, zone="+0900")


def to_svg(ansi: str, command: str) -> str:
    rows = [f'<tspan fill="#56d364">$</tspan> {html.escape(command)}']
    for line in ansi.rstrip().split("\n"):
        out, style = [], ""
        for part in re.split(r"(\x1b\[[\d;]*m)", line):
            code = re.fullmatch(r"\x1b\[([\d;]*)m", part)
            if code:
                codes = code.group(1).split(";")
                style = "" if codes == ["0"] else " ".join(filter(None, [
                    'font-weight="700"' if "1" in codes else "",
                    f'fill="{next((COLORS[c] for c in codes if c in COLORS), "#e6edf3")}"',
                ]))
                if codes[0] in ("41", "42", "43"):
                    style = f'font-weight="700" fill="{COLORS["3" + codes[0][1]]}"'
            elif part:
                out.append(f"<tspan {style}>{html.escape(part)}</tspan>" if style else html.escape(part))
        rows.append("".join(out))
    height = len(rows) * 19 + 62
    text = "".join(
        f'<text x="22" y="{58 + i * 19}" style="animation-delay:{0.6 + i * 0.07 if i else 0:.2f}s">{row}</text>'
        for i, row in enumerate(rows) if row
    )
    # Lines appear one after another. With reduced motion, or no animation support, everything is simply there.
    css = (
        "text{white-space:pre}@media(prefers-reduced-motion:no-preference)"
        "{text{animation:show .15s both}@keyframes show{from{opacity:0}to{opacity:1}}}"
    )
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 860 {height}" role="img" '
        f'aria-label="selfdox audit output"><style>{css}</style><rect width="860" height="{height}" rx="10" fill="#0d1117"/>'
        '<circle cx="22" cy="20" r="6" fill="#ff5f57"/><circle cx="42" cy="20" r="6" fill="#febc2e"/>'
        '<circle cx="62" cy="20" r="6" fill="#28c840"/>'
        '<g font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="13.5" fill="#e6edf3">'
        f'{text}</g></svg>\n'
    )


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        build(base)
        env = {**os.environ, "FORCE_COLOR": "1", "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
        args = ["audit", "--no-self", "--private-config", "none"]
        run = subprocess.run([sys.executable, "-m", "selfdox", *args, "portfolio", "secret-blog"],
                             cwd=base, env=env, capture_output=True, text=True, check=False)
        if len(sys.argv) > 1:
            subprocess.run([sys.executable, "-m", "selfdox", *args, "--html", sys.argv[1],
                            "portfolio", "secret-blog"], cwd=base, env=env, capture_output=True, check=False)
        text = re.sub(r"checked in [\d.]+s", "checked in 0.1s", run.stdout).lstrip("\n")
        (ROOT / "docs" / "demo.svg").write_text(to_svg(text, "selfdox audit portfolio secret-blog"))
        print(run.stdout or run.stderr)


if __name__ == "__main__":
    main()
