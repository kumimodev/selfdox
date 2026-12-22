"""Rebuild docs/demo.gif: two made-up projects, one under a real name and one "anonymous", linked by selfdox.

The links come from real `selfdox audit --json` output on the same invented repositories as docs/demo.svg
(scripts/demo.py); the script stops if selfdox does not report them. The scene is scripts/demo_gif.html, drawn
frame by frame in a headless browser.

Usage: python scripts/demo_gif.py   (needs Pillow and Playwright with Chromium)
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo import build  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FONTS = {
    "FONT_DISPLAY": ("/usr/share/fonts/opentype/urw-base35/URWGothic-Demi.otf", "/System/Library/Fonts/Avenir Next.ttc"),
    "FONT_BODY_REGULAR": ("/usr/share/fonts/opentype/urw-base35/NimbusSans-Regular.otf", "/System/Library/Fonts/Helvetica.ttc"),
    "FONT_BODY": ("/usr/share/fonts/opentype/urw-base35/NimbusSans-Bold.otf", "/System/Library/Fonts/Helvetica.ttc"),
    "FONT_MONO": ("/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf", "/System/Library/Fonts/Menlo.ttc"),
}
# What each project shows (its own files and commits), row by row, and the link kind each row belongs to.
KINDS = ("username", "sshkey", "trackerid", "timing")
LABELS = {"username": "SAME COMPUTER LOGIN", "sshkey": "SAME SSH KEY", "trackerid": "SAME ANALYTICS ACCOUNT",
          "timing": "COMMITS MINUTES APART"}
PANELS = [
    {"repo": "portfolio", "who": "Marjorie Quill", "initials": "MQ", "rows": [
        {"file": "deploy.sh", "value": "/home/mquill/site/"},
        {"file": "authorized_keys", "value": "ssh-ed25519 AAAA…goOE mquill@…"},
        {"file": "_config.yml", "value": "google_analytics: UA-48211673-1"},
        {"file": "commit times", "value": "21:04  21:31  22:12  23:40"}]},
    {"repo": "secret-blog", "who": "nightowl", "initials": "??", "rows": [
        {"file": "backup.sh", "value": "/home/mquill/backup.tgz"},
        {"file": "cloud-init.yaml", "value": "ssh-ed25519 AAAA…goOE"},
        {"file": "_config.yml", "value": "google_analytics: UA-48211673-2"},
        {"file": "commit times", "value": "21:06  21:33  22:14  23:43"}]},
]


def audit() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        build(base)
        env = {**os.environ, "NO_COLOR": "1", "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
        out = subprocess.run([sys.executable, "-m", "selfdox", "audit", "--no-self", "--private-config", "none", "--json",
                              "portfolio", "secret-blog"], cwd=base, env=env, capture_output=True, text=True,
                             check=False).stdout
    return json.loads(out)


def page(links: dict[str, str]) -> str:
    html = (ROOT / "scripts" / "demo_gif.html").read_text(encoding="utf-8")
    for key, paths in FONTS.items():  # FONT_BODY_REGULAR before FONT_BODY, so the shorter name does not match inside it
        path = next((p for p in paths if Path(p).exists()), None)
        if not path:
            sys.exit(f"No font for {key}: install one of {paths}")
        html = html.replace(f'"{key}"', f'"{Path(path).as_uri()}"')
    times = links["timing"].split(",")[0]
    facts = ("Same <b>computer login</b> · same <b>SSH key</b> · same <b>analytics account</b><br>"
             f"and commits minutes apart, <b>{times}</b>")
    data = {"panels": PANELS, "links": [LABELS[k] for k in KINDS], "facts": facts}
    return html.replace("DATA_JSON", json.dumps(data))


def main() -> None:
    from playwright.sync_api import sync_playwright

    data = audit()
    links = {link["kind"]: link["value"] for link in data["links"] if link["strong"]}
    missing = [kind for kind in KINDS if kind not in links]
    if missing:
        sys.exit(f"selfdox did not report these links on the demo projects: {missing}")
    fps, length, hold = 12, 11.2, 3.5
    with tempfile.TemporaryDirectory() as tmp:
        scene = Path(tmp) / "scene.html"
        scene.write_text(page(links), encoding="utf-8")
        frames = []
        with sync_playwright() as p:
            browser = p.chromium.launch()
            tab = browser.new_page(viewport={"width": 960, "height": 540})
            tab.goto(scene.as_uri())
            tab.wait_for_function("document.fonts.status === 'loaded'")
            for i in range(int(length * fps)):
                tab.evaluate(f"render({i / fps})")
                frames.append(Image.open(io.BytesIO(tab.screenshot(type="png"))).convert("RGB"))
            browser.close()
    # One shared palette, built from moments that hold every colour in the scene.
    keys = [frames[int(t * fps)] for t in (3.6, 6.0, 7.9, 9.6, length - 0.1)]
    sheet = Image.new("RGB", (960, 540 * len(keys)))
    for n, key in enumerate(keys):
        sheet.paste(key, (0, 540 * n))
    palette = sheet.quantize(colors=255, method=Image.Quantize.MEDIANCUT)
    images = [f.quantize(palette=palette, dither=Image.Dither.NONE) for f in frames]
    durations = [round(1000 / fps)] * len(images)
    durations[-1] = int(hold * 1000)
    out = ROOT / "docs" / "demo.gif"
    images[0].save(out, save_all=True, append_images=images[1:], duration=durations, loop=0, optimize=True)
    print(f"{out} {out.stat().st_size // 1024} KB, {len(images)} frames, links: {sorted(links)}")


if __name__ == "__main__":
    main()
