"""Rebuild docs/demo.gif: the dossier selfdox writes about two invented repositories, typed out like a terminal.

Usage: python scripts/demo_gif.py   (needs Pillow and a monospace font such as DejaVu Sans Mono or Noto Sans Mono)
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
import textwrap
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo import build  # noqa: E402  (the same invented repositories as docs/demo.svg)

ROOT = Path(__file__).resolve().parent.parent
FONTS = ("/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
         "/System/Library/Fonts/Menlo.ttc", "C:/Windows/Fonts/consola.ttf")
BG, FG, DIM, LABEL, HOT, PROMPT = "#0d1117", "#e6edf3", "#7d8590", "#79c0ff", "#ffa657", "#7ee787"
WIDTH, COLS, LINE, PAD = 960, 92, 22, 24
COMMAND = "selfdox audit portfolio secret-blog"


def dossier_lines() -> list[tuple[str, str]]:
    """(label, text) rows of the dossier, from the real tool output."""
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        build(base)
        env = {**os.environ, "NO_COLOR": "1", "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
        out = subprocess.run([sys.executable, "-m", "selfdox", "audit", "--no-self", "--private-config", "none",
                              "portfolio", "secret-blog"], cwd=base, env=env, capture_output=True, text=True,
                             check=False).stdout
    out = re.sub(r"\x1b\[[0-9;]*m", "", out)
    block = out.split("What a stranger could write about you", 1)[1].split("\n  Next", 1)[0]
    rows, label = [], ""
    for raw in block.splitlines():
        if not raw.strip():
            continue
        m = re.match(r"^    (\S[\w ]*?)\s{2,}(.*)$", raw)
        if m:
            label, text = m.group(1), m.group(2)
        else:
            text = raw.strip()
        rows.append((label if m else "", text))
    return rows


def wrapped(rows: list[tuple[str, str]]) -> list[tuple[str, str, bool]]:
    out = []
    for label, text in rows:
        hot = text.startswith("Owns both")
        for i, part in enumerate(textwrap.wrap(text, COLS - 15)):
            out.append((label if i == 0 else "", part, hot))
    return out


def frame(font: ImageFont.FreeTypeFont, typed: str, lines: list[tuple[str, str, bool]], height: int,
          cursor: bool) -> Image.Image:
    im = Image.new("RGB", (WIDTH, height), BG)
    d = ImageDraw.Draw(im)
    for i, color in enumerate(("#ff5f57", "#febc2e", "#28c840")):
        d.ellipse((PAD + i * 20 - 6, 14, PAD + i * 20 + 6, 26), fill=color)
    y = 48
    d.text((PAD, y), "$ ", font=font, fill=PROMPT)
    d.text((PAD + font.getlength("$ "), y), typed + ("▌" if cursor else ""), font=font, fill=FG)
    if lines:
        y += LINE * 2
        d.text((PAD, y), "What a stranger could write about you", font=font, fill=HOT)
        y += int(LINE * 1.6)
        for label, text, hot in lines:
            d.text((PAD, y), label, font=font, fill=LABEL)
            d.text((PAD + font.getlength(" " * 15), y), text, font=font, fill=HOT if hot else FG)
            y += LINE
    return im


def main() -> None:
    font_path = next((f for f in FONTS if Path(f).exists()), None)
    if not font_path:
        sys.exit("No monospace font found")
    font = ImageFont.truetype(font_path, 15)
    lines = wrapped(dossier_lines())
    height = 48 + LINE * 2 + int(LINE * 1.6) + LINE * len(lines) + PAD
    frames, durations = [], []
    for n in range(len(COMMAND) + 1):  # typing
        frames.append(frame(font, COMMAND[:n], [], height, True))
        durations.append(45 if n else 600)
    frames.append(frame(font, COMMAND, [], height, False))
    durations.append(500)
    for n in range(1, len(lines) + 1):  # the dossier, line by line
        frames.append(frame(font, COMMAND, lines[:n], height, False))
        durations.append(1600 if lines[n - 1][2] and n == len(lines) else 260)
    durations[-1] = 5000  # hold the last screen
    out = ROOT / "docs" / "demo.gif"
    shared = frames[-1].quantize(colors=96, method=Image.Quantize.FASTOCTREE)  # one palette: the last frame has every colour
    palette = [f.quantize(palette=shared, dither=Image.Dither.NONE) for f in frames]
    palette[0].save(out, save_all=True, append_images=palette[1:], duration=durations, loop=0, optimize=True)
    print(f"{out} {out.stat().st_size // 1024} KB, {len(frames)} frames, {WIDTH}x{height}")


if __name__ == "__main__":
    main()
