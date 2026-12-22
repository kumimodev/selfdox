"""Rebuild docs/demo.gif: two made-up projects, one under a real name and one "anonymous", linked by selfdox.

The links and the verdict come from real `selfdox audit --json` output on the same invented repositories as
docs/demo.svg (scripts/demo.py). Usage: python scripts/demo_gif.py   (needs Pillow)
"""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo import build  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
W, H = 960, 540
BG, CARD, EDGE, FG, DIM = (13, 17, 23), (22, 27, 34), (48, 54, 61), (230, 237, 243), (125, 133, 144)
RED, AMBER, GREEN, BLUE = (248, 81, 73), (255, 166, 87), (126, 231, 135), (121, 192, 255)
SANS = ("/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf", "/System/Library/Fonts/Helvetica.ttc",
        "C:/Windows/Fonts/arialbd.ttf")
MONO = ("/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
        "/System/Library/Fonts/Menlo.ttc", "C:/Windows/Fonts/consola.ttf")


def font(paths: tuple[str, ...], size: int) -> ImageFont.FreeTypeFont:
    path = next((p for p in paths if Path(p).exists()), None)
    if not path:
        sys.exit(f"No font found among {paths}")
    return ImageFont.truetype(path, size)


def audit() -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        build(base)
        env = {**os.environ, "NO_COLOR": "1", "PYTHONPATH": str(ROOT / "src"), "PATH": "/usr/bin:/bin"}
        out = subprocess.run([sys.executable, "-m", "selfdox", "audit", "--no-self", "--private-config", "none", "--json",
                              "portfolio", "secret-blog"], cwd=base, env=env, capture_output=True, text=True,
                             check=False).stdout
    return json.loads(out)


# What each project shows (its own files and commits), and which link (by kind) each clue belongs to.
LEFT = ("portfolio", "Marjorie Quill", [("username", "deploy.sh", "/home/mquill/site/"),
                                        ("sshkey", "authorized_keys", "ssh-ed25519 AAAA…goOE mquill@…"),
                                        ("trackerid", "_config.yml", "google_analytics: UA-48211673-1"),
                                        ("timing", "commit times", "21:04  21:31  22:12  …")])
RIGHT = ("secret-blog", "nightowl", [("username", "backup.sh", "/home/mquill/backup.tgz"),
                                     ("sshkey", "cloud-init.yaml", "ssh-ed25519 AAAA…goOE"),
                                     ("trackerid", "_config.yml", "google_analytics: UA-48211673-2"),
                                     ("timing", "commit times", "21:06  21:33  22:14  …")])
LABELS = {"username": "same computer login", "sshkey": "same SSH key", "trackerid": "same analytics account",
          "timing": "commits minutes apart"}
CARDS = ((30, 112, 370, 330), (560, 112, 370, 330))


def ease(t: float) -> float:
    t = max(0.0, min(1.0, t))
    return 1 - (1 - t) ** 3


class Scene:
    def __init__(self, links: dict[str, str]) -> None:
        self.links = links
        self.h1, self.h2 = font(SANS, 30), font(SANS, 19)
        self.small, self.mono = font(SANS, 14), font(MONO, 14)
        self.stamp = font(SANS, 54)

    @staticmethod
    def row_y(i: int) -> int:
        return 112 + 98 + i * 56

    def draw(self, t: float) -> Image.Image:  # t in seconds
        im = Image.new("RGB", (W, H), BG)
        d = ImageDraw.Draw(im)
        d.text((W // 2, 50), "Two GitHub accounts. Different names, different emails.", font=self.h1, fill=FG, anchor="mm")
        d.text((W // 2, 84), "Is the anonymous one really anonymous?", font=self.h2, fill=DIM, anchor="mm")
        self.cards(d, t)
        if 1.8 < t < 5.6:  # the scan line sweeping over both cards
            sx = int(40 + (W - 80) * ((t - 1.8) / 3.0)) % W
            for k in range(26):
                a = (1 - k / 26) * 0.35
                d.line((sx - k, 112, sx - k, 442), fill=tuple(int(BG[c] + (BLUE[c] - BG[c]) * a) for c in range(3)))
            d.line((sx, 108, sx, 446), fill=BLUE, width=2)
        cmd = "selfdox audit portfolio secret-blog"
        typed = cmd[: int(max(0, (t - 0.9) * 40))]
        cursor = "▌" if t < 2.2 and int(t * 3) % 2 == 0 else ""
        d.text((40, 470), "$ ", font=self.mono, fill=GREEN)
        d.text((40 + d.textlength("$ ", font=self.mono), 470), typed + cursor, font=self.mono, fill=FG)
        self.connect(d, t)
        if t > 8.6:
            im = self.verdict(im, t)
        return im

    def cards(self, d: ImageDraw.ImageDraw, t: float) -> None:
        for side, ((x, y, w, h), (repo, who, rows)) in enumerate(zip(CARDS, (LEFT, RIGHT), strict=True)):
            dy = int((1 - ease((t - 0.2 - side * 0.25) / 0.6)) * 30)
            d.rounded_rectangle((x, y + dy, x + w, y + h + dy), 14, fill=CARD, outline=EDGE, width=2)
            d.text((x + 22, y + 22 + dy), repo, font=self.h2, fill=FG)
            badge = "real name" if side == 0 else "anonymous"
            bw = d.textlength(badge, font=self.small) + 20
            d.rounded_rectangle((x + w - bw - 18, y + 20 + dy, x + w - 18, y + 44 + dy), 12,
                                fill=(35, 134, 54) if side == 0 else (110, 64, 170))
            d.text((x + w - bw / 2 - 18, y + 32 + dy), badge, font=self.small, fill=FG, anchor="mm")
            d.text((x + 22, y + 54 + dy), f"by {who}", font=self.small, fill=DIM)
            for i, (_kind, where, value) in enumerate(rows):
                ry = self.row_y(i) + dy
                at = 3.0 + i * 0.55 + side * 0.15
                d.text((x + 22, ry - 18), where, font=self.small, fill=DIM)
                if t > at:
                    pad = int(10 * (1 - ease((t - at) / 0.35)))
                    d.rounded_rectangle((x + 14 - pad, ry - 4 - pad, x + w - 14 + pad, ry + 21 + pad), 6,
                                        outline=AMBER, width=1, fill=(45, 36, 22))
                d.text((x + 22, ry), value, font=self.mono, fill=AMBER if t > at else (90, 98, 110))

    def connect(self, d: ImageDraw.ImageDraw, t: float) -> None:
        for i, (kind, _, _) in enumerate(LEFT[2]):
            start = 5.8 + i * 0.45
            if t < start or kind not in self.links:
                continue
            p = ease((t - start) / 0.5)
            y0, x0, x1 = self.row_y(i) + 9, 400, 560
            d.line((x0, y0, x0 + (x1 - x0) * p, y0), fill=RED, width=4)
            d.ellipse((x0 - 5, y0 - 5, x0 + 5, y0 + 5), fill=RED)
            if p >= 1:
                d.ellipse((x1 - 5, y0 - 5, x1 + 5, y0 + 5), fill=RED)
                label = LABELS[kind]
                lw = d.textlength(label, font=self.small) + 14
                d.rounded_rectangle((480 - lw / 2, y0 - 33, 480 + lw / 2, y0 - 11), 8, fill=RED)
                d.text((480, y0 - 22), label, font=self.small, fill=(255, 255, 255), anchor="mm")

    def verdict(self, im: Image.Image, t: float) -> Image.Image:
        p = ease((t - 8.6) / 0.35)
        stamp = Image.new("RGBA", (520, 120), (0, 0, 0, 0))
        sd = ImageDraw.Draw(stamp)
        sd.rounded_rectangle((6, 6, 514, 114), 16, outline=(*RED, 255), width=7)
        sd.text((260, 60), "SAME PERSON", font=self.stamp, fill=(*RED, 255), anchor="mm")
        stamp = stamp.rotate(-8, expand=True, resample=Image.Resampling.BICUBIC)
        scale = 2.2 - 1.2 * p
        stamp = stamp.resize((int(stamp.width * scale), int(stamp.height * scale)), Image.Resampling.BICUBIC)
        stamp.putalpha(stamp.getchannel("A").point(lambda a: int(a * min(1.0, p * 1.4))))
        shake = int(6 * math.sin(t * 60) * max(0.0, 1 - (t - 8.95) / 0.3)) if t > 8.95 else 0
        out = Image.alpha_composite(im.convert("RGBA"), Image.new("RGBA", (W, H), (*BG, int(215 * p + 35 * ease((t - 9.2) / 0.6)))))
        out.alpha_composite(stamp, (W // 2 - stamp.width // 2 + shake, 220 - stamp.height // 2))
        out = out.convert("RGB")
        if t > 9.2:  # the closing lines fade in under the stamp
            q = ease((t - 9.2) / 0.5)
            mix = lambda c: tuple(int(BG[k] + (c[k] - BG[k]) * q) for k in range(3))  # noqa: E731
            od = ImageDraw.Draw(out)
            od.text((W // 2, 345), "Dox yourself before someone else does.", font=self.h1, fill=mix(FG), anchor="mm")
            od.text((W // 2, 392), f"selfdox found {len(self.links)} strong links: login, SSH key, analytics ID, commit times",
                    font=self.h2, fill=mix(AMBER), anchor="mm")
            od.text((W // 2, 450), "github.com/kumimodev/selfdox  ·  free and open source  ·  runs on your computer",
                    font=self.small, fill=mix(DIM), anchor="mm")
        return out


def main() -> None:
    data = audit()
    links = {link["kind"]: link["value"] for link in data["links"] if link["strong"]}
    missing = [kind for kind, _, _ in LEFT[2] if kind not in links]
    if missing:
        sys.exit(f"selfdox did not report these links on the demo projects: {missing}")
    scene = Scene(links)
    fps, length, hold = 14, 10.2, 4.0
    frames = [scene.draw(i / fps) for i in range(int(length * fps))]
    durations = [int(1000 / fps)] * len(frames)
    durations[-1] = int(hold * 1000)
    palette = frames[-1].quantize(colors=96, method=Image.Quantize.FASTOCTREE)
    middle = frames[int(8.2 * fps)].quantize(colors=160, method=Image.Quantize.FASTOCTREE)
    merged = Image.new("P", (1, 1))
    merged.putpalette(palette.getpalette()[: 96 * 3] + middle.getpalette()[: 160 * 3])
    images = [f.quantize(palette=merged, dither=Image.Dither.NONE) for f in frames]
    out = ROOT / "docs" / "demo.gif"
    images[0].save(out, save_all=True, append_images=images[1:], duration=durations, loop=0, optimize=True)
    print(f"{out} {out.stat().st_size // 1024} KB, {len(frames)} frames, {W}x{H}, links: {sorted(links)}")


if __name__ == "__main__":
    main()
