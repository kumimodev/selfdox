#!/usr/bin/env python3
"""Make docs/map-light.svg and docs/map-dark.svg: the identity map from the demo report, animated.

Needs Playwright with Chromium. The layout comes from the real report, so the picture is real output.
Usage: python scripts/hero.py REPORT.html   (make the report with: python scripts/demo.py REPORT.html)
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]

# Projects appear, then what each one reveals, then the line that ties them together lights up and pulses.
STYLE = """<style>
@media (prefers-reduced-motion: no-preference) {
  .node{opacity:0;animation:pop .5s cubic-bezier(.2,.9,.3,1.3) forwards}
  .edge{opacity:0;animation:fade .4s ease forwards}
  .hot{stroke-dasharray:800;stroke-dashoffset:800;opacity:1;animation:draw 1.1s ease-in-out forwards}
  .node.shared{animation:pop .5s cubic-bezier(.2,.9,.3,1.3) forwards, glow 2.4s ease-in-out 4.2s infinite}
}
@keyframes pop{from{opacity:0;transform:translate(var(--x),var(--y)) scale(.6)}to{opacity:1;transform:translate(var(--x),var(--y)) scale(1)}}
@keyframes fade{to{opacity:1}}
@keyframes draw{to{stroke-dashoffset:0}}
@keyframes glow{0%,100%{filter:none}50%{filter:drop-shadow(0 0 7px VAR_HOT)}}
</style>"""


def capture(page, scheme: str) -> str:
    page.emulate_media(color_scheme=scheme, reduced_motion="reduce")
    page.reload()
    page.wait_for_selector("#map .node")
    return page.evaluate(
        """() => {
        const svg = document.getElementById('map').cloneNode(true);
        const css = getComputedStyle(document.documentElement);
        const [, , w, h] = svg.getAttribute('viewBox').split(' ').map(Number);
        svg.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
        svg.setAttribute('width', w); svg.setAttribute('height', h);
        svg.removeAttribute('id'); svg.removeAttribute('style');
        const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
        bg.setAttribute('width', w); bg.setAttribute('height', h); bg.setAttribute('rx', 16);
        bg.setAttribute('fill', '#0a0b18');
        svg.prepend(bg);
        let order = 0;
        const delay = (el, t) => el.style.animationDelay = t.toFixed(2) + 's';
        for (const g of svg.querySelectorAll('.node')) {
          const m = /translate\\(([-\\d.]+) ([-\\d.]+)\\)/.exec(g.getAttribute('transform'));
          g.style.setProperty('--x', m[1] + 'px'); g.style.setProperty('--y', m[2] + 'px');
          g.style.transformBox = 'view-box';
          g.removeAttribute('style') ; g.setAttribute('style', `--x:${m[1]}px;--y:${m[2]}px`);
          const t = g.classList.contains('repo') ? 0.2 + 0.25 * order++ : g.classList.contains('fact') ? 1.0 + 0.12 * order++ : 3.4;
          delay(g, t);
        }
        let i = 0;
        for (const e of svg.querySelectorAll('.edge')) delay(e, e.classList.contains('hot') ? 2.6 + 0.15 * i++ : 0.9);
        for (const t of svg.querySelectorAll('title')) t.remove();
        return svg.outerHTML;
      }"""
    ), page.evaluate("getComputedStyle(document.documentElement).getPropertyValue('--hot').trim()")


def main() -> None:
    report = Path(sys.argv[1]).resolve()
    with sync_playwright() as p:
        page = p.chromium.launch().new_page(viewport={"width": 1200, "height": 900})
        page.goto(report.as_uri())
        for scheme in ("light", "dark"):
            svg, hot = capture(page, scheme)
            svg = re.sub(r"<svg([^>]*)>", lambda m, hot=hot: f"<svg{m.group(1)}>" + STYLE.replace("VAR_HOT", hot), svg, count=1)
            svg = svg.replace(' style="cursor:grab;', ' style="').replace("cursor:grab", "")
            (ROOT / "docs" / f"map-{scheme}.svg").write_text(svg + "\n", encoding="utf-8")
            print(f"docs/map-{scheme}.svg: {len(svg) // 1024} KB")
        # The dossier card, as a picture for the README.
        for scheme in ("light", "dark"):
            shot = p.chromium.launch().new_page(viewport={"width": 900, "height": 900}, device_scale_factor=2,
                                               color_scheme=scheme)
            shot.goto(report.as_uri())
            shot.add_style_tag(content="main{max-width:900px;padding:0 4px}.dossier{margin:0}")
            out = ROOT / "docs" / f"dossier-{scheme}.png"
            shot.locator(".dossier").screenshot(path=str(out))
            # The glow and gradients make a large PNG: 256 colours with dithering keep them smooth at a third of the size.
            from PIL import Image

            Image.open(out).convert("RGB").quantize(256, method=Image.Quantize.MEDIANCUT,
                                                    dither=Image.Dither.FLOYDSTEINBERG).save(out, optimize=True)
            print(f"{out.relative_to(ROOT)}: {out.stat().st_size // 1024} KB")


if __name__ == "__main__":
    main()
