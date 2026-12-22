"""Draw the README banner and feature cards (docs/banner.png, docs/features.png) and the link preview card
(docs/social-preview.png, uploaded in GitHub under Settings > Social preview) from scripts/readme_art.html.

Usage: python scripts/readme_art.py   (needs Playwright with Chromium; fonts as in scripts/demo_gif.py)
"""

from __future__ import annotations

import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from demo_gif import FONTS  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    from playwright.sync_api import sync_playwright

    html = (ROOT / "scripts" / "readme_art.html").read_text(encoding="utf-8")
    for key, paths in FONTS.items():
        path = next((p for p in paths if Path(p).exists()), None)
        if not path:
            sys.exit(f"No font for {key}: install one of {paths}")
        html = html.replace(f'"{key}"', f'"{Path(path).as_uri()}"')
    with tempfile.TemporaryDirectory() as tmp:
        page_file = Path(tmp) / "art.html"
        page_file.write_text(html, encoding="utf-8")
        with sync_playwright() as p:
            browser = p.chromium.launch()
            tab = browser.new_page(viewport={"width": 1000, "height": 600}, device_scale_factor=2)
            tab.goto(page_file.as_uri())
            tab.wait_for_function("document.fonts.status === 'loaded'")
            for scene, name, scale in (("banner", "banner.png", 2), ("cards", "features.png", 2), ("social", "social-preview.png", 1)):
                if scale == 1:
                    tab = browser.new_page(viewport={"width": 1280, "height": 640})
                    tab.goto(page_file.as_uri())
                    tab.wait_for_function("document.fonts.status === 'loaded'")
                tab.evaluate(f"show('{scene}')")
                out = ROOT / "docs" / name
                tab.locator(f"#{scene}").screenshot(path=str(out), omit_background=True)
                print(f"docs/{name}: {out.stat().st_size // 1024} KB")
            browser.close()


if __name__ == "__main__":
    main()
