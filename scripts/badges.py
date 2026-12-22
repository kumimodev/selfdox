"""Write the README badges as local SVG files, so viewing the README asks no badge service about its readers."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BADGES = {
    "license": ("license", "MIT", "#3f7d20"),
    "python": ("python", "3.11+", "#3572a5"),
    "telemetry": ("telemetry", "none", "#17703a"),
    "offline": ("runs", "on your computer", "#c2410c"),
}


def width(text: str) -> int:
    return round(len(text) * 6.6 + 12)


def badge(label: str, value: str, color: str) -> str:
    a, b = width(label), width(value)
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{a + b}" height="20" role="img" aria-label="{label}: {value}">'
        f'<title>{label}: {value}</title><clipPath id="r"><rect width="{a + b}" height="20" rx="3"/></clipPath>'
        f'<g clip-path="url(#r)"><rect width="{a}" height="20" fill="#24292f"/><rect x="{a}" width="{b}" height="20" '
        f'fill="{color}"/></g><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" '
        f'text-anchor="middle"><text x="{a / 2}" y="14">{label}</text><text x="{a + b / 2}" y="14">{value}</text></g></svg>\n'
    )


def main() -> None:
    out = ROOT / "docs" / "badges"
    out.mkdir(parents=True, exist_ok=True)
    for name, (label, value, color) in BADGES.items():
        (out / f"{name}.svg").write_text(badge(label, value, color), encoding="utf-8")
        print(f"docs/badges/{name}.svg")


if __name__ == "__main__":
    main()
