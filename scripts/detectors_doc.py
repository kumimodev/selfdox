#!/usr/bin/env python3
"""Write docs/detectors.md from the rules in the code, so the list can never be out of date.

Run it after adding a rule. tests/test_configs_valid.py fails if the file is stale.
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from selfdox.code_privacy import CODE_RULES  # noqa: E402
from selfdox.pii import PII_RULES  # noqa: E402
from selfdox.risky_files import _RULES as RISKY_RULES  # noqa: E402
from selfdox.secrets import SECRET_RULES  # noqa: E402

LEVEL = {"error": "blocks", "warning": "warns", "info": "notes"}

FIXED = [
    ("You", [
        ("yours-home-path", "error", "Your own username in a home folder path, such as /home/you/"),
        ("yours-hostname", "error", "This computer's name"),
        ("yours-network", "error", "An address on the network this computer is on"),
        ("yours-tailnet", "error", "Your Tailscale network name"),
        ("yours-wifi", "error", "A Wi-Fi network this computer has joined (learned by selfdox init)"),
    ]),
    ("Home network", [
        ("homelab-lan-ip", "warning", "Private IPv4 address. Common defaults such as 192.168.1.x only get a note"),  # selfdox:ignore
        ("homelab-ipv6-ula", "warning", "Private IPv6 address"),
        ("homelab-tailscale-ip", "warning", "Tailscale address (100.64.0.0/10)"),
        ("homelab-tailnet-domain", "error", "Tailscale machine name, such as nas.tail1234.ts.net"),  # selfdox:ignore
        ("homelab-local-domain", "warning", "Internal machine name ending in .lan, .local, .home or .internal"),  # selfdox:ignore
        ("homelab-shell-prompt", "warning", "A pasted terminal prompt such as alice@alices-mbp:~$, with a login name and computer name"),
        ("config-location", "warning", "Precise coordinates typed into a settings file, such as Home Assistant's "
         "latitude and longitude or a weather app's LAT/LON. A warning for smart-home settings, else a note; "
         "documentation examples, tutorial values and data files are skipped"),
        ("crypto-wallet", "info", "A Bitcoin, Ethereum or Monero address posted for donations or tips (checksums "
         "verified, Bitcoin's own example addresses skipped). Payments are public, so it links every page that posts it"),
        ("chat-account-id", "info", "A Discord or Telegram user ID set as a bot's owner or admin. The number leads "
         "straight to the account; Discord IDs are checked against the date built into them"),
        ("gravatar-hash", "info", "A Gravatar picture address. It is a hash of an email address, so a guessed address "
         "can be confirmed; the dossier names the address when it is one of yours"),
        ("site-domain", "info", "The domain a project is published at: a CNAME file, or the site address in a Hugo, "
         "Jekyll, Astro, Docusaurus or MkDocs config. It links to an email address at the same domain elsewhere"),
        ("tracking-id", "info", "A Google Analytics, Tag Manager, AdSense, Facebook Pixel or Amazon Associates ID. "
         "Lookup sites list every website using the same ID, so it links sites to one owner. Test IDs and "
         "placeholders are skipped"),
        ("config-timezone", "info", "A time zone set in a config file, such as TZ=Asia/Singapore: it names a city. "
         "In program code only a `TZ` or `TIME_ZONE` setting counts (code that formats dates for a service is not your home). "
         "Test files are skipped, and the dossier only names a city when one zone clearly wins"),
        ("public-profile", "info", "A personal profile (LinkedIn, ORCID, Keybase, Mastodon, X, Bluesky, YouTube, Telegram, Steam, Ko-fi, Patreon, Buy Me a Coffee, GitHub Sponsors), or an "
         "account the project names as its own in go.mod, package.json, CODEOWNERS or FUNDING.yml. "
         "A note, but it unmasks an anonymous project and links two projects that share it"),
        ("pgp-public-key", "warning", "A PGP public key block. It carries the owner's name and email, and its key IDs "
         "match commits it signed anywhere. Blocks without an email are a note"),
        ("ssh-public-key", "warning", "An SSH public key. GitHub lists every account's keys, so it can lead to yours; "
         "the user@machine label after it names you and your computer. Unlabelled keys are a note"),
        ("homelab-local-path", "warning", "Somebody's home folder path"),
        ("homelab-windows-user-path", "warning", "Windows user folder path"),
    ]),
    ("Work", [
        ("work-package-server", "warning", "A company's own package server in a lock file or package setting, which names your employer"),
        ("work-tool-link", "warning", "A link that only works inside a company (a Slack message, Jira ticket, SharePoint file or company Zoom room)"),
    ]),
    ("Photos, videos and documents", [
        ("photo-gps-location", "error", "GPS position in a photo, video, HEIC file, running route, or a photo inside a Word, Excel, PowerPoint or PDF file"),
        ("photo-camera-serial", "warning", "Camera serial number, which links photos from the same device"),
        ("photo-owner-metadata", "warning", "A person named as the photo's artist or camera owner"),
        ("document-author-metadata", "warning", "Author name inside a PDF, Word, Excel or PowerPoint file"),
        ("document-company-metadata", "warning", "Company name inside a Word, Excel or PowerPoint file, saved by Office on a work computer"),
    ]),
    ("Commits", [
        ("identity-personal-email", "warning", "A personal email address on commits"),
        ("identity-local-domain", "warning", "An email that reveals a machine name, such as you@laptop.local"),  # selfdox:ignore
        ("identity-email-elsewhere", "warning", "Your email in commits to other people's projects (audit --github)"),
        ("identity-ai-trailer", "info", "AI assistant co-author lines"),
    ]),
]


def table(rows: list[tuple[str, str, str]]) -> list[str]:
    return ["| Check | Does | What |", "|---|---|---|", *[f"| `{r}` | {LEVEL[s]} | {w} |" for r, s, w in rows], ""]


def render() -> str:
    out = [
        "# What selfdox finds",
        "",
        "Generated by `scripts/detectors_doc.py`. **Blocks** stops a commit; **warns** is reported but lets it through.",
        "In test folders (and Rust unit tests after `#[cfg(test)]`) and on lines that look like examples, most checks drop to",
        "a note. So do addresses every installation of a tool shares (Docker, VirtualBox and Vagrant, k3s, minikube and others),",
        "whole address blocks such as `10.213.0.0/16`, phone format examples in translation files, and home folders of accounts",
        "a Dockerfile creates itself. Values encrypted with SOPS or Ansible Vault and public blockchain addresses are not",
        "reported as secrets.",
        "",
    ]
    for title, rows in FIXED:
        out += [f"## {title}", "", *table(rows)]
    pii = list({r.rule_id: (r.rule_id, r.severity, r.name) for r in PII_RULES}.values())
    out += ["## Personal data", "", "ID numbers are only reported when their check digit is valid.", "", *table(pii)]
    secrets = [(r.rule_id, r.severity, r.name) for r in SECRET_RULES]
    out += ["## Keys and passwords", "", "Always masked in output. gitleaks adds many more when it is installed.", "",
            *table(secrets)]
    risky = list({rid: (rid, sev, msg) for _, rid, sev, msg in RISKY_RULES}.values())
    out += ["## Files that should not be published", "", "Recognised by name.", "", *table(risky)]
    from selfdox.code_privacy import _IP_NOTE

    first: dict[str, tuple[str, str, str]] = {}
    for r in (*CODE_RULES, _IP_NOTE):
        first.setdefault(r.rule_id, (r.rule_id, r.severity, r.name))  # the most serious form comes first
    code = list(first.values())
    out += ["## Code that leaks once it runs", "",
            "What your code will do with other people's details, or yours. Never blocks. Turn it off with",
            "`code_privacy: {enabled: false}`.", "", *table(code)]
    return "\n".join(out)


if __name__ == "__main__":
    (ROOT / "docs" / "detectors.md").write_text(render(), encoding="utf-8")
    print("Wrote docs/detectors.md")
