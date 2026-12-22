#!/usr/bin/env python3
"""Check selfdox for false alarms on well-known public repositories.

    python scripts/benchmark.py [WORKDIR]

Clones each repository (shallow) into WORKDIR, audits the current files with no personal rules, and prints what
would block a commit. Every blocking result should be something a person would really want to know about.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

REPOS = [
    "pallets/flask", "fastapi/fastapi", "immich-app/immich", "louislam/uptime-kuma", "trailofbits/algo",
    "geerlingguy/ansible-for-devops", "onedr0p/cluster-template", "tailscale/tailscale",
    "mathiasbynens/dotfiles", "holman/dotfiles", "thoughtbot/dotfiles", "onedr0p/home-ops", "khuedoan/homelab",
    "jakevdp/PythonDataScienceHandbook",
]


def audit(work: Path, name: str) -> tuple[str, dict]:
    path = work / name.replace("/", "__")
    if not path.exists():
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"https://github.com/{name}", str(path)], check=True)
    out = subprocess.run(
        [sys.executable, "-m", "selfdox", "audit", str(path), "--no-self", "--private-config", "none", "--no-history",
         "--json"], capture_output=True, text=True, check=False,
    )
    return name, json.loads(out.stdout)["repositories"][0]


def main() -> None:
    work = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(tempfile.mkdtemp(prefix="selfdox-bench-"))
    work.mkdir(parents=True, exist_ok=True)
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda n: audit(work, n), REPOS))
    print("| Repository | Files | Blocks | Warns |\n|---|--:|--:|--:|")
    for name, repo in results:
        findings = repo["scan"]["findings"]
        sev = Counter(f["severity"] for f in findings)
        print(f"| {name} | {repo['scan']['stats']['files_scanned']:,} | {sev['error']} | {sev['warning']} |")
    print()
    for name, repo in results:
        for f in repo["scan"]["findings"]:
            if f["severity"] == "error":
                print(f"- {name}: {f['rule_id']} in {f['file_path']}")


if __name__ == "__main__":
    main()
