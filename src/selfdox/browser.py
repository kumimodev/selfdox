"""Entry points for the web page in site/, which runs this package inside the browser."""

from __future__ import annotations

import functools
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from . import ai_files, filename_clues
from .config import load_config
from .exposure import _COPYRIGHT_RE, _NOT_A_PERSON, FACT_LABELS, RepoExposure, add_facts, find_links
from .models import ScanResult
from .rules_engine import CustomRulesEngine
from .strip import CannotStrip, strip_metadata
from .ui import fix_hint, group_findings

_LOOSE = "your files"  # files dropped on their own, not inside a folder
_facts: dict[str, dict[str, Counter[str]]] = defaultdict(lambda: defaultdict(Counter))


def reset() -> None:
    _facts.clear()


def _repos() -> list[RepoExposure]:
    repos = []
    for folder, facts in _facts.items():
        repo = RepoExposure(name=folder, path=Path(folder), result=ScanResult())
        repo.facts = facts
        repos.append(repo)
    return repos


def dossier() -> str:
    """What a stranger could write about the person behind the dropped files. Values are marked with ⟦ ⟧."""
    from . import dossier as writer

    return json.dumps([{"section": x.section, "text": x.text} for x in writer.write(_repos())], ensure_ascii=False)


def links() -> str:
    """Details shared by more than one dropped folder: what would tie those projects to one person."""
    repos = [r for r in _repos() if r.name != _LOOSE]
    return json.dumps([{"kind": FACT_LABELS[x.kind], "value": x.value, "folders": x.repos} for x in find_links(repos)])


@functools.lru_cache(maxsize=1)
def _engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


def _raw(data: Any) -> bytes:
    return bytes(data.to_py()) if hasattr(data, "to_py") else bytes(data)


def scan(name: str, data: Any) -> str:
    raw = _raw(data)
    findings, _, _ = _engine().scan_bytes(name, raw)
    folder = name.split("/", 1)[0] if "/" in name else _LOOSE
    add_facts(_facts[folder], findings)
    devices, languages = filename_clues.clues([name])
    _facts[folder]["gadget"].update(devices)
    _facts[folder]["ui_language"].update(languages)
    _facts[folder]["aitool"].update(ai_files.tools([name.split("/", 1)[1] if "/" in name else name]))
    if re.search(r"(?i)(?:^|/)(?:licen[cs]e|copying|notice)(?:\.\w+)?$", name) and len(raw) < 100_000:
        for m in _COPYRIGHT_RE.finditer(raw.decode("utf-8", "ignore")):
            who = m.group(1).strip(" ,.")
            if not _NOT_A_PERSON.search(who):
                _facts[folder]["author"][who] += 1
    out = []
    for group in group_findings([f for f in findings if f.severity != "info"]):
        f = group[0]
        out.append({
            "severity": f.severity, "message": f.message, "line": f.line_number, "hint": fix_hint(f.rule_id, bool(f.metadata.get("embedded"))),
            "cleanable": f.checker == "file-metadata" and _can_clean(name, raw),
        })
    return json.dumps(out)


def _can_clean(name: str, raw: bytes) -> bool:
    try:
        strip_metadata(name, raw)
    except CannotStrip:
        return False
    return True


def clean(name: str, data: Any) -> bytes:
    return strip_metadata(name, _raw(data))
