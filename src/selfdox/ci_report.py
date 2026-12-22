"""What `selfdox audit` writes for CI: a job summary, line annotations, SARIF for code scanning, and step outputs.

Job summaries of public repositories can be opened by anyone, so the dossier is only included when asked for.
"""

from __future__ import annotations

import dataclasses
import os
from pathlib import Path
from typing import Sequence

from . import __version__
from .exposure import FACT_LABELS, RepoExposure, find_links, grade
from .models import Finding, ScanResult
from .reporters import _escape_gha, format_sarif
from .ui import fix_hint, group_findings, location, plural, safe

_DOT = {"error": "🔴", "warning": "🟠", "info": "🔵"}
_DOCS = "https://github.com/kumimodev/selfdox/blob/main/docs"


def _md(text: str) -> str:
    """Scanned text is untrusted: no control characters, no table breaks, no markup or HTML from it."""
    text = safe(text).replace("\\", "\\\\").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    for ch in "|`*_[]#$~":
        text = text.replace(ch, "\\" + ch)
    return text


def _code(text: str) -> str:
    return "`" + safe(text).replace("`", "'").replace("|", "\\|") + "`"


def _prefix(repo: RepoExposure, base: Path) -> str:
    """Where the repository sits in the checked-out workspace, so annotations and SARIF land on the right file."""
    try:
        rel = repo.path.resolve().relative_to(base.resolve()).as_posix()
    except ValueError:
        return ""
    return "" if rel in ("", ".") else rel + "/"


def _moved(f: Finding, prefix: str) -> Finding:
    if not prefix:
        return f
    if f.file_path.startswith("git:"):
        meta = dict(f.metadata)
        if meta.get("path"):
            meta["path"] = prefix + str(meta["path"])
        return dataclasses.replace(f, metadata=meta)
    return dataclasses.replace(f, file_path=prefix + f.file_path)


def annotations(repos: Sequence[RepoExposure], base: Path) -> str:
    """One GitHub annotation per problem (repeats of the same value are one problem)."""
    lines: list[str] = []
    for repo in repos:
        prefix = _prefix(repo, base)
        for group in group_findings(repo.result.findings):
            f = _moved(group[0], prefix)
            level = {"error": "error", "warning": "warning"}.get(f.severity, "notice")
            hint = fix_hint(f.rule_id, bool(f.metadata.get("embedded")))
            more = f" (+{len(group) - 1} more)" if len(group) > 1 else ""
            msg = _escape_gha(f"{f.message}{more}" + (f"\n\nHow to fix: {hint}" if hint else ""))
            title = _escape_gha(f"selfdox: {f.rule_id}")
            if f.file_path.startswith("git:") or f.metadata.get("scope") in ("history", "message"):
                lines.append(f"::{level} title={title}::{_escape_gha(location(f))}: {msg}")
            else:
                path = _escape_gha(f.file_path).replace(",", "%2C").replace(":", "%3A")
                lines.append(f"::{level} file={path},line={max(1, f.line_number)},col={max(1, f.column)},title={title}::{msg}")
    return "\n".join(lines)


def sarif(repos: Sequence[RepoExposure], base: Path) -> str:
    merged = ScanResult()
    for repo in repos:
        prefix = _prefix(repo, base)
        merged.findings.extend(_moved(f, prefix) for f in repo.result.findings)
    return format_sarif(merged)


def outputs(repos: Sequence[RepoExposure]) -> dict[str, str]:
    groups = [g[0] for r in repos for g in group_findings(r.result.findings)]
    worst = min((grade(r.result.findings) for r in repos), key=lambda g: g[1], default=("A", 100))
    return {
        "grade": worst[0], "score": str(worst[1]),
        "errors": str(sum(f.severity == "error" for f in groups)),
        "warnings": str(sum(f.severity == "warning" for f in groups)),
        "notes": str(sum(f.severity == "info" for f in groups)),
        "links": str(sum(link.strong for link in find_links(list(repos)))) if len(repos) > 1 else "0",
    }


def _seconds(ms: float) -> str:
    return "under 0.1 s" if ms < 100 else f"{ms / 1000:.1f} s"


def _table(groups: list[list[Finding]], limit: int) -> list[str]:
    rows = ["| | Found | Where | How to fix |", "|:-:|---|---|---|"]
    for group in groups[:limit]:
        f = group[0]
        more = f" <sub>+{len(group) - 1} more</sub>" if len(group) > 1 else ""
        hint = fix_hint(f.rule_id, bool(f.metadata.get("embedded"))) or "Remove or replace it."
        rows.append(f"| {_DOT.get(f.severity, '')} | {_md(f.message)}{more} | {_code(location(f))} | {_md(hint)} |")
    if len(groups) > limit:
        rows.append(f"| | … and {len(groups) - limit} more | | Run `selfdox` on your computer to see them all |")
    return rows


def summary(repos: Sequence[RepoExposure], *, dossier: bool = False, shallow: bool = False) -> str:
    """The job summary: grade first, then what to fix and how, in plain words."""
    out: list[str] = []
    for repo in repos:
        letter, score = grade(repo.result.findings)
        groups = group_findings(repo.result.findings)
        errors = [g for g in groups if g[0].severity == "error"]
        warnings = [g for g in groups if g[0].severity == "warning"]
        notes = [g for g in groups if g[0].severity == "info"]
        s = repo.result.stats
        light = "🔴" if errors else "🟡" if warnings else "🟢"  # matches whether the check fails, not the letter
        out.append(f"## {light} selfdox · {_md(repo.name)} · grade **{letter}** · {score}/100")
        out.append("")
        verdict = ("**No leaks found.**" if not errors and not warnings else
                   f"**{plural(len(errors), 'problem')} to fix**, {plural(len(warnings), 'warning')} worth a look")
        out.append(f"> {verdict} &nbsp;·&nbsp; {plural(s.files_scanned + s.files_cached, 'file')} and "
                   f"{plural(repo.commits, 'commit')} checked in {_seconds(s.duration_ms)}, on this runner only")
        out.append("")
        if errors or warnings:
            out += _table(errors + warnings, 25)
            out.append("")
        if notes:
            out.append(f"<details><summary>{plural(len(notes), 'note')}: public on purpose, but each one can tie "
                       "this project to you</summary>\n")
            out += _table(notes, 25)
            out += ["", "</details>", ""]
        facts = dossier and [(FACT_LABELS[k], [v for v, _ in repo.facts[k].most_common(4)]) for k in FACT_LABELS if repo.facts.get(k)]
        if facts:
            out.append("<details><summary>What a stranger can learn from this repository</summary>\n")
            out += ["| | |", "|---|---|"]
            out += [f"| {label} | {_md(', '.join(values))} |" for label, values in facts]
            out += ["", "</details>", ""]
    if len(repos) > 1:
        strong = [x for x in find_links(list(repos)) if x.strong]
        if strong:
            out.append(f"### 🔗 These repositories can be linked to the same person ({len(strong)} links)")
            out += ["", "| Link | Value | In |", "|---|---|---|"]
            out += [f"| {FACT_LABELS[x.kind]} | {_md(x.value)} | {_md(', '.join(x.repos))} |" for x in strong[:20]]
            out.append("")
        else:
            out += ["### ✔ Nothing ties these repositories to the same person", ""]
    if dossier:
        from . import dossier as dossier_module

        lines = dossier_module.write(list(repos))
        if lines:
            out.append("<details open><summary><b>📁 What a stranger could write about you</b></summary>\n")
            out += ["| | |", "|---|---|"]
            last = ""
            for line in lines:
                label = line.section if line.section != last else ""
                last = line.section
                parts = _md(line.text).replace("⟧", "⟦").split("⟦")
                text = "".join(f"**{p}**" if i % 2 and p else p for i, p in enumerate(parts))
                out.append(f"| {label} | {text} |")
            out += ["", "</details>", ""]
    if shallow:
        out += ["> [!NOTE]", "> Only the latest commit was checked. Add `fetch-depth: 0` to `actions/checkout` to check "
                "every old commit too.", ""]
    tips = ["silence a line you have checked with `selfdox:ignore`", f"[what each finding means]({_DOCS}/detectors.md)"]
    if not dossier:
        tips.insert(0, "add `dossier: true` to see what a stranger could learn and write about you "
                    "(off by default, because summaries of public repositories are public)")
    out.append(f"<sub>selfdox {__version__} · " + " · ".join(tips) + "</sub>")
    return "\n".join(out) + "\n"


def write_outputs(path: str, values: dict[str, str]) -> None:
    with open(path, "a", encoding="utf-8") as fh:
        for key, value in values.items():
            fh.write(f"{key}={value}\n")


def is_shallow(path: Path) -> bool:
    return (path / ".git" / "shallow").is_file()


def workspace() -> Path:
    return Path(os.environ.get("GITHUB_WORKSPACE") or os.getcwd())
