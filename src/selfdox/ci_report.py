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


_SHOWN = 10  # annotations of one level GitHub shows per step


def annotations(repos: Sequence[RepoExposure], base: Path) -> str:
    """One GitHub annotation per problem (repeats of the same value are one problem)."""
    lines: list[str] = []
    for repo in repos:
        prefix = _prefix(repo, base)
        for group in group_findings(repo.result.findings):
            f = _moved(group[0], prefix)
            level = {"error": "error", "warning": "warning"}.get(f.severity, "notice")
            hint = _hint(f)
            more = f" (+{len(group) - 1} more)" if len(group) > 1 else ""
            msg = _escape_gha(f"{f.message}{more}" + (f"\n\nHow to fix: {hint}" if hint else ""))
            title = _escape_gha(f"selfdox: {f.rule_id}")
            if f.file_path.startswith("git:") or f.metadata.get("scope") in ("history", "message"):
                lines.append(f"::{level} title={title}::{_escape_gha(location(f))}: {msg}")
            else:
                path = _escape_gha(f.file_path).replace(",", "%2C").replace(":", "%3A")
                lines.append(f"::{level} file={path},line={max(1, f.line_number)},col={max(1, f.column)},title={title}::{msg}")
    counts = {level: sum(line.startswith(f"::{level} ") for line in lines) for level in ("error", "warning", "notice")}
    if any(n > _SHOWN for n in counts.values()):  # GitHub shows 10 of each kind per step and drops the rest
        total = ", ".join(f"{n} {k}s" for k, n in counts.items() if n)
        lines.append(f"::notice title=selfdox::{total} in all. GitHub shows only {_SHOWN} of each kind here: "
                     "the job summary lists every one")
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
    """One row per problem, but one row per kind once a kind repeats: 22 addresses should not bury one key."""
    rows = ["| | Found | Where | How to fix |", "|:-:|---|---|---|"]
    by_rule: dict[tuple[str, str], list[list[Finding]]] = {}
    for group in groups:
        by_rule.setdefault((group[0].severity, group[0].rule_id), []).append(group)
    entries: list[list[list[Finding]]] = []
    for kind in by_rule.values():
        entries += [kind] if len(kind) >= _COLLAPSE else [[g] for g in kind]
    for entry in entries[:limit]:
        f = entry[0][0]
        hint = _hint(f)
        if len(entry) == 1:
            group = entry[0]
            more = f" <sub>+{len(group) - 1} more</sub>" if len(group) > 1 else ""
            rows.append(f"| {_DOT.get(f.severity, '')} | {_md(f.message)}{more} | {_code(location(f))} | {_md(hint)} |")
            continue
        label = f.message.split(": ", 1)[0]
        values = [g[0].message.split(": ", 1)[-1].split(" (", 1)[0] for g in entry]
        shown = ", ".join(values[:3]) + (", …" if len(values) > 3 else "")
        places = sum(len(g) for g in entry)
        rows.append(f"| {_DOT.get(f.severity, '')} | {_md(label)} ×{len(entry)}: {_md(shown)} | "
                    f"{_code(location(f))} and {places - 1} more places | {_md(hint)} |")
    if len(entries) > limit:
        rows.append(f"| | … and {len(entries) - limit} more | | Run `selfdox` on your computer to see them all |")
    return rows


def _hint(f: Finding) -> str:
    hint = fix_hint(f.rule_id, bool(f.metadata.get("embedded")))
    if hint:
        return hint
    if f.checker in ("gitleaks", "trufflehog", "secrets"):
        return "If it is a real key, revoke it first (it may already be copied), then load it from an environment variable"
    return "Remove it, or replace it with a placeholder"


_COLLAPSE = 4  # this many different values of one kind become a single row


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
        if not errors and not warnings:
            verdict = "**No leaks found.**"
        elif not errors:
            verdict = f"**Nothing that must be fixed**, {plural(len(warnings), 'warning')} worth a look"
        else:
            verdict = f"**{plural(len(errors), 'problem')} to fix**, {plural(len(warnings), 'warning')} worth a look"
        checked = plural(s.files_scanned + s.files_cached, "file")
        checked += f" and {plural(repo.commits, 'commit')}" if (repo.path / ".git").exists() else " (not a git repository, so no history)"
        out.append(f"> {verdict} &nbsp;·&nbsp; {checked} checked in {_seconds(s.duration_ms)}, on this runner only")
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


MARKER = "<!-- selfdox-pr-comment -->"


def comment_body(repos: Sequence[RepoExposure], run_url: str = "") -> str | None:
    """A short pull request comment: the grade and what to fix. None when there is nothing to say."""
    rows: list[str] = []
    heads: list[str] = []
    problems = 0
    for repo in repos:
        letter, score = grade(repo.result.findings)
        groups = [g for g in group_findings(repo.result.findings) if g[0].severity != "info"]
        errors = sum(g[0].severity == "error" for g in groups)
        problems += len(groups)
        light = "🔴" if errors else "🟡" if groups else "🟢"
        heads.append(f"{light} **{_md(repo.name)}**: grade **{letter}** · {score}/100")
        rows += _table(groups, 10)[2:] if groups else []
    if not problems:
        return f"{MARKER}\n### ✔ selfdox: no leaks found\n\n" + " · ".join(heads) + "\n"
    body = [MARKER, "### selfdox found something a stranger could use", "", *heads, "",
            "| | Found | Where | How to fix |", "|:-:|---|---|---|", *rows, ""]
    more = f"[Full report]({run_url}) · " if run_url else ""
    body.append(f"<sub>{more}silence a line you have checked with `selfdox:ignore` · this comment updates on each push</sub>")
    return "\n".join(body) + "\n"


def _request(method: str, url: str, token: str, data: dict | None = None) -> object:
    import json
    import urllib.request

    if not url.startswith(("https://", "http://")):
        raise ValueError(f"not a web address: {url}")
    headers = {"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "selfdox"}
    payload = json.dumps(data).encode() if data is not None else None
    req = urllib.request.Request(url, method=method, data=payload, headers=headers)  # noqa: S310 (web addresses only, checked above)
    with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310 (web addresses only, checked above)
        return json.loads(resp.read() or b"null")


def post_pr_comment(repos: Sequence[RepoExposure]) -> str:
    """Create or update the selfdox comment on the pull request this workflow runs for. Returns what happened."""
    import json
    import urllib.error

    token, repo = os.environ.get("GITHUB_TOKEN", ""), os.environ.get("GITHUB_REPOSITORY", "")
    api = os.environ.get("GITHUB_API_URL", "https://api.github.com").rstrip("/")
    try:
        event = json.loads(Path(os.environ.get("GITHUB_EVENT_PATH", "")).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        event = {}
    number = (event.get("pull_request") or {}).get("number")
    if not (token and repo and number):
        return "not a pull request: no comment"
    server = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
    run_url = f"{server}/{repo}/actions/runs/{os.environ['GITHUB_RUN_ID']}" if os.environ.get("GITHUB_RUN_ID") else ""
    body = comment_body(repos, run_url)
    base = f"{api}/repos/{repo}/issues/{number}/comments"
    try:
        existing = None
        for page in range(1, 6):
            batch = _request("GET", f"{base}?per_page=100&page={page}", token)
            if not isinstance(batch, list):
                break
            existing = next((c for c in batch if MARKER in str(c.get("body", ""))), None)
            if existing or len(batch) < 100:
                break
        if existing:
            _request("PATCH", f"{api}/repos/{repo}/issues/comments/{existing['id']}", token, {"body": body})
            return "comment updated"
        if body and "no leaks found" in body.splitlines()[1]:
            return "nothing found: no comment"
        _request("POST", base, token, {"body": body})
        return "comment added"
    except urllib.error.HTTPError as exc:
        if exc.code in (403, 404):
            return "no permission to comment (pull requests from forks get a read-only token): see the job summary"
        return f"could not comment: HTTP {exc.code}"
    except (urllib.error.URLError, TimeoutError) as exc:
        return f"could not comment: {exc}"
