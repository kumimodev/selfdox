"""Output formatters (text, JSON, SARIF 2.1.0, GitHub Actions annotations, Markdown)."""

from __future__ import annotations

import json
import re
from collections import defaultdict
from typing import Any
from urllib.parse import quote

from . import __version__
from .models import Finding, ScanResult, Severity
from .secrets import fingerprint
from .ui import Style, finding_hint, plural, render_groups, safe


def format_text(
    result: ScanResult, verbose: bool = False, profile: bool = False, color: bool = False
) -> str:
    """Format scan results for the terminal, worst first, with repeats of one value grouped."""
    st = Style(color)
    s = result.stats
    lines: list[str] = []
    if s.fallback_reason:
        lines.append(st(f"  Full scan: {s.fallback_reason}", "dim"))
    lines += [f"  {st('!', 'red')} Scan problem: {safe(err)}" for err in result.errors]
    if lines:
        lines.append("")
    lines += render_groups(result.findings, st, show_info=verbose)

    checked = (
        plural(s.commits_scanned, "commit") if s.mode == "commits" else
        plural(s.files_scanned + s.files_cached, "file")
        + (f" and {plural(s.commits_scanned, 'commit')}" if s.commits_scanned else "")
    )
    took = f"{s.duration_ms / 1000:.2f}s"
    if result.errors and not result.findings:
        lines.append(f"  {st('Scan incomplete', 'red', 'bold')}: checked {checked} in {took}")
    elif s.mode != "commits" and s.files_scanned + s.files_cached == 0 and not result.findings:
        lines.append("  Nothing to scan: no staged changes. Use `selfdox scan .` for the whole folder.")
    elif result.error_count or result.warning_count:
        counts = [st(f"✖ {result.error_count} to fix", "red", "bold")] if result.error_count else []
        counts += [st(f"▲ {result.warning_count} to check", "yellow", "bold")] if result.warning_count else []
        lines.append(f"  {'   '.join(counts)}   {st(f'{checked} in {took}', 'dim')}")
    else:
        lines.append(f"  {st('✔ No leaks found', 'green', 'bold')}   {st(f'{checked} in {took}', 'dim')}")
    extra = []
    if result.info_count and not verbose:
        extra.append(f"{result.info_count} low-risk hidden (-v shows them)")
    if s.suppressed_count + s.allowlisted_count:
        extra.append(f"{s.suppressed_count + s.allowlisted_count} suppressed")
    if "gitleaks" in s.oss_tools_skipped:
        extra.append("install gitleaks to detect many more kinds of secret")
    if extra:
        lines.append(st(f"  {' · '.join(extra)}", "dim"))
    if verbose:
        lines.append(st(f"  External tools: ran [{', '.join(s.oss_tools_run)}], "
                        f"not installed [{', '.join(s.oss_tools_skipped)}]", "dim"))
        lines += [st(f"  note: {n}", "dim") for n in s.notes]
    if profile or (verbose and s.stage_timings_ns):
        lines.append(format_stage_timings(s))
    return "\n".join(lines)


def format_stage_timings(stats: Any) -> str:
    """Per-stage timing table (from perf_counter_ns), slowest first."""
    timings: dict[str, int] = stats.stage_timings_ns
    if not timings:
        return "Stage timings: (none recorded)"
    total = sum(timings.values()) or 1
    lines = ["Stage timings (slowest first):"]
    for name, ns in sorted(timings.items(), key=lambda kv: -kv[1]):
        lines.append(f"  {name:<16s} {ns / 1e6:10.2f} ms  {100.0 * ns / total:5.1f}%")
    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False)


def _sarif_level(severity: str) -> str:
    if severity == Severity.ERROR.value:
        return "error"
    if severity == Severity.WARNING.value:
        return "warning"
    return "note"


def _sarif_uri(finding: Finding) -> str:
    """GitHub code scanning only accepts repository paths, so commit findings point at the file."""
    if finding.file_path.startswith("git:"):
        return quote(str(finding.metadata.get("path") or ".git"))
    return quote(finding.file_path)


DOCS_URL = "https://github.com/kumimodev/selfdox/blob/main/docs/detectors.md"
# GitHub turns this score into Critical / High / Medium / Low in the Security tab.
_SECURITY_SEVERITY = {"error": "8.0", "warning": "5.0", "info": "2.0"}


def _rule_name(f: Finding) -> str:
    """"Private network address" from "Private network address: 192.168.1.4": the kind, never the value."""
    return f.message.split(":", 1)[0].split(" (found by", 1)[0].strip()[:120] or f.rule_id


def format_sarif(result: ScanResult) -> str:
    """Emit SARIF 2.1.0 JSON for GitHub Code Scanning / security tab."""
    grouped: dict[str, list[Finding]] = defaultdict(list)
    for finding in result.findings:
        grouped[finding.checker].append(finding)

    if not grouped:
        grouped["selfdox"] = []

    runs: list[dict[str, Any]] = []
    for checker_name, checker_findings in sorted(grouped.items()):
        rules_map: dict[str, dict[str, Any]] = {}
        sarif_results: list[dict[str, Any]] = []
        for f in checker_findings:
            if f.rule_id not in rules_map:
                name = _rule_name(f)
                hint = finding_hint(f.rule_id, f.checker, bool(f.metadata.get("embedded")))
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": "".join(w.capitalize() for w in re.split(r"[^A-Za-z0-9]+", f.rule_id) if w),
                    "shortDescription": {"text": name},
                    "help": {"text": f"How to fix: {hint}",
                             "markdown": f"**How to fix:** {hint}\n\nWhat each finding means: [{DOCS_URL}]({DOCS_URL})"},
                    "helpUri": DOCS_URL,
                    "defaultConfiguration": {"level": _sarif_level(f.severity)},
                    "properties": {"tags": ["security", "privacy"],
                                   "security-severity": _SECURITY_SEVERITY.get(f.severity, "2.0")},
                }
            sarif_results.append(
                {
                    "ruleId": f.rule_id,
                    "level": _sarif_level(f.severity),
                    "message": {"text": f.message},
                    "partialFingerprints": {"leakHash/v1": fingerprint(
                        f"{f.rule_id}|{f.file_path}|{f.message}")},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": _sarif_uri(f)},
                                "region": {
                                    "startLine": max(1, f.line_number),
                                    "startColumn": max(1, f.column),
                                },
                            }
                        }
                    ],
                }
            )

        runs.append(
            {
                "tool": {
                    "driver": {
                        "name": f"selfdox:{checker_name}",
                        "version": __version__,
                        "informationUri": "https://github.com/kumimodev/selfdox",
                        "rules": list(rules_map.values()),
                    }
                },
                "results": sarif_results,
            }
        )

    sarif = {
        "$schema": "https://json.schemastore.org/schemas/sarif/2.1.0/schema.json",
        "version": "2.1.0",
        "runs": runs,
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)


def _escape_gha(value: str) -> str:
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def format_github_annotations(result: ScanResult, pr_number: str | None = None) -> str:
    """Emit GitHub Actions workflow commands (`::error`, `::warning`, `::notice`)."""
    lines: list[str] = []
    for f in result.findings:
        level = "error" if f.severity == Severity.ERROR.value else (
            "warning" if f.severity == Severity.WARNING.value else "notice"
        )
        title = _escape_gha(f"{f.checker}/{f.rule_id}")
        if f.file_path.startswith("git:"):
            # An old commit: the file may no longer exist, so name the commit and do not point at a line.
            _, commit, path = (f.file_path.split(":", 2) + ["", ""])[:3]
            where = f" in {path}" if path else ""
            msg = _escape_gha(f"{f.message}{where} (commit {commit[:12]}, still in the history)" if commit else f.message)
            lines.append(f"::{level} title={title}::{msg}")
            continue
        msg = _escape_gha(f.message)
        file_escaped = _escape_gha(f.file_path)
        lines.append(
            f"::{level} file={file_escaped},line={max(1, f.line_number)},"
            f"col={max(1, f.column)},title={title}::{msg}"
        )

    pr_suffix = f" (PR #{pr_number})" if pr_number else ""
    lines.append(
        f"::notice title=selfdox Summary{pr_suffix}::"
        f"{result.error_count} error(s), {result.warning_count} warning(s) "
        f"across {result.stats.files_scanned} scanned file(s)."
    )
    return "\n".join(lines)


def format_markdown(result: ScanResult) -> str:
    """Format a concise Markdown report suitable for PR comments or summaries."""
    s = result.stats
    lines = [
        f"### selfdox v{__version__} Scan Summary",
        "",
        f"- **Target:** `{s.target}`",
        f"- **Mode:** `{s.effective_mode}` (read-only={s.read_only})",
        f"- **Findings:** **{result.error_count} error(s)**, **{result.warning_count} warning(s)**, {result.info_count} info",
        f"- **Files:** scanned={s.files_scanned}, cached={s.files_cached}, skipped={s.files_skipped} ({s.duration_ms:.1f}ms)",
        "",
    ]
    if result.findings:
        lines.append("| Severity | Checker / Rule | Location | Message |")
        lines.append("|---|---|---|---|")
        for f in result.findings:
            msg = f.message.replace("|", "\\|")
            lines.append(
                f"| `{f.severity}` | `{f.checker}/{f.rule_id}` | `{f.file_path}:{f.line_number}` | {msg} |"
            )
    else:
        lines.append("No findings detected.")
    return "\n".join(lines)


def format_result(
    result: ScanResult, fmt: str, *, verbose: bool = False, profile: bool = False,
    pr_number: str | None = None, color: bool = False,
) -> str:
    normalized = (fmt or "text").strip().lower()
    if normalized == "json":
        return format_json(result)
    if normalized == "sarif":
        return format_sarif(result)
    if normalized in ("github-annotations", "gha", "github"):
        return format_github_annotations(result, pr_number=pr_number)
    if normalized in ("markdown", "md"):
        return format_markdown(result)
    return format_text(result, verbose=verbose, profile=profile, color=color)
