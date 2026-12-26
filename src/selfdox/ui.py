"""Terminal output: small ANSI helpers and the grouped finding list."""

from __future__ import annotations

import datetime as dt
import os
import sys
from collections.abc import Iterable
from typing import TextIO

from .models import Finding

_CODES = {"bold": "1", "dim": "2", "red": "31", "green": "32", "yellow": "33", "blue": "34",
          "cyan": "36", "grey": "90", "badge_red": "41;97;1", "badge_green": "42;30;1", "badge_yellow": "43;30;1"}
_ORDER = {"error": 0, "warning": 1, "info": 2}
_MARK = {"error": ("✖", "red"), "warning": ("▲", "yellow"), "info": ("·", "grey")}

# What to do about a finding, by rule id prefix. First match wins.
FIX_HINTS: tuple[tuple[str, str], ...] = (
    ("secret-ai-tool-config", "Revoke it, then point the tool at an environment variable (\"${env:NAME}\" or \"${NAME}\") "
     "or keep the file out of git"),
    ("ai-private-notes", "If it was meant to stay on your computer, delete it from git (git rm --cached) and add it to "
     ".gitignore or .git/info/exclude"),
    ("secret-", "Revoke it first (it may already be copied), then load it from an environment variable"),
    ("history-", "Revoke it first, then rewrite history: https://github.com/newren/git-filter-repo"),
    ("pgp-public-key", "Fine under your own name. Keep it out of a project that must not lead to you"),
    ("tracking-id", "Fine on your own project. Use a separate analytics, ad or developer account for one that must not lead to you"),
    ("site-domain", "Fine for your own site. A project that must not lead to you needs a domain with private registration"),
    ("gravatar-hash", "Fine under your own name. Elsewhere, leave the picture out or use an address only that project uses"),
    ("chat-account-id", "Fine for your own bot. Read it from a setting outside the code if the bot must not lead to you"),
    ("crypto-wallet", "Fine for your own project. Use a fresh address for a project that must not lead to you"),
    ("config-location", "Move it to a setting outside the repository, or round it to a city"),
    ("public-profile", "Fine under your own name. Remove it from a project that must not lead to you"),
    ("config-timezone", "Fine under your own name. Use UTC in a project that must not lead to you"),
    ("ssh-public-key", "Fine under your own name. In an anonymous project use a separate key; selfdox fix --all drops the user@machine label"),
    ("photo-", "Strip it: selfdox fix, or exiftool -all= FILE"),
    ("personal-id", "Remove it, and treat it as public if it was ever pushed"),
    ("personal-iban", "Fine if it is a donation account. Otherwise remove it"),
    ("personal-card", "Remove it and ask your bank for a new card if it was ever pushed"),
    ("personal-phone", "Fine if it is a business number. Otherwise remove it"),
    ("personal-birth-date", "Remove it: a birth date plus your name is what account recovery and identity checks ask for"),
    ("personal-address", "Remove it, or keep only the town: a home address is the one thing a stranger should never get"),
    ("identity-email-elsewhere", "Those commits cannot be changed. Use your GitHub noreply address from now on: github.com/settings/emails"),
    ("personal-wifi", "Replace it: network names can be looked up on public Wi-Fi maps to find your street"),
    ("secret-wifi", "Change the Wi-Fi password, then keep it out of the file"),
    ("personal-mac", "Replace it: a Wi-Fi MAC address can be looked up to find your street"),
    ("risky-folder-metadata", "Remove it: git rm --cached FILE, and add it to .gitignore"),
    ("risky-", "Stop tracking it: git rm --cached FILE, and add it to .gitignore"),
    ("document-author", "Strip it: selfdox fix FILE --write, or use Inspect Document in Office"),
    ("work-package-server", "Recreate the lock file from the public registry: npm install --registry https://registry.npmjs.org"),
    ("work-tool-link", "Remove the link, or describe what it pointed to"),
    ("yours-home-path", "Use ~ or $HOME, or a relative path"),
    ("homelab-local-path", "Use ~ or $HOME, or a relative path"),
    ("homelab-windows-user-path", "Use %USERPROFILE%, or a relative path"),
    ("yours-hostname", "Use a placeholder such as server.example.com"),
    ("yours-tailnet", "Use a placeholder such as host.example.ts.net"),
    ("homelab-tailnet", "Use a placeholder such as host.example.ts.net"),
    ("homelab-shell-prompt", "Replace the prompt with user@host:~$, or just $"),
    ("homelab-local-domain", "Use a placeholder such as server.example.com"),
    ("yours-network", "Use a documentation address: 192.0.2.x, 198.51.100.x or 203.0.113.x"),
    ("homelab-", "If it is real, use a documentation address: 192.0.2.x or 198.51.100.x"),
    ("identity-ai-trailer", "Only matters if you do not want to disclose AI assistance"),
    ("identity-", "Set a public address: git config user.email ID+NAME@users.noreply.github.com"),
    ("brand-", "Keep one identity per repository, or list the path under brand_separation.allow_paths"),
)


def plural(count: int, noun: str) -> str:
    return f"{count:,} {noun}{'' if count == 1 else 's'}"


def fix_hint(rule_id: str, embedded: bool = False) -> str | None:
    if embedded:  # found in the words saved inside a picture or PDF, not in text you can edit
        return "Remove the hidden text: selfdox fix --all --write, or exiftool -all= FILE"
    return next((hint for prefix, hint in FIX_HINTS if rule_id.startswith(prefix)), None)


def finding_hint(rule_id: str, checker: str, embedded: bool = False) -> str:
    """The fix line for any finding, with a sensible default where no rule-specific hint exists."""
    hint = fix_hint(rule_id, embedded)
    if hint:
        return hint
    if checker in ("gitleaks", "trufflehog", "secrets"):
        return "If it is a real key, revoke it first (it may already be copied), then load it from an environment variable"
    return "Remove it, or replace it with a placeholder"


def use_color(stream: TextIO | None = None) -> bool:
    if os.environ.get("NO_COLOR"):
        return False
    if os.environ.get("FORCE_COLOR"):
        return True
    stream = stream or sys.stdout
    return bool(getattr(stream, "isatty", lambda: False)()) and os.environ.get("TERM") != "dumb"


class Style:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def __call__(self, text: str, *names: str) -> str:
        if not self.enabled or not names:
            return text
        return f"\x1b[{';'.join(_CODES[n] for n in names)}m{text}\x1b[0m"


def safe(text: str) -> str:
    """Scanned content is untrusted: drop control characters so it cannot drive the terminal."""
    return "".join(c if c.isprintable() or c == "\t" else "�" for c in text)


def group_findings(findings: Iterable[Finding]) -> list[list[Finding]]:
    """Group repeats of the same value: 40 copies of one address are one problem to fix."""
    groups: dict[tuple[str, str, str], list[Finding]] = {}
    for f in findings:
        groups.setdefault((f.severity, f.rule_id, f.message), []).append(f)
    return sorted(groups.values(), key=lambda g: (_ORDER.get(g[0].severity, 3), g[0].rule_id))


def _when(f: Finding) -> str:
    """When the commit was made, and whether it has left this computer."""
    date, pushed = f.metadata.get("date"), f.metadata.get("pushed")
    if pushed is True:
        return f" (pushed, {_day(date)})" if date else " (pushed)"
    if pushed is False:
        return " (not pushed yet: only on this computer)"
    return f" ({_day(date)})" if date else ""


def _day(iso: str) -> str:
    try:
        d = dt.date.fromisoformat(iso)
    except ValueError:
        return iso
    return f"{d.day} {d.strftime('%b %Y')}"


def location(f: Finding) -> str:
    if f.metadata.get("scope") == "message":
        return f"message of commit {str(f.metadata.get('commit', ''))[:9]}, line {f.line_number}{_when(f)}"
    if f.metadata.get("scope") == "history":
        path = f.metadata.get("path") or f.file_path
        return f"{path}:{f.line_number} in commit {str(f.metadata.get('commit', ''))[:9]}{_when(f)}"
    if f.file_path.startswith("git:"):
        return f"commit {f.file_path[4:13]}"
    where = f.file_path if f.line_number <= 0 else f"{f.file_path}:{f.line_number}"
    return f"{where}  (not committed yet: `git add .` would publish it)" if f.metadata.get("untracked") else where


def render_groups(
    findings: Iterable[Finding], st: Style, *, show_info: bool = False, limit: int = 3, max_groups: int = 40
) -> list[str]:
    lines: list[str] = []
    groups = [g for g in group_findings(findings) if show_info or g[0].severity != "info"]
    for i, group in enumerate(groups[:max_groups]):
        first = group[0]
        mark, color = _MARK[first.severity]
        # Print the hint once per kind of problem, on its last group.
        is_last_of_rule = i + 1 >= len(groups[:max_groups]) or groups[i + 1][0].rule_id != first.rule_id
        count = st(f"  ×{len(group)}", "dim") if len(group) > 1 else ""
        lines.append(f"  {st(mark, color)} {st(safe(first.message), 'bold')}{count}  {st(first.rule_id, 'grey')}")
        for f in group[:limit]:
            lines.append(f"      {st(safe(location(f)), 'cyan')}")
            if f.snippet and len(group) == 1:
                lines.append(f"      {st('│ ' + safe(f.snippet)[:110], 'dim')}")
        if len(group) > limit:
            lines.append(st(f"      … and {len(group) - limit} more", "dim"))
        hint = fix_hint(first.rule_id, bool(first.metadata.get("embedded")))
        if hint and is_last_of_rule:
            lines.append(f"      {st('→ ' + hint, 'green')}")
        lines.append("")
    if len(groups) > max_groups:
        lines.append(st(f"  … and {len(groups) - max_groups} more kinds of finding (see --report-format json)", "dim"))
        lines.append("")
    return lines
