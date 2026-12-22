"""`selfdox fix`: replace leaked details with safe placeholders.

Shows every change first and writes only when asked. Replacements are consistent, so two mentions of one
machine still refer to the same placeholder. Secrets are never "fixed": they have to be revoked.
"""

from __future__ import annotations

import datetime as dt
import re
import shlex
import shutil
import subprocess
import tempfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .file_metadata import has_metadata_support
from .git_diff import is_git_repo
from .models import Finding, ScanResult
from .strip import CannotStrip, strip_metadata
from .ui import Style, fix_hint, group_findings, location, plural, safe

_DOC_NETS = ("192.0.2", "198.51.100", "203.0.113")  # RFC 5737: reserved for documentation
_SHELL = (".sh", ".bash", ".zsh", ".fish")


@dataclass
class TextChange:
    line: int
    before: str
    after: str


@dataclass
class Plan:
    texts: dict[str, list[TextChange]] = field(default_factory=lambda: defaultdict(list))
    media: dict[str, bytes] = field(default_factory=dict)
    untrack: list[str] = field(default_factory=list)
    manual: list[Finding] = field(default_factory=list)
    warnings_left: int = 0  # warnings left out because --all was not given

    def is_empty(self) -> bool:
        return not (self.texts or self.media or self.untrack)


class Placeholders:
    """Stable replacement values for one run."""

    def __init__(self) -> None:
        self._nets: dict[str, str] = {}
        self._hosts: dict[str, str] = {}

    def for_finding(self, finding: Finding, path: str) -> str | None:
        rule, value = finding.rule_id, str(finding.metadata.get("matched") or "")
        if not value:
            return None
        if rule in ("yours-home-path", "homelab-local-path", "homelab-windows-user-path"):
            if path.endswith(_SHELL) and value.startswith("/"):
                return "$HOME"
            return re.sub(r"[^\\/]+$", "user", value)
        if rule == "homelab-shell-prompt":
            return "user@host"
        if "tailnet" in rule:
            labels = value.split(".")
            return "example.ts.net" if len(labels) == 3 else f"{self._host(labels[0])}.example.ts.net"
        if rule in ("yours-network", "homelab-lan-ip", "homelab-tailscale-ip") and value.count(".") == 3:
            net, host = value.rsplit(".", 1)
            if net not in self._nets:
                self._nets[net] = _DOC_NETS[len(self._nets) % len(_DOC_NETS)]
            return f"{self._nets[net]}.{host}"
        if "hostname" in rule:
            return self._host(value)
        if rule == "homelab-local-domain":
            return f"{self._host(value)}.example.com"
        return None

    def _host(self, name: str) -> str:
        return self._hosts.setdefault(name.lower(), f"server{len(self._hosts) + 1}")


def make_plan(root: Path, result: ScanResult, *, include_warnings: bool = False) -> Plan:
    plan, names = Plan(), Placeholders()
    wanted = ("error", "warning") if include_warnings else ("error",)
    edits: dict[str, dict[int, list[tuple[str, str]]]] = defaultdict(lambda: defaultdict(list))
    for f in result.findings:
        if f.severity not in wanted:
            plan.warnings_left += f.severity == "warning"
            continue
        path = root / f.file_path
        if f.file_path.startswith("git:") or path.is_symlink() or not path.is_file():
            plan.manual.append(f)
        elif f.checker == "risky-files":
            plan.untrack.append(f.file_path)
        elif (f.checker == "file-metadata" or f.metadata.get("embedded")) and has_metadata_support(f.file_path):
            if f.file_path not in plan.media:
                try:
                    plan.media[f.file_path] = strip_metadata(f.file_path, path.read_bytes())
                except CannotStrip:
                    plan.manual.append(f)
        elif f.rule_id == "ssh-public-key" and f.metadata.get("label"):
            edits[f.file_path][f.line_number].append((str(f.metadata["label"]), "user@host"))  # the key itself stays
        elif not f.metadata.get("binary") and (new := names.for_finding(f, f.file_path)) is not None:
            edits[f.file_path][f.line_number].append((str(f.metadata["matched"]), new))
        else:
            plan.manual.append(f)
    for rel, by_line in edits.items():
        try:
            lines = (root / rel).read_bytes().decode("utf-8").split("\n")
        except UnicodeDecodeError:
            continue
        for number, pairs in sorted(by_line.items()):
            before = after = lines[number - 1]
            # Longest first: "nas.tail1.ts.net" must not be cut up by a rule that matched "nas".
            for old, new in sorted(set(pairs), key=lambda p: -len(p[0])):
                after = re.sub(rf"(?<![\w]){re.escape(old)}(?![\w-])" if old[0] not in "/\\" else re.escape(old) + r"(?![\w-])",
                               lambda _m, new=new: new, after)
            if after != before:
                plan.texts[rel].append(TextChange(number, before, after))
    return plan


def back_up(root: Path, plan: Plan) -> Path | None:
    """Copy the originals to the user's cache folder. Uncommitted files exist nowhere else."""
    changed = [*plan.texts, *plan.media]
    if not changed:
        return None
    base = Path.home() / ".cache" / "selfdox" / "backups"
    base.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=f"{root.name}-{dt.datetime.now():%Y%m%d-%H%M%S}-", dir=base))  # mode 0700
    for rel in changed:
        (folder / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(root / rel, folder / rel)
    return folder


def apply_plan(root: Path, plan: Plan) -> None:
    for rel, changes in plan.texts.items():
        path = root / rel
        lines = path.read_bytes().decode("utf-8").split("\n")
        for change in changes:
            if lines[change.line - 1] != change.before:
                raise RuntimeError(f"{rel} changed while it was being fixed. Run selfdox fix again.")
            lines[change.line - 1] = change.after
        path.write_bytes("\n".join(lines).encode("utf-8"))
    for rel, data in plan.media.items():
        (root / rel).write_bytes(data)
    if plan.untrack and is_git_repo(root):
        subprocess.run(["git", "-C", str(root), "rm", "--cached", "--quiet", "--ignore-unmatch", "--", *plan.untrack],
                       check=False, capture_output=True)
        ignore = root / ".gitignore"
        existing = ignore.read_text(encoding="utf-8") if ignore.exists() else ""
        new = [f"/{p}" for p in plan.untrack if f"/{p}" not in existing.splitlines()]
        if new:
            gap = "" if not existing or existing.endswith("\n") else "\n"
            ignore.write_text(existing + gap + "\n".join(new) + "\n", encoding="utf-8")


def render_plan(plan: Plan, st: Style, *, written: bool, backup: Path | None = None, all_levels: bool = False) -> str:
    out: list[str] = [""]
    for rel, changes in sorted(plan.texts.items()):
        out.append(f"  {st(safe(rel), 'bold')}")
        for c in changes[:8]:
            out.append(f"    {st(str(c.line).rjust(4), 'grey')} {st('- ' + safe(c.before.strip())[:110], 'red')}")
            out.append(f"         {st('+ ' + safe(c.after.strip())[:110], 'green')}")
        if len(changes) > 8:
            out.append(st(f"         … and {plural(len(changes) - 8, 'more line')}", "dim"))
        out.append("")
    if plan.media:
        out += [f"  {st('Remove hidden metadata', 'bold')} (the picture or text stays the same)"]
        out += [f"    {safe(rel)}" for rel in sorted(plan.media)] + [""]
    if plan.untrack:
        out += [f"  {st('Stop tracking', 'bold')} (the file stays on your computer, and is added to .gitignore)"]
        out += [f"    {safe(rel)}" for rel in sorted(plan.untrack)] + [""]
    if plan.manual:
        out.append(f"  {st('Needs you', 'yellow', 'bold')}")
        for group in group_findings(plan.manual)[:12]:
            f = group[0]
            out.append(f"    {st('•', 'yellow')} {safe(f.message)}  {st(safe(location(f)), 'cyan')}")
            hint = fix_hint(f.rule_id, bool(f.metadata.get("embedded")))
            if hint:
                out.append(f"      {st('→ ' + hint.replace('selfdox fix, or ', ''), 'green')}")
        out.append("")
    if plan.is_empty():
        if plan.manual:
            out.append(f"  {st('✔', 'green')} Nothing here can be fixed automatically.")
        elif plan.warnings_left:
            out.append(f"  {st('✔ Nothing serious to fix.', 'green', 'bold')} "
                       f"{plural(plan.warnings_left, 'warning')} can be changed too: selfdox fix --all")
        else:
            out.append(f"  {st('✔ Nothing to fix', 'green', 'bold')}")
    elif written:
        out.append(f"  {st('✔ Done.', 'green', 'bold')} Review it with `git diff`, then commit.")
        if backup:
            out.append(st(f"  The originals are in {backup}. Delete that folder when you are happy.", "dim"))
        out.append(st("  Old commits still contain the originals: see `selfdox audit`.", "dim"))
    else:
        out.append(f"  {st('Preview only, nothing was changed.', 'bold')} Apply it with: selfdox fix " + ("--all " if all_levels else "") + "--write")
    return "\n".join([*out, ""])


# --- Old commits -----------------------------------------------------------------------------------------

def history_plan(result: ScanResult, *, include_warnings: bool = False) -> tuple[dict[str, str], list[str], list[Finding]]:
    """Replacements and files to drop for git-filter-repo, plus what it cannot fix (secrets)."""
    names = Placeholders()
    wanted = ("error", "warning") if include_warnings else ("error",)
    replace: dict[str, str] = {}
    drop: set[str] = set()
    manual: list[Finding] = []
    for f in result.findings:
        if f.severity not in wanted or f.checker == "git-identity":
            continue
        path = str(f.metadata.get("path") or f.file_path)
        if f.checker in ("risky-files", "file-metadata") or f.metadata.get("embedded"):
            drop.add(path)  # editing text inside a picture or PDF in place would break the file
        elif (new := names.for_finding(f, "")) is not None:
            replace[str(f.metadata["matched"])] = new
        else:
            manual.append(f)
    return replace, sorted(drop), manual


def write_history_plan(out: Path, root: Path, replace: dict[str, str], drop: list[str]) -> str:
    """Write the replacements file (it contains the leaked text, so it stays private) and return the command."""
    if out.resolve().is_relative_to(root.resolve()):
        raise ValueError("Save the replacements file outside the repository: it contains the leaked text.")
    lines = [f"{old}==>{new}" for old, new in sorted(replace.items(), key=lambda kv: -len(kv[0]))]
    out.touch(mode=0o600)
    out.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    # The same replacements go into commit messages, where pasted output often repeats them.
    command = ["git", "filter-repo", "--replace-text", shlex.quote(str(out)), "--replace-message", shlex.quote(str(out))]
    if drop:
        command += ["--invert-paths", *[f"--path {shlex.quote(p)}" for p in drop]]
    return " ".join(command)
