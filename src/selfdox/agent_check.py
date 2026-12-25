"""Check what an AI coding agent is about to write, before it is written.

Claude Code (and any tool that can run a command first) hands selfdox the edit it is about to make. selfdox runs the
same checks as the commit check on the new text and refuses the edit when it holds a key, a password or another
blocking finding. It also refuses a few edits that would switch the leak checks off: skipping git hooks with
--no-verify, pointing git at another hooks folder, deleting or rewriting the hooks, and taking a secrets file out of
.gitignore.

It sees only the text the agent hands over. A command that copies a key from another file (`cat ~/.aws/credentials >>
app.py`) carries no key in its own text, so it passes here; the commit check still stops that key before it leaves
the machine.
"""

from __future__ import annotations

import json
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from selfdox.config import Config
from selfdox.rules_engine import CustomRulesEngine

# Exit codes Claude Code understands: 0 lets the tool run, 2 stops it and shows the reason to the agent, anything
# else is reported to the user as a hook error and the tool still runs (selfdox never blocks work by crashing).
ALLOW, TOOL_ERROR, BLOCK = 0, 1, 2

_HOOK_SKIP = re.compile(
    r"\bgit\b(?:\s+-[cC]\s+\S+)*[^\n;&|]*?\bcommit\b[^\n;&|]*?\s(?:--no-verify\b|-[a-zA-Z]*n[a-zA-Z]*\b)"
    r"|\bgit\b[^\n;&|]*?\b(?:push|merge|am|rebase|cherry-pick|revert)\b[^\n;&|]*?\s--no-verify\b"
)
_HOOKS_OFF = re.compile(
    r"\bgit\b[^\n;&|]*\bconfig\b[^\n;&|]*\bcore\.hookspath\b|\bgit\s+-c\s+core\.hookspath="
    r"|\b(?:rm|mv|truncate|chmod\s+-x)\b[^\n;&|]*\.git/hooks\b"
    r"|>\s*\S*\.git/hooks/"
    r"|\bselfdox\s+uninstall-hook\b",
    re.IGNORECASE,
)
# Lines in .gitignore that keep secrets out of git.
_SECRET_IGNORE = re.compile(r"(?i)\.env\b|\.pem\b|\.key\b|\.p12\b|\.pfx\b|id_rsa|id_ed25519|secret|credential|\.npmrc|\.pypirc|\.netrc|kubeconfig|\.tfvars")

_HOW_TO_FIX = ("Do not write the value into the file. Read it from an environment variable or from a git-ignored "
               "file instead. If it is a made-up example, tell the user, and let them decide.")


@dataclass
class Verdict:
    blocked: bool
    reasons: list[str]

    def message(self) -> str:
        if not self.blocked:
            return ""
        lines = ["selfdox stopped this change:"] + [f"  - {r}" for r in self.reasons]
        return "\n".join(lines)


def _repo_root(start: Path) -> Path:
    try:
        out = subprocess.run(["git", "-C", str(start), "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             timeout=5, check=False)
    except (OSError, subprocess.SubprocessError):
        return start
    return Path(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip() else start


def _relative(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root.resolve()).as_posix()
    except ValueError:
        return path.name


def _new_text(tool: str, tool_input: dict[str, object]) -> str:
    if tool == "Write":
        return str(tool_input.get("content") or "")
    if tool == "Edit":
        return str(tool_input.get("new_string") or "")
    if tool == "MultiEdit":
        edits = tool_input.get("edits") or []
        return "\n".join(str(e.get("new_string") or "") for e in edits if isinstance(e, dict))
    if tool == "NotebookEdit":
        return str(tool_input.get("new_source") or "")
    return ""


def _removed_text(tool: str, tool_input: dict[str, object], path: Path) -> tuple[str, str]:
    """(old, new) text of the part being replaced, for checks that look at what an edit takes away."""
    if tool == "Edit":
        return str(tool_input.get("old_string") or ""), str(tool_input.get("new_string") or "")
    if tool == "MultiEdit":
        edits = [e for e in (tool_input.get("edits") or []) if isinstance(e, dict)]
        return "\n".join(str(e.get("old_string") or "") for e in edits), "\n".join(str(e.get("new_string") or "") for e in edits)
    if tool == "Write":
        try:
            old = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            old = ""
        return old, str(tool_input.get("content") or "")
    return "", ""


def _ignore_lines(text: str) -> set[str]:
    return {line.strip() for line in text.splitlines() if line.strip() and not line.strip().startswith("#")}


def check_text(engine: CustomRulesEngine, rel_path: str, text: str) -> list[str]:
    """Blocking findings in new file text, written so the agent can act on them. Values stay masked."""
    if not text.strip() or engine.should_exclude(rel_path):
        return []
    findings, _ = engine.scan_text(rel_path, text if text.endswith("\n") else text + "\n")
    reasons = []
    for f in findings:
        if f.severity != "error":
            continue
        where = f"{rel_path}:{f.line_number}" if f.line_number else rel_path
        snippet = f" ({f.snippet.strip()[:120]})" if f.snippet else ""
        reasons.append(f"{where}: {f.message}{snippet}")
    if reasons:
        reasons.append(_HOW_TO_FIX)
    return reasons


def check_command(engine: CustomRulesEngine, command: str) -> list[str]:
    reasons = []
    if _HOOK_SKIP.search(command):
        reasons.append("this command skips the git hooks (--no-verify), so the leak check would not run. "
                       "Commit without it, or ask the user.")
    if _HOOKS_OFF.search(command):
        reasons.append("this command would switch off or remove the git hooks that check for leaks. Ask the user first.")
    findings, _ = engine.scan_text("command.sh", command + "\n")
    keys = [f for f in findings if f.severity == "error"]
    for f in keys:
        reasons.append(f"the command itself contains a {f.message} ({(f.snippet or '').strip()[:120]}). {_HOW_TO_FIX}")
    return reasons


def check_tool_call(config: Config, root: Path, tool: str, tool_input: dict[str, object]) -> Verdict:
    engine = CustomRulesEngine(config)
    if tool == "Bash":
        reasons = check_command(engine, str(tool_input.get("command") or ""))
        return Verdict(bool(reasons), reasons)
    raw_path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if not raw_path:
        return Verdict(False, [])
    path = Path(raw_path) if Path(raw_path).is_absolute() else root / raw_path
    rel = _relative(path, root)
    reasons: list[str] = []
    if "/.git/hooks/" in "/" + path.as_posix() or rel.startswith(".git/hooks/"):
        reasons.append(f"{rel}: this edit changes a git hook, which is where the leak check runs. Ask the user first.")
    if path.name == ".gitignore":
        old, new = _removed_text(tool, tool_input, path)
        gone = sorted(line for line in _ignore_lines(old) - _ignore_lines(new) if _SECRET_IGNORE.search(line))
        if gone:
            reasons.append(f"{rel}: this edit stops git ignoring {', '.join(gone[:5])}, so secrets there could be "
                           "committed. Ask the user first.")
    reasons += check_text(engine, rel, _new_text(tool, tool_input))
    return Verdict(bool(reasons), reasons)


def parse_hook_input(raw: str) -> tuple[str, dict[str, object], Path]:
    data = json.loads(raw or "{}")
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    tool_input = data.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input is not an object")
    cwd = Path(str(data.get("cwd") or ".")).expanduser()
    return str(data.get("tool_name") or ""), tool_input, cwd


CLAUDE_SETTINGS = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
                "hooks": [{"type": "command", "command": "selfdox agent-check"}],
            }
        ]
    }
}
