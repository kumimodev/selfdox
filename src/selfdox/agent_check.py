"""Check what an AI coding agent is about to write, before it is written.

Claude Code (and any tool that can run a command first) hands selfdox the edit it is about to make. selfdox runs the
same checks as the commit check on the new text and refuses the edit when it holds a key, a password or another
blocking finding. It also refuses a few edits that would switch the leak checks off: skipping git hooks with
--no-verify, pointing git at another hooks folder, deleting or rewriting the hooks, and taking a secrets file out of
.gitignore.

Before a command runs it sees only the command's text, so it also stops commands that copy a known credentials file
(`cat ~/.aws/credentials >> app.py`). After a command has run, it reads the files in the repository that the command
wrote, and tells the agent about any key it finds there, so a key copied in some other way is still reported at once.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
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

# Credentials files in the home folder. A command that copies one of them somewhere puts a key into a file.
_CREDENTIAL_FILE = (
    r"(?:~|\$HOME|\$\{HOME\}|/home/[^/\s]+|/Users/[^/\s]+|/root)/"
    r"(?:\.aws/credentials|\.ssh/id_[a-z0-9_]+(?!\.pub)\b|\.netrc|\.npmrc|\.pypirc|\.docker/config\.json"
    r"|\.kube/config|\.config/gh/hosts\.yml|\.config/gcloud/application_default_credentials\.json|\.git-credentials"
    r"|\.gnupg/[^\s]*secring[^\s]*)"
)
_COPY_CREDENTIALS = re.compile(
    r"\b(?:cat|head|tail|base64|xxd)\b[^\n;&|]*" + _CREDENTIAL_FILE + r"[^\n;&|]*(?:>|\|\s*tee\b)"
    r"|\b(?:cp|rsync|install|ln)\b[^\n;&|]*" + _CREDENTIAL_FILE,
    re.IGNORECASE,
)
# Written by the check before a command runs, so the check after it knows which files the command wrote.
_STAMP = "selfdox-agent-stamp"
_RECENT_SECONDS = 120.0
_MAX_FILES, _MAX_BYTES = 200, 2_000_000

_HOW_TO_FIX = ("Do not write the value into the file. Read it from an environment variable or from a git-ignored "
               "file instead. If it is a made-up example, tell the user, and let them decide.")


@dataclass
class Verdict:
    blocked: bool
    reasons: list[str]
    header: str = "selfdox stopped this change:"

    def message(self) -> str:
        if not self.blocked:
            return ""
        lines = [self.header] + [f"  - {r}" for r in self.reasons]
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
    if _COPY_CREDENTIALS.search(command):
        reasons.append("this command copies a credentials file from the home folder, which puts its keys into "
                       "another file. Point the code at the file, or at an environment variable, instead.")
    findings, _ = engine.scan_text("command.sh", command + "\n")
    keys = [f for f in findings if f.severity == "error"]
    for f in keys:
        reasons.append(f"the command itself contains a {f.message} ({(f.snippet or '').strip()[:120]}). {_HOW_TO_FIX}")
    return reasons


_PATCH_FILE = re.compile(r"^\*\*\* (Add|Update|Delete) File: (.+?)\s*$")
_PATCH_MOVE = re.compile(r"^\*\*\* Move to: (.+?)\s*$")


@dataclass
class PatchedFile:
    path: str
    action: str  # Add, Update or Delete
    added: list[str]
    removed: list[str]


def parse_patch(text: str) -> list[PatchedFile]:
    """The files in a Codex apply_patch text ("*** Begin Patch" ... "*** End Patch"), with the lines each adds and
    removes. Codex sends every file edit this way, as one text, with no separate path or content."""
    files: list[PatchedFile] = []
    current: PatchedFile | None = None
    for line in text.replace("\r\n", "\n").split("\n"):
        if m := _PATCH_FILE.match(line):
            current = PatchedFile(m.group(2), m.group(1), [], [])
            files.append(current)
        elif current and (m := _PATCH_MOVE.match(line)):
            current.path = m.group(1)
        elif line.startswith("*** "):
            current = None if line.startswith("*** End Patch") else current
        elif current and line.startswith("+"):
            current.added.append(line[1:])
        elif current and line.startswith("-"):
            current.removed.append(line[1:])
    return files


def _check_file_change(engine: CustomRulesEngine, root: Path, raw_path: str, old: str, new: str,
                       added: str) -> list[str]:
    """What is wrong with one file change: a git hook edited, secrets taken out of .gitignore, keys in the new text."""
    path = Path(raw_path) if Path(raw_path).is_absolute() else root / raw_path
    rel = _relative(path, root)
    reasons: list[str] = []
    if "/.git/hooks/" in "/" + path.as_posix() or rel.startswith(".git/hooks/"):
        reasons.append(f"{rel}: this edit changes a git hook, which is where the leak check runs. Ask the user first.")
    if path.name == ".gitignore":
        gone = sorted(line for line in _ignore_lines(old) - _ignore_lines(new) if _SECRET_IGNORE.search(line))
        if gone:
            reasons.append(f"{rel}: this edit stops git ignoring {', '.join(gone[:5])}, so secrets there could be "
                           "committed. Ask the user first.")
    return reasons + check_text(engine, rel, added)


def _check_patch(engine: CustomRulesEngine, root: Path, text: str) -> list[str]:
    reasons: list[str] = []
    for f in parse_patch(text):
        if f.action == "Delete":
            removed = "\n".join(f.removed)
            if Path(f.path).name == ".gitignore" and not removed:
                try:
                    removed = (root / f.path).read_text(encoding="utf-8", errors="replace")
                except OSError:
                    removed = ""
            reasons += _check_file_change(engine, root, f.path, removed, "", "")
            continue
        added = "\n".join(f.added)
        reasons += _check_file_change(engine, root, f.path, "\n".join(f.removed), added, added)
    if any(r == _HOW_TO_FIX for r in reasons):  # one piece of advice at the end, however many files
        reasons = [r for r in reasons if r != _HOW_TO_FIX] + [_HOW_TO_FIX]
    return reasons


def check_tool_call(config: Config, root: Path, tool: str, tool_input: dict[str, object]) -> Verdict:
    engine = CustomRulesEngine(config)
    command = str(tool_input.get("command") or "")
    if tool == "apply_patch" or (tool == "Bash" and "*** Begin Patch" in command):
        # Codex: the patch is the command. Check each file it writes; a shell command around it is checked too.
        reasons = _check_patch(engine, root, command)
        if tool == "Bash":
            outside = re.sub(r"(?s)\*\*\* Begin Patch.*?(?:\*\*\* End Patch|$)", "", command)
            reasons = check_command(engine, outside) + reasons
        return Verdict(bool(reasons), reasons)
    if tool == "Bash":
        reasons = check_command(engine, command)
        return Verdict(bool(reasons), reasons)
    raw_path = str(tool_input.get("file_path") or tool_input.get("notebook_path") or "")
    if not raw_path:
        return Verdict(False, [])
    path = Path(raw_path) if Path(raw_path).is_absolute() else root / raw_path
    old, new = _removed_text(tool, tool_input, path) if path.name == ".gitignore" else ("", "")
    reasons = _check_file_change(engine, root, raw_path, old, new, _new_text(tool, tool_input))
    return Verdict(bool(reasons), reasons)


def _git_dir(root: Path) -> Path | None:
    git = root / ".git"
    if git.is_dir():
        return git
    if git.is_file():  # a worktree: "gitdir: <path>"
        text = git.read_text(encoding="utf-8", errors="replace").strip()
        if text.startswith("gitdir:"):
            path = Path(text[7:].strip())
            return path if path.is_absolute() else (root / path).resolve()
    return None


def mark_start(root: Path) -> None:
    """Remember when a command started. Best effort: a missing stamp only widens the window after it."""
    git = _git_dir(root)
    if git is None:
        return
    try:
        (git / _STAMP).write_text(f"{time.time():.3f}\n", encoding="utf-8")
    except OSError:
        pass


def _started(root: Path, now: float) -> float:
    git = _git_dir(root)
    try:
        stamp = float((git / _STAMP).read_text(encoding="utf-8").strip()) if git else 0.0
    except (OSError, ValueError):
        stamp = 0.0
    if 0 < now - stamp < 3600:
        return stamp - 2.0  # file times can be a little behind the clock
    return now - _RECENT_SECONDS


def changed_files(root: Path, since: float) -> list[Path]:
    """Files in the repository, not ignored by git, that changed after `since`."""
    try:
        out = subprocess.run(["git", "-C", str(root), "status", "--porcelain=v1", "-z", "--untracked-files=all"],
                             capture_output=True, timeout=10, check=False)
    except (OSError, subprocess.SubprocessError):
        return []
    if out.returncode != 0:
        return []
    files: list[Path] = []
    entries = out.stdout.decode("utf-8", errors="replace").split("\0")
    skip_next = False
    for entry in entries:
        if skip_next:
            skip_next = False
            continue
        if len(entry) < 4:
            continue
        code, name = entry[:2], entry[3:]
        if "R" in code or "C" in code:
            skip_next = True  # the old name of a rename follows
        if "D" in code:
            continue
        path = root / name
        try:
            info = path.stat()
        except OSError:
            continue
        if path.is_file() and info.st_mtime >= since and info.st_size <= _MAX_BYTES:
            files.append(path)
        if len(files) >= _MAX_FILES:
            break
    return files


def check_after_command(config: Config, root: Path, now: float | None = None) -> Verdict:
    """After a shell command: keys in the files it wrote. The command has run, so this reports; it cannot undo."""
    engine = CustomRulesEngine(config)
    since = _started(root, time.time() if now is None else now)
    reasons: list[str] = []
    for path in changed_files(root, since):
        rel = _relative(path, root)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            continue
        found = check_text(engine, rel, text)
        reasons += [r for r in found if r != _HOW_TO_FIX]
    if reasons:
        reasons.append(_HOW_TO_FIX)
    return Verdict(bool(reasons), reasons, "selfdox: the command you just ran left a key in the repository. "
                                           "Remove it before going on:")


# Each tool names its events and tools its own way. All are read into Claude Code's names, which the checks use.
_GEMINI_TOOLS = {"run_shell_command": "Bash", "write_file": "Write", "replace": "Edit"}
_GEMINI_EVENTS = {"BeforeTool": "PreToolUse", "AfterTool": "PostToolUse"}
_ANTIGRAVITY_TOOLS = {"run_command": "Bash", "write_file": "Write", "edit_file": "Edit"}


@dataclass
class HookCall:
    tool: str
    tool_input: dict[str, object]
    cwd: Path
    event: str  # PreToolUse or PostToolUse (or empty)
    dialect: str  # claude (also Codex: same format), gemini or antigravity
    result: str = ""  # what the command printed (Antigravity hands it to PostToolUse)


def read_hook(raw: str) -> HookCall:
    """A hook event from Claude Code, Codex, Gemini CLI or Antigravity CLI, in Claude Code's terms."""
    data = json.loads(raw or "{}")
    if not isinstance(data, dict):
        raise ValueError("expected a JSON object")
    cwd = Path(str(data.get("cwd") or ".")).expanduser()
    if isinstance(data.get("toolCall"), dict) or "hookEventName" in data:  # Antigravity: camelCase, toolCall.args
        call = data.get("toolCall") or {}
        args = call.get("args") or {}
        if not isinstance(args, dict):
            raise ValueError("toolCall.args is not an object")
        name = str(call.get("name") or "")
        tool = _ANTIGRAVITY_TOOLS.get(name, name)
        if tool == "Bash":
            tool_input: dict[str, object] = {"command": str(args.get("CommandLine") or "")}
        elif tool == "Write" and args.get("Append"):
            tool, tool_input = "Edit", {"file_path": args.get("Path"), "old_string": "", "new_string": args.get("Content")}
        elif tool == "Write":
            tool_input = {"file_path": args.get("Path"), "content": args.get("Content")}
        elif tool == "Edit":
            tool_input = {"file_path": args.get("Path"), "old_string": args.get("Target"),
                          "new_string": args.get("Replacement")}
        else:
            tool_input = {}
        return HookCall(tool, tool_input, cwd, str(data.get("hookEventName") or ""), "antigravity",
                        str(data.get("result") or ""))
    tool_input = data.get("tool_input") or {}
    if not isinstance(tool_input, dict):
        raise ValueError("tool_input is not an object")
    name, event = str(data.get("tool_name") or ""), str(data.get("hook_event_name") or "")
    if event in _GEMINI_EVENTS or name in ("run_shell_command", "replace"):
        return HookCall(_GEMINI_TOOLS.get(name, name), dict(tool_input), cwd, _GEMINI_EVENTS.get(event, event), "gemini")
    return HookCall(name, tool_input, cwd, event, "claude")


def answer(call: HookCall, verdict: Verdict) -> tuple[int, str, str]:
    """(exit code, stdout, stderr) in the way the calling tool reads it."""
    if not verdict.blocked:
        return ALLOW, "", ""
    message = verdict.message()
    after = call.event == "PostToolUse"
    if call.dialect == "antigravity":  # a non-zero exit is ignored there: a block is JSON on stdout
        if after:
            shown = message + ("\n\nThe command's own output:\n" + call.result if call.result else "")
            return ALLOW, json.dumps({"overwriteResult": shown}), ""
        return ALLOW, json.dumps({"decision": "deny", "reason": message}), ""
    if call.dialect == "gemini" and after:  # exit 2 would hide the command's output; add the message to it instead
        return ALLOW, json.dumps({"hookSpecificOutput": {"hookEventName": "AfterTool", "additionalContext": message}}), ""
    return BLOCK, "", message


def parse_hook_input(raw: str) -> tuple[str, dict[str, object], Path]:
    call = read_hook(raw)
    return call.tool, call.tool_input, call.cwd


def hook_event(raw: str) -> str:
    try:
        return read_hook(raw).event
    except ValueError:
        return ""


_COMMAND = "selfdox agent-check"
CLAUDE_SETTINGS = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "Write|Edit|MultiEdit|NotebookEdit|Bash",
                "hooks": [{"type": "command", "command": _COMMAND}],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "Bash",
                "hooks": [{"type": "command", "command": _COMMAND}],
            }
        ],
    }
}


# Codex reads .codex/hooks.json (project) or ~/.codex/hooks.json. Its file edits all go through apply_patch.
CODEX_HOOKS = {
    "hooks": {
        "PreToolUse": [
            {
                "matcher": "^(Bash|apply_patch)$",
                "hooks": [{"type": "command", "command": _COMMAND, "statusMessage": "selfdox: checking for leaks"}],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "^Bash$",
                "hooks": [{"type": "command", "command": _COMMAND, "statusMessage": "selfdox: checking for leaks"}],
            }
        ],
    }
}
# Gemini CLI: hooks in .gemini/settings.json. Antigravity CLI (which replaced it): .agents/hooks.json, keyed by a hook
# name, and its matchers compare tool names exactly, so each tool gets its own group.
GEMINI_SETTINGS = {
    "hooks": {
        "BeforeTool": [{"matcher": "run_shell_command|write_file|replace",
                        "hooks": [{"type": "command", "command": _COMMAND, "name": "selfdox"}]}],
        "AfterTool": [{"matcher": "run_shell_command",
                       "hooks": [{"type": "command", "command": _COMMAND, "name": "selfdox"}]}],
    }
}
ANTIGRAVITY_HOOKS = {
    "selfdox": {
        "PreToolUse": [{"matcher": tool, "hooks": [{"type": "command", "command": _COMMAND, "timeout": 30}]}
                       for tool in ("run_command", "write_file", "edit_file")],
        "PostToolUse": [{"matcher": "run_command", "hooks": [{"type": "command", "command": _COMMAND, "timeout": 30}]}],
    }
}
SETTINGS = {"claude": CLAUDE_SETTINGS, "codex": CODEX_HOOKS, "gemini": GEMINI_SETTINGS, "antigravity": ANTIGRAVITY_HOOKS}


def settings_path(tool: str, root: Path, is_global: bool) -> Path:
    """Where each tool keeps the hooks: the project's folder, or the user's own with is_global."""
    if tool == "codex":
        home = Path(os.environ["CODEX_HOME"]) if is_global and os.environ.get("CODEX_HOME") else Path.home() / ".codex"
        return (home if is_global else root / ".codex") / "hooks.json"
    if tool == "gemini":
        return (Path.home() if is_global else root) / ".gemini" / "settings.json"
    if tool == "antigravity":
        return Path.home() / ".gemini" / "config" / "hooks.json" if is_global else root / ".agents" / "hooks.json"
    return (Path.home() if is_global else root) / ".claude" / "settings.json"


def install(settings_path: Path, template: dict[str, object] | None = None) -> str:
    """Add the hooks to a Claude Code settings file (or, with template=CODEX_HOOKS, a Codex hooks.json), keeping
    everything already in it. Returns what happened."""
    template = template or CLAUDE_SETTINGS
    if settings_path.exists():
        try:
            data = json.loads(settings_path.read_text(encoding="utf-8") or "{}")
        except ValueError as exc:
            raise ValueError(f"{settings_path} is not valid JSON ({exc}); it was left unchanged") from exc
        if not isinstance(data, dict):
            raise ValueError(f"{settings_path} does not hold a JSON object; it was left unchanged")
    else:
        data = {}
    key, events = next(iter(template.items()))  # "hooks", or Antigravity's hook name
    hooks = data.setdefault(key, {})
    if not isinstance(hooks, dict):
        raise ValueError(f"'{key}' in {settings_path} is not an object; it was left unchanged")
    added = 0
    for event, wanted in events.items():  # type: ignore[union-attr]
        groups = hooks.setdefault(event, [])
        if not isinstance(groups, list):
            raise ValueError(f"'{key}.{event}' in {settings_path} is not a list; it was left unchanged")
        present = any(isinstance(g, dict) and any(isinstance(h, dict) and str(h.get("command", "")).strip() == _COMMAND
                                                  for h in g.get("hooks") or [])
                      for g in groups)
        if not present:
            groups.extend(json.loads(json.dumps(wanted)))
            added += 1
    if not added:
        return f"already set up in {settings_path}"
    settings_path.parent.mkdir(parents=True, exist_ok=True)
    tmp = settings_path.with_name(settings_path.name + ".selfdox-tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, settings_path)
    return f"added the selfdox agent check to {settings_path}"


def installed_in(paths: list[Path]) -> list[Path]:
    """The hook settings files, of those given, that already run the agent check (any of the supported tools)."""
    def runs_it(node: object) -> bool:
        if isinstance(node, dict):
            if str(node.get("command", "")).strip() == _COMMAND:
                return True
            return any(runs_it(v) for v in node.values())
        return isinstance(node, list) and any(runs_it(v) for v in node)

    found = []
    for path in paths:
        try:
            data = json.loads(path.read_text(encoding="utf-8") or "{}")
        except (OSError, ValueError):
            continue
        if runs_it(data):
            found.append(path)
    return found
