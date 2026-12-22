"""Native git pre-commit, commit-msg and pre-push hook installer/uninstaller."""

from __future__ import annotations

import shlex
import stat
import subprocess
import sys
from pathlib import Path

_MARKER = "# selfdox managed hook"
HOOK_TYPES = ("pre-commit", "commit-msg", "pre-push")


def _action(hook_type: str) -> str:
    return "push" if hook_type == "pre-push" else "commit"


def _build_hook_script(hook_type: str, config_path: Path | None) -> str:
    """Prefer the interpreter used at install time, fall back to PATH, and never pass silently."""
    package_root = Path(__file__).resolve().parents[1]
    config_flag = f" --config {shlex.quote(str(config_path))}" if config_path else ""
    python, root = shlex.quote(sys.executable), shlex.quote(str(package_root))
    return f"""#!/bin/sh
{_MARKER} ({hook_type})
# Remove with: selfdox uninstall-hook --type {hook_type}
# Skip once with: git {_action(hook_type)} --no-verify

if [ -x {python} ] && [ -d {root}/selfdox ]; then
  PYTHONPATH={root}${{PYTHONPATH:+:$PYTHONPATH}} exec {python} -m selfdox hook {hook_type}{config_flag} "$@"
elif command -v selfdox >/dev/null 2>&1; then
  exec selfdox hook {hook_type}{config_flag} "$@"
fi
echo "selfdox is no longer installed, so this {hook_type} was not checked." >&2
echo "Reinstall it, or delete this file: $0" >&2
exit 1
"""


def _hooks_dir(repo_root: Path) -> Path:
    """Ask git, so worktrees and core.hooksPath (husky and friends) are respected."""
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--git-path", "hooks"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Not a git repository: {repo_root}")
    path = Path(proc.stdout.strip())
    return path if path.is_absolute() else repo_root / path


def install_hook(
    repo_root: Path,
    *,
    hook_type: str = "pre-commit",
    config_path: Path | None = None,
    force: bool = False,
) -> Path:
    """Install a selfdox git hook into `<git_dir>/hooks/<hook_type>`."""
    if hook_type not in HOOK_TYPES:
        raise ValueError(f"Unsupported hook type: {hook_type}")
    hooks_dir = _hooks_dir(repo_root)
    hooks_dir.mkdir(parents=True, exist_ok=True)
    hook_path = hooks_dir / hook_type

    if hook_path.exists() and not force:
        existing = hook_path.read_text(encoding="utf-8", errors="ignore")
        if _MARKER not in existing:
            raise FileExistsError(
                f"Existing non-selfdox hook found at {hook_path}. Pass --force to overwrite."
            )

    content = _build_hook_script(hook_type, config_path)
    hook_path.write_text(content, encoding="utf-8")
    current_mode = hook_path.stat().st_mode
    hook_path.chmod(current_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return hook_path


def uninstall_hook(repo_root: Path, *, hook_type: str = "pre-commit") -> bool:
    """Remove a selfdox-managed git hook. Returns True if removed."""
    if hook_type not in HOOK_TYPES:
        raise ValueError(f"Unsupported hook type: {hook_type}")
    hook_path = _hooks_dir(repo_root) / hook_type
    if not hook_path.exists():
        return False
    existing = hook_path.read_text(encoding="utf-8", errors="ignore")
    if _MARKER not in existing:
        raise RuntimeError(
            f"Refusing to remove non-selfdox hook at {hook_path}."
        )
    hook_path.unlink()
    return True


# --- One install for every repository on this computer -------------------------------------------------

def global_hooks_dir() -> Path:
    return Path.home() / ".config" / "selfdox" / "hooks"


def _global_hook_script(hook_type: str) -> str:
    """Git ignores .git/hooks once core.hooksPath is set, so run each repository's own hook afterwards."""
    package_root = Path(__file__).resolve().parents[1]
    python, root = shlex.quote(sys.executable), shlex.quote(str(package_root))
    keep_input = hook_type == "pre-push"  # git passes the pushed refs on stdin, and both checks need them
    feed = 'printf "%s" "$input" | ' if keep_input else ""
    return f"""#!/bin/sh
{_MARKER} (global {hook_type})
# Checks every repository on this computer. Remove with: selfdox uninstall-hook --global
# Skip once with: git {_action(hook_type)} --no-verify
{"input=$(cat; echo x); input=${input%x}" if keep_input else ""}
check() {{
  if [ -x {python} ] && [ -d {root}/selfdox ]; then
    PYTHONPATH={root}${{PYTHONPATH:+:$PYTHONPATH}} {python} -m selfdox hook {hook_type} "$@"
  elif command -v selfdox >/dev/null 2>&1; then
    selfdox hook {hook_type} "$@"
  else
    echo "selfdox is no longer installed. Run: git config --global --unset core.hooksPath" >&2
    return 1
  fi
}}
{feed}check "$@" || exit $?

own="$(git rev-parse --git-common-dir)/hooks/{hook_type}"
if [ -x "$own" ] && ! grep -q "{_MARKER}" "$own" 2>/dev/null; then
  {feed}"$own" "$@" || exit $?
fi
exit 0
"""


def _global_hooks_path() -> str:
    proc = subprocess.run(["git", "config", "--global", "--get", "core.hooksPath"], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    return proc.stdout.strip()


def install_global(*, force: bool = False) -> Path:
    folder = global_hooks_dir()
    current = _global_hooks_path()
    if current and Path(current).expanduser() != folder and not force:
        raise FileExistsError(f"Git already uses global hooks from {current}. Pass --force to replace that setting.")
    folder.mkdir(parents=True, exist_ok=True)
    for hook_type in HOOK_TYPES:
        path = folder / hook_type
        path.write_text(_global_hook_script(hook_type), encoding="utf-8")
        path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    subprocess.run(["git", "config", "--global", "core.hooksPath", str(folder)], check=True)
    return folder


def uninstall_global() -> bool:
    folder = global_hooks_dir()
    current = _global_hooks_path()
    if not current or Path(current).expanduser() != folder:
        return False
    subprocess.run(["git", "config", "--global", "--unset", "core.hooksPath"], check=True)
    for hook_type in HOOK_TYPES:
        path = folder / hook_type
        if path.exists() and _MARKER in path.read_text(encoding="utf-8", errors="ignore"):
            path.unlink()
    return True
