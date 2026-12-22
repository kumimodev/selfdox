"""Git-diff delta selection and repository file discovery."""

from __future__ import annotations

import ast
import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

_JS_IMPORT_RE = re.compile(
    r"""(?:import\s+(?:[^'"]+?\s+from\s+)?|export\s+[^'"]+?\s+from\s+|require\s*\(\s*)['"](\.[^'"]+)['"]"""
)
_JS_EXTENSIONS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".json")


@dataclass(frozen=True)
class DeltaEntry:
    """A single file delta from git diff."""

    path: str
    action: str  # A, M, D, R, T, C, U
    old_path: str | None = None


@dataclass
class DeltaSelection:
    """Result of incremental git-diff selection."""

    entries: list[DeltaEntry]
    fallback_to_full: bool = False
    reason: str | None = None


def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo_root), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="surrogateescape",
        check=False,
    )


def is_git_repo(repo_root: Path) -> bool:
    proc = _run_git(repo_root, ["rev-parse", "--is-inside-work-tree"])
    return proc.returncode == 0 and proc.stdout.strip() == "true"


def get_git_dir(repo_root: Path) -> Path | None:
    proc = _run_git(repo_root, ["rev-parse", "--absolute-git-dir"])
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    p = Path(raw)
    return p if p.is_absolute() else (repo_root / p).resolve()


def get_head_commit(repo_root: Path) -> str | None:
    proc = _run_git(repo_root, ["rev-parse", "HEAD"])
    if proc.returncode != 0:
        return None
    return proc.stdout.strip() or None


def commit_exists(repo_root: Path, rev: str) -> bool:
    return _run_git(repo_root, ["cat-file", "-e", f"{rev}^{{commit}}"]).returncode == 0


def count_commits_since(repo_root: Path, base_commit: str) -> int | None:
    proc = _run_git(repo_root, ["rev-list", "--count", f"{base_commit}..HEAD"])
    if proc.returncode != 0:
        return None
    try:
        return int(proc.stdout.strip())
    except ValueError:
        return None


def _parse_name_status_z(output: str) -> list[DeltaEntry]:
    """Parse `git diff --name-status -z -M` output safely (handles spaces/unicode)."""
    if not output:
        return []
    tokens = output.split("\0")
    entries: list[DeltaEntry] = []
    idx = 0
    while idx < len(tokens):
        status = tokens[idx]
        if not status:
            idx += 1
            continue
        code = status[0]
        if code in ("R", "C"):
            if idx + 2 < len(tokens):
                old_path = tokens[idx + 1]
                new_path = tokens[idx + 2]
                entries.append(DeltaEntry(path=new_path, action=code, old_path=old_path))
                idx += 3
                continue
            break
        if idx + 1 < len(tokens):
            path = tokens[idx + 1]
            entries.append(DeltaEntry(path=path, action=code))
            idx += 2
            continue
        break
    return entries


def select_diff_files(
    repo_root: Path,
    base_ref: str | None = None,
    head_ref: str = "HEAD",
    include_unstaged: bool = False,
) -> DeltaSelection:
    """Select files changed in staged index or between base_ref and head_ref."""
    if not is_git_repo(repo_root):
        return DeltaSelection(
            entries=[],
            fallback_to_full=True,
            reason="target is not a git repository",
        )

    # Zero-SHA from GitHub Actions on initial branch push
    if base_ref and set(base_ref) == {"0"}:
        return DeltaSelection(
            entries=[],
            fallback_to_full=True,
            reason="base ref is all-zeros (initial push)",
        )

    if base_ref:
        # Verify base ref exists (shallow clones may lack it)
        verify = _run_git(repo_root, ["rev-parse", "--verify", f"{base_ref}^{{commit}}"])
        if verify.returncode != 0:
            return DeltaSelection(
                entries=[],
                fallback_to_full=True,
                reason=f"base ref '{base_ref}' not reachable (shallow clone or unknown ref)",
            )

        # Prefer merge-base for accurate PR / branch delta
        mb = _run_git(repo_root, ["merge-base", base_ref, head_ref])
        effective_base = mb.stdout.strip() if mb.returncode == 0 and mb.stdout.strip() else base_ref

        proc = _run_git(
            repo_root,
            ["diff", "--name-status", "-z", "-M", f"{effective_base}..{head_ref}"],
        )
        if proc.returncode != 0:
            return DeltaSelection(
                entries=[],
                fallback_to_full=True,
                reason=f"git diff failed: {proc.stderr.strip()}",
            )
        return DeltaSelection(entries=_parse_name_status_z(proc.stdout))

    # Staged diff mode (pre-commit default)
    staged_proc = _run_git(
        repo_root,
        ["diff", "--cached", "--name-status", "-z", "-M"],
    )
    if staged_proc.returncode != 0:
        return DeltaSelection(
            entries=[],
            fallback_to_full=True,
            reason=f"git diff --cached failed: {staged_proc.stderr.strip()}",
        )
    entries = _parse_name_status_z(staged_proc.stdout)

    if include_unstaged:
        unstaged_proc = _run_git(
            repo_root,
            ["diff", "--name-status", "-z", "-M"],
        )
        if unstaged_proc.returncode == 0:
            seen = {e.path for e in entries}
            for item in _parse_name_status_z(unstaged_proc.stdout):
                if item.path not in seen:
                    entries.append(item)
                    seen.add(item.path)

        untracked_proc = _run_git(
            repo_root,
            ["ls-files", "--others", "--exclude-standard", "-z"],
        )
        if untracked_proc.returncode == 0 and untracked_proc.stdout:
            seen = {e.path for e in entries}
            for raw_path in untracked_proc.stdout.split("\0"):
                if raw_path and raw_path not in seen:
                    entries.append(DeltaEntry(path=raw_path, action="A"))
                    seen.add(raw_path)

    return DeltaSelection(entries=entries)


def read_blobs(repo_root: Path, rev: str, paths: list[str]) -> dict[str, bytes]:
    """Read file contents from the index (``rev=""``) or a commit, in one git process.

    A commit contains what was staged, not what is on disk, so that is what has to be scanned.
    Paths containing newlines cannot be expressed in the batch protocol and are left out.
    """
    wanted = [p for p in paths if "\n" not in p]
    if not wanted:
        return {}
    prefix = f"{rev}:" if rev else ":0:"
    proc = subprocess.run(
        ["git", "-C", str(repo_root), "cat-file", "--batch"],
        input="".join(f"{prefix}{p}\n" for p in wanted).encode("utf-8", "surrogateescape"),
        capture_output=True,
        check=False,
    )
    out, pos, blobs = proc.stdout, 0, {}
    for path in wanted:
        eol = out.find(b"\n", pos)
        if eol < 0:
            break
        header = out[pos:eol].split(b" ")
        pos = eol + 1
        if len(header) < 3 or not header[-1].isdigit():  # "<name> missing"
            continue
        size = int(header[-1])
        if header[-2] == b"blob":
            blobs[path] = out[pos : pos + size]
        pos += size + 1
    return blobs


def list_repo_files(repo_root: Path) -> list[str]:
    """List all scannable repository-relative paths (respecting .gitignore when in git)."""
    if is_git_repo(repo_root):
        proc = _run_git(
            repo_root,
            ["ls-files", "-z", "--cached", "--others", "--exclude-standard"],
        )
        if proc.returncode == 0:
            paths = [p for p in proc.stdout.split("\0") if p]
            # Filter out deleted files and selfdox's own cache directory
            return sorted(
                p
                for p in set(paths)
                if not p.startswith(".selfdox/") and ((repo_root / p).is_file() or (repo_root / p).is_symlink())
            )

    # Fallback for non-git directories
    results: list[str] = []
    skip_dirs = {".git", ".selfdox", "node_modules", "target", "__pycache__", ".venv", "venv"}
    for root, dirs, files in os.walk(repo_root):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        root_path = Path(root)
        for fname in files:
            full = root_path / fname
            if full.is_file():
                results.append(full.relative_to(repo_root).as_posix())
    return sorted(results)


def _resolve_repo_file(repo_root: Path, candidate: Path) -> str | None:
    try:
        resolved = candidate.resolve()
        rel = resolved.relative_to(repo_root.resolve())
    except (OSError, ValueError):
        return None
    if resolved.is_file():
        return rel.as_posix()
    return None


def _python_local_imports(repo_root: Path, rel_path: str, source: str) -> set[str]:
    found: set[str] = set()
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return found

    parent_dir = (repo_root / rel_path).parent
    search_roots = [repo_root]
    src_dir = repo_root / "src"
    if src_dir.is_dir():
        search_roots.append(src_dir)

    def _try_module(base: Path, dotted: str) -> None:
        if not dotted:
            return
        rel_mod = Path(*dotted.split("."))
        for candidate in (
            base / rel_mod.with_suffix(".py"),
            base / rel_mod / "__init__.py",
        ):
            resolved = _resolve_repo_file(repo_root, candidate)
            if resolved:
                found.add(resolved)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                for root in search_roots:
                    _try_module(root, alias.name)
        elif isinstance(node, ast.ImportFrom):
            if node.level and node.level > 0:
                base = parent_dir
                for _ in range(node.level - 1):
                    base = base.parent
                if node.module:
                    _try_module(base, node.module)
                for alias in node.names:
                    if alias.name != "*":
                        target_mod = f"{node.module}.{alias.name}" if node.module else alias.name
                        _try_module(base, target_mod)
            elif node.module:
                for root in search_roots:
                    _try_module(root, node.module)
    return found


def _js_local_imports(repo_root: Path, rel_path: str, source: str) -> set[str]:
    found: set[str] = set()
    parent_dir = (repo_root / rel_path).parent
    for match in _JS_IMPORT_RE.finditer(source):
        spec = match.group(1)
        base = parent_dir / spec
        candidates = [base]
        if not base.suffix:
            candidates.extend(Path(f"{base}{ext}") for ext in _JS_EXTENSIONS)
            candidates.extend(base / f"index{ext}" for ext in _JS_EXTENSIONS)
        for cand in candidates:
            resolved = _resolve_repo_file(repo_root, cand)
            if resolved:
                found.add(resolved)
                break
    return found


def expand_depth1_imports(repo_root: Path, changed_paths: list[str]) -> list[str]:
    """Discover depth-1 local repository files directly imported by changed source files."""
    existing = set(changed_paths)
    discovered: set[str] = set()
    for rel in changed_paths:
        abs_path = repo_root / rel
        if not abs_path.is_file():
            continue
        suffix = abs_path.suffix.lower()
        if suffix not in (".py", ".pyi", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
            continue
        try:
            if abs_path.stat().st_size > 1_048_576:
                continue
            source = abs_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if suffix in (".py", ".pyi"):
            imports = _python_local_imports(repo_root, rel, source)
        else:
            imports = _js_local_imports(repo_root, rel, source)
        for imp in imports:
            if imp not in existing:
                discovered.add(imp)
    return sorted(discovered)
