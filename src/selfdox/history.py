"""Scan every line ever added in git history, using the same rules as a normal scan.

Deleting a leak in a later commit does not remove it: anyone can still read the old commit. This walks
``git log -p`` as a stream, so memory stays flat on large repositories, and needs no external tool.
"""

from __future__ import annotations

import itertools
import re
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from .file_metadata import MAX_METADATA_BYTES
from .models import Finding
from .risky_files import check_file_name
from .rules_engine import CustomRulesEngine, _windowed_secrets, is_archive_path
from .secrets import rules_present

_HUNK_RE = re.compile(r"^@@ -\S+ \+(\d+)")
_COMMIT_MARK = "\x1ecommit "


class HistoryError(RuntimeError):
    """git could not produce the requested history."""


def _unquote(path: str) -> str:
    if path.startswith('"') and path.endswith('"'):
        return path[1:-1].encode("latin-1", "backslashreplace").decode("unicode_escape").encode(
            "latin-1", "ignore").decode("utf-8", "replace")
    return path.rstrip("\t")


def iter_added_lines(
    repo_root: Path, revs: list[str], max_commits: int | None = None
) -> Iterator[tuple[str, str, list[tuple[int, str]]]]:
    """Yield (commit sha, path, [(line number, added text)]) for each file in each commit."""
    cmd = [
        "git", "-C", str(repo_root), "-c", "core.quotePath=false", "log", "-p", "-U0", "-M", "--no-color",
        "--no-ext-diff", "--no-textconv", "--diff-filter=ACMRT", "--src-prefix=a/", "--dst-prefix=b/",
        "--no-show-signature", "--topo-order",
        f"--format={_COMMIT_MARK}%H",
    ]
    if max_commits:
        cmd.append(f"--max-count={max_commits}")
    cmd += [*revs, "--"]
    # stderr goes to a file: a full pipe nobody reads would deadlock a long history.
    with tempfile.TemporaryFile() as errors, subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=errors) as proc:
        sha, path, line_no = "", "", 0
        added: list[tuple[int, str]] = []
        in_hunk = False
        for raw in proc.stdout or ():
            line = raw.decode("utf-8", "ignore").rstrip("\r\n")
            if line.startswith(_COMMIT_MARK):
                if added:
                    yield sha, path, added
                sha, path, added, in_hunk = line[len(_COMMIT_MARK):], "", [], False
            elif line.startswith("diff --git "):
                if added:
                    yield sha, path, added
                path, added, in_hunk = "", [], False
            elif not in_hunk and line.startswith("+++ "):
                target = _unquote(line[4:])
                path = target[2:] if target.startswith("b/") else ""
            elif line.startswith("@@ "):
                m = _HUNK_RE.match(line)
                line_no = int(m.group(1)) if m else 1
                in_hunk = True
            elif in_hunk and line.startswith("+"):
                if len(line) <= 20_000:
                    added.append((line_no, line[1:]))
                else:  # a minified bundle: keep the stretches around real key formats, the rest is code
                    body = line[1:]
                    rules = tuple(r for r in rules_present(body) if not r.generic)
                    for hit in _windowed_secrets(body, rules):
                        added.append((line_no, body[max(hit.start - 300, 0):hit.end + 300]))
                line_no += 1
        if added:
            yield sha, path, added
        proc.wait()
        errors.seek(0)
        err = errors.read().decode("utf-8", "replace").strip()
    if proc.returncode != 0:
        raise HistoryError(f"git log failed: {err or proc.returncode}")


def finding_key(finding: Finding) -> tuple[str, str]:
    """Identity of a leak independent of where it appears."""
    value = finding.metadata.get("fingerprint") or finding.metadata.get("matched") or finding.snippet
    return finding.rule_id, str(value)


def scan_history(
    repo_root: Path,
    engine: CustomRulesEngine,
    revs: list[str] | None = None,
    *,
    known: set[tuple[str, str]] | None = None,
    max_commits: int | None = None,
    workers: int = 1,
) -> tuple[list[Finding], int]:
    """Scan added lines. Returns (findings, commits seen); each distinct leak is reported once.

    ``known`` holds leaks already reported from the current files, so what remains exists only in
    history. The oldest commit that introduced a leak is the one reported.
    """
    commits: set[str] = set()
    result: dict[tuple[str, str], Finding] = {}
    known = known or set()
    def wanted() -> Iterator[tuple[str, str, list[tuple[int, str]]]]:
        for sha, path, added in iter_added_lines(repo_root, revs or ["--all"], max_commits):
            commits.add(sha)
            if path and (not engine.should_exclude(path) or engine.keys_only(path)):
                yield sha, path, added

    for sha, path, added, findings in _scan_changes(engine, wanted(), workers):
        if engine.keys_only(path):
            findings = [f for f in findings if engine.is_real_key(f)]  # build output: real key formats only
        for f in findings:
            key = finding_key(f)
            if key in known:
                continue
            f.metadata.update({"commit": sha, "scope": "history", "path": path})
            f.line_number = added[f.line_number - 1][0] if f.line_number <= len(added) else 1
            f.file_path = f"git:{sha[:12]}:{path}"
            result[key] = f  # git log is newest first, so the last write is the oldest commit
    for f in _scan_history_files(repo_root, engine, revs or ["--all"], max_commits) + _scan_messages(
            repo_root, engine, revs or ["--all"], max_commits):
        key = finding_key(f)
        if key not in known and key not in result:
            result[key] = f
    mark_pushed(repo_root, list(result.values()))
    return list(result.values()), len(commits)


_WINDOW = 2000  # changes handed to the workers at a time: memory stays flat on long histories
_worker_engine: CustomRulesEngine | None = None


def _init_history_worker(config: object) -> None:
    global _worker_engine
    _worker_engine = CustomRulesEngine(config)  # type: ignore[arg-type]


def _scan_change(item: tuple[str, str]) -> list[Finding]:
    path, text = item
    if _worker_engine is None:
        raise RuntimeError("history worker not initialised")
    return _worker_engine.scan_text(path, text, brands=False, code=False)[0]


def _scan_changes(
    engine: CustomRulesEngine, changes: Iterator[tuple[str, str, list[tuple[int, str]]]], workers: int
) -> Iterator[tuple[str, str, list[tuple[int, str]], list[Finding]]]:
    """Scan each change's added lines, on several processes for long histories. Results keep git's order."""
    first = list(itertools.islice(changes, _WINDOW))
    if workers <= 1 or len(first) < _WINDOW // 4:
        for sha, path, added in itertools.chain(first, changes):
            yield sha, path, added, engine.scan_text(path, "\n".join(t for _, t in added), brands=False, code=False)[0]
        return
    from concurrent.futures import ProcessPoolExecutor

    with ProcessPoolExecutor(max_workers=workers, initializer=_init_history_worker, initargs=(engine.config,)) as pool:
        window = first
        while window:
            texts = [(path, "\n".join(t for _, t in added)) for _, path, added in window]
            for (sha, path, added), findings in zip(window, pool.map(_scan_change, texts, chunksize=64), strict=True):
                yield sha, path, added, findings
            window = list(itertools.islice(changes, _WINDOW))


def mark_pushed(repo_root: Path, findings: list[Finding]) -> None:
    """Add each commit's date, and whether a remote already has it: a pushed leak is public, a local one is not yet."""
    shas = sorted({str(f.metadata["commit"]) for f in findings if f.metadata.get("commit")})
    if not shas:
        return
    git = ["git", "-C", str(repo_root)]
    dates = subprocess.run([*git, "show", "-s", "--no-show-signature", "--format=%H %cs", *shas],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", check=False).stdout.split()
    when = dict(zip(dates[0::2], dates[1::2], strict=False))
    remotes = subprocess.run([*git, "for-each-ref", "--format=%(objectname)", "refs/remotes"],
                             capture_output=True, text=True, encoding="utf-8", errors="replace", check=False).stdout.split()
    public: set[str] | None = None
    if remotes:
        public = set(subprocess.run([*git, "rev-list", "--remotes"], capture_output=True, text=True, encoding="utf-8", errors="replace",
                                    check=False).stdout.split())
    for f in findings:
        sha = str(f.metadata.get("commit") or "")
        if sha in when:
            f.metadata["date"] = when[sha]
        if sha and public is not None:
            f.metadata["pushed"] = sha in public


MESSAGE_PATH = "commit message"
# Trailers name people on purpose, and the identity check already reports their emails.
_TRAILER = re.compile(r"(?i)^\s*(?:signed-off-by|co-?authored[- ]by|co-?author|authored-by|author|from|committer"
                      r"|reviewed-by|acked-by|reported-by|tested-by|suggested-by|helped-by|thanks-to|cc|reviewed-on"
                      r"|change-id)\s*:")


def scan_message(engine: CustomRulesEngine, body: str, *, brands: bool = False) -> list[Finding]:
    """Leaks in one commit message. Trailer lines are skipped; line numbers stay those of the message."""
    lines = ["" if _TRAILER.match(line) else line for line in body[:20_000].split("\n")]
    return engine.scan_text(MESSAGE_PATH, "\n".join(lines), brands=brands, code=False)[0]


def _scan_messages(
    repo_root: Path, engine: CustomRulesEngine, revs: list[str], max_commits: int | None
) -> list[Finding]:
    """Commit messages stay public for ever, and pasted error output in them often shows a home folder or machine."""
    cmd = ["git", "-C", str(repo_root), "log", "--no-show-signature", "--topo-order", "--format=%H%x1f%B%x1e"]
    if max_commits:
        cmd.append(f"--max-count={max_commits}")
    found: dict[tuple[str, str], Finding] = {}

    def records() -> Iterator[str]:
        """Messages one at a time, so memory stays flat on a history of millions of commits."""
        with tempfile.TemporaryFile() as errors, subprocess.Popen([*cmd, *revs, "--"], stdout=subprocess.PIPE,
                                                                  stderr=errors) as proc:
            pending = b""
            for chunk in iter(lambda: proc.stdout.read(1 << 16) if proc.stdout else b"", b""):
                pending += chunk
                *done, pending = pending.split(b"\x1e")
                yield from (r.decode("utf-8", "replace") for r in done)
            if pending.strip():
                yield pending.decode("utf-8", "replace")

    for record in records():
        sha, _, body = record.strip("\n").partition("\x1f")
        if not body.strip():
            continue
        for f in scan_message(engine, body):
            f.metadata.update({"commit": sha, "scope": "message", "path": MESSAGE_PATH})
            f.file_path = f"git:{sha[:12]}:{MESSAGE_PATH}"
            found[finding_key(f)] = f  # newest first, so the oldest commit wins
    return list(found.values())


# Databases and data dumps: binary, so a text diff never shows the keys saved inside them.
_DATA_FILE = re.compile(r"(?i)\.(?:db|sqlite3?|db3|realm|mdb|accdb|pkl|pickle|ldb|dat)$")


def _scan_history_files(
    repo_root: Path, engine: CustomRulesEngine, revs: list[str], max_commits: int | None
) -> list[Finding]:
    """Photos, documents and risky files that were ever committed. A text diff shows none of them."""
    cmd = ["git", "-C", str(repo_root), "-c", "core.quotePath=false", "log", "--raw", "--no-abbrev", "--no-renames",
           "--diff-filter=AMT", "--format=\x1e%H"]
    if max_commits:
        cmd.append(f"--max-count={max_commits}")
    proc = subprocess.run([*cmd, *revs, "--"], capture_output=True, check=False)
    added: dict[str, tuple[str, str]] = {}  # blob -> (oldest commit, path)
    named: dict[str, str] = {}  # risky path -> oldest commit
    sha = ""
    for raw in proc.stdout.decode("utf-8", "surrogateescape").split("\n"):  # splitlines() would split on \x1e
        if raw.startswith("\x1e"):
            sha = raw[1:]
        elif raw.startswith(":") and "\t" in raw:
            meta, path = raw.split("\t", 1)
            path, blob = _unquote(path), meta.split()[3]
            if engine.should_exclude(path) and not engine.is_metadata_path(path):
                continue
            if engine.risky_files_enabled and check_file_name(path):
                named[path] = sha
            if engine.is_metadata_path(path) or is_archive_path(path) or _DATA_FILE.search(path):
                added[blob] = (sha, path)
    if any(is_archive_path(path) or _DATA_FILE.search(path) for _, path in added.values()):
        # An archive still in the tree is read there; history adds only the archives that were removed or changed.
        tree = subprocess.run(["git", "-C", str(repo_root), "ls-tree", "-r", "HEAD"], capture_output=True, check=False)
        current = {line.split()[2] for line in tree.stdout.decode("utf-8", "replace").splitlines() if len(line.split()) >= 3}
        added = {b: v for b, v in added.items() if not ((is_archive_path(v[1]) or _DATA_FILE.search(v[1])) and b in current)}
    findings: list[Finding] = []
    for path, commit in named.items():
        f = check_file_name(path)
        if f:
            findings.append(_in_commit(f, commit, path))
    for blob, data in _read_small_blobs(repo_root, list(added)).items():
        commit, path = added[blob]
        inside = engine.scan_bytes(path, data)[0]  # metadata, words inside, or the files inside an archive
        if path in named:
            inside = [f for f in inside if not (f.checker == "risky-files" and f.file_path == path)]  # named above
        findings += [_in_commit(f, commit, path) for f in inside]
    return findings


def _in_commit(f: Finding, sha: str, path: str) -> Finding:
    f.metadata.update({"commit": sha, "scope": "history", "path": path})
    inner = f.file_path if f.file_path.startswith(f"{path}!/") else path  # keep "backup.zip!/app/.env"
    f.file_path = f"git:{sha[:12]}:{inner}"
    return f


def _read_small_blobs(repo_root: Path, blobs: list[str]) -> dict[str, bytes]:
    if not blobs:
        return {}
    git = ["git", "-C", str(repo_root), "cat-file"]
    sizes = subprocess.run([*git, "--batch-check"], input="\n".join(blobs).encode() + b"\n", capture_output=True, check=False)
    small = [line.split()[0] for line in sizes.stdout.decode().splitlines()
             if len(line.split()) == 3 and line.split()[2].isdigit() and int(line.split()[2]) <= MAX_METADATA_BYTES]
    if not small:
        return {}
    proc = subprocess.run([*git, "--batch"], input="\n".join(small).encode() + b"\n", capture_output=True, check=False)
    out, pos, blobs_out = proc.stdout, 0, {}
    for blob in small:
        eol = out.find(b"\n", pos)
        if eol < 0:
            break
        header = out[pos:eol].split()
        pos = eol + 1
        if len(header) != 3 or not header[2].isdigit():
            continue
        size = int(header[2])
        blobs_out[blob] = out[pos : pos + size]
        pos += size + 1
    return blobs_out
