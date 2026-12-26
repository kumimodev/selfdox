"""Command-line interface."""

from __future__ import annotations

import argparse
import datetime as dt
import difflib
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Sequence

from . import __version__, agent_check, apart, exposure, github
from . import scanner as scanner_module
from .audit import append_audit_event, verify_audit_log
from .config import Config, ConfigError, load_config
from .file_metadata import scan_metadata
from .fixer import apply_plan, back_up, history_plan, make_plan, render_plan, write_history_plan
from .git_diff import commit_exists
from .history import scan_message
from .hooks import HOOK_TYPES, install_global, install_hook, uninstall_global, uninstall_hook
from .models import ExitCode, Finding, ScanResult, ScanStats
from .oss_runners import check_oss_environment
from .report_html import render_html
from .reporters import format_result
from .scanner import Scanner
from .setup_wizard import write_private_rules
from .strip import CannotStrip, strip_metadata
from .ui import Style, plural, safe, use_color
from .whoami import full_identity


def _add_audit_parser(sub: Any) -> None:
    p = sub.add_parser(
        "audit", help="Files, full git history and commit identities, with a privacy grade",
        description="Show what a stranger could learn about you. Give several repositories to see "
        "whether they can be linked to the same person.",
    )
    p.add_argument("paths", nargs="*", default=["."], help="Repositories to audit (default: .)")
    p.add_argument("--html", metavar="FILE", help="Also write a self-contained HTML report")
    p.add_argument("--badge", metavar="FILE", help="Write an SVG badge with the grade, for your README")
    p.add_argument("--json", dest="as_json", action="store_true", help="Print JSON instead of text")
    p.add_argument("--github", action="store_true",
                   help="Audit your own GitHub account instead: public repositories, gists and profile (needs gh)")
    p.add_argument("--include-private", action="store_true", help="With --github: private repositories too")
    p.add_argument("--no-history", action="store_true", help="Skip old commits (faster, less complete)")
    p.add_argument("--fail-on", choices=["error", "warning", "none"], default="error")
    p.add_argument("--private-config", default=None, help="Private rules file, or 'none'")
    p.add_argument("--no-self", action="store_true", help="Do not detect this computer's own details")
    p.add_argument("--verbose", "-v", action="store_true", help="Show low-risk findings too")
    ci = p.add_argument_group("CI", "Used by the GitHub Action; they work in any CI")
    ci.add_argument("--summary", metavar="FILE", help="Append a Markdown summary (grade, findings, how to fix them)")
    ci.add_argument("--dossier", action="store_true", help="With --summary: include the dossier")
    ci.add_argument("--sarif", metavar="FILE", help="Write SARIF for GitHub code scanning")
    ci.add_argument("--annotations", action="store_true", help="Print GitHub annotations instead of the report")
    ci.add_argument("--outputs", metavar="FILE", help="Append grade, score and counts as key=value lines")
    ci.add_argument("--pr-comment", action="store_true",
                    help="In GitHub Actions: add or update one comment on the pull request (needs GITHUB_TOKEN)")


def _add_setup_parsers(sub: Any) -> None:
    p = sub.add_parser(
        "package", help="Check packages or folders before publishing them (looks inside every archive)",
        description="Checks wheels, tarballs, zips and folders as they are, including build folders that scan skips.",
    )
    p.add_argument("paths", nargs="+", help="Files or folders, for example dist/*")
    p.add_argument("--fail-on", choices=["error", "warning", "none"], default="error")
    p.add_argument("--private-config", default=None, help="Private rules file, or 'none'")
    p.add_argument("--no-self", action="store_true", help="Do not detect this computer's own details")
    p.add_argument("--json", dest="as_json", action="store_true", help="Print JSON instead of text")
    p = sub.add_parser(
        "fix", help="Replace leaks with safe placeholders and clean photos (preview first)",
        description="Shows what would change. Nothing is written without --write.",
    )
    p.add_argument("paths", nargs="*", metavar="PATH",
                   help="A folder (default: .), or photos and documents to clean")
    p.add_argument("--write", action="store_true", help="Apply the changes")
    p.add_argument("--all", dest="include_warnings", action="store_true", help="Also change things that only warn")
    p.add_argument("--history", metavar="FILE", help="Plan a cleanup of old commits: write replacements for "
                   "git-filter-repo to FILE (outside the repository) and print the command. Nothing is rewritten")
    p.add_argument("--private-config", default=None, help="Private rules file, or 'none'")
    p.add_argument("--no-self", action="store_true", help="Do not detect this computer's own details")
    p = sub.add_parser("apart", help="Keep projects apart: warn before a commit links one to the other",
                       description="Record projects that belong to identities that must not be linked, such as a "
                       "public portfolio and an anonymous blog. The commit hook in each then checks for the same name "
                       "or email, commits minutes apart, and sentences or files shared with the others.")
    p.add_argument("paths", nargs="*", help="Two or more project folders. With none, lists what is kept apart")
    p = sub.add_parser("init", help="Learn your machines, networks and SSH hosts into a private rules file")
    p.add_argument("--dry-run", action="store_true", help="Show what was detected without writing anything")
    p.add_argument("--force", action="store_true", help="Replace an existing file (a .bak copy is kept)")
    p = sub.add_parser("agent-check", help="Check an AI agent's edit before it is written (Claude Code or Codex hook, or stdin)",
                       description="Reads a Claude Code or Codex PreToolUse hook event on stdin and stops edits and commands that "
                                   "would write a key or switch the leak checks off (exit 2). With --path, reads the new "
                                   "content of that file on stdin instead; with --shell, a shell command.")
    p.add_argument("--path", default=None, help="Check stdin as the new content of this file (for other tools)")
    p.add_argument("--shell", action="store_true", help="Check stdin as a shell command (for other tools)")
    p.add_argument("--print-settings", action="store_true", help="Print the hook settings that turn this on")
    p.add_argument("--install", action="store_true",
                   help="Add the check to this project's .claude/settings.json, or .codex/hooks.json with --tool codex "
                        "(with --global: the one in your home folder)")
    p.add_argument("--tool", choices=["claude", "codex"], default="claude",
                   help="The AI coding tool for --install and --print-settings (default: claude, for Claude Code)")
    p.add_argument("--global", dest="is_global", action="store_true", help="With --install: for every project")
    p.add_argument("--config", default=None)
    p = sub.add_parser("hook", help="Run a check from a git hook (used by install-hook)")
    p.add_argument("hook_type", choices=["pre-commit", "commit-msg", "pre-push"])
    p.add_argument("--config", default=None)
    p.add_argument("git_args", nargs="*", help="Arguments git passes to the hook")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="selfdox",
        description="See what a stranger can learn from your code, photos and commits, and fix it before you publish.",
        epilog="With no command, audits the current folder. Everything runs locally.",
    )
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")
    parser.add_argument("--version", action="version", version=f"selfdox {__version__}")
    _add_audit_parser(sub)
    _add_setup_parsers(sub)

    # scan
    p_scan = sub.add_parser("scan", help="Scan staged diff, git commit range, or full repository")
    mode_group = p_scan.add_mutually_exclusive_group()
    mode_group.add_argument("--diff", action="store_true", help="Incremental git-diff scan (default)")
    mode_group.add_argument("--full", "--full-scan", dest="full", action="store_true", help="Full-repo scan")
    mode_group.add_argument(
        "--changed-only",
        action="store_true",
        help="Scan only files changed in the working tree: staged + unstaged + untracked "
        "(ignores --base/--head)",
    )
    p_scan.add_argument(
        "path",
        nargs="?",
        default=None,
        help="Directory to scan (shorthand for --target; default: .)",
    )
    p_scan.add_argument("--target", default=None, help="Target repository or directory (default: .)")
    p_scan.add_argument("--base", default=None, help="Git base ref/SHA for range diff (default: staged index)")
    p_scan.add_argument("--head", default="HEAD", help="Git head ref for range diff (default: HEAD)")
    p_scan.add_argument(
        "--include-unstaged",
        action="store_true",
        help="Include unstaged and untracked files in --diff mode",
    )
    p_scan.add_argument("--config", default=None, help="Path to custom-rules.yaml")
    p_scan.add_argument(
        "--private-config",
        default=None,
        help=(
            "Private rules overlay (personal brands/hostnames/paths) merged on top of --config; "
            "defaults to $SELFDOX_PRIVATE_CONFIG. Keep it OUTSIDE the repository."
        ),
    )
    p_scan.add_argument(
        "--no-git-identity",
        action="store_true",
        help="Skip the git log author/committer identity audit",
    )
    p_scan.add_argument(
        "--repo-brand",
        default=None,
        help="Explicit owning brand for the target repo (a brand key from your rules, or 'neutral')",
    )
    p_scan.add_argument("--no-oss", action="store_true", help="Skip OSS tool runners (custom rules only)")
    p_scan.add_argument("--no-custom", action="store_true", help="Skip custom rules (OSS tools only)")
    p_scan.add_argument(
        "--strict-oss",
        action="store_true",
        help="Fail with exit code 2 if an enabled OSS binary is not installed",
    )
    p_scan.add_argument("--no-cache", action="store_true", help="Disable the SQLite SHA-256 content-hash cache (always re-scan every file)")
    p_scan.add_argument(
        "--read-only",
        action="store_true",
        help="Read-only dry-run mode: never writes cache or metadata into target repo",
    )
    p_scan.add_argument("--cache-dir", default=None, help="Custom directory for SQLite cache")
    p_scan.add_argument(
        "--no-drift-corrector",
        action="store_true",
        help="Disable automatic promotion from diff to full scan on drift threshold",
    )
    p_scan.add_argument(
        "--no-expand-imports",
        action="store_true",
        help="Disable depth-1 local import propagation in --diff mode",
    )
    p_scan.add_argument("--scan-binaries", action="store_true", help="Scan binary files")
    p_scan.add_argument(
        "--history",
        action="store_true",
        help="Also scan ALL git history/refs with `trufflehog git` (mandatory pre-publish gate; slower)",
    )
    p_scan.add_argument("--scan-archives", action="store_true", help="Also open archives up to 200 MB (archives up to 20 MB are always opened)")
    p_scan.add_argument(
        "--report-format",
        choices=["text", "json", "sarif", "github-annotations", "markdown"],
        default="text",
        help="Output report format (default: text)",
    )
    p_scan.add_argument("--output", "-o", default=None, help="Write report output to file")
    p_scan.add_argument(
        "--fail-on",
        choices=["error", "warning", "none"],
        default="error",
        help="Severity threshold for exit code 1 (default: error)",
    )
    p_scan.add_argument(
        "--allowlist",
        default=None,
        help="Path to allowlist.yaml (default: <target>/allowlist.yaml if present)",
    )
    p_scan.add_argument("--no-allowlist", action="store_true", help="Ignore allowlist.yaml")
    p_scan.add_argument(
        "--profile",
        action="store_true",
        help="Print per-stage timing summary (also shown with --verbose)",
    )
    p_scan.add_argument("--no-self", action="store_true", help="Do not detect this computer's own details")
    p_scan.add_argument("--verbose", "-v", action="store_true", help="Verbose output")
    p_scan.add_argument("--quiet", "-q", action="store_true", help="Suppress stdout when writing --output")

    # report
    p_rep = sub.add_parser("report", help="Render a saved JSON scan report into another format")
    p_rep.add_argument("--input", "-i", required=True, help="Path to JSON report produced by `scan`")
    p_rep.add_argument(
        "--format",
        choices=["text", "json", "sarif", "github-annotations", "markdown"],
        default="text",
        help="Target output format",
    )
    p_rep.add_argument("--output", "-o", default=None, help="Optional output file path")
    p_rep.add_argument("--pr-number", default=None, help="Optional PR number for GitHub annotations")

    # gate
    p_gate = sub.add_parser("gate", help="Evaluate a saved JSON report against a severity threshold")
    p_gate.add_argument("--input", "-i", required=True, help="Path to JSON report")
    p_gate.add_argument(
        "--fail-on",
        choices=["error", "warning", "none"],
        default="error",
        help="Severity threshold that triggers exit code 1 (default: error)",
    )

    # audit-log
    p_audit = sub.add_parser("audit-log", help="Show or verify the hook log kept in .git/")
    p_audit.add_argument("--target", default=".", help="Target git repo (default: .)")
    p_audit.add_argument(
        "--action",
        choices=["commit", "push", "bypass", "scan"],
        default="commit",
        help="Audit event action",
    )
    p_audit.add_argument("--reason", default="", help="Optional reason (especially for bypass)")
    p_audit.add_argument("--bypassed", action="store_true", help="Mark event as a local bypass")
    p_audit.add_argument("--verify", action="store_true", help="Verify audit log JSONL integrity")

    # install-hook / uninstall-hook
    p_inst = sub.add_parser("install-hook", help="Install native git pre-commit or pre-push hook")
    p_inst.add_argument("--target", default=".", help="Target git repo (default: .)")
    p_inst.add_argument("--type", dest="hook_type", choices=["pre-commit", "commit-msg", "pre-push", "all"], default="all")
    p_inst.add_argument("--config", default=None, help="Explicit config path to bake into hook")
    p_inst.add_argument("--force", action="store_true", help="Overwrite existing non-selfdox hook")
    p_inst.add_argument("--global", dest="is_global", action="store_true",
                        help="Check every repository on this computer (sets git's global core.hooksPath)")

    p_uninst = sub.add_parser("uninstall-hook", help="Remove selfdox git hook")
    p_uninst.add_argument("--target", default=".", help="Target git repo (default: .)")
    p_uninst.add_argument("--type", dest="hook_type", choices=["pre-commit", "commit-msg", "pre-push"], default="pre-commit")
    p_uninst.add_argument("--global", dest="is_global", action="store_true", help="Undo install-hook --global")

    # doctor
    p_doc = sub.add_parser("doctor", help="Check installed OSS tools and active configuration")
    p_doc.add_argument("--config", default=None, help="Path to custom-rules.yaml")
    p_doc.add_argument("--private-config", default=None, help="Private rules overlay (or $SELFDOX_PRIVATE_CONFIG)")
    p_doc.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output")

    # version
    sub.add_parser("version", help="Print selfdox version")

    return parser


def _load_report_json(path: Path) -> ScanResult:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Failed to read report JSON '{path}': {exc}") from exc
    return ScanResult.from_dict(data)


def _run_github_audit(args: argparse.Namespace) -> int:
    def say(text: str) -> None:
        print(f"  {text}", file=sys.stderr)

    try:
        account = github.load_account(include_private=args.include_private)
    except github.GitHubError as exc:
        print(f"Could not read your GitHub account: {exc}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    say(f"{account.login}: {plural(len(account.repos), 'repository').replace('repositorys', 'repositories')}, "
        f"{plural(len(account.gists), 'public gist')}")
    with tempfile.TemporaryDirectory(prefix="selfdox-") as tmp:
        cloned, failed = github.clone_all(account, Path(tmp), lambda name: say(f"downloaded {name}"))
        profile = exposure.profile_exposure(account.login, account.user_id, account.profile, account.gpg_emails,
                                             account.elsewhere, account.ssh_keys, account.pgp_keys)
        # A repository's own configuration must not be able to hide what strangers can see.
        code = _audit_paths(args, cloned, extra=[profile], use_repo_config=False)
    for name in failed:
        say(f"could not download {name}, so it was NOT checked")
    return max(code, int(ExitCode.TOOL_ERROR)) if failed else code


def _run_audit(args: argparse.Namespace) -> int:
    if args.github:
        return _run_github_audit(args)
    paths = [Path(p).expanduser().resolve() for p in args.paths]
    missing = [str(p) for p in paths if not p.is_dir()]
    if missing:
        print(f"Not a folder: {', '.join(missing)}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    names = [p.name for p in paths]
    return _audit_paths(args, [(p.name if names.count(p.name) == 1 else str(p), p) for p in dict.fromkeys(paths)])


def _audit_paths(
    args: argparse.Namespace, targets: list[tuple[str, Path]], *,
    extra: Sequence[exposure.RepoExposure] = (), use_repo_config: bool = True,
) -> int:
    repos = list(extra)
    for name, path in targets:
        try:
            cfg = load_config(repo_root=path if use_repo_config else None, private_config=args.private_config, detect_self=not args.no_self)
        except ConfigError as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        if len(targets) > 1 and sys.stderr.isatty():
            print(f"  auditing {name} …", file=sys.stderr)
        scanner = Scanner(cfg, read_only=True, history=not args.no_history, use_allowlist=use_repo_config)
        repos.append(exposure.collect(name, path, scanner.scan(path, mode="full")))
    if args.html:
        out = Path(args.html).expanduser()
        out.write_text(render_html(repos, next_steps(repos, [r.path for r in repos if r.path.is_dir()])), encoding="utf-8")
        print(f"Wrote {out}", file=sys.stderr)
    if getattr(args, "badge", None):
        worst = min((exposure.grade(r.result.findings) for r in repos if r.name != "GitHub profile"),
                    key=lambda g: g[1], default=("A", 100))
        Path(args.badge).expanduser().write_text(exposure.badge_svg(worst[0]), encoding="utf-8")
        print(f"Wrote {args.badge}", file=sys.stderr)
    _write_ci(args, repos)
    if args.as_json:
        print(json.dumps(exposure.to_dict(repos), indent=2, ensure_ascii=False))
    elif getattr(args, "annotations", False):
        from . import ci_report

        print(ci_report.annotations(repos, ci_report.workspace()))
    else:
        st = Style(use_color())
        print(exposure.render_text(repos, st, show_info=args.verbose))
        steps = next_steps(repos, [p for _, p in targets])
        if steps:
            print(f"  {st('Next', 'bold')}")
            for command, why in steps:
                print(f"    {st(command.ljust(32), 'cyan')} {st(why, 'dim')}")
            print()
    return exposure.exit_code(repos, args.fail_on)


def _write_ci(args: argparse.Namespace, repos: list[exposure.RepoExposure]) -> None:
    if not any(getattr(args, name, None) for name in ("summary", "sarif", "outputs", "pr_comment")):
        return
    from . import ci_report

    if getattr(args, "summary", None):
        shallow = not args.no_history and any(ci_report.is_shallow(r.path) for r in repos)
        with open(Path(args.summary).expanduser(), "a", encoding="utf-8") as fh:
            fh.write(ci_report.summary(repos, dossier=args.dossier, shallow=shallow))
    if getattr(args, "sarif", None):
        Path(args.sarif).expanduser().write_text(ci_report.sarif(repos, ci_report.workspace()), encoding="utf-8")
    if getattr(args, "outputs", None):
        ci_report.write_outputs(str(Path(args.outputs).expanduser()), ci_report.outputs(repos))
    if getattr(args, "pr_comment", False):
        print(f"selfdox: {ci_report.post_pr_comment(repos)}", file=sys.stderr)


def next_steps(repos: Sequence[exposure.RepoExposure], paths: Sequence[Path]) -> list[tuple[str, str]]:
    """At most three commands, most useful first."""
    findings = [f for r in repos for f in r.result.findings if f.severity != "info"]
    now = [f for f in findings if f.metadata.get("scope") != "history" and not f.file_path.startswith("git:")]
    old = [f for f in findings if f.metadata.get("scope") in ("history", "message")]
    steps: list[tuple[str, str]] = []
    if any(f.checker in ("secrets", "gitleaks") for f in findings):
        steps.append(("revoke the leaked keys first", "deleting them is not enough once they were pushed"))
    loose = sorted({f.file_path for f in now if f.metadata.get("untracked")})
    if loose:
        names = " ".join(shlex.quote(p) for p in loose[:3]) + (" …" if len(loose) > 3 else "")
        steps.append((f"printf '%s\\n' {names} >> .git/info/exclude",
                      "keep files that are not committed yet out of git for good"))
    if now:
        steps.append(("selfdox fix", "preview safe replacements, then add --write"))
    if _next_commit_uses_personal_email(paths):
        steps.append(("git config --global user.email ID+NAME@users.noreply.github.com",
                      "your next commit would publish your personal email (ID: github.com/settings/emails)"))
    if old and all(f.metadata.get("pushed") is False for f in old):
        steps.append(("selfdox fix --history ~/plan.txt",
                      "plan a cleanup of old commits: none is pushed yet, so nobody else has a copy"))
    elif old:
        steps.append(("selfdox fix --history ~/plan.txt", "plan a cleanup of old commits"))
    if not _hooks_installed(paths):
        steps.append(("selfdox install-hook --global", "stop new leaks in every repository"))
    return steps[:3]


def _next_commit_uses_personal_email(paths: Sequence[Path]) -> bool:
    from .config import DEFAULT_CONFIG

    personal = {d.lower() for d in DEFAULT_CONFIG.get("git_identity", {}).get("personal_email_domains") or []}
    for path in paths:
        proc = subprocess.run(["git", "-C", str(path), "config", "user.email"], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        domain = proc.stdout.strip().lower().rpartition("@")[2]
        if domain in personal:
            return True
    return False


def _hooks_installed(paths: Sequence[Path]) -> bool:
    if not paths:
        return True  # nothing local to protect
    for path in paths:
        for kind in ("pre-commit", "commit-msg"):  # hooks installed before the message check lack commit-msg
            proc = subprocess.run(["git", "-C", str(path), "rev-parse", "--git-path", f"hooks/{kind}"],
                                  capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
            if proc.returncode != 0:
                return True  # not a repository: hooks do not apply
            hook = Path(proc.stdout.strip())
            hook = hook if hook.is_absolute() else path / hook
            if not hook.is_file() or "selfdox managed hook" not in hook.read_text(encoding="utf-8", errors="ignore"):
                return False
    return True


def _run_package(args: argparse.Namespace) -> int:
    try:
        cfg = load_config(private_config=args.private_config, detect_self=not args.no_self)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    general = cfg.raw.setdefault("general", {})
    general["exclude_globs"] = [g for g in general.get("exclude_globs") or [] if g.startswith(".git")]  # all of it
    started = time.perf_counter()
    result = ScanResult(stats=ScanStats(mode="package", effective_mode="package", target=" ".join(args.paths)))
    files: list[tuple[Path, str]] = []
    for raw in args.paths:
        path = Path(raw).expanduser()
        if path.is_file():
            files.append((path, path.name))
        elif path.is_dir():
            files += [(p, p.relative_to(path).as_posix()) for p in sorted(path.rglob("*"))
                      if p.is_file() and not p.is_symlink() and ".git" not in p.relative_to(path).parts]
        else:
            result.errors.append(f"Not found: {raw}")
    with ProcessPoolExecutor(initializer=scanner_module._init_worker, initargs=(cfg, True, True)) as pool:
        scanned = list(pool.map(scanner_module._scan_item, [(p, rel, None) for p, rel in files], chunksize=16))
    for _, _, findings, suppressed, skipped in scanned:
        result.findings.extend(findings)
        result.stats.suppressed_count += suppressed
        result.stats.files_considered += 1
        result.stats.files_scanned += not skipped
    result.stats.duration_ms = (time.perf_counter() - started) * 1000
    print(format_result(result, "json" if args.as_json else "text", color=use_color()))
    hidden = sorted({f.file_path for f in result.findings if f.checker == "file-metadata"})
    if hidden and not args.as_json and len(hidden) <= 5 and all(Path(p).is_file() for p in args.paths):
        print(f"  Next: selfdox fix {' '.join(shlex.quote(p) for p in args.paths)} --write   "
              "removes the hidden details\n")
    if result.errors:
        return int(ExitCode.TOOL_ERROR)
    levels = {"error": ("error",), "warning": ("error", "warning"), "none": ()}[args.fail_on]
    return int(ExitCode.FINDINGS if any(f.severity in levels for f in result.findings) else ExitCode.CLEAN)


def _run_fix_history(args: argparse.Namespace, root: Path, cfg: Config) -> int:
    result = Scanner(cfg, read_only=True, run_oss=False, history=True).scan(root, mode="full")
    replace, drop, manual = history_plan(result, include_warnings=args.include_warnings)
    st = Style(use_color())
    if not replace and not drop:
        print(f"\n  {st('✔ Nothing in old commits can be replaced automatically', 'green')}\n")
        return int(ExitCode.FINDINGS if manual else ExitCode.CLEAN)
    try:
        command = write_history_plan(Path(args.history).expanduser(), root, replace, drop)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    print(f"\n  {st('Plan for old commits', 'bold')}: {plural(len(replace), 'replacement')}"
          + (f", {plural(len(drop), 'file')} removed from every commit" if drop else ""))
    for old, new in list(replace.items())[:10]:
        print(f"    {st(safe(old), 'red')} → {st(safe(new), 'green')}")
    for path in drop[:10]:
        print(f"    {st('remove', 'red')} {safe(path)}")
    if manual:
        print(f"\n  {st(plural(len(manual), 'secret') + ' must be revoked', 'yellow')}: rewriting does not make a published key safe.")
    print(f"""
  This rewrites every commit, so do it once, on a fresh clone, after fixing the current files:

    pip install git-filter-repo
    {command}
    git push --force --all

  Everyone else must clone again afterwards. GitHub keeps old commits reachable for a while,
  so ask GitHub support to clear cached views if the leak was serious.
""")
    return int(ExitCode.FINDINGS)


def _run_fix_files(args: argparse.Namespace, files: list[Path]) -> int:
    """Remove hidden location and author details from photos and documents, keeping a backup."""
    st = Style(use_color())
    base = None
    left = 0
    for path in files:
        raw = path.read_bytes()
        found = scan_metadata(path.name, raw)
        if not found:
            print(f"  {st('ok', 'dim')}     {path}  {st('nothing hidden', 'dim')}")
            continue
        try:
            clean = strip_metadata(path.name, raw)
        except CannotStrip as exc:
            print(f"  {st('manual', 'red')} {path}  {exc}")
            left += 1
            continue
        what = ", ".join(sorted({f.message.split(':')[0].split(' (')[0] for f in found}))
        if args.write:
            if base is None:
                base = Path.home() / ".cache" / "selfdox" / "backups"
                base.mkdir(parents=True, exist_ok=True)
                base = Path(tempfile.mkdtemp(prefix=f"files-{dt.datetime.now():%Y%m%d-%H%M%S}-", dir=base))
            shutil.copy2(path, base / f"{len(list(base.iterdir()))}-{path.name}")
            path.write_bytes(clean)
            print(f"  {st('cleaned', 'green')} {path}  {st(what, 'dim')}")
        else:
            print(f"  {st('would clean', 'yellow')} {path}  {st(what, 'dim')}")
            left += 1
    if base:
        print(f"\n  Originals kept in {base}")
    elif left and not args.write:
        print("\n  Nothing was changed. Add --write to clean these files. The picture itself is not touched.")
    return int(ExitCode.FINDINGS if left else ExitCode.CLEAN)


def _run_fix(args: argparse.Namespace) -> int:
    targets = [Path(p).expanduser() for p in args.paths or ["."]]
    files = [p for p in targets if p.is_file()]
    if files and len(files) == len(targets) and not args.history:
        return _run_fix_files(args, files)
    if len(targets) > 1:
        print("Give one folder, or only files.", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    root = targets[0].resolve()
    if not root.is_dir():
        print(f"Not a folder: {root}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    try:
        cfg = load_config(repo_root=root, private_config=args.private_config, detect_self=not args.no_self)
    except ConfigError as exc:
        print(f"Config error: {exc}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    if args.history:
        return _run_fix_history(args, root, cfg)
    result = Scanner(cfg, read_only=True, run_oss=False).scan(root, mode="full")
    plan = make_plan(root, result, include_warnings=args.include_warnings)
    backup = None
    if args.write:
        backup = back_up(root, plan)
        apply_plan(root, plan)
    print(render_plan(plan, Style(use_color()), written=args.write, backup=backup, all_levels=args.include_warnings))
    if args.include_warnings and plan.texts:
        print("  --all also changes addresses and folders that your code may really use. Check each one.\n")
    left = plan.manual or (not args.write and not plan.is_empty())
    return int(ExitCode.FINDINGS if left else ExitCode.CLEAN)


def _run_apart(args: argparse.Namespace) -> int:
    if not args.paths:
        groups = apart.load()
        if not groups:
            print("Nothing is kept apart yet. Example: selfdox apart ~/code/portfolio ~/code/anonymous-blog")
        for group in groups:
            print("  Kept apart: " + "  |  ".join(group))
        return int(ExitCode.CLEAN)
    paths = [Path(p).expanduser() for p in args.paths]
    missing = [str(p) for p in paths if not (p / ".git").exists()]
    if len(paths) < 2 or missing:
        print(f"Give two or more git repositories{': not one: ' + ', '.join(missing) if missing else ''}.",
              file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    group = apart.add(paths)
    print("Kept apart: " + "  |  ".join(group))
    print(f"Saved to {apart.config_path()} (not in any repository).")
    print("Each commit in these projects is now checked against the others, if its commit hook is installed:")
    print("  selfdox install-hook --global")
    return int(ExitCode.CLEAN)


def _run_init(args: argparse.Namespace) -> int:
    me = full_identity()
    if me.is_empty():
        print("Nothing specific to this computer was found, so there is nothing to save.")
        return int(ExitCode.CLEAN)
    for label, values in (
        ("Usernames", me.usernames), ("Machine names", me.hostnames), ("SSH hosts", me.ssh_hosts),
        ("Networks", me.networks), ("Tailnets", me.tailnets),
        ("Wi-Fi networks", me.wifi),
    ):
        if values:
            print(f"  {label:<14} {', '.join(values)}")
    if args.dry_run:
        print("\nDry run: nothing was written.")
        return int(ExitCode.CLEAN)
    try:
        path = write_private_rules(me, force=args.force)
    except FileExistsError as exc:
        print(f"\n{exc} already exists. Edit it, or pass --force to replace it.", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    print(f"\nSaved to {path} (readable only by you). Every scan on this computer now blocks these.")
    print("Next: run `selfdox install-hook` inside a repository to check each commit and push.")
    return int(ExitCode.CLEAN)


def _push_revs(repo: Path, stdin: str) -> list[list[str]]:
    """Commits each pushed ref would publish, from the lines git writes to a pre-push hook."""
    pushes = []
    for line in stdin.splitlines():
        parts = line.split()
        if len(parts) != 4 or set(parts[1]) == {"0"}:  # malformed, or a branch deletion
            continue
        revs = [parts[1], "--not", "--remotes"]
        if set(parts[3]) != {"0"} and commit_exists(repo, parts[3]):
            revs.append(parts[3])
        pushes.append(revs)
    return pushes


def _message_findings(scanner: Scanner, git_args: Sequence[str]) -> list[Finding]:
    """The message being written, minus the diff shown by `commit -v` and, in the editor, git's comment lines."""
    if not git_args:
        return []
    try:
        text = Path(git_args[0]).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    text = text.split("# ------------------------ >8 ------------------------")[0]
    # Git removes `#` lines only from a message written in the editor; with -m or -F they are kept and published.
    editor = "\n# Please enter the commit message" in text
    body = "\n".join("" if editor and line.startswith("#") else line for line in text.split("\n"))
    return scan_message(scanner.engine, body, brands=True)


def _run_agent_check(args: argparse.Namespace) -> int:
    if args.print_settings:
        print(json.dumps(agent_check.SETTINGS[args.tool], indent=2))
        return 0
    if args.install:
        root = Path.home() if args.is_global else agent_check._repo_root(Path.cwd())
        try:
            target = agent_check.settings_path(args.tool, root, args.is_global)
            print(_tilde(agent_check.install(target, agent_check.SETTINGS[args.tool])))
            if args.tool == "codex":
                print("Codex asks you to trust new hooks once: open Codex and type /hooks.")
        except (OSError, ValueError) as exc:
            print(f"selfdox agent-check: {_tilde(exc)}", file=sys.stderr)
            return agent_check.TOOL_ERROR
        return 0
    raw = sys.stdin.read()
    try:
        if not (args.path or args.shell) and agent_check.hook_event(raw) == "PostToolUse":
            _, _, cwd = agent_check.parse_hook_input(raw)
            root = agent_check._repo_root(cwd if cwd.is_dir() else Path.cwd())
            cfg = load_config(explicit_path=args.config, repo_root=root, detect_self=True)
            verdict = agent_check.check_after_command(cfg, root)
            if verdict.blocked:
                print(verdict.message(), file=sys.stderr)
                return agent_check.BLOCK
            return agent_check.ALLOW
        if args.path or args.shell:
            tool, tool_input, cwd = ("Bash", {"command": raw}, Path.cwd()) if args.shell else (
                "Write", {"file_path": args.path, "content": raw}, Path.cwd())
        else:
            tool, tool_input, cwd = agent_check.parse_hook_input(raw)
        root = agent_check._repo_root(cwd if cwd.is_dir() else Path.cwd())
        cfg = load_config(explicit_path=args.config, repo_root=root, detect_self=True)
        verdict = agent_check.check_tool_call(cfg, root, tool, tool_input)
        if tool == "Bash" and not verdict.blocked and not args.shell:
            agent_check.mark_start(root)
    except Exception as exc:  # noqa: BLE001 - a broken check must never stop the agent's work
        print(f"selfdox agent-check could not run ({type(exc).__name__}: {exc}); the change was not checked.",
              file=sys.stderr)
        return agent_check.TOOL_ERROR
    if verdict.blocked:
        print(verdict.message(), file=sys.stderr)
        return agent_check.BLOCK
    return agent_check.ALLOW


def _run_hook(args: argparse.Namespace) -> int:
    repo = Path.cwd()
    try:
        cfg = load_config(explicit_path=args.config, repo_root=repo, detect_self=True)
    except ConfigError as exc:
        print(f"selfdox config error: {exc}", file=sys.stderr)
        return int(ExitCode.TOOL_ERROR)
    scanner = Scanner(cfg)
    if args.hook_type == "pre-push":
        results = [scanner.scan_commits(repo, revs) for revs in _push_revs(repo, sys.stdin.read())]
    elif args.hook_type == "commit-msg":
        results = [ScanResult(findings=_message_findings(scanner, args.git_args))]
    else:
        results = [scanner.scan(repo, mode="diff", enable_drift_corrector=False, expand_imports=False)]
        apart_findings = apart.check_commit(repo)
        if apart_findings:
            results.append(ScanResult(findings=apart_findings))
    code = max((int(r.exit_code()) for r in results), default=0)
    action = "push" if args.hook_type == "pre-push" else "commit"
    append_audit_event(repo, action=action, findings_count=sum(len(r.findings) for r in results))
    for r in results:
        if r.findings or r.errors:
            print(format_result(r, "text", color=use_color(sys.stderr)), file=sys.stderr)
    if code:
        print(f"\n  selfdox stopped this {action}. Intentional? Add `selfdox:ignore` to the line, "
              f"or run `git {action} --no-verify` once.", file=sys.stderr)
    return code


_COMMANDS = ("audit", "apart", "fix", "package", "scan", "init", "install-hook", "uninstall-hook", "doctor", "report",
             "gate", "audit-log", "hook", "agent-check", "version")



def _tilde(path: object) -> str:
    """A path with the home folder written as ~, so pasted output does not name the user."""
    text, home = str(path), str(Path.home())
    if home not in ("", "/") and (text == home or text.startswith(home + os.sep)):
        return "~" + text[len(home):]
    return text

def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(errors="replace")
    parser = build_parser()
    args_list = list(sys.argv[1:] if argv is None else argv)
    if args_list and not args_list[0].startswith("-"):
        commands = list(_COMMANDS)
        if args_list[0] not in commands:
            if Path(args_list[0]).expanduser().is_dir():
                args_list.insert(0, "audit")  # `selfdox ~/code/project` means "audit that"
            elif Path(args_list[0]).expanduser().is_file():
                args_list.insert(0, "package")  # `selfdox photo.jpg` means "check these files"
            else:
                close = difflib.get_close_matches(args_list[0], commands, n=1)
                hint = f" Did you mean `selfdox {close[0]}`?" if close else " Run `selfdox --help` for the list."
                print(f"selfdox: unknown command `{args_list[0]}`.{hint}", file=sys.stderr)
                return int(ExitCode.TOOL_ERROR)
    elif args_list and args_list[0] not in ("-h", "--help", "--version") and not set(args_list) & set(_COMMANDS):
        # Options first: `selfdox --no-history` or `selfdox --json photo.jpg`. Pick the command the path implies.
        paths = [Path(a).expanduser() for a in args_list if not a.startswith("-")]
        files = [p for p in paths if p.is_file()]
        args_list.insert(0, "package" if files and not any(p.is_dir() for p in paths) else "audit")
    args = parser.parse_args(args_list)
    if args.command is None:
        args = parser.parse_args(["audit"])
    if args.command == "audit":
        return _run_audit(args)
    if args.command == "fix":
        return _run_fix(args)
    if args.command == "apart":
        return _run_apart(args)
    if args.command == "package":
        return _run_package(args)
    if args.command == "init":
        return _run_init(args)
    if args.command == "hook":
        return _run_hook(args)
    if args.command == "agent-check":
        return _run_agent_check(args)

    if args.command == "version":
        print(f"selfdox {__version__}")
        return int(ExitCode.CLEAN)

    if args.command == "doctor":
        try:
            cfg = load_config(explicit_path=args.config, private_config=args.private_config)
        except ConfigError as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        tools = [{**t, "path": _tilde(t["path"]) if t.get("path") else t.get("path")} for t in check_oss_environment(cfg)]
        here = agent_check._repo_root(Path.cwd())
        agent_on = [_tilde(p) for p in agent_check.installed_in(
            [Path.home() / ".claude" / "settings.json", here / ".claude" / "settings.json",
             here / ".claude" / "settings.local.json", agent_check.settings_path("codex", here, True),
             agent_check.settings_path("codex", here, False)])]
        if args.as_json:
            print(
                json.dumps(
                    {
                        "version": __version__,
                        "config_path": _tilde(cfg.source_path) if cfg.source_path else None,
                        "overlay_paths": [_tilde(p) for p in cfg.overlay_paths],
                        "rules_fingerprint": cfg.rules_fingerprint(),
                        "oss_tools": tools,
                        "agent_check": agent_on,
                    },
                    indent=2,
                )
            )
        else:
            # People paste this into bug reports: the home folder (and so the user name) is shown as ~.
            print(f"selfdox {__version__}")
            print(f"Config: {_tilde(cfg.source_path) if cfg.source_path else '(built-in defaults)'}")
            for ov in cfg.overlay_paths:
                print(f"Overlay: {_tilde(ov)}")
            print(f"Rules fingerprint: {cfg.rules_fingerprint()}")
            print("OSS Tools:")
            for t in tools:
                status = "INSTALLED" if t["available"] else "missing"
                loc = f" ({t['path']})" if t["path"] else ""
                print(f"  - {t['name']:12s}: {status}{loc}")
            if agent_on:
                print(f"AI agent check: on ({', '.join(agent_on)})")
            else:
                print("AI agent check: off. To check what Claude Code writes before it is written: "
                      "selfdox agent-check --install (for Codex: --install --tool codex)")
        return int(ExitCode.CLEAN)

    if args.command == "scan":
        target_path = Path(args.path or args.target or ".").resolve()
        if not target_path.is_dir():
            print(f"Target is not a directory: {target_path}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        try:
            cfg = load_config(
                explicit_path=args.config,
                repo_root=target_path,
                repo_brand_override=args.repo_brand,
                private_config=args.private_config,
                detect_self=not args.no_self,
            )
        except ConfigError as exc:
            print(f"Config error: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)

        # `scan <path>` with no explicit mode means "scan that directory" (full).
        explicit_mode = args.diff or args.changed_only
        mode = "full" if (args.full or (args.path and not explicit_mode)) else "diff"
        include_unstaged = args.include_unstaged or args.changed_only
        base_ref = None if args.changed_only else args.base
        scanner = Scanner(
            cfg,
            run_oss=not args.no_oss,
            run_custom=not args.no_custom,
            strict_oss=args.strict_oss,
            use_cache=not args.no_cache,
            read_only=args.read_only,
            cache_dir=Path(args.cache_dir).resolve() if args.cache_dir else None,
            scan_binaries=args.scan_binaries,
            scan_archives=args.scan_archives,
            history=args.history,
            check_git_identity=not args.no_git_identity,
            allowlist_path=Path(args.allowlist).resolve() if args.allowlist else None,
            use_allowlist=not args.no_allowlist,
        )
        result = scanner.scan(
            target_path,
            mode=mode,
            base_ref=base_ref,
            head_ref=args.head,
            include_unstaged=include_unstaged,
            enable_drift_corrector=not args.no_drift_corrector,
            expand_imports=not args.no_expand_imports,
        )
        rendered = format_result(result, args.report_format, verbose=args.verbose, profile=args.profile,
                                 color=not args.output and use_color())
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
            if not args.quiet:
                print(f"Wrote {args.report_format} report to {out_path}")
        else:
            print(rendered)
        return int(result.exit_code(fail_on=args.fail_on))

    if args.command == "report":
        try:
            result = _load_report_json(Path(args.input))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        rendered = format_result(result, args.format, pr_number=args.pr_number)
        if args.output:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        else:
            print(rendered)
        return int(ExitCode.CLEAN)

    if args.command == "gate":
        try:
            result = _load_report_json(Path(args.input))
        except ValueError as exc:
            print(str(exc), file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        code = result.exit_code(fail_on=args.fail_on)
        if code == ExitCode.CLEAN:
            print(
                f"GATE PASS: {result.error_count} error(s), {result.warning_count} warning(s) "
                f"(fail_on={args.fail_on})"
            )
        elif code == ExitCode.FINDINGS:
            print(
                f"GATE BLOCKED: {result.error_count} error(s), {result.warning_count} warning(s) "
                f"(fail_on={args.fail_on})",
                file=sys.stderr,
            )
        else:
            print(f"GATE TOOL ERROR: {'; '.join(result.errors)}", file=sys.stderr)
        return int(code)

    if args.command == "audit-log":
        target_path = Path(args.target).resolve()
        if args.verify:
            summary = verify_audit_log(target_path)
            print(json.dumps(summary, indent=2))
            return int(ExitCode.CLEAN if summary["valid"] else ExitCode.TOOL_ERROR)
        entry = append_audit_event(
            target_path,
            action=args.action,
            reason=args.reason,
            bypassed=args.bypassed or args.action == "bypass",
        )
        print(json.dumps(entry))
        return int(ExitCode.CLEAN)

    if args.command == "install-hook" and args.is_global:
        try:
            folder = install_global(force=args.force)
        except (FileExistsError, OSError, subprocess.CalledProcessError) as exc:
            print(f"Hook install failed: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        print(f"Every repository on this computer is now checked on commit and push (hooks in {folder}).")
        print("Each repository's own hooks still run. Projects that set their own core.hooksPath, such as husky, are not covered.")
        return int(ExitCode.CLEAN)

    if args.command == "uninstall-hook" and args.is_global:
        print("Removed the global hooks." if uninstall_global() else "selfdox global hooks were not installed.")
        return int(ExitCode.CLEAN)

    if args.command == "install-hook":
        try:
            kinds = list(HOOK_TYPES) if args.hook_type == "all" else [args.hook_type]
            for kind in kinds:
                hook_path = install_hook(
                    Path(args.target).resolve(),
                    hook_type=kind,
                    config_path=Path(args.config).resolve() if args.config else None,
                    force=args.force,
                )
                print(f"Installed selfdox {kind} hook at {hook_path}")
        except (ValueError, RuntimeError, FileExistsError) as exc:
            print(f"Hook install failed: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        return int(ExitCode.CLEAN)

    if args.command == "uninstall-hook":
        try:
            removed = uninstall_hook(Path(args.target).resolve(), hook_type=args.hook_type)
        except (ValueError, RuntimeError) as exc:
            print(f"Hook uninstall failed: {exc}", file=sys.stderr)
            return int(ExitCode.TOOL_ERROR)
        if removed:
            print(f"Removed selfdox {args.hook_type} hook.")
        else:
            print(f"No {args.hook_type} hook found.")
        return int(ExitCode.CLEAN)

    return int(ExitCode.TOOL_ERROR)


def entrypoint() -> None:
    sys.exit(main())


if __name__ == "__main__":
    entrypoint()
