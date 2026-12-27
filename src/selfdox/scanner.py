"""Incremental git-diff and full-repo scan orchestrator."""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path

from .allowlist import AllowlistError, find_allowlist, load_allowlist
from .archive_scan import HISTORY_STAGE_NAME, STAGE_NAME, run_archive_scan, run_history_scan
from .cache import ScanCache
from .config import Config
from .git_diff import (
    DeltaEntry,
    count_commits_since,
    expand_depth1_imports,
    get_git_dir,
    get_head_commit,
    is_git_repo,
    list_repo_files,
    read_blobs,
    select_diff_files,
)
from .git_identity import GitIdentityChecker
from .history import HistoryError, finding_key, scan_history
from .models import Finding, ScanResult, ScanStats
from .oss_runners import build_oss_runners, run_gitleaks_history
from .rules_engine import _DOCS_FILE, CustomRulesEngine, matches_any_glob

_Item = tuple[Path, str, str | None]
_ItemResult = tuple[str, str | None, list[Finding], int, bool]
_PROCESS_THRESHOLD = 300  # below this, starting processes costs more than it saves
_worker_state: tuple[CustomRulesEngine, bool, bool] | None = None


def _init_worker(config: Config, scan_binaries: bool, scan_archives: bool) -> None:
    global _worker_state
    _worker_state = CustomRulesEngine(config), scan_binaries, scan_archives


def _scan_item(item: _Item) -> _ItemResult:
    path, rel, digest = item
    if _worker_state is None:
        raise RuntimeError("worker not initialised")
    engine, binaries, archives = _worker_state
    findings, suppressed, skipped = engine.scan_file(path, rel, scan_binaries=binaries, scan_archives=archives)
    return rel, digest, findings, suppressed, skipped


def _content_hash(path: Path, blob: bytes | None) -> str:
    if blob is not None:
        return hashlib.sha256(blob).hexdigest()
    if path.is_symlink():
        return hashlib.sha256(b"symlink:" + os.fsencode(os.readlink(path))).hexdigest()
    with path.open("rb") as fh:
        return hashlib.file_digest(fh, "sha256").hexdigest()


_EXAMPLE_GLOBS = ["docs/**", "**/docs/**", "doc/**", "examples/**", "**/examples/**", "example/**", "**/example/**"]


def _honour_ignore_marker(findings: list[Finding], root: Path, marker: str) -> list[Finding]:
    """gitleaks and TruffleHog do not know selfdox's ignore marker, so apply it to their findings too."""
    if not marker:
        return findings
    lines: dict[str, list[str]] = {}

    def line_of(f: Finding) -> str:
        if f.snippet:
            return f.snippet
        path = str(f.metadata.get("path") or f.file_path)
        if path.startswith("git:"):
            path = path.split(":", 2)[-1]
        if path not in lines:
            try:
                lines[path] = (root / path).read_text(encoding="utf-8", errors="ignore").splitlines()
            except (OSError, ValueError):
                lines[path] = []
        text = lines[path]
        return text[f.line_number - 1] if 0 < f.line_number <= len(text) else ""

    return [f for f in findings if f.checker not in ("gitleaks", "trufflehog") or marker not in line_of(f)]


def _soften_project_defaults(findings: list[Finding]) -> None:
    """An address the project computes in a template is its default for every user; the docs repeat it."""
    defaults = {f.metadata.get("matched") for f in findings if f.metadata.get("softened") == "template default"}
    if not defaults:
        return
    for f in findings:
        if f.severity != "info" and f.checker == "homelab-guard" and f.metadata.get("matched") in defaults and (
                not f.metadata.get("own")):
            f.severity = "info"
            f.metadata["softened"] = "the project's own default"


_SUBNET_VALUE = re.compile(r"(?i)\bsubnet\b[\"']?\s*[:=]?\s*[\"']?(\d{1,3}(?:\.\d{1,3}){3}/\d{1,2})")


def _soften_container_subnets(findings: list[Finding]) -> None:
    """A Docker network the project's compose file creates lives inside one machine: its addresses, in the docs too,
    say nothing about your home network. Only the 172.16.0.0/12 range Docker uses, so a macvlan on the LAN still warns."""
    nets = set()
    for f in findings:
        if f.metadata.get("softened") == "container network" and (m := _SUBNET_VALUE.search(f.snippet)):
            try:
                net = ipaddress.ip_network(m.group(1), strict=False)
            except ValueError:
                continue
            if net.prefixlen >= 16 and net.subnet_of(ipaddress.ip_network("172.16.0.0/12")):
                nets.add(net)
    if not nets:
        return
    for f in findings:
        if f.severity == "info" or f.rule_id != "homelab-lan-ip" or f.metadata.get("own"):
            continue
        try:
            ip = ipaddress.ip_address(str(f.metadata.get("matched", "")))
        except ValueError:
            continue
        if any(ip in net for net in nets):
            f.severity = "info"
            f.metadata["softened"] = "the project's container network"


def _soften_phone_directories(findings: list[Finding]) -> None:
    """A file with five or more different phone numbers is a directory (shops, cinemas, hotlines), not your own number.
    Your number shows up as one value, however often it repeats."""
    by_file: dict[str, set[str]] = defaultdict(set)
    for f in findings:
        if f.rule_id == "personal-phone" and f.severity != "info":
            by_file[f.file_path].add(str(f.metadata.get("fingerprint") or f.snippet))
    crowded = {path for path, numbers in by_file.items() if len(numbers) >= 5}
    for f in findings:
        if f.file_path in crowded and f.rule_id == "personal-phone" and f.severity != "info" and not f.metadata.get("own"):
            f.severity = "info"
            f.metadata["softened"] = "a list of many numbers, not one person's"


def _soften_example_secrets(findings: list[Finding], test_globs: list[str]) -> list[Finding]:
    """Keys in tests, docs and examples are nearly always samples: report them without blocking the commit."""
    for f in findings:
        if f.severity != "error" or f.checker not in ("secrets", "gitleaks", "trufflehog") or f.metadata.get("verified"):
            continue
        path = str(f.metadata.get("path") or f.file_path)
        if path.startswith("git:"):
            path = path.split(":", 2)[-1]  # git:<commit>:<path>
        if matches_any_glob(path, test_globs) or matches_any_glob(path, _EXAMPLE_GLOBS):
            f.severity = "warning"
            f.metadata["softened"] = "sample location"
    for f in findings:  # an entropy guess inside tests is a made-up value nearly every time
        guess = (f.rule_id.startswith("generic") and f.checker == "gitleaks") or (
            f.checker == "trufflehog" and f.metadata.get("softened") == "unconfirmed TruffleHog guess")
        if f.severity == "warning" and guess and not f.metadata.get("verified"):
            path = str(f.metadata.get("path") or f.file_path)
            if matches_any_glob(path.split(":", 2)[-1] if path.startswith("git:") else path, test_globs):
                f.severity = "info"
                f.metadata["softened"] = "guess in a test"
    for f in findings:  # a token in a tutorial page is the tutorial's sample (FastAPI repeats one in 13 languages)
        if f.severity == "warning" and f.checker == "gitleaks" and (f.rule_id.startswith("generic") or f.rule_id == "jwt"):
            path = str(f.metadata.get("path") or f.file_path)
            path = path.split(":", 2)[-1] if path.startswith("git:") else path
            if _DOCS_FILE.search(path) or (f.rule_id == "jwt" and matches_any_glob(path, test_globs)):
                f.severity = "info"
                f.metadata["softened"] = "sample in documentation or a test"
    return findings


def _soften_unconfirmed_guesses(findings: list[Finding]) -> list[Finding]:
    """TruffleHog runs without checking keys (that would send them to outside services), so what only it found is a
    guess: shown as a warning. Where the built-in rules or gitleaks found a key at the same spot, it still blocks."""
    def spot(f: Finding) -> tuple[str, int]:
        return str(f.metadata.get("path") or f.file_path), f.line_number

    confirmed = {spot(f) for f in findings if f.checker in ("secrets", "gitleaks") and f.severity == "error"}
    for f in findings:
        if (f.checker == "trufflehog" and f.severity == "error" and not f.metadata.get("verified")
                and spot(f) not in confirmed):
            f.severity = "warning"
            f.metadata["softened"] = "unconfirmed TruffleHog guess"
    return findings


def _merge_duplicate_secrets(findings: list[Finding]) -> list[Finding]:
    """Report a secret once when both a built-in rule and an external scanner found it.

    A specific result beats a generic guess, whichever scanner produced it.
    """
    def spot(f: Finding) -> tuple[str, int]:
        # Tools may disagree on which commit introduced a secret, so compare file names in history.
        return str(f.metadata.get("path") or f.file_path), f.line_number

    def is_generic(f: Finding) -> bool:
        return f.severity != "error"

    built_in = {spot(f) for f in findings if f.checker == "secrets" and not is_generic(f)}
    findings = [
        f for f in findings if f.checker != "gitleaks" or not is_generic(f) or spot(f) not in built_in
    ]
    # gitleaks and TruffleHog often both report one key: keep the confirmed-live result, else gitleaks (it masks).
    live = {spot(f) for f in findings if f.checker == "trufflehog" and f.metadata.get("verified")}
    gitleaks = {spot(f) for f in findings if f.checker == "gitleaks"}
    findings = [
        f for f in findings
        if not (f.checker == "trufflehog" and not f.metadata.get("verified") and spot(f) in gitleaks)
        and not (f.checker == "gitleaks" and spot(f) in live)
    ]
    external = {spot(f) for f in findings if f.checker in ("gitleaks", "trufflehog")}
    return [f for f in findings if f.checker != "secrets" or spot(f) not in external]


_RANK = {"error": 0, "warning": 1, "info": 2}


def _merge_same_spot(findings: list[Finding]) -> list[Finding]:
    """One leak, one finding: when two rules match the same text, keep the stronger and more specific one."""
    def span(f: Finding) -> tuple[int, int] | None:
        matched = str(f.metadata.get("matched") or "")
        return (f.column, f.column + len(matched)) if f.column > 0 and matched else None

    def strength(f: Finding) -> tuple[int, int]:
        specific = f.rule_id.startswith("yours-") or "-real-" in f.rule_id
        return _RANK.get(f.severity, 3), 0 if specific else 1

    by_line: dict[tuple[str, int], list[Finding]] = defaultdict(list)
    for f in findings:
        by_line[(f.file_path, f.line_number)].append(f)
    dropped: set[int] = set()
    for group in by_line.values():
        if len(group) < 2:
            continue
        group = sorted(group, key=strength)
        for i, keep in enumerate(group):
            if id(keep) in dropped or span(keep) is None:
                continue
            a = span(keep)
            for other in group[i + 1 :]:
                b = span(other)
                if b and other.rule_id != keep.rule_id and a[0] < b[1] and b[0] < a[1]:
                    dropped.add(id(other))
    return [f for f in findings if id(f) not in dropped]


_FAKE_NAME = re.compile(r"(?i)\b\w*(?:fake|dummy|mock|sample|placeholder|example|not_?a_?real)\w*\s*[:=]")
_QUOTED_ITEM = re.compile(r"""["'][^"'\n]{1,32}["']\s*[,:\]]""")
_DOWNGRADE = {"error": "warning", "warning": "info", "info": "info"}


def _drop_tables_with_rls(findings: list[Finding], repo_root: Path) -> list[Finding]:
    """A Supabase table reported without row-level security is fine once any migration switches it on, often a later
    one. Read every SQL file of the project for that, only when such a table was reported."""
    if not any("rls_table" in f.metadata for f in findings):
        return findings
    from .code_privacy import tables_with_rls
    enabled: set[str] = set()
    for n, path in enumerate(p for p in repo_root.rglob("*.sql") if "node_modules" not in p.parts and ".git" not in p.parts):
        if n >= 5000:
            break
        try:
            if path.stat().st_size <= 2_000_000:
                enabled |= tables_with_rls(path.read_text(encoding="utf-8", errors="ignore"))
        except OSError:
            continue
    if "*" in enabled:  # a loop switches it on for every table of the schema
        return [f for f in findings if "rls_table" not in f.metadata]
    return [f for f in findings if f.metadata.get("rls_table") not in enabled]


def _soften_lists_and_placeholders(findings: list[Finding]) -> list[Finding]:
    """Words in a block list, `<placeholders>` and keys named as fake are not leaks of the usual kind."""
    for f in findings:
        line = f.snippet or ""
        matched = str(f.metadata.get("matched") or "")
        if not line:
            continue
        if f.checker in ("secrets", "gitleaks") and _FAKE_NAME.search(line):
            f.severity = "info"
            f.message += " (named as fake)"
        elif "cloudflareinsights" in line or "data-cf-beacon" in line:
            f.severity = "info"
            f.message += " (a Cloudflare analytics token: public by design)"
        elif f.rule_id in ("secret-google-api-key", "gcp-api-key") and re.search(
                r"(?i)projectId|authDomain|messagingSenderId|firebase|google_(?:api|crash_reporting_api)_key"
                r"|(?:^|/)(?:google-services\.json|GoogleService-Info\.plist)$", line + "\n" + f.file_path):
            f.severity = "warning"
            f.message += " (a Firebase web key: public by design, so check your security rules instead)"
        elif not matched:
            continue
        elif f"<{matched}>" in line or f"<{matched.lower()}>" in line.lower():
            f.severity = _DOWNGRADE[f.severity]
            f.message += " (as a placeholder)"
        elif f.checker != "secrets" and (
            (line.count("|") >= 3 and re.search(rf"(?i)(?:\||\(){re.escape(matched)}|{re.escape(matched)}\|", line))
            or len(_QUOTED_ITEM.findall(line)) >= 4
            or re.search(rf"(?i)\[/{re.escape(matched)}/g?i?,", line)
        ):
            f.severity = _DOWNGRADE[f.severity] if f.severity == "error" else f.severity
            f.message += " (in a list of words: the list itself still publishes it)"
    return findings


class Scanner:
    """Runs OSS tools + custom rules with incremental git-diff & SQLite caching."""

    def __init__(
        self,
        config: Config,
        *,
        run_oss: bool = True,
        run_custom: bool = True,
        strict_oss: bool = False,
        use_cache: bool = True,
        read_only: bool = False,
        cache_dir: Path | None = None,
        scan_binaries: bool = False,
        scan_archives: bool = False,
        history: bool = False,
        max_workers: int | None = None,
        check_git_identity: bool = True,
        allowlist_path: Path | None = None,
        use_allowlist: bool = True,
    ) -> None:
        self.allowlist_path = allowlist_path
        self.use_allowlist = use_allowlist
        self.config = config
        self.run_oss = run_oss
        self.run_custom = run_custom
        self.strict_oss = strict_oss
        self.read_only = read_only
        self.use_cache = use_cache and not read_only
        self.cache_dir = cache_dir
        self.scan_binaries = scan_binaries
        self.scan_archives = scan_archives
        self.history = history
        self.max_workers = max_workers or min(8, max(1, (os.cpu_count() or 2)))
        self.engine = CustomRulesEngine(config)
        self.check_git_identity = check_git_identity
        self.identity_checker = GitIdentityChecker(config)

    def _cache_path(self, repo_root: Path) -> Path | None:
        """Cache inside .git so a scan never leaves files in the working tree."""
        if self.cache_dir is not None:
            return self.cache_dir / "cache.db"
        git_dir = get_git_dir(repo_root)
        return git_dir / "selfdox" / "cache.db" if git_dir is not None else None

    def scan(
        self,
        target: Path,
        *,
        mode: str = "diff",
        base_ref: str | None = None,
        head_ref: str = "HEAD",
        include_unstaged: bool = False,
        enable_drift_corrector: bool = True,
        expand_imports: bool = True,
    ) -> ScanResult:
        """Execute either incremental (`diff`) or full-repo (`full`) scan."""
        t0 = time.perf_counter()
        timings: dict[str, int] = {}
        repo_root = target.resolve()
        if not repo_root.exists():
            return ScanResult(
                errors=[f"Target path does not exist: {repo_root}"],
                stats=ScanStats(mode=mode, effective_mode=mode, target=str(repo_root), read_only=self.read_only),
                config_path=self.config.source_path,
            )

        rules_hash = self.config.rules_fingerprint()
        effective_mode = mode
        drift_triggered = False
        fallback_reason: str | None = None
        deltas: list[DeltaEntry] = []

        cache_path = self._cache_path(repo_root)
        # The scanned directory may be part of a larger repository: keep their cache entries apart.
        rules_hash = f"{rules_hash}:{hashlib.sha256(str(repo_root).encode()).hexdigest()[:8]}"
        with ScanCache(
            cache_path or repo_root / ".selfdox" / "cache.db",
            enabled=self.use_cache and cache_path is not None,
        ) as cache:
            # Check drift corrector before running incremental scan
            if effective_mode == "diff" and enable_drift_corrector and self.use_cache:
                last_commit = cache.get_meta("last_full_scan_commit")
                commits_since = (
                    count_commits_since(repo_root, last_commit) if last_commit else None
                )
                promote, reason = cache.needs_drift_full_scan(
                    commits_since_last=commits_since,
                    max_commits=self.config.drift_max_commits,
                    max_hours=self.config.drift_max_hours,
                )
                if promote:
                    effective_mode = "full"
                    drift_triggered = True
                    fallback_reason = reason

            # Determine candidate file list
            t_stage = time.perf_counter_ns()
            imports_expanded = 0
            if effective_mode == "diff":
                selection = select_diff_files(
                    repo_root=repo_root,
                    base_ref=base_ref,
                    head_ref=head_ref,
                    include_unstaged=include_unstaged,
                )
                if selection.fallback_to_full:
                    effective_mode = "full"
                    fallback_reason = selection.reason
                    file_paths = list_repo_files(repo_root)
                else:
                    deltas = selection.entries
                    file_paths = []
                    for entry in deltas:
                        if entry.action == "D":
                            cache.delete(entry.path)
                        else:
                            file_paths.append(entry.path)
                    if expand_imports and file_paths:
                        extra = expand_depth1_imports(repo_root, file_paths)
                        if extra:
                            imports_expanded = len(extra)
                            file_paths.extend(extra)
            else:
                file_paths = list_repo_files(repo_root)

            timings["file_selection"] = time.perf_counter_ns() - t_stage
            stats = ScanStats(
                mode=mode,
                effective_mode=effective_mode,
                target=str(repo_root),
                files_considered=len(file_paths),
                imports_expanded=imports_expanded,
                drift_triggered=drift_triggered,
                fallback_reason=fallback_reason,
                read_only=self.read_only,
            )

            all_findings: list[Finding] = []
            errors: list[str] = []

            # 1. Rules engine (brand separation, homelab leaks, secrets, file metadata)
            if self.run_custom:
                t_stage = time.perf_counter_ns()
                blobs: dict[str, bytes] = {}
                if effective_mode == "diff" and not include_unstaged:
                    changed = [d.path for d in deltas if d.action != "D" and self._is_scannable(d.path)]
                    blobs = read_blobs(repo_root, head_ref if base_ref else "", changed)
                custom_findings = self._run_custom_scan(
                    repo_root=repo_root,
                    file_paths=file_paths,
                    deltas=deltas,
                    cache=cache,
                    rules_hash=rules_hash,
                    stats=stats,
                    blobs=blobs,
                )
                all_findings.extend(custom_findings)
                timings["custom_rules"] = time.perf_counter_ns() - t_stage

            # 1b. Git history identity audit (full scans: whole history; range diffs: base..head)
            if self.run_custom and self.check_git_identity:
                rev_range: str | None = None
                run_identity = effective_mode == "full"
                if effective_mode == "diff" and base_ref:
                    rev_range, run_identity = f"{base_ref}..{head_ref}", True
                if run_identity and is_git_repo(repo_root):
                    t_stage = time.perf_counter_ns()
                    all_findings.extend(self.identity_checker.check(repo_root, rev_range))
                    timings["git_identity"] = time.perf_counter_ns() - t_stage
                elif effective_mode == "diff" and not base_ref and is_git_repo(repo_root):
                    # A staged commit: check who it will be signed by before it exists
                    all_findings.extend(self.identity_checker.check_pending(repo_root))

            # 2. Battle-tested OSS Tools (gitleaks, trufflehog, ruff, semgrep, biome)
            if self.run_oss and file_paths:
                t_stage = time.perf_counter_ns()
                scannable_for_oss = [
                    p for p in file_paths if not self.engine.should_exclude(p)
                ]
                for runner in build_oss_runners(self.config):
                    if not runner.enabled:
                        continue
                    if not runner.is_available():
                        stats.oss_tools_skipped.append(runner.name)
                        if self.strict_oss:
                            errors.append(f"Required OSS tool not installed: {runner.binary}")
                        continue
                    stats.oss_tools_run.append(runner.name)
                    oss_findings, oss_err = runner.run(
                        repo_root=repo_root,
                        files=scannable_for_oss,
                        mode=effective_mode,
                        base_ref=base_ref,
                    )
                    if oss_err:
                        errors.append(oss_err)
                    all_findings.extend(oss_findings)
                timings["oss_tools"] = time.perf_counter_ns() - t_stage

            # 2b. Optional trufflehog archive/binary stage (info-skipped if not installed).
            # Allowlist: exclude_globs filter inputs; the inline ignore marker suppresses results.
            if self.run_oss and file_paths:
                arch_findings, arch_sup, arch_status, arch_note = run_archive_scan(
                    self.config,
                    repo_root,
                    [p for p in file_paths if not self.engine.should_exclude(p)],
                    is_suppressed=self._archive_suppressed,
                )
                all_findings.extend(arch_findings)
                stats.suppressed_count += arch_sup
                if arch_status == "ran":
                    stats.oss_tools_run.append(STAGE_NAME)
                elif arch_status == "skipped":
                    stats.oss_tools_skipped.append(STAGE_NAME)
                if arch_note:
                    stats.notes.append(arch_note)

            # 2c. Opt-in full-history stage (--history): all commits/refs via trufflehog git.
            if self.history and is_git_repo(repo_root) and get_head_commit(repo_root):
                t_stage = time.perf_counter_ns()
                if self.run_custom:
                    try:
                        native, stats.commits_scanned = scan_history(
                            repo_root, self.engine, known={finding_key(f) for f in all_findings},
                            workers=min(4, os.cpu_count() or 1),
                        )
                        all_findings.extend(native)
                    except HistoryError as exc:
                        errors.append(str(exc))
                if self.run_oss:
                    current = {f.metadata.get("fingerprint") for f in all_findings
                               if f.metadata.get("scope") != "history"} - {None}
                    gl_findings, gl_error = run_gitleaks_history(self.config, repo_root)
                    all_findings.extend(
                        f for f in gl_findings
                        if f.metadata["fingerprint"] not in current
                        and not self.engine.should_exclude(str(f.metadata["path"]))
                    )
                    if gl_error:
                        errors.append(gl_error)
                timings["history"] = time.perf_counter_ns() - t_stage
            if self.run_oss and self.history and is_git_repo(repo_root):
                h_findings, h_sup, h_status, h_note = run_history_scan(
                    self.config, repo_root, is_suppressed=self._archive_suppressed
                )
                all_findings.extend(h_findings)
                stats.suppressed_count += h_sup
                if h_status == "ran":
                    stats.oss_tools_run.append(HISTORY_STAGE_NAME)
                else:
                    stats.oss_tools_skipped.append(HISTORY_STAGE_NAME)
                if h_note:
                    stats.notes.append(h_note)

            if effective_mode == "full" and self.use_cache:
                t_stage = time.perf_counter_ns()
                cache.record_full_scan(get_head_commit(repo_root))
                timings["cache_finalize"] = time.perf_counter_ns() - t_stage

        # 3. Allowlist triage (applied after cache so cached findings stay raw/reusable)
        al_path = find_allowlist(repo_root, self.allowlist_path) if self.use_allowlist else None
        if al_path is not None:
            t_stage = time.perf_counter_ns()
            try:
                allowlist = load_allowlist(al_path)
            except AllowlistError as exc:
                errors.append(str(exc))
            else:
                all_findings, stats.allowlisted_count, expired = allowlist.apply(all_findings)
                for msg in expired:
                    all_findings.append(
                        Finding(
                            checker="selfdox",
                            rule_id="allowlist-expired",
                            severity="warning",
                            file_path=al_path.name,
                            line_number=1,
                            message=msg,
                        )
                    )
            timings["allowlist"] = time.perf_counter_ns() - t_stage

        all_findings = _honour_ignore_marker(all_findings, repo_root, self.engine.ignore_marker)
        all_findings = _soften_lists_and_placeholders(_merge_same_spot(
            _soften_example_secrets(_merge_duplicate_secrets(_soften_unconfirmed_guesses(all_findings)), self.engine.test_globs)))
        _soften_project_defaults(all_findings)
        _soften_container_subnets(all_findings)
        _soften_phone_directories(all_findings)
        all_findings = _drop_tables_with_rls(all_findings, repo_root)

        # Deterministic sort for reproducible reports & incremental/full parity
        all_findings.sort(
            key=lambda f: (f.file_path, f.line_number, f.column, f.rule_id, f.checker)
        )
        stats.stage_timings_ns = timings
        stats.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)

        return ScanResult(
            findings=all_findings,
            stats=stats,
            errors=errors,
            config_path=self.config.source_path,
        )

    def _scan_in_processes(self, items: list[_Item]) -> list[_ItemResult] | None:
        """Regex work holds the interpreter lock, so large scans need processes. None if unavailable."""
        try:
            with ProcessPoolExecutor(
                max_workers=self.max_workers,
                initializer=_init_worker,
                initargs=(self.config, self.scan_binaries, self.scan_archives),
            ) as pool:
                return list(pool.map(_scan_item, items, chunksize=32))
        except (OSError, ImportError, NotImplementedError, BrokenProcessPool):
            return None

    def scan_commits(self, target: Path, revs: list[str]) -> ScanResult:
        """Scan everything a set of commits adds, including lines a later commit removed again."""
        t0 = time.perf_counter()
        repo_root = target.resolve()
        stats = ScanStats(mode="commits", effective_mode="commits", target=str(repo_root), read_only=True)
        findings: list[Finding] = []
        errors: list[str] = []
        try:
            findings, stats.commits_scanned = scan_history(repo_root, self.engine, revs)
        except HistoryError as exc:
            errors.append(str(exc))
        if self.check_git_identity:
            findings.extend(self.identity_checker.check(repo_root, revs))
        al_path = find_allowlist(repo_root, self.allowlist_path) if self.use_allowlist else None
        if al_path is not None:
            try:
                findings, stats.allowlisted_count, _ = load_allowlist(al_path).apply(findings)
            except AllowlistError as exc:
                errors.append(str(exc))
        stats.duration_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        return ScanResult(findings=findings, stats=stats, errors=errors, config_path=self.config.source_path)

    def _is_scannable(self, rel_path: str) -> bool:
        return (self.engine.is_metadata_path(rel_path) or self.engine.is_lock_path(rel_path)
                or not self.engine.should_exclude(rel_path) or self.engine.keys_only(rel_path))

    def _archive_suppressed(self, rel_path: str, snippet: str) -> bool:
        if self.engine.should_exclude(rel_path):
            return True
        return bool(snippet) and self.engine._is_line_suppressed(snippet, "trufflehog")

    def _run_custom_scan(
        self,
        *,
        repo_root: Path,
        file_paths: list[str],
        deltas: list[DeltaEntry],
        cache: ScanCache,
        rules_hash: str,
        stats: ScanStats,
        blobs: dict[str, bytes],
    ) -> list[Finding]:
        rename_map = {
            d.path: d.old_path for d in deltas if d.action == "R" and d.old_path is not None
        }
        findings: list[Finding] = []
        to_scan: list[tuple[Path, str, str | None]] = []

        for rel in file_paths:
            if not self._is_scannable(rel):
                stats.files_skipped += 1
                continue
            abs_path = repo_root / rel
            if rel not in blobs and not abs_path.is_file() and not abs_path.is_symlink():
                stats.files_skipped += 1
                continue

            content_hash: str | None = None
            if self.use_cache:
                try:
                    content_hash = _content_hash(abs_path, blobs.get(rel))
                except OSError:
                    stats.files_skipped += 1
                    continue

                # Handle rename without re-scanning ONLY if inferred brand context is unchanged
                old_rel = rename_map.get(rel)
                if old_rel and (
                    self.engine.infer_brand_context(old_rel)
                    == self.engine.infer_brand_context(rel)
                ):
                    rebound = cache.rename(old_rel, rel, content_hash, rules_hash)
                    if rebound is not None:
                        findings.extend(rebound)
                        stats.files_cached += 1
                        continue
                elif old_rel:
                    cache.delete(old_rel)

                cached = cache.get(rel, content_hash, rules_hash)
                if cached is not None:
                    findings.extend(cached)
                    stats.files_cached += 1
                    continue

            to_scan.append((abs_path, rel, content_hash))

        def _worker(item: tuple[Path, str, str | None]) -> tuple[str, str | None, list[Finding], int, bool]:
            abs_p, rel_p, digest = item
            if rel_p in blobs:
                f_list, sup, skipped = self.engine.scan_bytes(
                    rel_p, blobs[rel_p], scan_binaries=self.scan_binaries
                )
                return rel_p, digest, f_list, sup, skipped
            f_list, sup, skipped = self.engine.scan_file(
                abs_p,
                rel_p,
                scan_binaries=self.scan_binaries,
                scan_archives=self.scan_archives,
            )
            return rel_p, digest, f_list, sup, skipped

        if len(to_scan) <= 8 or self.max_workers <= 1:
            worker_results = [_worker(item) for item in to_scan]
        else:
            worker_results = None
            if len(to_scan) >= _PROCESS_THRESHOLD and not blobs:
                worker_results = self._scan_in_processes(to_scan)
            if worker_results is None:
                with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
                    worker_results = list(pool.map(_worker, to_scan))

        for rel_p, digest, f_list, sup, skipped in worker_results:
            if skipped:
                stats.files_skipped += 1
                continue
            stats.files_scanned += 1
            stats.suppressed_count += sup
            findings.extend(f_list)
            if self.use_cache and digest is not None:
                cache.put(rel_p, digest, rules_hash, f_list)

        return findings
