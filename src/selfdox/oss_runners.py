"""Wrappers for battle-tested OSS security & lint tools.

selfdox adopts OSS tools first (gitleaks, trufflehog, ruff, semgrep, biome)
and writes custom rules ONLY for multi-brand separation and homelab leaks.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any

from .config import Config
from .models import Finding
from .secrets import fingerprint, mask, redact

_JS_TS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json"}
_PY_EXTS = {".py", ".pyi"}


class OSSRunner(ABC):
    """Base wrapper for an external OSS security/lint binary."""

    name: str = ""
    binary: str = ""

    def __init__(self, tool_config: dict[str, Any]) -> None:
        self.tool_config = tool_config or {}
        self.enabled = bool(self.tool_config.get("enabled", True))
        self.default_severity = str(self.tool_config.get("severity", "error"))

    def is_available(self) -> bool:
        return shutil.which(self.binary) is not None

    @abstractmethod
    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        """Run the OSS tool and return (findings, error_message_if_tool_crashed)."""



_TOOL_VERB = re.compile(r"(?i)^(?:detected|identified|discovered|found|uncovered)\s+(?:an?\s+)?(?:potential\s+|possible\s+)?")


def plain_label(description: str) -> str:
    """gitleaks' rule text in selfdox's words: "Detected a Generic API Key" -> "Possible API key or password"."""
    label = _TOOL_VERB.sub("", description.split(",")[0].rstrip(".").strip())
    if not label:
        return "Possible key or password (found by gitleaks)"
    if label.lower() in ("generic api key", "generic secret", "generic api token"):
        return "Possible API key or password"
    return label[0].upper() + label[1:]

def _relativize(file_path: str, repo_root: Path) -> str:
    p = Path(file_path)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(repo_root.resolve()).as_posix()
        except ValueError:
            return p.as_posix()
    norm = file_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm


def safe_redacted(text: str) -> str:
    """TruffleHog's "Redacted" text keeps part of private keys: mask it like everything else."""
    text = text[:200]
    return mask(text) if text.startswith("-----BEGIN") else redact(text)[:120]


def _plausible_guess(secret: str) -> bool:
    """gitleaks' entropy guesses go through the same test as selfdox's own: names, slugs, versions are not keys."""
    from .secrets import SECRET_RULES, _plausible

    generic = next((r for r in SECRET_RULES if r.rule_id == "secret-generic-assignment"), None)
    if re.match(r"\d+\.\d+\.", secret):
        return False  # a version number
    return generic is None or _plausible(generic, secret)


def _gitleaks_finding(leak: dict[str, Any], file_path: str, severity: str) -> Finding:
    """Convert one result, masking the secret here. gitleaks' own redaction would hide whether two
    results are the same secret, and its raw output only ever travels through a pipe."""
    secret = str(leak.get("Secret") or leak.get("Match") or "")
    rule_id = str(leak.get("RuleID", "gitleaks-secret"))
    masked = mask(secret) if secret else ""
    snippet = str(leak.get("Match") or "").replace(secret, masked) if secret else ""
    label = plain_label(str(leak.get("Description") or ""))
    return Finding(
        checker="gitleaks",
        rule_id=rule_id,
        # "generic" rules guess from entropy: worth a look, not worth blocking a commit. A version number is no key.
        severity=("info" if not _plausible_guess(secret) else "warning") if rule_id.startswith("generic") else severity,
        file_path=file_path,
        line_number=int(leak.get("StartLine", 1) or 1),
        column=max(1, int(leak.get("StartColumn", 1) or 1)),
        message=f"{label}: {masked}" if masked else label,
        snippet=redact(" ".join(snippet.split())),
        metadata={"fingerprint": fingerprint(secret), "entropy": leak.get("Entropy")},
    )


class GitleaksRunner(OSSRunner):
    """Gitleaks secret scanner (OSS Layer 1a)."""

    name = "gitleaks"
    binary = "gitleaks"

    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        if mode == "diff" and not base_ref:
            cmd = [
                self.binary,
                "git",
                "--staged",
                "--report-format",
                "json",
                "--report-path",
                "-",
                "--exit-code",
                "1",
                str(repo_root),
            ]
        else:
            cmd = [
                self.binary,
                "detect",
                "--no-git",
                "--source",
                str(repo_root),
                "--report-format",
                "json",
                "--report-path",
                "-",
                "--exit-code",
                "1",
            ]

        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode not in (0, 1):
            return [], f"gitleaks exited with code {proc.returncode}: {proc.stderr.strip()}"

        raw = proc.stdout.strip()
        if not raw or raw == "null":
            return [], None

        try:
            leaks = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], f"gitleaks JSON parse error: {exc}"

        if not isinstance(leaks, list):
            return [], None

        # gitleaks walks everything on disk, including ignored folders such as .venv: keep only ours.
        file_filter = set(files) if files else None
        findings: list[Finding] = []
        for leak in leaks:
            rel = _relativize(str(leak.get("File", "")), repo_root)
            if file_filter is not None and rel not in file_filter:
                continue
            findings.append(_gitleaks_finding(leak, rel, self.default_severity))
        return findings, None


def run_gitleaks_history(config: Config, repo_root: Path) -> tuple[list[Finding], str | None]:
    """Scan all commits with gitleaks. Returns nothing when it is disabled or not installed."""
    runner = GitleaksRunner(config.oss.get("gitleaks") or {})
    if not runner.enabled or not runner.is_available():
        return [], None
    proc = subprocess.run(
        ["gitleaks", "git", "--log-opts=--all", "--no-banner", "--report-format", "json",
         "--report-path", "-", "--exit-code", "0", str(repo_root)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    if proc.returncode != 0:
        return [], f"gitleaks history scan failed: {proc.stderr.strip()[-300:]}"
    try:
        leaks = json.loads(proc.stdout.strip() or "[]") or []
    except json.JSONDecodeError as exc:
        return [], f"gitleaks JSON parse error: {exc}"
    # gitleaks reports a secret once per commit that touches it. Keep the oldest of each.
    oldest: dict[tuple[str, str], Finding] = {}
    for leak in sorted(leaks, key=lambda item: str(item.get("Date", "")), reverse=True):
        sha, path = str(leak.get("Commit", "")), str(leak.get("File", ""))
        finding = _gitleaks_finding(leak, f"git:{sha[:12]}:{path}", runner.default_severity)
        finding.metadata.update({"commit": sha, "scope": "history", "path": path})
        oldest[finding.rule_id, finding.metadata["fingerprint"]] = finding
    return list(oldest.values()), None


class TrufflehogRunner(OSSRunner):
    """Trufflehog verified secret scanner (OSS Layer 1b)."""

    name = "trufflehog"
    binary = "trufflehog"

    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        cmd = [self.binary, "filesystem", "--json", "--no-update"]
        if self.tool_config.get("only_verified", True):
            cmd.append("--only-verified")
        if mode == "diff" and files:
            cmd.extend(str(repo_root / f) for f in files if (repo_root / f).is_file())
        else:
            cmd.append(str(repo_root))

        if cmd[-1] in ("--only-verified", "--no-update", "--json"):
            return [], None

        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode not in (0, 183):
            return [], f"trufflehog exited with code {proc.returncode}: {proc.stderr.strip()}"

        findings: list[Finding] = []
        for line in proc.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                continue
            src = (item.get("SourceMetadata") or {}).get("Data") or {}
            fs_meta = src.get("Filesystem") or {}
            rel = _relativize(str(fs_meta.get("file", "")), repo_root)
            detector = str(item.get("DetectorName", "trufflehog-secret"))
            findings.append(
                Finding(
                    checker="trufflehog",
                    rule_id=detector.lower().replace(" ", "-"),
                    severity=self.default_severity,
                    file_path=rel,
                    line_number=int(fs_meta.get("line", 1) or 1),
                    message=f"Possible {detector} key or password (found by TruffleHog)",
                    snippet=safe_redacted(str(item.get("Redacted", ""))),
                    metadata={"verified": bool(item.get("Verified", False))},
                )
            )
        return findings, None


class RuffRunner(OSSRunner):
    """Ruff Python linter with security rules (OSS Layer 1c)."""

    name = "ruff"
    binary = "ruff"

    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        py_files = [
            str(repo_root / f)
            for f in files
            if Path(f).suffix.lower() in _PY_EXTS and (repo_root / f).is_file()
        ]
        if not py_files:
            return [], None

        select = self.tool_config.get("select") or ["S", "FLY", "T20"]
        error_prefixes = tuple(self.tool_config.get("error_prefixes") or ["S"])
        cmd = [
            self.binary,
            "check",
            "--select",
            ",".join(select),
            "--output-format",
            "json",
            "--no-fix",
            *py_files,
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode not in (0, 1):
            return [], f"ruff exited with code {proc.returncode}: {proc.stderr.strip()}"

        raw = proc.stdout.strip()
        if not raw:
            return [], None
        try:
            violations = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], f"ruff JSON parse error: {exc}"

        findings: list[Finding] = []
        for v in violations:
            code = str(v.get("code") or "RUFF")
            sev = "error" if code.startswith(error_prefixes) else self.default_severity
            loc = v.get("location") or {}
            findings.append(
                Finding(
                    checker="ruff",
                    rule_id=code,
                    severity=sev,
                    file_path=_relativize(str(v.get("filename", "")), repo_root),
                    line_number=int(loc.get("row", 1) or 1),
                    column=int(loc.get("column", 1) or 1),
                    message=f"ruff {code}: {v.get('message', '')}",
                    snippet="",
                )
            )
        return findings, None


class SemgrepRunner(OSSRunner):
    """Semgrep multi-language SAST runner (OSS Layer 1d)."""

    name = "semgrep"
    binary = "semgrep"

    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        targets = (
            [str(repo_root / f) for f in files if (repo_root / f).is_file()]
            if mode == "diff"
            else [str(repo_root)]
        )
        if not targets:
            return [], None

        configs = self.tool_config.get("configs") or ["auto", "p/secrets"]
        cmd = [self.binary, "scan", "--json", "--metrics=off", "--quiet"]
        for cfg in configs:
            cmd.extend(["--config", str(cfg)])
        cmd.extend(targets)

        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode not in (0, 1):
            return [], f"semgrep exited with code {proc.returncode}: {proc.stderr.strip()}"

        raw = proc.stdout.strip()
        if not raw:
            return [], None
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], f"semgrep JSON parse error: {exc}"

        findings: list[Finding] = []
        for item in payload.get("results") or []:
            extra = item.get("extra") or {}
            start = item.get("start") or {}
            sev_raw = str(extra.get("severity", self.default_severity)).lower()
            sev = "error" if sev_raw in ("error", "high", "critical") else "warning"
            findings.append(
                Finding(
                    checker="semgrep",
                    rule_id=str(item.get("check_id", "semgrep-rule")),
                    severity=sev,
                    file_path=_relativize(str(item.get("path", "")), repo_root),
                    line_number=int(start.get("line", 1) or 1),
                    column=int(start.get("col", 1) or 1),
                    message=str(extra.get("message", "Semgrep finding")),
                    snippet=redact(str(extra.get("lines", "")).strip())[:120],
                )
            )
        return findings, None


class BiomeRunner(OSSRunner):
    """Biome JS/TS linter and security checker (OSS Layer 1e)."""

    name = "biome"
    binary = "biome"

    def run(
        self,
        repo_root: Path,
        files: list[str],
        mode: str,
        base_ref: str | None = None,
    ) -> tuple[list[Finding], str | None]:
        js_files = [
            str(repo_root / f)
            for f in files
            if Path(f).suffix.lower() in _JS_TS_EXTS and (repo_root / f).is_file()
        ]
        if not js_files:
            return [], None

        cmd = [self.binary, "check", "--reporter=json", *js_files]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode not in (0, 1):
            return [], f"biome exited with code {proc.returncode}: {proc.stderr.strip()}"

        raw = proc.stdout.strip()
        if not raw:
            return [], None
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError as exc:
            return [], f"biome JSON parse error: {exc}"

        findings: list[Finding] = []
        for diag in payload.get("diagnostics") or []:
            loc = diag.get("location") or {}
            path_obj = loc.get("path") or {}
            file_str = path_obj.get("file") if isinstance(path_obj, dict) else str(path_obj)
            sev_raw = str(diag.get("severity", self.default_severity)).lower()
            sev = "error" if sev_raw in ("error", "fatal") else "warning"
            findings.append(
                Finding(
                    checker="biome",
                    rule_id=str(diag.get("category", "biome")),
                    severity=sev,
                    file_path=_relativize(str(file_str or ""), repo_root),
                    line_number=1,
                    message=str(diag.get("description", "Biome diagnostic")),
                    snippet="",
                )
            )
        return findings, None


def build_oss_runners(config: Config) -> list[OSSRunner]:
    """Instantiate configured OSS runners in execution order."""
    oss_cfg = config.oss
    return [
        GitleaksRunner(oss_cfg.get("gitleaks", {})),
        TrufflehogRunner(oss_cfg.get("trufflehog", {})),
        RuffRunner(oss_cfg.get("ruff", {})),
        SemgrepRunner(oss_cfg.get("semgrep", {})),
        BiomeRunner(oss_cfg.get("biome", {})),
    ]


def check_oss_environment(config: Config) -> list[dict[str, Any]]:
    """Return availability status of all OSS tools for `selfdox doctor`."""
    statuses: list[dict[str, Any]] = []
    for runner in build_oss_runners(config):
        binary_path = shutil.which(runner.binary)
        statuses.append(
            {
                "name": runner.name,
                "binary": runner.binary,
                "enabled": runner.enabled,
                "available": binary_path is not None,
                "path": binary_path,
            }
        )
    return statuses
