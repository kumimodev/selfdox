"""Keep projects apart: a commit-time guard for people who run an anonymous project next to a public one.

`selfdox apart ~/code/portfolio ~/code/secret-blog` records that these projects belong to identities
that must not be linked. From then on, the commit hook in either one checks the commit against the
others for the things that link accounts: the same name or email, a commit made minutes after one in
the other project, and sentences or files that also appear there. The list lives in your home
folder, never in a repository.
"""

from __future__ import annotations

import os
import re
import subprocess
import time
from collections import Counter
from pathlib import Path

import yaml

from . import fingerprint
from .models import Finding

_TRIP_SECONDS = 14 * 86_400  # commits from the same faraway zone within two weeks: one trip
_WINDOW_SECONDS = 15 * 60


def config_path() -> Path:
    base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "selfdox" / "apart.yaml"


def load() -> list[list[str]]:
    try:
        data = yaml.safe_load(config_path().read_text(encoding="utf-8")) or {}
    except (OSError, yaml.YAMLError):
        return []
    groups = data.get("groups") if isinstance(data, dict) else None
    return [[str(p) for p in g] for g in groups or [] if isinstance(g, list)]


def add(paths: list[Path]) -> list[str]:
    """Record a group of projects to keep apart. Returns the group as saved."""
    group = sorted({str(p.expanduser().resolve()) for p in paths})
    groups = [g for g in load() if set(g) != set(group)] + [group]
    path = config_path()
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    tmp = path.with_suffix(".tmp")
    tmp.write_text("# Projects that must not be linked to each other. Written by `selfdox apart`.\n"
                   + yaml.safe_dump({"groups": groups}, sort_keys=False), encoding="utf-8")
    tmp.chmod(0o600)
    tmp.replace(path)
    return group


def others(repo: Path) -> list[Path]:
    """The projects that this one must stay apart from."""
    here = str(repo.resolve())
    found: list[Path] = []
    for group in load():
        if here in group:
            found += [Path(p) for p in group if p != here and Path(p).is_dir()]
    return found


def _git(repo: Path, *args: str) -> str:
    try:
        proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace",
                              check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def _finding(rule_id: str, severity: str, message: str, path: str, line: int = 1, **meta: str) -> Finding:
    return Finding(checker="apart", rule_id=rule_id, severity=severity, file_path=path, line_number=line,
                   message=message, metadata=dict(meta))


def _zones(repo: Path, since: float = 0) -> Counter[str]:
    out = _git(repo, "log", "--all", "-n", "300", "--format=%at %ad", "--date=format:%z")
    return Counter(z for t, _, z in (line.partition(" ") for line in out.splitlines())
                   if t.isdigit() and int(t) >= since and len(z) == 5 and z not in ("+0000", "-0000"))


def _minutes(zone: str) -> int:
    return (-1 if zone.startswith("-") else 1) * (int(zone[1:3]) * 60 + int(zone[3:5]))


def _my_signer(repo: Path) -> str | None:
    """The key this repository's next commit will be signed with, as SSH fingerprint or PGP long key ID."""
    if _git(repo, "config", "--bool", "commit.gpgsign").strip() != "true":
        return None
    key = _git(repo, "config", "user.signingkey").strip()
    if not key:
        return None
    if _git(repo, "config", "gpg.format").strip() == "ssh":
        from .ssh_keys import find_keys

        text = key[5:] if key.startswith("key::") else ""
        if not text:
            path = Path(key).expanduser()
            path = path if path.suffix == ".pub" else path.with_name(path.name + ".pub")
            try:
                text = path.read_text(encoding="utf-8", errors="ignore")[:20000]
            except OSError:
                return None
        return next((k.fingerprint for k in find_keys(text)), None)
    hexed = key.removeprefix("0x").upper().rstrip("!")
    return hexed[-16:] if re.fullmatch(r"[0-9A-F]{16}|[0-9A-F]{40}", hexed) else None


def _signers(other: Path) -> set[str]:
    from .signing import signing_keys

    ssh, pgp = signing_keys(other, set())
    return set(ssh) | set(pgp)


def _added_keys(added: str) -> list[tuple[str, str, str]]:
    """(type, base64 body, fingerprint) of real SSH public keys in the lines this commit adds."""
    from .ssh_keys import find_keys

    keys = []
    for line in added.splitlines():
        if line.startswith("+") and not line.startswith("+++") and "AAAA" in line and len(line) < 20000:
            for key in find_keys(line[1:]):
                body = line[1:][key.start:key.end].split()[1]
                keys.append((key.kind, body, key.fingerprint))
    return keys


def _added_identifiers(added: str) -> list[tuple[str, str, str, str]]:
    """(kind, what to show, text to look for in the other project, severity) for profiles, tracking IDs and sites."""
    from .profiles import find_profiles, find_site_domain, find_trackers, find_wallets

    out: dict[str, tuple[str, str, str, str]] = {}
    current = "commit.txt"
    for line in added.splitlines():
        if line.startswith("+++ b/"):
            current = line[6:]
            continue
        if not line.startswith("+") or line.startswith("+++") or len(line) > 4000:
            continue
        text = line[1:]
        for _site, profile, _ in find_profiles(text):
            needle = profile.split("/", 1)[1] if profile.startswith(("x.com/", "linkedin.com/", "keybase.io/")) else profile
            out.setdefault(profile, ("profile", profile, needle if len(needle) >= 6 else profile, "error"))
        for _service, tracker, _ in find_trackers(text, current):
            out.setdefault(tracker, ("tracking-id", tracker, tracker + ("-" if tracker.startswith("UA-") else ""), "error"))
        for _coin, wallet, column in find_wallets(text, current.endswith("FUNDING.yml")):
            shown = text[column - 1:column - 1 + len(wallet)]  # as written: Ethereum addresses mix case
            out.setdefault(wallet, ("wallet", wallet, shown, "error"))
        site = find_site_domain(current, text)
        if site:
            out.setdefault(site[0], ("website", site[0], site[0], "warning"))
    return list(out.values())


def _work_hosts(added: str) -> set[str]:
    """Company package servers and work-tool links in the lines this commit adds."""
    from .config import DEFAULT_CONFIG

    rules = [re.compile(r["pattern"]) for r in DEFAULT_CONFIG["homelab_leaks"]["hostnames"]
             if r["rule_id"] in ("work-package-server", "work-tool-link")]
    hosts = set()
    for line in added.splitlines():
        if line.startswith("+") and not line.startswith("+++") and len(line) < 4000:
            for rule in rules:
                hosts.update(m.group("host") for m in rule.finditer(line[1:]))
    return hosts


def check_commit(repo: Path, now: float | None = None, zone: str | None = None) -> list[Finding]:
    """What in the staged commit would link this project to the ones it must stay apart from."""
    away = others(repo)
    if not away:
        return []
    now = time.time() if now is None else now
    zone = zone or time.strftime("%z", time.localtime(now))
    home = _zones(repo).most_common(1)
    travelling = bool(home and len(zone) == 5 and zone not in ("+0000", "-0000")
                      and abs(_minutes(zone) - _minutes(home[0][0])) > 60)
    findings: list[Finding] = []
    me = {_git(repo, "config", key).strip().lower() for key in ("user.email", "user.name")} - {""}
    staged = _git(repo, "diff", "--cached", "--raw", "--no-abbrev", "--diff-filter=AM", "-z").split("\0")
    blobs = {}
    for meta, path in zip(staged[::2], staged[1::2], strict=False):
        fields = meta.split()
        if len(fields) >= 4:
            blobs[fields[3]] = path
    added = _git(repo, "diff", "--cached", "--unified=0", "--no-color")
    signer = _my_signer(repo)
    for other in away:
        name = other.name
        people = {line.strip().lower() for line in _git(other, "log", "--all", "--format=%ae%n%an").splitlines()}
        same = sorted(me & people)
        if same:
            findings.append(_finding("apart-same-identity", "error",
                                     f"This commit is signed as {same[0]}, the same as in {name}", "git config user.email / user.name",
                                     0, matched=same[0]))
        latest = max((int(t) for t in _git(other, "log", "--all", "-n", "20", "--format=%at").split() if t.isdigit()),
                     default=0)
        if latest and 0 <= now - latest < _WINDOW_SECONDS:
            minutes = max(1, round((now - latest) / 60))
            findings.append(_finding("apart-timing", "warning",
                                     f"You committed to {name} {minutes} min ago. Commits minutes apart link the two "
                                     "projects: wait a while, or commit later", "commit time", 0, matched=name))
        if travelling and _zones(other, since=now - _TRIP_SECONDS)[zone]:
            findings.append(_finding(
                "apart-same-trip", "warning",
                f"You are committing from UTC{zone[:3]}:{zone[3:]}, far from your usual time zone, and {name} has commits "
                f"from there too. The same trip links the two projects: commit with TZ=UTC git commit …",
                "commit time zone", 0, matched=zone))
        fp = fingerprint.collect(other, set())
        for sha, path in blobs.items():
            if sha in fp.files:
                picture = fingerprint._PICTURE.search(path) is not None
                findings.append(_finding("apart-same-file", "error" if picture else "warning",
                                         f"{path} is identical to {fp.files[sha]} in {name}", path, 0, matched=path))
        if signer and signer in _signers(other):
            findings.append(_finding(
                "apart-same-signing-key", "error",
                f"This commit will be signed with {signer}, the key that signed commits in {name}. GitHub shows whose "
                "key it is: give this project its own signing key, or turn signing off here", "git config user.signingkey",
                0, matched=signer))
        for _kind, body, key in _added_keys(added):
            if _git(other, "grep", "-l", "-I", "-F", "-e", body).strip():
                findings.append(_finding(
                    "apart-same-key", "error",
                    f"This commit adds the SSH key {key}, which is also in {name}. One key means one owner: "
                    "use a separate key for each identity", "staged files", 0, matched=key))
        for kind, value, needle, severity in _added_identifiers(added):
            if _git(other, "grep", "-l", "-I", "-i", "-F", "-e", needle).strip():
                findings.append(_finding(
                    f"apart-same-{kind}", severity,
                    f"This commit adds {value}, which is also in {name}. It points to one owner: keep it out of this "
                    "project", "staged files", 0, matched=value))
        for host in sorted(_work_hosts(added)):
            if _git(other, "grep", "-l", "-I", "-F", "-e", host).strip():
                findings.append(_finding(
                    "apart-same-workplace", "warning",
                    f"{host} is also in {name}. A company package server or work link ties the two projects to one "
                    "employer: keep it out of this project", "staged files", 0, matched=host))
        current = "commit.txt"
        for line in added.splitlines():
            if line.startswith("+++ b/"):
                current = line[6:]
            elif line.startswith("+") and not line.startswith("+++"):
                for norm, original in fingerprint._sentences(current, line[1:]):
                    if norm in fp.phrases:
                        findings.append(_finding("apart-same-sentence", "warning",
                                                 f"This sentence is also in {name}: {original[:80]}", current,
                                                 matched=original[:80]))
    return findings
