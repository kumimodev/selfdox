"""Git history identity audit: author/committer identities and commit-message trailers.

File-content scanning cannot see who authored a commit. This checker walks ``git log`` and flags
identities that would deanonymize or cross-link a repository when it is published:

* ``identity-personal-email``  — author/committer uses a personal mailbox provider (gmail.com, ...)
* ``identity-local-domain``    — email domain is ``*.local`` / ``*.lan`` / ``*.ts.net`` / single-label host
* ``identity-cross-brand``     — identity matches a brand that is foreign to the repo (or 2+ brands in one repo)
* ``identity-blocked``         — identity matches a user-supplied ``git_identity.blocked_patterns`` regex
* ``identity-ai-trailer``      — ``Co-Authored-By:`` / "Generated with" AI-assistant attribution in a message
"""

from __future__ import annotations

import fnmatch
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .models import Finding

# What git makes up on an unconfigured machine: ugly, but it reveals nothing.
_MEANINGLESS_DOMAINS = {"localhost", "localhost.localdomain", "localhost.local", "(none)", "local", "ubuntu.local",
                        "home", "lan", "internal", "localdomain", "host", "computer", "machine", "pc", "laptop", "box",
                        # CI services sign their own commits with their name as the host
                        "gitlab", "github", "gitea", "forgejo", "runner", "buildkite", "jenkins", "travis", "circleci"}

_FIELD_SEP = "\x1f"
_RECORD_SEP = "\x1e"
_LOG_FORMAT = _FIELD_SEP.join(["%H", "%an", "%ae", "%cn", "%ce", "%B"]) + _RECORD_SEP


@dataclass(frozen=True)
class _Commit:
    sha: str
    author_name: str
    author_email: str
    committer_name: str
    committer_email: str
    message: str


def _read_commits(repo_root: Path, max_commits: int, rev_range: str | list[str] | None) -> list[_Commit] | None:
    cmd = ["git", "-C", str(repo_root), "log", f"--max-count={max_commits}", f"--format={_LOG_FORMAT}"]
    if rev_range:
        cmd += [rev_range] if isinstance(rev_range, str) else rev_range
    else:
        cmd.append("--all")  # every branch: `git push --all` publishes them too
    cmd.append("--")
    proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    if proc.returncode != 0:
        return None
    commits: list[_Commit] = []
    for record in proc.stdout.split(_RECORD_SEP):
        record = record.strip("\n")
        if not record:
            continue
        parts = record.split(_FIELD_SEP)
        if len(parts) < 6:
            continue
        commits.append(_Commit(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]))
    if not rev_range:
        commits += _read_tags(repo_root)
    return commits


def _read_tags(repo_root: Path) -> list[_Commit]:
    """Annotated tags carry their own name and email (the tagger), separate from any commit."""
    fmt = _FIELD_SEP.join(["%(objecttype)", "%(objectname)", "%(taggername)", "%(taggeremail:trim)", "%(contents)"])
    proc = subprocess.run(["git", "-C", str(repo_root), "for-each-ref", f"--format={fmt}{_RECORD_SEP}", "refs/tags"],
                          capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
    tags = []
    for record in proc.stdout.split(_RECORD_SEP):
        parts = record.strip("\n").split(_FIELD_SEP)
        if len(parts) >= 5 and parts[0] == "tag" and parts[3]:
            tags.append(_Commit(parts[1], parts[2], parts[3], parts[2], parts[3], parts[4]))
    return tags


def _email_domain(email: str) -> str:
    return email.rsplit("@", 1)[1].lower() if "@" in email else ""


def _address_owner(email: str) -> str:
    """Who an address belongs to: the domain, or the account of a GitHub noreply address (123+name@users...)."""
    local, _, domain = email.lower().rpartition("@")
    if domain == "users.noreply.github.com":
        return local.rpartition("+")[2]
    return domain


class GitIdentityChecker:
    """Compiles ``git_identity`` config and audits commit identities."""

    def __init__(self, config: Config) -> None:
        gi = config.git_identity
        self.enabled = bool(gi.get("enabled", True))
        self.max_commits = int(gi.get("max_commits", 5000))
        self.personal_domains = {str(d).lower() for d in gi.get("personal_email_domains") or []}
        self.allowed_emails = [str(g).lower() for g in gi.get("allowed_emails") or []]
        self.blocked = [re.compile(p) for p in gi.get("blocked_patterns") or []]
        self.local_suffixes = tuple(str(x).lower() for x in gi.get("local_domain_suffixes") or [])
        self.ai_patterns = [re.compile(p) for p in gi.get("ai_trailer_patterns") or []]
        sev = gi.get("severity") or {}
        self.sev = {
            "personal_email": str(sev.get("personal_email", "error")),
            "local_domain": str(sev.get("local_domain", "error")),
            "cross_brand": str(sev.get("cross_brand", "error")),
            "blocked": str(sev.get("blocked", "error")),
            "ai_trailer": str(sev.get("ai_trailer", "warning")),
        }
        bs = config.brand_separation
        self.brand_enabled = bool(bs.get("enabled", True))
        self.repo_brand: str | None = bs.get("repo_brand")
        self.brands: dict[str, list[re.Pattern[str]]] = {
            key: [
                re.compile(p)
                for p in [*(bdef.get("patterns") or []), *(bdef.get("identity_patterns") or [])]
            ]
            for key, bdef in (bs.get("brands") or {}).items()
        }
        self.brand_names: dict[str, str] = {
            key: str(bdef.get("display_name", key)) for key, bdef in (bs.get("brands") or {}).items()
        }

    def _is_allowed(self, email: str) -> bool:
        low = email.lower()
        return any(fnmatch.fnmatch(low, glob) for glob in self.allowed_emails)

    def _brands_in(self, text: str) -> set[str]:
        return {key for key, pats in self.brands.items() if any(p.search(text) for p in pats)}

    def check_pending(self, repo_root: Path) -> list[Finding]:
        """The identity the commit being made will carry (config, environment and --author all count),
        so a wrong author is stopped before the commit exists, not only at push."""
        if not self.enabled:
            return []
        idents = []
        for var in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"):
            proc = subprocess.run(["git", "-C", str(repo_root), "var", var], capture_output=True, text=True,
                                  encoding="utf-8", errors="replace", check=False)
            m = re.match(r"(.*?) <([^>]*)>", proc.stdout.strip()) if proc.returncode == 0 else None
            if not m:
                return []
            idents.append((m.group(1), m.group(2)))
        (an, ae), (cn, ce) = idents
        decisive = ("identity-blocked", "identity-cross-brand", "identity-local-domain")  # not a note on every commit
        return [f for f in self.check(repo_root, commits=[_Commit("0" * 40, an, ae, cn, ce, "")])
                if f.rule_id.startswith(decisive)]

    def check(self, repo_root: Path, rev_range: str | list[str] | None = None,
              commits: list[_Commit] | None = None) -> list[Finding]:
        """Audit ``git log`` (optionally limited to ``rev_range``). Returns [] outside a git repo."""
        if not self.enabled:
            return []
        if commits is None:
            commits = _read_commits(repo_root, self.max_commits, rev_range)
        if not commits:
            return []

        findings: list[Finding] = []
        seen: set[tuple[str, str, str]] = set()  # (rule_id, 'identity', identity) -> report each identity once
        brand_first_commit: dict[str, tuple[str, str]] = {}

        def emit(rule_id: str, severity: str, sha: str, message: str, snippet: str, meta: dict) -> None:
            findings.append(
                Finding(
                    checker="git-identity",
                    rule_id=rule_id,
                    severity=severity,
                    file_path="git:the commit being made" if sha == "0" * 40 else f"git:{sha[:12]}",
                    line_number=1,
                    message=message,
                    snippet=snippet,
                    metadata={"commit": sha, **meta},
                )
            )

        for c in commits:
            for role, name, email in (
                ("author", c.author_name, c.author_email),
                ("committer", c.committer_name, c.committer_email),
            ):
                identity = f"{name} <{email}>"
                allowed = self._is_allowed(email)
                domain = _email_domain(email)

                def once(rule_id: str, identity: str = identity) -> bool:
                    key = (rule_id, "identity", identity)
                    if key in seen:
                        return False
                    seen.add(key)
                    return True

                if not allowed and domain in self.personal_domains and once("identity-personal-email"):
                    emit(
                        "identity-personal-email", self.sev["personal_email"], c.sha,
                        f"Commits use a personal email address ({domain})", identity,
                        {"role": role, "email_domain": domain},
                    )
                if not allowed and len(domain) >= 3 and domain not in _MEANINGLESS_DOMAINS and (
                    domain.endswith(self.local_suffixes) or "." not in domain
                ) and once("identity-local-domain"):
                    emit(
                        "identity-local-domain", self.sev["local_domain"], c.sha,
                        f"Commits reveal an internal machine name ({domain})", identity,
                        {"role": role, "email_domain": domain},
                    )
                # The repo's own brand address (noreply@brand.example, 123+brand@users.noreply...) is not a leak here;
                # the brand's name in front of a personal address still is.
                own_brand = bool(self.repo_brand) and any(p.search(_address_owner(email))
                                                          for p in self.brands.get(self.repo_brand, []))
                for pat in () if allowed or own_brand else self.blocked:  # this project's own address or brand
                    if pat.search(identity):
                        if once("identity-blocked"):
                            emit(
                                "identity-blocked", self.sev["blocked"], c.sha,
                                f"Git {role} identity matches a blocked pattern", identity,
                                {"role": role, "pattern": pat.pattern},
                            )
                        break
                if self.brand_enabled:
                    for b_key in sorted(self._brands_in(identity)):
                        brand_first_commit.setdefault(b_key, (c.sha, identity))
                        if self.repo_brand and b_key != self.repo_brand and once(f"identity-cross-brand:{b_key}"):
                            emit(
                                "identity-cross-brand", self.sev["cross_brand"], c.sha,
                                f"Git {role} identity belongs to brand '{self.brand_names[b_key]}' but the repo "
                                f"is owned by '{self.brand_names.get(self.repo_brand, self.repo_brand)}'",
                                identity, {"role": role, "foreign_brand": b_key},
                            )

            for pat in self.ai_patterns:
                m = pat.search(c.message)
                if m and (("ai_trailer", "message", m.group(0).strip().lower()) not in seen):
                    seen.add(("ai_trailer", "message", m.group(0).strip().lower()))
                    emit(
                        "identity-ai-trailer", self.sev["ai_trailer"], c.sha,
                        "Commit message carries an AI-assistant attribution trailer",
                        m.group(0).strip(), {"role": "message"},
                    )
                    break

        # Without an explicit repo brand, identities from 2+ different brands in one history are mixing
        if not self.repo_brand and len(brand_first_commit) >= 2:
            ordered = sorted(brand_first_commit.items())
            sha, identity = ordered[1][1]
            names = ", ".join(self.brand_names[k] for k, _ in ordered)
            emit(
                "identity-cross-brand", self.sev["cross_brand"], sha,
                f"Git history mixes identities from multiple brands ({names})", identity,
                {"brands": [k for k, _ in ordered]},
            )
        return findings
