"""`selfdox audit`: what could a stranger learn about you from these repositories?

Runs the normal scan plus full history, then collects the facts that identify a person (names, emails,
usernames, machines, networks, time zone) and, across several repositories, the facts that tie them to
the same person.
"""

from __future__ import annotations

import json
import re
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path

from . import __version__, ai_files, filename_clues, fingerprint, signing
from .models import ExitCode, Finding, ScanResult
from .ui import Style, group_findings, plural, render_groups, safe

_BOT_RE = re.compile(r"(?i)\[bot\]|^noreply@github\.com$|dependabot|renovate|github-actions|@example\.(?:com|org|net)$")
_NOREPLY_RE = re.compile(r"(?i)^(\d+)\+[^@]+@users\.noreply\.github\.com$")
_MAX_PERSONAL_IDENTITIES = 5
_HOME_USER_RE = re.compile(r"(?i)[\\/](?:home|users)[\\/]{1,2}([^\\/]+)")


@dataclass
class RepoExposure:
    name: str
    path: Path
    result: ScanResult
    # kind -> value -> how often it was seen
    facts: dict[str, Counter[str]] = field(default_factory=lambda: defaultdict(Counter))
    timezones: Counter[str] = field(default_factory=Counter)
    hours: Counter[int] = field(default_factory=Counter)  # local hour of each commit
    office: Counter[bool] = field(default_factory=Counter)  # commit made Monday to Friday, 09:00 to 18:00?
    days: list[tuple[str, str]] = field(default_factory=list)  # (date, time zone) of each commit, to spot trips
    commits: int = 0
    other_people: int = 0  # contributors to a shared project, counted but never listed
    fp: fingerprint.Print | None = None  # habits, for linking repositories that share no detail


@dataclass
class Link:
    kind: str
    value: str
    repos: list[str]
    strong: bool = True
    examples: list[str] = field(default_factory=list)


FACT_LABELS = {
    "email": "Email addresses", "name": "Names on commits", "github_id": "GitHub account IDs",
    "username": "Computer usernames", "tailnet": "Tailnets", "host": "Machine names",
    "network": "Private networks", "author": "Named in files", "device": "Cameras", "wifi": "Wi-Fi networks", "place": "Places", "personal": "Personal data", "secret": "Secrets",
    "workplace": "Package servers", "worktool": "Work tools", "employer": "Companies in files",
    "gadget": "Phone, computer, apps", "ui_language": "Computer language", "aitool": "AI coding tools", "sshkey": "SSH keys", "pgpkey": "PGP keys", "profile": "Public profiles", "tzname": "Time zone settings", "trackerid": "Tracking and ad IDs", "domain": "Your websites", "gravatar": "Gravatar pictures", "chatid": "Chat accounts", "wallet": "Crypto wallets", "setplace": "Places in settings",
    "timing": "Commits minutes apart", "same_picture": "Same picture", "same_file": "Same file",
    "phrase": "Same sentences", "habit": "Same habits", "same_trip": "Same trip",
}
# Shared values of these kinds prove a common owner. Networks and names can coincide by chance.
_LINK_KINDS = ("sshkey", "pgpkey", "profile", "trackerid", "domain", "gravatar", "chatid", "wallet", "setplace", "device", "wifi", "email", "github_id", "username", "tailnet", "host", "author", "place", "personal", "secret", "name", "workplace", "worktool", "employer")
# Colleagues share these too: a shared value is a hint, not proof.
_WEAK_KINDS = {"workplace", "worktool", "employer", "tzname"}  # many people share these


def _git_people(repo: Path) -> list[tuple[str, str, str]]:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", "--all", "--format=%an%x1f%ae%x1f%ad%n%cn%x1f%ce%x1f%cd", "--date=format:%z %H %u %Y-%m-%d"],
        capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    )
    rows = [line.split("\x1f") for line in proc.stdout.splitlines()]
    tags = subprocess.run(
        ["git", "-C", str(repo), "for-each-ref", "--format=%(objecttype)%1f%(taggername)%1f%(taggeremail:trim)%1f%(taggerdate:format:%z %H %u %Y-%m-%d)",
         "refs/tags"], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False,
    ).stdout.replace("%1f", "\x1f")
    rows += [r[1:] for r in (line.split("\x1f") for line in tags.splitlines()) if len(r) == 4 and r[0] == "tag" and r[2]]
    return [(r[0].strip(), r[1].strip(), r[2].strip()) for r in rows if len(r) == 3]


def _only_yours(repo: Path, people: list[tuple[str, str, str]]) -> tuple[list[tuple[str, str, str]], int]:
    """In a shared project, keep only the current user's identity: this tool audits you, not others."""
    distinct = {email.lower() for _, email, _ in people}
    if len(distinct) <= _MAX_PERSONAL_IDENTITIES:
        return people, 0
    me = set()
    for key in ("user.email", "user.name"):
        proc = subprocess.run(["git", "-C", str(repo), "config", key], capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.stdout.strip():
            me.add(proc.stdout.strip().lower())
    mine = [p for p in people if p[0].lower() in me or p[1].lower() in me]
    return mine, len(distinct - {p[1].lower() for p in mine})


def add_facts(facts: dict[str, Counter[str]], findings: list[Finding]) -> None:
    """What each finding reveals about a person, by kind, for linking projects together."""
    for f in findings:
        if f.rule_id == "config-location":
            facts["setplace"][f.metadata["matched"]] += 1
            continue
        if f.rule_id == "crypto-wallet":
            facts["wallet"][f"{f.metadata['matched']} ({f.metadata['service']})"] += 1
            continue
        if f.rule_id == "chat-account-id":
            facts["chatid"][f"{f.metadata['service']} {f.metadata['matched']}"] += 1
            continue
        if f.rule_id == "gravatar-hash":
            facts["gravatar"][f.metadata["matched"]] += 1
            continue
        if f.rule_id == "site-domain":
            facts["domain"][f.metadata["matched"]] += 1
            continue
        if f.rule_id == "tracking-id":
            facts["trackerid"][f"{f.metadata['matched']} ({f.metadata['service']})"] += 1
            continue
        if f.rule_id == "config-timezone":
            facts["tzname"][f.metadata["matched"]] += 1
            continue
        if f.rule_id == "public-profile":
            facts["profile"][f.metadata["matched"]] += 1
            continue
        if f.rule_id == "pgp-public-key":
            for key in str(f.metadata.get("pgp_ids", "")).split(","):
                if key:
                    facts["pgpkey"][key] += 1
            for uid in str(f.metadata.get("pgp_uids", "")).split("\n"):
                m = re.match(r"\s*([^<(]*?)\s*(?:\([^)]*\))?\s*(?:<([^>\s]+@[^>\s]+)>)?\s*$", uid)
                if m and m.group(1) and not _NOT_A_PERSON.search(m.group(1)):
                    facts["author"][m.group(1)] += 1
                if m and m.group(2):
                    facts["email"][m.group(2).lower()] += 1
            continue
        if f.rule_id == "ssh-public-key":
            facts["sshkey"][f.metadata["fingerprint"]] += 1
            for kind, key in (("username", "ssh_user"), ("host", "ssh_host"), ("email", "ssh_email")):
                if f.metadata.get(key):
                    facts[kind][f.metadata[key]] += 1
            continue
        value = str(f.metadata.get("matched") or "")
        rule = f.rule_id
        if f.checker in ("secrets", "gitleaks", "trufflehog"):
            if f.severity == "info":
                continue  # a guess in a test: shown in the report, but no stranger would count it as a leak
            kind = re.sub(r"^(?:Uncovered|Detected|Found) (?:an? )?", "", f.message.split(":")[0]).strip()
            kind = re.sub(r" \(found by \w+\)| in (?:git history|an archive or binary file)", "", kind)
            facts["secret"][f"{kind} ({f.metadata.get('fingerprint', '')[:6]})".replace(" ()", "")] += 1
        elif rule == "personal-wifi-name":
            facts["wifi"][f.metadata["masked"]] += 1
        elif rule == "yours-wifi":
            facts["wifi"][value] += 1
        elif f.checker == "personal-data" and f.severity != "info":
            facts["personal"][f"{f.message.split(':')[0]} {f.metadata['masked']}"] += 1
        elif rule == "photo-camera-serial":
            facts["device"][value] += 1
        elif rule == "photo-gps-location":
            facts["place"][value] += 1
        elif rule in ("document-author-metadata", "photo-owner-metadata"):
            facts["author"][value] += 1
        elif f.severity == "info" or not value:
            continue
        elif rule == "homelab-shell-prompt" and "@" in value:
            user, host = value.split("@", 1)
            facts["username"][user] += 1
            facts["host"][host.lower()] += 1
        elif rule == "work-package-server":
            facts["workplace"][value.lower()] += 1
        elif rule == "risky-ide-user-data" and (m := re.search(r"xcuserdata/([^/]+)\.xcuserdatad/", value)):
            facts["username"][m.group(1)] += 1
        elif rule == "document-company-metadata":
            facts["employer"][value] += 1
        elif rule == "work-tool-link":
            facts["worktool"][value.lower()] += 1
        elif "path" in rule and (m := _HOME_USER_RE.search(value)):
            facts["username"][m.group(1)] += 1
        elif "tailnet" in rule:
            facts["tailnet"][".".join(value.lower().split(".")[-3:])] += 1
        elif "hostname" in rule or rule == "homelab-local-domain":
            facts["host"][value.lower()] += 1
        elif rule in ("homelab-lan-ip", "yours-network") and value.count(".") == 3:
            facts["network"][".".join(value.split(".")[:3]) + ".x"] += 1


def collect(name: str, path: Path, result: ScanResult) -> RepoExposure:
    repo = RepoExposure(name=name, path=path, result=result)
    people = _git_people(path)
    repo.commits = len(people) // 2
    people = [p for p in people if not (_BOT_RE.search(p[1]) or _BOT_RE.search(p[0]))]
    people, repo.other_people = _only_yours(path, people)
    if repo.other_people:
        mine = {f"{person} <{email}>" for person, email, _ in people}
        result.findings = [
            # Other contributors are counted, never listed: this audits you.
            f for f in result.findings
            if f.rule_id not in ("identity-personal-email", "identity-local-domain") or f.snippet in mine
        ]
    for person, email, offset in people:
        noreply = _NOREPLY_RE.match(email)
        if noreply:
            repo.facts["github_id"][noreply.group(1)] += 1
        elif email:
            repo.facts["email"][email.lower()] += 1
        if person:
            repo.facts["name"][person] += 1
        zone, _, rest = offset.partition(" ")
        hour, _, rest = rest.partition(" ")
        weekday, _, day = rest.partition(" ")
        repo.timezones[zone] += 1
        if day:
            repo.days.append((day, zone))
        if hour.isdigit():
            repo.hours[int(hour)] += 1
            if weekday.isdigit():
                repo.office[int(weekday) <= 5 and 9 <= int(hour) < 18] += 1
    # -z: without it git quotes names with accents, Chinese characters or tabs, and they would never match.
    untracked = set(subprocess.run(["git", "-C", str(path), "ls-files", "-z", "--others", "--exclude-standard"],
                                   capture_output=True, text=True, encoding="utf-8", errors="replace", check=False).stdout.split("\0"))
    for f in result.findings:
        if f.file_path in untracked:
            f.metadata["untracked"] = True
    tracked = subprocess.run(["git", "-C", str(path), "ls-files", "-z"], capture_output=True, text=True, encoding="utf-8",
                             errors="replace", check=False).stdout.split("\0")
    repo.facts["gadget"], repo.facts["ui_language"] = filename_clues.clues(tracked)
    repo.facts["aitool"] = ai_files.tools(tracked)
    mine = {email.lower() for _, email, _ in people if email}
    if mine:
        ssh_signers, pgp_signers = signing.signing_keys(path, mine)
        repo.facts["sshkey"].update(ssh_signers)
        repo.facts["pgpkey"].update(pgp_signers)
    repo.fp = fingerprint.collect(path, mine)
    for name in copyright_names(path):
        repo.facts["author"][name] += 1
    add_facts(repo.facts, result.findings)
    return repo


_COPYRIGHT_RE = re.compile(
    r"(?im)^[ \t#*/-]*copyright\s*(?:\(c\)|©)?\s*(?:\d{4}(?:\s*[-–,]\s*(?:\d{4}|present))*\s*,?\s*)?(?:by\s+)?"
    r"([^\n<(]{3,60}?)\s*(?:<[^>\n]*>|\([^)\n]*\))?\s*\.?\s*(?:all rights reserved\.?)?\s*$"
)
_NOT_A_PERSON = re.compile(
    r"(?i)author|contributor|holder|owner|maintainer|project|the |inc\b|ltd\b|llc\b|gmbh|corp|foundation|"
    r"[\[\]{}$%]|^\d+$|^(?:c|yyyy|name|your name)$"
)


def copyright_names(root: Path) -> list[str]:
    """People named as copyright holders in the licence: often the real name behind an anonymous account."""
    names = []
    for path in sorted(root.glob("*")):
        if not path.is_file() or not re.match(r"(?i)(?:licen[cs]e|copying|notice)(?:\.\w+)?$", path.name):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")[:20_000]
        except OSError:
            continue
        for m in _COPYRIGHT_RE.finditer(text):
            names.append(re.split(r",?\s*(?:https?://|www\.)", m.group(1))[0])
    names += _package_authors(root)
    seen: list[str] = []
    for name in (n.strip(" ,.\"'") for n in names):
        if name and name not in seen and not _NOT_A_PERSON.search(name) and len(name.split()) <= 5:
            seen.append(name)
    return seen


def _package_authors(root: Path) -> list[str]:
    """Authors written into package files, which registries then show next to the package."""
    found: list[str] = []
    try:
        pkg = json.loads((root / "package.json").read_text(encoding="utf-8"))
        for person in [pkg.get("author"), *(pkg.get("contributors") or [])][:5]:
            name = person.get("name") if isinstance(person, dict) else person
            if isinstance(name, str):
                found.append(re.split(r"\s*[<(]", name)[0])
    except (OSError, ValueError, AttributeError):
        pass
    for file, pattern in (
        ("pyproject.toml", r"(?m)^\s*(?:authors|maintainers)\s*=\s*\[([^\]]*)\]"),
        ("Cargo.toml", r"(?m)^\s*authors\s*=\s*\[([^\]]*)\]"),
    ):
        try:
            text = (root / file).read_text(encoding="utf-8", errors="ignore")[:50_000]
        except OSError:
            continue
        for block in re.findall(pattern, text):
            found += re.findall(r"name\s*=\s*\"([^\"]{2,60})\"", block)
            found += [re.split(r"\s*<", s)[0] for s in re.findall(r"^\s*\"([^\"=]{2,80})\"", block, re.M)]
    try:
        cff = (root / "CITATION.cff").read_text(encoding="utf-8", errors="ignore")[:20_000]
        found += [f"{g} {f}" for f, g in re.findall(r"family-names:\s*\"?([^\"\n]+?)\"?\s*\n\s*given-names:\s*\"?([^\"\n]+?)\"?\s*$", cff, re.M)]
    except OSError:
        pass
    return found[:10]


def find_links(repos: list[RepoExposure]) -> list[Link]:
    links = []
    for kind in _LINK_KINDS:
        where: dict[str, list[str]] = defaultdict(list)
        for repo in repos:
            values = set(repo.facts.get(kind, {}))
            if kind == "author":  # a licence name in one repo, a commit name in another
                values |= set(repo.facts.get("name", {}))
            if kind == "domain":  # your website in one repo, an address at it in another
                values |= {e.rpartition("@")[2] for e in repo.facts.get("email", {})}
            for value in values:
                where[value].append(repo.name)
        if kind == "author":
            named = {v for r in repos for v in r.facts.get("author", {})}
            where = {v: names for v, names in where.items() if v in named}
        if kind == "domain":  # two addresses at one employer are not the same person
            sites = {v for r in repos for v in r.facts.get("domain", {})}
            where = {v: names for v, names in where.items() if v in sites}
        if kind == "name":
            already = {x.value for x in links if x.kind == "author"}
            where = {v: names for v, names in where.items() if v not in already}
        links += [Link(kind, v, names, kind not in _WEAK_KINDS) for v, names in sorted(where.items()) if len(names) > 1]
    return links + behaviour_links(repos)


_clues: dict[tuple[int, int], list[fingerprint.Clue]] = {}


def _minutes(zone: str) -> int:
    sign = -1 if zone.startswith("-") else 1
    return sign * (int(zone[1:3]) * 60 + int(zone[3:5]))


def trips(days: list[tuple[str, str]], home: str) -> list[tuple[date, date, str, int]]:
    """Stretches of commits made in another time zone: (first day, last day, zone, days with commits), oldest first.

    Zones one hour from home are skipped, because summer time moves the clock by one hour, and so is UTC, which
    servers, CI and rebases use.
    """
    away = sorted({(date.fromisoformat(d), z) for d, z in days
                  if z not in (home, "+0000", "-0000") and len(z) == 5 and abs(_minutes(z) - _minutes(home)) > 60})
    found: list[list] = []
    for day, zone in away:
        if found and found[-1][2] == zone and (day - found[-1][1]).days <= 7:
            found[-1][1] = day
            found[-1][3] += 1
        else:
            found.append([day, day, zone, 1])
    return [(a, b, z, n) for a, b, z, n in found if n >= 2]


def home_zone(repo: RepoExposure) -> str | None:
    zones = [z for z, _ in repo.timezones.most_common() if z not in ("+0000", "-0000") and len(z) == 5]
    return zones[0] if zones else None


def trip_links(a: RepoExposure, b: RepoExposure) -> list[Link]:
    """Commits from the same faraway time zone on the same days: the same person was travelling with both."""
    home_a, home_b = home_zone(a), home_zone(b)
    if not home_a or not home_b:
        return []
    shared = []
    for start, end, zone, _ in trips(a.days, home_a):
        for start_b, end_b, zone_b, _ in trips(b.days, home_b):
            if zone == zone_b and start <= end_b + timedelta(days=1) and start_b <= end + timedelta(days=1):
                shared.append((max(start, start_b), zone))
    if not shared:
        return []
    when = ", ".join(f"UTC{z[:3]}:{z[3:]} around {d.day} {d:%b %Y}" for d, z in shared[:2])
    return [Link("same_trip", f"{len(shared)} trip{'s' if len(shared) > 1 else ''}: {when}", [a.name, b.name],
                 strong=len(shared) >= 2,
                 examples=["commits from the same faraway time zone on the same days in both projects"])]


def behaviour_links(repos: list[RepoExposure]) -> list[Link]:
    """Habits shared by two repositories. Skipped for one account's own repositories, which are linked anyway."""
    if not repos or repos[0].name == "GitHub profile":
        return []
    links = []
    for i, a in enumerate(repos):
        for b in repos[i + 1 :]:
            if a.fp is None or b.fp is None:
                continue
            key = (id(a.fp), id(b.fp))
            if key not in _clues:
                _clues[key] = fingerprint.compare(a.name, a.fp, b.name, b.fp)
            links += [Link(c.kind, c.summary, c.repos, c.strong, c.examples) for c in _clues[key]]
    for i, a in enumerate(repos):
        for b in repos[i + 1 :]:
            links += trip_links(a, b)
    order = {k: i for i, k in enumerate(("same_picture", "timing", "same_trip", "phrase", "same_file", "habit"))}
    return sorted(links, key=lambda x: (not x.strong, order[x.kind]))


def badge_svg(letter: str) -> str:
    """A README badge in the usual two-part style. It holds the grade only, never a finding."""
    color = {"A": "#17703a", "B": "#3f7d20", "C": "#8a5a00"}.get(letter, "#b42318")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="112" height="20" role="img" aria-label="selfdox privacy: '
        f'{letter}"><title>selfdox privacy: {letter}</title><clipPath id="r"><rect width="112" height="20" rx="3"/>'
        f'</clipPath><g clip-path="url(#r)"><rect width="88" height="20" fill="#24292f"/><rect x="88" width="24" '
        f'height="20" fill="{color}"/></g><g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" '
        f'text-anchor="middle"><text x="44" y="14">selfdox privacy</text><text x="100" y="14" font-weight="700">'
        f"{letter}</text></g></svg>\n"
    )


def grade(findings: list[Finding]) -> tuple[str, int]:
    """Score distinct problems, not occurrences. Any secret or GPS position caps the grade at D."""
    groups = group_findings(findings)
    errors = sum(g[0].severity == "error" for g in groups)
    warnings = sum(g[0].severity == "warning" for g in groups)
    critical = any(
        g[0].severity == "error"
        and (g[0].checker in ("secrets", "gitleaks", "trufflehog") or g[0].rule_id.startswith(("photo-gps", "personal-id")))
        for g in groups
    )
    score = max(0, 100 - 15 * errors - min(30, 3 * warnings))
    if critical:
        score = min(score, 49)
    letter = next(name for limit, name in ((95, "A"), (80, "B"), (65, "C"), (40, "D"), (0, "F")) if score >= limit)
    return letter, score


def timezone_line(repo: RepoExposure) -> str | None:
    zones = [z for z, _ in repo.timezones.most_common() if re.fullmatch(r"[+-]\d{4}", z) and z != "+0000"]
    if not zones:
        return None
    return ", ".join(f"UTC{z[:3]}:{z[3:]}" for z in zones[:3])


# A routine needs commits spread over enough days: a weekend of work says nothing about when you sleep.
MIN_ROUTINE_DAYS = 10


def sleep_window(hours: Counter[int], days: int | None = None) -> tuple[int, int] | None:
    """The quietest 6 hours of the day, if there are enough commits on enough days to say."""
    total = sum(hours.values())
    if total < 20 or (days is not None and days < MIN_ROUTINE_DAYS):
        return None
    start = min(range(24), key=lambda h: sum(hours[(h + i) % 24] for i in range(6)))
    quiet = sum(hours[(start + i) % 24] for i in range(6))
    return (start, (start + 6) % 24) if quiet <= total * 0.04 else None


def clock_bars(hours: Counter[int]) -> str:
    """24 small bars, midnight to midnight."""
    top = max(hours.values()) or 1
    return "".join(" ▁▂▃▄▅▆▇█"[round(8 * hours[h] / top)] for h in range(24)) + "  (00 → 23)"


def activity_line(repo: RepoExposure) -> str | None:
    window = sleep_window(repo.hours, len({d for d, _ in repo.days}) if repo.days else None)
    if window is None:
        return None
    busiest = max(range(24), key=lambda h: repo.hours[h] + repo.hours[(h + 1) % 24])
    return f"Asleep about {window[0]:02d}:00–{window[1]:02d}:00, busiest {busiest:02d}:00–{(busiest + 2) % 24:02d}:00"


def render_text(repos: list[RepoExposure], st: Style, *, show_info: bool = False) -> str:
    out: list[str] = [""]
    for repo in repos:
        letter, score = grade(repo.result.findings)
        badge = "badge_green" if letter in "AB" else "badge_yellow" if letter == "C" else "badge_red"
        s = repo.result.stats
        out.append(f"  {st(f' {letter} ', badge)}  {st(repo.name, 'bold')}  {st(f'privacy score {score}/100', 'dim')}")
        files = plural(s.files_scanned + s.files_cached, "file")
        if (repo.path / ".git").exists():
            checked = f"{files} and {plural(repo.commits, 'commit')} checked in {s.duration_ms / 1000:.1f}s"
        else:
            checked = f"{files} checked in {s.duration_ms / 1000:.1f}s (not a git repository, so no history)"
        out.append(st(f"       {checked}", "dim"))
        out.append("")
        out += [f"  {st('!', 'red')} {e}" for e in repo.result.errors]
        current = [f for f in repo.result.findings if f.metadata.get("scope") not in ("history", "message")]
        old = [f for f in repo.result.findings if f.metadata.get("scope") == "history"]
        said = [f for f in repo.result.findings if f.metadata.get("scope") == "message"]
        body = render_groups([f for f in current if f.checker != "code-privacy"], st, show_info=show_info, max_groups=15)
        out += body
        code = render_groups([f for f in current if f.checker == "code-privacy"], st, show_info=show_info, max_groups=8)
        if code:
            out.append(f"  {st('Code that will leak details once it runs', 'bold')}")
            out.append("")
            out += code
            body = body + code
        past = render_groups(old, st, show_info=show_info, max_groups=15)
        if past:
            out.append(f"  {st('Deleted, but still in your git history', 'bold')}")
            out.append("")
            out += past
        messages = render_groups(said, st, show_info=show_info, max_groups=8)
        if messages:
            out.append(f"  {st('In your commit messages, which stay public for ever', 'bold')}")
            out.append("")
            out += messages
            past = past + messages
        if not body and not past and not repo.result.errors:
            out += [f"  {st('✔', 'green')} No leaks found.", ""]
        out.append(f"  {st('What a stranger can learn from this repo', 'bold')}")
        rows = [(FACT_LABELS[k], [v for v, _ in repo.facts[k].most_common()]) for k in FACT_LABELS if repo.facts.get(k)]
        zone = timezone_line(repo)
        if zone:
            rows.append(("Your time zone", [zone]))
        habits = activity_line(repo)
        if habits:
            rows.append(("Your day", [habits]))
        for label, values in rows:
            more = st(f" +{len(values) - 4} more", "dim") if len(values) > 4 else ""
            out.append(f"    {st(label.ljust(21), 'dim')} {safe(', '.join(values[:4]))}{more}")
            if label == "Your day":
                out.append(f"    {' ' * 21} {st(clock_bars(repo.hours), 'yellow')}")
        if repo.other_people:
            rows.append(("Other contributors", [f"{repo.other_people} (not listed)"]))
        for label, values in rows[-1:] if repo.other_people else []:
            out.append(f"    {st(label.ljust(21), 'dim')} {values[0]}")
        if not rows:
            out.append(st("    Nothing that identifies a person.", "dim"))
        out.append("")
    if len(repos) > 1:
        out += _render_links(repos, st)
    out += _render_dossier(repos, st)
    return "\n".join(out)


def _render_dossier(repos: list[RepoExposure], st: Style) -> list[str]:
    from . import dossier

    lines = dossier.write(repos)
    if not lines:
        return []
    out = [f"  {st('📁 What a stranger could write about you', 'bold')}", ""]
    last = ""
    for line in lines:
        label = line.section if line.section != last else ""
        last = line.section
        parts = safe(line.text).replace("⟧", "⟦").split("⟦")  # odd parts are the revealing values
        text = "".join(st(p, "yellow") if i % 2 else p for i, p in enumerate(parts))
        out.append(f"    {st(label.ljust(14), 'dim')} {text}")
    return [*out, ""]


def _render_links(repos: list[RepoExposure], st: Style) -> list[str]:
    every = find_links(repos)
    links = [x for x in every if x.strong]
    hints = [x for x in every if not x.strong]
    if not links:
        lines = [f"  {st('✔', 'green')} {st('Nothing ties these repositories to the same person.', 'bold')}", ""]
    else:
        lines = [f"  {st('🔗 These repositories can be linked to the same person', 'bold')}", ""]
    for link in links[:20]:
        lines += _link_lines(link, st)
    if len(links) > 20:
        lines.append(st(f"    … and {len(links) - 20} more", "dim"))
    if hints:
        lines += ["", f"  {st('Weaker hints: on their own these prove little, together they add up', 'bold')}", ""]
        for link in hints[:8]:
            lines += _link_lines(link, st)
    return [*lines, ""]


def _link_lines(link: Link, st: Style) -> list[str]:
    lines = [f"    {st(FACT_LABELS[link.kind].ljust(21), 'dim')} {st(safe(link.value), 'yellow')}",
             f"    {' ' * 21} {st('in ' + safe(', '.join(link.repos)), 'cyan')}"]
    lines += [f"    {' ' * 21} {st('· ' + safe(e[:110]), 'dim')}" for e in link.examples[:3]]
    return lines


def to_dict(repos: list[RepoExposure]) -> dict:
    return {
        "version": __version__,
        "repositories": [
            {
                "name": r.name, "grade": grade(r.result.findings)[0], "score": grade(r.result.findings)[1],
                "commits": r.commits, "timezones": dict(r.timezones), "hours": [r.hours[h] for h in range(24)],
                "exposure": {k: dict(v) for k, v in r.facts.items()}, "scan": r.result.to_dict(),
            }
            for r in repos
        ],
        "links": [vars(link) for link in find_links(repos)],
        "dossier": _dossier_dict(repos),
    }


def _dossier_dict(repos: list[RepoExposure]) -> list[dict[str, str]]:
    from . import dossier

    return [{"section": x.section, "text": dossier.plain(x.text), "source": x.source} for x in dossier.write(repos)]


def exit_code(repos: list[RepoExposure], fail_on: str) -> int:
    codes = [int(r.result.exit_code(fail_on=fail_on)) for r in repos]
    return max(codes, default=int(ExitCode.CLEAN))


def profile_exposure(
    login: str, user_id: str, profile: dict[str, str], gpg_emails: list[str],
    elsewhere: list[tuple[str, str, str]] | None = None, ssh_keys: list[str] | None = None,
    pgp_keys: list[str] | None = None,
) -> RepoExposure:
    """The public GitHub profile, in the same shape as a repository so it can be linked to the others."""
    repo = RepoExposure(name="GitHub profile", path=Path(login), result=ScanResult())
    by_email: dict[str, list[str]] = defaultdict(list)
    for email, name, where in elsewhere or []:
        if email and not _NOREPLY_RE.match(email):
            by_email[email].append(where)
            repo.facts["email"][email] += 1
        if name:
            repo.facts["name"][name] += 1
    for email, places in sorted(by_email.items()):
        repo.result.findings.append(Finding(
            checker="git-identity", rule_id="identity-email-elsewhere", severity="warning", file_path=places[0],
            line_number=1, message=f"Your commits to other projects show your email address: {email}",
            snippet=", ".join(places[:5]) + (f" and {len(places) - 5} more" if len(places) > 5 else ""),
            metadata={"matched": email},
        ))
    repo.facts["github_id"][user_id] += 1
    repo.facts["profile"][f"github.com/{login.lower()}"] += 1
    for key in ssh_keys or []:  # GitHub publishes these: a repository with the same key is provably yours
        repo.facts["sshkey"][key] += 1
    for key in pgp_keys or []:
        repo.facts["pgpkey"][key] += 1
    if profile.get("name"):
        repo.facts["name"][profile["name"]] += 1
    for email in [profile.get("email"), *gpg_emails]:
        if email:
            repo.facts["email"][email.lower()] += 1
    if profile.get("location"):
        repo.facts["place"][profile["location"]] += 1
    return repo
