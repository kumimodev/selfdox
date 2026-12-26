"""The dossier: what a stranger could write about you from your repositories, in plain sentences.

Each line is built only from what the audit found, and says where it came from. Nothing is guessed
beyond simple, stated reasoning (for example a time zone suggesting a region).
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass
from datetime import date

from .config import DEFAULT_PERSONAL_EMAIL_DOMAINS
from .exposure import FACT_LABELS, MIN_ROUTINE_DAYS, Link, RepoExposure, find_links, sleep_window, trips
from .profiles import city, gravatar_email

_REGIONS = {
    "-0800": "the US or Canadian west coast", "-0700": "the US mountain states", "-0600": "central US, Mexico",
    "-0500": "the US east coast, Colombia, Peru", "-0400": "eastern Canada, Venezuela, Chile", "-0300": "Brazil, Argentina",
    "+0000": "the UK, Portugal, West Africa", "+0100": "western or central Europe, Nigeria",
    "+0200": "central or eastern Europe, South Africa, Egypt", "+0300": "Moscow, Turkey, East Africa, the Gulf",
    "+0330": "Iran", "+0400": "the UAE", "+0500": "Pakistan", "+0530": "India, Sri Lanka", "+0545": "Nepal",
    "+0600": "Bangladesh", "+0700": "Thailand, Vietnam, Indonesia", "+0800": "Singapore, Malaysia, China, the Philippines, Perth",
    "+0900": "Japan, Korea", "+0930": "central Australia", "+1000": "eastern Australia", "+1200": "New Zealand",
}


@dataclass
class Line:
    section: str
    text: str  # values to blur in a shared screenshot are wrapped in ⟦ ⟧
    source: str


def _where(repos: list[RepoExposure], kind: str, value: str) -> str:
    return ", ".join(r.name for r in repos if value in r.facts.get(kind, {}))


def _values(repos: list[RepoExposure], kind: str, limit: int = 3) -> list[str]:
    total: Counter[str] = Counter()
    for r in repos:
        total.update(r.facts.get(kind, Counter()))
    return [v for v, _ in total.most_common(limit)]


def _join(values: list[str]) -> str:
    marked = [f"⟦{v}⟧" for v in values]
    return marked[0] if len(marked) == 1 else ", ".join(marked[:-1]) + " and " + marked[-1]


def write(repos: list[RepoExposure]) -> list[Line]:
    repos = [r for r in repos if r.name != "GitHub profile"] or repos
    lines: list[Line] = []

    def add(section: str, text: str, kind: str, values: list[str]) -> None:
        lines.append(Line(section, text, "; ".join(f"{v} in {_where(repos, kind, v)}" for v in values[:2])))

    names = []
    for n in _values(repos, "name", 6) + _values(repos, "author", 6):
        if n.casefold() not in {m.casefold() for m in names}:
            names.append(n)  # "Ann Lee" and "Ann LEE" are one name
    if names:
        add("Who", f"Goes by {_join(names[:3])}.", "name" if _values(repos, "name") else "author", names)
    emails = _values(repos, "email")
    if emails:
        add("Who", f"Can be emailed at {_join(emails)}.", "email", emails)
    jobs = []
    for line in _domains(_values(repos, "email", 6), names):
        if line[0].startswith(("Probably works", "Studies or works")):
            jobs.append(line)
        else:
            add("Who", line[0], "email", line[1])
    ids = _values(repos, "github_id", 1)
    if ids:
        add("Who", f"Has GitHub account number {_join(ids)}: the account name can be looked up from it.", "github_id", ids)
    spoken: Counter[str] = Counter()
    for r in repos:
        if r.fp:
            spoken.update(r.fp.languages)
    total = sum(spoken.values())
    others = [(lang, n) for lang, n in spoken.most_common() if lang != "English" and n >= 5 and n >= 0.1 * total]
    if others:
        also = " as well as English" if spoken["English"] >= 5 else ""
        named = _join([f"⟦{lang}⟧" for lang, _ in others[:2]])
        count = sum(n for _, n in others[:2])
        lines.append(Line("Who", f"Writes in {named}{also} ({count} lines of commit messages, comments and notes).",
                          "commit messages and comments"))
    for digest in _values(repos, "gravatar", 2):
        mail = gravatar_email(digest, {e for r in repos for e in r.facts.get("email", {})})
        if mail:
            add("Who", f"Shows a Gravatar picture that belongs to ⟦{mail}⟧: the picture's address is a hash of it.",
                "gravatar", [digest])
        else:
            add("Who", f"Shows a Gravatar picture ⟦{digest[:12]}…⟧. Its address is a hash of an email address, so "
                "anyone who guesses the address can confirm it.", "gravatar", [digest])
    chats = _values(repos, "chatid", 2)
    if chats:
        add("Who", f"Has the chat account {_join(chats)}, set as a bot's owner: the number leads straight to the "
            "account, with its name and picture.", "chatid", chats)
    profiles = _values(repos, "profile", 3)
    if profiles:
        add("Who", f"Has public profiles at {_join(profiles)}: they usually show a real name, a face and an employer.",
            "profile", profiles)
    tongues = [lang for lang in _values(repos, "ui_language", 2) if lang not in {lg for lg, _ in others}]
    if tongues:
        lines.append(Line("Who", f"Has a computer or phone set to {_join(tongues)}: screenshots are named in that "
                                 "language.", f"screenshot names in {_where(repos, 'ui_language', tongues[0])}"))
    personal = _values(repos, "personal")
    if personal:
        add("Who", f"Wrote down personal data: {_join(personal)}.", "personal", personal)

    for line in jobs:
        add("Work", line[0], "email", line[1])
    employers = _values(repos, "employer", 2)
    if employers:
        add("Work", f"Works at, or for, {_join(employers)}: Office saves that company's name in every file it writes.",
            "employer", employers)
    servers = _values(repos, "workplace", 2)
    if servers:
        add("Work", f"Works at, or for, the company that runs the package server {_join(servers)}.", "workplace", servers)
    tools = _values(repos, "worktool", 2)
    if tools:
        add("Work", f"Has links that only work inside a company: {_join(tools)}. Probably works there.", "worktool", tools)
    helpers = _values(repos, "aitool", 3)
    if helpers:
        add("Work", f"Codes with {_join(helpers)}: the project publishes the instructions written for it. People write deploy "
            "steps, machine names and private notes in them, so read them the way a stranger would.", "aitool", helpers)

    counted: Counter[str] = Counter()
    for r in repos:
        counted.update(r.facts.get("place", Counter()))
    usual = [p for p, n in counted.most_common(2) if n >= 3]
    for place in usual:
        add("Where", f"Took {counted[place]} photos within a few kilometres of ⟦{place}⟧: probably home or work.",
            "place", [place])
    settings_places = _values(repos, "setplace", 2)
    if settings_places:
        add("Where", f"Typed the coordinates {_join(settings_places)} into a settings file. Smart-home, weather and map "
            "settings are usually set to where the person lives.", "setplace", settings_places)
    places = [p for p in _values(repos, "place") if p not in usual]
    if places:
        add("Where", f"Was within a few kilometres of {_join(places)} when a photo was taken.", "place", places)
    zones: Counter[str] = Counter()
    for r in repos:
        zones.update({z: n for z, n in r.timezones.items() if z != "+0000"})
    if zones:
        zone = zones.most_common(1)[0][0]
        region = _REGIONS.get(zone)
        where = f", which points to {region}" if region else ""
        lines.append(Line("Where", f"Lives in time zone ⟦UTC{zone[:3]}:{zone[3:]}⟧{where}.", "commit times"))
        for start, end, away, count in trips([d for r in repos for d in r.days], zone)[-3:]:
            region = _REGIONS.get(away)
            where = f" ({region})" if region else ""
            lines.append(Line("Where", f"Was in time zone ⟦UTC{away[:3]}:{away[3:]}⟧{where} {_span(start, end)}: "
                                       f"probably travelling (commits on {count} days).", "commit times"))
    zones_set: Counter[str] = Counter()
    for r in repos:
        zones_set.update(r.facts.get("tzname", Counter()))
    top = zones_set.most_common(1)
    for zone in [top[0][0]] if top and top[0][1] * 2 >= sum(zones_set.values()) else []:  # one clear winner only
        add("Where", f"Set servers or apps to the time zone ⟦{zone}⟧: probably lives in or near {city(zone)}.",
            "tzname", [zone])
    wifi = _values(repos, "wifi")
    if wifi:
        add("Where", f"Has used the Wi-Fi network {_join(wifi)}. Wi-Fi names are on public maps.", "wifi", wifi)

    hours: Counter[int] = Counter()
    office: Counter[bool] = Counter()
    for r in repos:
        hours.update(r.hours)
        office.update(r.office)
    active_days = len({d for r in repos for d, _ in r.days})
    known = any(r.days for r in repos)  # older callers fill in hours only
    window = sleep_window(hours, active_days if known else None)
    if window:
        lines.append(Line("Daily life", f"Is usually asleep from about ⟦{window[0]:02d}:00⟧ to ⟦{window[1]:02d}:00⟧.",
                          "commit times"))
    total = sum(office.values())
    if total >= 20 and (not known or active_days >= MIN_ROUTINE_DAYS):
        share = office[True] / total
        if share < 0.3:
            lines.append(Line("Daily life", f"Makes {round(100 - share * 100)}% of commits in the evenings or at weekends,"
                              " so probably has a day job.", "commit times"))
        elif share > 0.6:
            lines.append(Line("Daily life", f"Makes {round(share * 100)}% of commits during office hours, so this is "
                              "probably part of a job.", "commit times"))

    users = _values(repos, "username")
    if users:
        add("What you own", f"Logs in to the computer as {_join(users)}.", "username", users)
    hosts = _values(repos, "host")
    if hosts:
        add("What you own", f"Has machines called {_join(hosts)}.", "host", hosts)
    tailnets = _values(repos, "tailnet", 1)
    if tailnets:
        add("What you own", f"Runs a private Tailscale network, {_join(tailnets)}.", "tailnet", tailnets)
    networks = _values(repos, "network", 2)
    if networks:
        add("What you own", f"Has a home or office network at {_join(networks)}.", "network", networks)
    keys = _values(repos, "sshkey", 2)
    if keys:
        add("What you own", f"Uses the SSH key {_join(keys)}, to log in or to sign commits. GitHub shows every "
            "account's keys, so anyone can check which account it belongs to.", "sshkey", keys)
    pgp = _values(repos, "pgpkey", 2)
    if pgp:
        add("What you own", f"Signs commits with the PGP key {_join(pgp)}. GitHub and key servers show whose key it is.",
            "pgpkey", pgp)
    sites = _values(repos, "domain", 2)
    if sites:
        add("What you own", f"Runs the website {_join(sites)}. Its domain records and the site itself can show more.",
            "domain", sites)
    wallets = _values(repos, "wallet", 2)
    if wallets:
        add("What you own", f"Takes donations at {_join(wallets)}. Every payment in and out is public, and a search "
            "for the address finds every other page that posts it.", "wallet", wallets)
    teams = [t for t in _values(repos, "trackerid", 20) if t.endswith("(Apple developer team)")][:2]
    if teams:
        add("What you own", f"Signs apps with {_join(teams)}. Every app the account publishes carries this ID, and "
            "for a one-person account the App Store shows the developer's own name.", "trackerid", teams)
    unity = [t for t in _values(repos, "trackerid", 20) if t.endswith("(Unity organisation)")][:2]
    if unity:
        add("What you own", f"Makes games in the Unity organisation {_join(unity)}. For one person it is usually their "
            "Unity account name, and the same name in two projects shows one maker.", "trackerid", unity)
    trackers = [t for t in _values(repos, "trackerid", 20)
                if not t.endswith(("(Apple developer team)", "(Unity organisation)"))][:2]
    if trackers:
        add("What you own", f"Runs the tracking or ad account {_join(trackers)}. Lookup sites list every other website "
            "that uses the same ID, which is how anonymous sites are often traced to their owner.", "trackerid", trackers)
    gadgets = _values(repos, "gadget", 4)
    if gadgets:
        lines.append(Line("What you own", f"Uses {_join(gadgets)}: phones, chat apps and screenshot tools each name "
                                          "files their own way.",
                          f"file names in {', '.join(sorted({_where(repos, 'gadget', g) for g in gadgets}))}"))
    devices = _values(repos, "device", 2)
    if devices:
        add("What you own", f"Owns the camera {_join(devices)}, identifiable by its serial number.", "device", devices)

    strong = [x for x in find_links(repos) if x.strong]
    for names_, proof in _accounts(strong).items():
        lines.append(Line("Accounts", f"Owns both {_join(list(names_))}: {'; '.join(proof[:3])}.", "links between projects"))
    secrets = _values(repos, "secret", 5)
    if secrets:
        n = len(secrets)
        add("Leaks", f"Left {n} key{'s' * (n > 1)} or password{'s' * (n > 1)} that may still work.", "secret", secrets)
    pushed = sorted(str(f.metadata["date"]) for r in repos for f in r.result.findings
                    if f.metadata.get("pushed") is True and f.metadata.get("date") and f.severity != "info")
    if pushed:
        try:
            since = date.fromisoformat(pushed[0])
        except ValueError:
            return lines
        lines.append(Line("Leaks", f"Some of this has been public since ⟦{since.day} {since.strftime('%B %Y')}⟧: "
                                   "anyone could have copied it already.", "old commits that were pushed"))
    return lines


_PROOF = {
    "same_picture": "the same picture is in both", "phrase": "the same sentence is written in both",
    "same_file": "identical files", "habit": "the same writing habits", "place": "photos from the same place ⟦{v}⟧",
    "timing": "commits made minutes apart ({v})", "username": "the same computer username ⟦{v}⟧",
    "email": "the same email ⟦{v}⟧", "name": "the same name ⟦{v}⟧", "author": "the same name ⟦{v}⟧",
    "github_id": "the same GitHub account ⟦{v}⟧", "host": "the same machine ⟦{v}⟧", "tailnet": "the same Tailscale network ⟦{v}⟧",
    "wifi": "the same Wi-Fi network ⟦{v}⟧", "workplace": "the same company package server ⟦{v}⟧", "worktool": "links to the same company's tools ⟦{v}⟧", "employer": "the same company in Office files ⟦{v}⟧", "device": "the same camera ⟦{v}⟧", "sshkey": "the same SSH key ⟦{v}⟧", "pgpkey": "the same PGP key ⟦{v}⟧", "profile": "a link to the same profile ⟦{v}⟧", "trackerid": "the same tracking ID ⟦{v}⟧", "domain": "the same website ⟦{v}⟧", "gravatar": "the same Gravatar picture", "chatid": "the same chat account ⟦{v}⟧", "wallet": "the same crypto wallet ⟦{v}⟧", "setplace": "the same place in settings ⟦{v}⟧", "secret": "the same key ⟦{v}⟧",
}


_SCHOOL = re.compile(r"(?i)\.(?:edu|ac\.[a-z]{2}|edu\.[a-z]{2})$")
_NOT_TELLING = re.compile(r"(?i)(?:^|\.)(?:example\.\w+|localhost|local|lan|invalid|test|github\.com|gitlab\.com|users\.noreply\.\w+)$")


def _domains(emails: list[str], names: list[str]) -> list[tuple[str, list[str]]]:
    """What the domain of an address says: a school, an employer, or a website the person owns."""
    parts = {p for n in names for p in re.split(r"[^a-z0-9]+", n.lower()) if len(p) >= 4}
    out: list[tuple[str, list[str]]] = []
    seen: set[str] = set()
    for email in emails:
        domain = email.rpartition("@")[2].lower()
        if not domain or domain in seen or domain in DEFAULT_PERSONAL_EMAIL_DOMAINS or "." not in domain:
            continue
        seen.add(domain)
        labels = domain.split(".")
        own = next((p for p in parts if any(p in label for label in labels)), None)
        if own:
            out.append((f"Owns the domain ⟦{domain}⟧: it matches the name ⟦{own}⟧.", [email]))
        elif _SCHOOL.search(domain):
            out.append((f"Studies or works at ⟦{domain}⟧, a university or school.", [email]))
        elif not _NOT_TELLING.search(domain):
            out.append((f"Probably works at ⟦{domain}⟧, or owns it: the address is not from a free email service.", [email]))
    return out[:2]


def _span(start: date, end: date) -> str:
    if start == end:
        return f"on ⟦{start.day} {start:%B %Y}⟧"
    if (start.year, start.month) == (end.year, end.month):
        return f"from ⟦{start.day} to {end.day} {end:%B %Y}⟧"
    return f"from ⟦{start.day} {start:%B} to {end.day} {end:%B %Y}⟧"


def _accounts(links: list[Link]) -> dict[tuple[str, ...], list[str]]:
    proof: dict[tuple[str, ...], list[str]] = {}
    for link in links:
        text = _PROOF.get(link.kind, f"the same {FACT_LABELS[link.kind].lower()} ⟦{{v}}⟧").format(v=link.value)
        proof.setdefault(tuple(link.repos), []).append(text)
    return proof


def plain(text: str) -> str:
    return text.replace("⟦", "").replace("⟧", "")
