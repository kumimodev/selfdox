"""Public profiles named in your files. One personal profile in an anonymous project is enough to unmask it, and the
same profile in two projects proves one owner."""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator

_PLACEHOLDER = re.compile(
    r"(?i)^(?:your|my|user|username|name|example|johndoe|john-doe|janedoe|jane-doe|foo|bar|test|handle|me|you|"
    r"someone|xxx+|[._-]+)(?:[-_.]?(?:name|handle|profile|username|user|here))?$"
)
_TWITTER_PAGES = frozenset({
    "intent", "share", "home", "search", "hashtag", "i", "explore", "settings", "login", "signup", "tos", "privacy",
    "notifications", "messages", "compose", "about", "en", "download", "logout", "account", "twitter", "x", "jobs",
})
_FEDI_HOSTS = r"(?:mastodon\.[a-z.]+|[a-z0-9-]+\.social|fosstodon\.org|hachyderm\.io|infosec\.exchange|mstdn\.[a-z.]+|" \
              r"mas\.to|chaos\.social|ioc\.exchange|techhub\.social|toot\.[a-z.]+|social\.[a-z0-9.-]+|floss\.social)"
_SITES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("linkedin", re.compile(r"(?i)\blinkedin\.com/in/([A-Za-z0-9][\w%-]{2,99})")),
    ("orcid", re.compile(r"\borcid\.org/(\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b|\bORCID(?: iD)?:?\s*(\d{4}-\d{4}-\d{4}-\d{3}[\dX])\b")),
    ("keybase", re.compile(r"(?i)\bkeybase\.io/([a-z0-9_]{2,16})\b")),
    ("bluesky", re.compile(r"(?i)\bbsky\.app/profile/([a-z0-9][a-z0-9.-]{2,252}[a-z0-9])")),
    ("x", re.compile(r"(?i)\b(?:twitter|x)\.com/(?!intent\b|share\b|i/)@?([A-Za-z0-9_]{2,15})\b(?![./]?[\w-]*\.\w)")),
    ("mastodon", re.compile(r"(?i)(?<![\w@./])@([a-z0-9_]{2,30})@(" + _FEDI_HOSTS + r")\b|\bhttps?://(" + _FEDI_HOSTS
                            + r")/@([a-z0-9_]{2,30})\b")),
    ("youtube", re.compile(r"(?i)\byoutube\.com/@([A-Za-z0-9_.-]{3,30})")),
    ("telegram", re.compile(r"(?i)\b(?:t\.me|telegram\.me)/(?!joinchat\b|addstickers\b|share\b|s/|c/|\+)([A-Za-z][\w]{4,31})\b")),
    ("steam", re.compile(r"(?i)\bsteamcommunity\.com/(?:id/([A-Za-z0-9_-]{3,32})|profiles/(7656119\d{10}))\b")),
    ("ko-fi", re.compile(r"(?i)\bko-fi\.com/(?!s/|post/|i/|home\b|explore\b|manage\b)([A-Za-z0-9_]{3,40})\b")),
    ("patreon", re.compile(r"(?i)\bpatreon\.com/(?:c/)?(?!posts?\b|join\b|login\b|user\b|home\b|bePatron\b|checkout\b)"
                           r"([A-Za-z0-9_]{3,40})\b(?!\.)")),
    ("buymeacoffee", re.compile(r"(?i)\bbuymeacoffee\.com/(?!widget\b|explore\b|p/)([A-Za-z0-9_.-]{3,40})\b")),
    ("github-sponsors", re.compile(r"(?i)\bgithub\.com/sponsors/([A-Za-z0-9-]{2,39})\b")),
)
_TELEGRAM_OFFICIAL = frozenset({"botfather", "userinfobot", "telegram", "stickers", "gif", "vid", "pic", "bing",
                                "wiki", "username_bot", "jsondumpbot", "getidsbot", "rawdatabot", "proxy"})
FICTIONAL_ORCID = "0000-0002-1825-0097"  # Josiah Carberry, ORCID's own example


def orcid_ok(value: str) -> bool:
    digits = value.replace("-", "")
    total = 0
    for d in digits[:15]:
        total = (total + int(d)) * 2
    result = (12 - total % 11) % 11
    return digits[15] == ("X" if result == 10 else str(result)) and value != FICTIONAL_ORCID


def find_profiles(line: str) -> Iterator[tuple[str, str, int]]:
    """(site, profile as a short address, column) for each personal profile in one line."""
    low = line.lower()
    if not any(k in low for k in ("linkedin", "orcid", "keybase", "bsky", "twitter.com", "x.com/", "@", "youtube", "t.me/",
                                  "telegram.me", "steamcommunity", "ko-fi", "patreon", "buymeacoffee", "/sponsors/")):
        return
    for site, rx in _SITES:
        for m in rx.finditer(line):
            groups = [g for g in m.groups() if g]
            if site == "mastodon":
                user, host = (m.group(1), m.group(2)) if m.group(1) else (m.group(4), m.group(3))
                if _PLACEHOLDER.match(user):
                    continue
                yield site, f"@{user.lower()}@{host.lower()}", m.start() + 1
                continue
            value = groups[0]
            if _PLACEHOLDER.match(value.strip("_-.")):
                continue
            if site == "x" and value.lower() in _TWITTER_PAGES:
                continue
            if site == "telegram" and (value.lower() in _TELEGRAM_OFFICIAL or value.lower().endswith("bot")):
                continue  # Telegram bot names must end in "bot": that is the bot, not its owner
            if site == "orcid" and not orcid_ok(value):
                continue
            short = {
                "linkedin": f"linkedin.com/in/{value.lower().rstrip('/')}", "orcid": f"orcid.org/{value}",
                "keybase": f"keybase.io/{value.lower()}", "bluesky": f"bsky.app/profile/{value.lower()}",
                "x": f"x.com/{value.lower()}", "youtube": f"youtube.com/@{value.lower()}",
                "telegram": f"t.me/{value.lower()}",
                "steam": f"steamcommunity.com/{'profiles' if value.isdigit() else 'id'}/{value.lower()}",
                "ko-fi": f"ko-fi.com/{value.lower()}", "patreon": f"patreon.com/{value.lower()}",
                "buymeacoffee": f"buymeacoffee.com/{value.lower()}", "github-sponsors": f"github.com/sponsors/{value.lower()}",
            }[site]
            yield site, short, m.start() + 1


# A time zone set in a config file names a city, which is far closer than the offset in commit times.
_TZ_SETTING = re.compile(
    r"(?i)(?P<key>\bTZ\b|time[_-]?zone|\btz_?name\b|\bTIMEZONE\b|tzdata)[\"']?\s*(?:=|:|=>)\s*[\"']?"
    r"((?:Africa|America|Antarctica|Asia|Atlantic|Australia|Europe|Indian|Pacific)/[A-Z][A-Za-z_-]{2,30}(?:/[A-Z][A-Za-z_-]{2,30})?)"
    r"(?![\w/])"
)


_CODE_FILE = re.compile(r"(?i)\.(?:m?[jt]sx?|cjs|vue|svelte|py|go|rs|java|kt|cs|swift|rb|php|dart|scala|c|cc|cpp|h|hpp)$")
_SETTINGS_NAME = re.compile(r"(?i)(?:^|/)[^/]*(?:settings|config|conf|env)[^/]*$")
_ENV_KEY = re.compile(r"TZ|TIME_?ZONE|TIMEZONE")  # case-sensitive: a constant or environment variable


def find_timezone(line: str, path: str = "") -> tuple[str, int] | None:
    """A time zone setting such as TZ=Asia/Singapore, with its column.

    In program code, a zone is often what some service needs (``timeZone: "Asia/Tehran"`` to format dates for an
    Iranian SMS gateway), so there only a constant or environment-style key counts, unless the file holds settings.
    """
    if "/" not in line or len(line) > 2000:
        return None
    m = _TZ_SETTING.search(line)
    if not m:
        return None
    if path and _CODE_FILE.search(path) and not _SETTINGS_NAME.search(path) and not _ENV_KEY.fullmatch(m.group("key")):
        return None
    return m.group(2), m.start(2) + 1


def city(zone: str) -> str:
    return zone.rsplit("/", 1)[-1].replace("_", " ")


# Files that describe the project itself: an account named there is its owner, not a project it links to.
_MANIFESTS = re.compile(r"(?i)(?:^|/)(?:package\.json|composer\.json|cargo\.toml|pyproject\.toml|setup\.cfg|setup\.py|"
                        r"go\.mod|[\w.-]+\.gemspec|pubspec\.yaml|mix\.exs|build\.gradle(?:\.kts)?|pom\.xml|"
                        r"[\w.-]+\.nuspec|description|meta\.json|manifest\.json|flake\.nix)$")
_OWNER_KEY = re.compile(r"(?i)\b(?:repository|homepage|bugs|url|source|issues|documentation|module|scm|connection|"
                        r"repo|project_urls|changelog|funding|tracker|code)\b|^\s*module\s")
_FORGE = re.compile(r"(?i)\b(github|gitlab|codeberg)\.(?:com|org)[/:]([A-Za-z0-9][\w.-]{0,38})/[\w.-]+")
_PAGES = re.compile(r"(?i)(?<![\w.-])([a-z0-9][a-z0-9-]{0,38})\.github\.io\b")
_GHCR = re.compile(r"(?i)\bghcr\.io/([a-z0-9][a-z0-9-]{0,38})/")
_CODEOWNER = re.compile(r"(?<![\w/])@([A-Za-z0-9][A-Za-z0-9-]{0,38})(?![\w/-])")
_FUNDING = re.compile(r"(?i)^\s*(github|ko_fi|patreon|buy_me_a_coffee|liberapay|open_collective|polar)\s*:\s*\[?\s*"
                      r"['\"]?([A-Za-z0-9][\w-]{1,38})")
_ORG_PAGES = frozenset({"docs", "pages", "username", "user", "your-username", "yourname", "example", "github", "www"})


def find_owner_accounts(rel_path: str, line: str) -> Iterator[tuple[str, str, int]]:
    """(site, account, column) for accounts the project names as its own: manifests, CODEOWNERS, FUNDING, Pages."""
    if len(line) > 4000:
        return
    name = rel_path.rsplit("/", 1)[-1].lower()
    own = _MANIFESTS.search(rel_path) and _OWNER_KEY.search(line)
    # Elsewhere these name other people's images and chart sites, so only the project's own metadata counts.
    for m in _PAGES.finditer(line) if own else ():
        if m.group(1).lower() not in _ORG_PAGES:
            yield "github", f"github.com/{m.group(1).lower()}", m.start() + 1
    for m in _GHCR.finditer(line) if own else ():
        if not _PLACEHOLDER.match(m.group(1)):
            yield "github", f"github.com/{m.group(1).lower()}", m.start() + 1
    if own:
        for m in _FORGE.finditer(line):
            user = m.group(2).lower()
            if not _PLACEHOLDER.match(user) and user not in ("orgs", "sponsors", "features", "marketplace"):
                yield m.group(1).lower(), f"{m.group(1).lower()}.{'org' if m.group(1).lower() == 'codeberg' else 'com'}/{user}", m.start() + 1
    if name == "codeowners" and not line.lstrip().startswith("#"):
        owners = [m for m in _CODEOWNER.finditer(line) if not _PLACEHOLDER.match(m.group(1))]
        if len(owners) == 1 and "/" not in line[owners[0].end():owners[0].end() + 1]:  # a team lists colleagues
            yield "github", f"github.com/{owners[0].group(1).lower()}", owners[0].start() + 1
    if name in ("funding.yml", "funding.yaml"):
        m = _FUNDING.match(line)
        if m and not _PLACEHOLDER.match(m.group(2)):
            site = {"github": "github.com", "ko_fi": "ko-fi.com", "patreon": "patreon.com",
                    "buy_me_a_coffee": "buymeacoffee.com", "liberapay": "liberapay.com",
                    "open_collective": "opencollective.com", "polar": "polar.sh"}[m.group(1).lower()]
            yield m.group(1).lower(), f"{site}/{m.group(2).lower()}", m.start(2) + 1


APPLE_TEAM = "Apple developer team"
UNITY_ORG = "Unity organisation"
# Unity saves the organisation (for one person: their Unity account name) of a project linked to Unity's services.
_UNITY_ORG = re.compile(r"^\s*organizationId:\s*([A-Za-z0-9][\w.-]{2,63})\s*$")

# Tracking and ad IDs: one account across sites, and public lookup sites list every page that uses an ID.
_TRACKERS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Google Analytics", re.compile(r"(?<![\w-])UA-(\d{4,10})-\d{1,4}(?![\w-])")),  # the account, not the property
    ("Google Analytics", re.compile(r"(?<![\w-])(G-[A-Z0-9]{8,12})(?![\w-])")),
    ("Google Tag Manager", re.compile(r"(?<![\w-])(GTM-[A-Z0-9]{5,8})(?![\w-])")),
    ("Google AdSense", re.compile(r"(?<![\w-])(ca-pub-\d{16})(?!\d)")),
    ("Facebook Pixel", re.compile(r"fbq\(\s*['\"]init['\"]\s*,\s*['\"](\d{15,16})['\"]")),
    ("Amazon Associates", re.compile(r"[?&]tag=([a-z0-9][a-z0-9-]{1,40}-2[0-2])\b")),
    # The Team ID of an Apple developer account: in Xcode projects, export options and fastlane files. Every app the
    # account signs carries it, and for a one-person account the App Store shows the developer's own name.
    (APPLE_TEAM, re.compile(r"\b(?:DEVELOPMENT_TEAM|DevelopmentTeam|team_id|teamID|TEAM_ID|itc_team_id|apple_team_id)\b[\"']?"
                            r"(?:\s*(?:=|:|\()\s*|\s+|</key>\s*<string>)[\"']?([A-Z0-9]{10})(?![A-Za-z0-9])")),
)
_SAMPLE_IDS = frozenset({"ca-pub-3940256099942544",  # Google's own test publisher ID
                         "ABCDE12345", "ABCD123456", "A1B2C3D4E5", "ABC123DEF4", "XXXXXXXXXX", "1234567890"})
_TRACKER_HINT = ("UA-", "G-", "GTM-", "ca-pub-", "fbq(", "tag=", "TEAM", "Team", "team_id", "teamID")


def find_trackers(line: str, rel_path: str = "") -> Iterator[tuple[str, str, int]]:
    """(service, ID, column). Placeholders such as UA-XXXXX-Y or G-XXXXXXXXXX are skipped."""
    if rel_path.endswith("ProjectSettings.asset") and "organizationId:" in line:
        m = _UNITY_ORG.match(line)
        if m:
            yield UNITY_ORG, m.group(1), m.start(1) + 1
        return
    if len(line) > 20000 or not any(h in line for h in _TRACKER_HINT):
        return
    for service, rx in _TRACKERS:
        for m in rx.finditer(line):
            value = m.group(1)
            if service == "Google Analytics" and value.isdigit():
                value = f"UA-{value}"
            if value in _SAMPLE_IDS:
                continue
            core = re.sub(r"^(?:UA-|G-|GTM-|ca-pub-)|-2[0-2]$", "", value)
            if len(set(core)) < 4 or re.fullmatch(r"[X0-9]*X[X0-9]*|1234\d*|0+", core):
                continue
            if service == "Google Analytics" and value.startswith("G-") and not re.search(r"\d", core):
                continue  # G-ANALYTICS-like words, not IDs
            if service == APPLE_TEAM and not (re.search(r"\d", value) and re.search(r"[A-Z]", value)):
                continue  # a word or a number, not a Team ID
            yield service, value, m.start(1) + 1


# The website a project is published at: a CNAME file or the site address in a static-site config.
_SITE_CONFIGS = re.compile(r"(?i)(?:^|/)(?:(?:hugo|config)\.(?:toml|ya?ml|json)|_config\.ya?ml|mkdocs\.ya?ml|"
                           r"astro\.config\.[mc]?[jt]s|docusaurus\.config\.[mc]?[jt]s|gatsby-config\.[mc]?[jt]s|"
                           r"nuxt\.config\.[mc]?[jt]s|package\.json|svelte\.config\.[mc]?[jt]s|pelicanconf\.py|publishconf\.py)$")
_SITE_KEY = re.compile(r"(?i)^\s*[\"']?(?:baseurl|base_url|url|site|site_url|siteurl|homepage)[\"']?\s*[:=]\s*[\"']?"
                       r"https?://([a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,24})(?=[/\"'\s,]|$)")
_DOMAIN = re.compile(r"^\s*([a-z0-9][a-z0-9.-]{1,250}\.[a-z]{2,24})\s*$", re.IGNORECASE)
_NOT_YOURS = re.compile(r"(?i)(?:^|\.)(?:example\.(?:com|org|net)|localhost|github\.(?:com|io)|gitlab\.(?:com|io)|"
                        r"githubusercontent\.com|npmjs\.(?:com|org)|pypi\.org|readthedocs\.(?:io|org)|"
                        r"your-?(?:domain|site|name)\.[a-z]+|domain\.(?:com|tld)|test|invalid|local)$")


def is_site_file(rel_path: str) -> bool:
    """Whether this file can say where a project is published (checked once per file)."""
    return rel_path.rsplit("/", 1)[-1] == "CNAME" or bool(_SITE_CONFIGS.search(rel_path))


def find_site_domain(rel_path: str, line: str) -> tuple[str, int] | None:
    """(domain, column) when this line says where the project is published."""
    name = rel_path.rsplit("/", 1)[-1]
    if name == "CNAME":
        m = _DOMAIN.match(line)
    elif _SITE_CONFIGS.search(rel_path) and ".github/" not in rel_path and not (
            re.match(r"(?i)config\.", name) and "/" in rel_path and not rel_path.startswith("config/_default/")):
        m = _SITE_KEY.match(line)  # a config.* file is Hugo's only at the top or in config/_default
    else:
        return None
    if not m or _NOT_YOURS.search(m.group(1)):
        return None
    return m.group(1).lower().removeprefix("www."), m.start(1) + 1


# A Gravatar picture address is a hash of an email address: a guessed address can be confirmed against it.
_GRAVATAR = re.compile(r"(?i)\b(?:www\.|secure\.|[0-9]\.)?gravatar\.com/avatar/([0-9a-f]{32}|[0-9a-f]{64})\b")
_EMPTY_HASHES = frozenset({
    "d41d8cd98f00b204e9800998ecf8427e",  # md5 of nothing
    "00000000000000000000000000000000",
})


def find_gravatar(line: str) -> tuple[str, int] | None:
    if "gravatar" not in line.lower() or len(line) > 20000:
        return None
    m = _GRAVATAR.search(line)
    if not m or m.group(1).lower() in _EMPTY_HASHES or len(set(m.group(1))) < 8:
        return None
    return m.group(1).lower(), m.start(1) + 1


def gravatar_email(digest: str, emails: Iterable[str]) -> str | None:
    """Which of these addresses the picture belongs to (Gravatar hashes the trimmed, lower-case address)."""
    import hashlib

    for email in emails:
        clean = email.strip().lower().encode()
        if digest in (hashlib.md5(clean, usedforsecurity=False).hexdigest(), hashlib.sha256(clean).hexdigest()):
            return email
    return None


# Chat accounts hard-coded in bot settings: the number leads straight to the account.
_OWNER_KEY_RE = r"(?:owner|admin|sudo|dev|developer|author|creator|my|bot_?owner|super_?user)s?[_-]?(?:user_?)?ids?"
# Only owner or admin settings: a <@mention> in code is usually the bot itself, and in a README anyone.
_DISCORD_ID = re.compile(r"(?i)\b" + _OWNER_KEY_RE + r"[\"']?\s*(?:=|:|=>)\s*[\[(]?\s*[\"']?(\d{17,20})\b")
_TELEGRAM_ID = re.compile(r"(?i)\b" + _OWNER_KEY_RE + r"[\"']?\s*(?:=|:|=>)\s*[\[(]?\s*[\"']?(\d{6,12})\b")
_TELEGRAM_HINT = re.compile(r"(?i)telegram|aiogram|pyrogram|telebot|telethon|grammy|telegraf")
_DISCORD_EPOCH_MS = 1420070400000
_SIX_DIGITS = re.compile(r"\d{6}")


def discord_id_ok(value: str, now_ms: int | None = None) -> bool:
    """A Discord ID carries its creation time: it must fall between Discord's start and now."""
    import time

    created = (int(value) >> 22) + _DISCORD_EPOCH_MS
    return _DISCORD_EPOCH_MS + 86_400_000 < created <= (now_ms or int(time.time() * 1000))


def find_chat_ids(line: str, telegram_file: bool = False) -> Iterator[tuple[str, str, int]]:
    """(service, account number, column) for Discord or Telegram user IDs set as a bot's owner or admin."""
    if len(line) > 4000 or not _SIX_DIGITS.search(line):
        return
    for m in _DISCORD_ID.finditer(line):
        value = m.group(1)
        if discord_id_ok(value) and len(set(value)) > 3 and not value.startswith("1234567"):
            yield "Discord", value, m.start(1) + 1
    if telegram_file:
        for m in _TELEGRAM_ID.finditer(line):
            value = m.group(1)
            if len(set(value)) > 3 and not value.startswith(("123456", "000")):
                yield "Telegram", value, m.start(1) + 1


def is_telegram_code(text: str) -> bool:
    return bool(_TELEGRAM_HINT.search(text[:200000]))


# Donation wallets: every payment to and from the address is public, and so is every other place it is posted.
# Words that say the address is for giving money, not a contract or test data.
_WALLET_HINT = re.compile(r"(?i)donat|\btips?\b|tip ?jar|sponsor|buy me|coffee|\bbeer\b|funding|"
                          r"support (?:me|us|my|the|this|development|the project)|contribute")
_BTC_BASE58 = re.compile(r"(?<![A-Za-z0-9])([13][1-9A-HJ-NP-Za-km-z]{25,34})(?![A-Za-z0-9])")
_BTC_BECH32 = re.compile(r"(?i)(?<![a-z0-9])(bc1[ac-hj-np-z02-9]{11,71})(?![a-z0-9])")
_ETH = re.compile(r"(?<![A-Za-z0-9])(0x[0-9a-fA-F]{40})(?![0-9a-fA-F])")
_XMR = re.compile(r"(?<![A-Za-z0-9])([48][1-9A-HJ-NP-Za-km-z]{94})(?![A-Za-z0-9])")
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BECH = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
# Addresses printed in Bitcoin's own documents and BIPs, and Ethereum's zero and burn addresses.
_WELL_KNOWN_WALLETS = frozenset({
    "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4",
    "0x0000000000000000000000000000000000000000", "0x000000000000000000000000000000000000dead",
})


def _base58check(value: str) -> bool:
    import hashlib

    n = 0
    for ch in value:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes(25, "big") if n.bit_length() <= 200 else b""
    return len(raw) == 25 and hashlib.sha256(hashlib.sha256(raw[:21]).digest()).digest()[:4] == raw[21:]


def _bech32_ok(value: str) -> bool:
    value = value.lower()
    hrp, data = value[:2], [_BECH.index(c) for c in value[3:]]
    gen = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)
    chk = 1
    for v in [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp] + data:
        top, chk = chk >> 25, (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            chk ^= gen[i] if (top >> i) & 1 else 0
    return chk in (1, 0x2BC830A3)  # bech32 and bech32m


def find_wallets(line: str, funding_file: bool = False) -> Iterator[tuple[str, str, int]]:
    """(coin, address, column) for a crypto address posted for donations or tips."""
    if len(line) > 4000 or not (funding_file or _WALLET_HINT.search(line)):
        return
    if len(_ETH.findall(line)) + len(_BTC_BASE58.findall(line)) > 3:  # a list of addresses is data
        return
    for m in _BTC_BECH32.finditer(line):
        if m.group(1) not in _WELL_KNOWN_WALLETS and m.group(1).lower() not in _WELL_KNOWN_WALLETS and _bech32_ok(m.group(1)):
            yield "Bitcoin", m.group(1).lower(), m.start(1) + 1
    for m in _BTC_BASE58.finditer(line):
        if m.group(1) not in _WELL_KNOWN_WALLETS and _base58check(m.group(1)):
            yield "Bitcoin", m.group(1), m.start(1) + 1
    for m in _ETH.finditer(line):
        value = m.group(1)
        body = value[2:].lower()
        if value.lower() not in _WELL_KNOWN_WALLETS and len(set(body)) >= 10 and not re.search(r"(.)\1{7}", body):
            yield "Ethereum", value.lower(), m.start(1) + 1
    for m in _XMR.finditer(line):
        if len(set(m.group(1))) >= 20:
            yield "Monero", m.group(1), m.start(1) + 1


# Coordinates typed into a settings file: smart-home, weather and map settings are usually set to home.
_LOCATION_FILES = re.compile(r"(?i)\.(?:ya?ml|toml|ini|conf|cfg|env|json|jsonc|js|mjs|ts|py|properties)$|(?:^|/)\.env[\w.]*$")
_LAT = re.compile(r"(?i)(?<![\w.])[\"']?(?:home_?|my_?|default_?)?lat(?:itude)?[\"']?\s*[:=]\s*[\"']?(-?\d{1,2}\.\d{3,})(?!\d)")
_LON = re.compile(r"(?i)(?<![\w.])[\"']?(?:home_?|my_?|default_?)?(?:lon|lng|long|longitude)[\"']?\s*[:=]\s*[\"']?(-?\d{1,3}\.\d{3,})(?!\d)")
# Defaults and tutorial values: Home Assistant's examples, Leaflet's and Google Maps' first examples.
_KNOWN_PLACES = frozenset({(52.37, 4.89), (32.87, -117.23), (51.51, -0.09), (51.5, -0.09), (-34.4, 150.64),
                           (37.42, -122.08), (40.71, -74.01), (37.77, -122.42), (0.0, 0.0)})


def find_config_location(rel_path: str, text: str) -> tuple[float, float, int, int, bool] | None:
    """(lat, lon, line, column, home) for one precise place written into a settings file."""
    if not _LOCATION_FILES.search(rel_path) or "lat" not in text.lower() or len(text) > 300_000:
        return None
    lines = text.splitlines()
    lats = [(n, m) for n, line in enumerate(lines) if len(line) < 2000 for m in [_LAT.search(line)] if m]
    if not lats or len(lats) > 3:  # many places is data, not a setting
        return None
    for n, lat in lats:
        for k in range(n, min(n + 4, len(lines))):
            lon = _LON.search(lines[k])
            if not lon:
                continue
            y, x = float(lat.group(1)), float(lon.group(1))
            if not (-90 <= y <= 90 and -180 <= x <= 180) or (round(y, 2), round(x, 2)) in _KNOWN_PLACES:
                return None
            if any(len(set(v.partition(".")[2])) < 2 for v in (lat.group(1), lon.group(1))):  # 12.000, 11.111
                return None
            near = "\n".join(lines[max(0, n - 8):n + 1]).lower()
            home = "homeassistant" in text[:20000].lower() or "home" in lat.group(0).lower() or "home" in near
            return y, x, n + 1, lat.start(1) + 1, home
    return None
