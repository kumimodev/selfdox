"""Rules engine: multi-brand separation, homelab/network/path leaks and high-confidence secrets.

Broad secret coverage comes from gitleaks and trufflehog when installed; ``secrets.py`` is the
always-available safety net.
"""

from __future__ import annotations

import bisect
import bz2
import fnmatch
import functools
import gzip
import io
import ipaddress
import json
import lzma
import math
import os
import re
import tarfile
import zipfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from . import ai_files, code_privacy
from .config import DEFAULT_CONFIG, DEFAULT_EXCLUDE_GLOBS, Config
from .file_metadata import MAX_METADATA_BYTES, OFFICE_EXTENSIONS, embedded_text, has_metadata_support, scan_metadata
from .models import Finding, Severity
from .pii import find_pii, is_mock_line, mask_pii, rules_in
from .profiles import (
    find_chat_ids,
    find_config_location,
    find_gravatar,
    find_owner_accounts,
    find_profiles,
    find_site_domain,
    find_timezone,
    find_trackers,
    find_wallets,
    is_site_file,
    is_telegram_code,
)
from .risky_files import check_file_name
from .secrets import (
    AI_SETTINGS_RULE,
    SECRET_RULES,
    UNQUOTED_RULE,
    SecretRule,
    find_secrets,
    fingerprint,
    mask,
    redact,
    rules_present,
)
from .signing import public_key_block
from .ssh_keys import find_keys

# Matches candidate IPv4 quads while avoiding version strings like v10.0.1.2 or 5-part OIDs 1.2.3.4.5,
# while still catching sentence-ending IPs such as "Connect to 192.168.50.10."
_IPV4_RE = re.compile(r"(?<![0-9A-Za-z._-])((?:\d{1,3}\.){3}\d{1,3})(?![0-9A-Za-z_-]|\.\d)")
# Matches templated IPv4 quads such as 192.168.50.{host}, 192.168.50.X, 10.0.${N}.5, 192.168.50.<ip>, 192.168.50.%d.
# The first two octets must be literal numbers so version strings / "x.x.x.x" placeholders never match.
_TEMPLATE_OCTET = r"(?:\d{1,3}|\{\{[^{}]*\}\}|\{[^{}\s]*\}|\$\{?[A-Za-z_]\w*\}?|\$\d|<[^<>\s]*>|\[[^\[\]\s]*\]|%[ds]|\*|[xXnN]\b)"
_IPV4_TEMPLATE_RE = re.compile(
    rf"(?<![0-9A-Za-z._-])(\d{{1,3}}\.\d{{1,3}}\.{_TEMPLATE_OCTET}\.{_TEMPLATE_OCTET})(?![0-9A-Za-z_-]|\.\d)"
)
# Matches candidate IPv6 addresses (particularly ULA fd00::/8 like Tailscale IPv6)
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{0,4}|"
    r"(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}|"
    r"fd[0-9A-Fa-f]{2}:[0-9A-Fa-f:]+)(?![0-9A-Fa-f:])"
)

_ULA_HINT_RE = re.compile(r"[fF][cCdD][0-9a-fA-F]{2}:")
_KEY_BODY_RE = re.compile(r"[A-Za-z0-9+/]{40,}")
_ARCHIVE_EXTENSIONS = (".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tar.xz", ".whl", ".jar", ".gz", ".bz2", ".xz")
_DEFAULT_ARCHIVE_BYTES = 20 * 1_048_576  # archives up to this size are opened in every scan; --scan-archives lifts it
_LARGE_ARCHIVE_BYTES = 200 * 1_048_576
_MAX_UNPACKED_BYTES = 32 * 1_048_576  # per archive, whatever the headers claim: a zip bomb stops here
_SEVERITY_ORDER = [Severity.INFO.value, Severity.WARNING.value, Severity.ERROR.value]
_MAX_ARCHIVE_MEMBERS = 200
_MAX_ARCHIVE_MEMBER_BYTES = 1_048_576


LOCK_FILE_NAMES = frozenset({"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock",
                             "poetry.lock", "uv.lock", "Pipfile.lock", "pdm.lock", "Gemfile.lock", "composer.lock"})


@dataclass(frozen=True)
class _CompiledBrand:
    key: str
    display_name: str
    patterns: tuple[re.Pattern[str], ...]
    allowed_contexts: tuple[str, ...]


@dataclass(frozen=True)
class _CompiledCidrRule:
    network: ipaddress.IPv4Network | ipaddress.IPv6Network
    rule_id: str
    severity: str
    message: str
    builtin: bool = True  # False for rules from your own settings: never softened as samples


@dataclass(frozen=True)
class _CompiledRegexRule:
    rule_id: str
    severity: str
    pattern: re.Pattern[str]
    message: str
    requires: tuple[str, ...] = ()  # literals, one of which must be present; cheaper than the regex
    builtin: bool = True  # False for rules from your own settings: never softened as samples

    def in_text(self, text: str) -> bool:
        return (not self.requires or any(r in text for r in self.requires)) and self.pattern.search(text) is not None


def _relocate(finding: Finding, path: str) -> Finding:
    finding.file_path = path
    return finding


def excerpt(line: str, start: int, width: int = 150) -> str:
    """The part of a line around a match. Minified files put the whole program on one line."""
    if len(line) <= width:
        return line.strip()
    left = max(0, start - 40)
    right = left + width
    piece = line[left:right]
    # Mask secrets on the whole line first: a cut can drop a long key's closing quote, and redact() on the
    # cut text would then not see it at all and print the key.
    spans = _secret_spans(line)
    first = max(bisect.bisect_left(spans, (left, -1)) - 1, 0)  # spans never overlap: only the ones near the window
    for s, e in reversed(spans[first:bisect.bisect_left(spans, (right, -1))]):
        if s < right and e > left:
            a, b = max(s, left) - left, min(e, right) - left
            piece = piece[:a] + (line[s : s + 4] if s >= left and e - s >= 16 else "") + "*" * 8 + piece[b:]
    return ("…" if left else "") + piece.strip() + "…"


@functools.lru_cache(maxsize=64)
def _secret_spans(line: str) -> tuple[tuple[int, int], ...]:
    return tuple(sorted((m.start, m.end) for m in find_secrets(line)))


def _as_tuple(value: Any) -> tuple[str, ...]:
    return (value,) if isinstance(value, str) else tuple(value or ())


@functools.lru_cache(maxsize=256)
def _compile_globs(globs: tuple[str, ...]) -> re.Pattern[str]:
    """Merge a glob list into one regex: this runs for every file, so per-pattern loops add up."""
    parts: list[str] = []
    for pattern in globs:
        pat = pattern.replace("\\", "/")
        parts.append(fnmatch.translate(pat))
        if pat.endswith("/**"):
            parts.append(fnmatch.translate(pat[:-3]))
        if pat.startswith("**/"):
            parts.append(r"(?:.*/)?" + fnmatch.translate(pat[3:]))
        elif "/" not in pat:
            parts.append(r"(?:.*/)?" + fnmatch.translate(pat))
    return re.compile("|".join(parts) if parts else r"(?!)", re.DOTALL)


def matches_any_glob(rel_path: str, globs: list[str]) -> bool:
    """Match a POSIX relative path against glob patterns including **."""
    normalized = rel_path.replace("\\", "/")
    while normalized.startswith("./"):
        normalized = normalized[2:]
    return _compile_globs(tuple(globs)).match(normalized) is not None


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts: dict[int, int] = {}
    for b in data:
        counts[b] = counts.get(b, 0) + 1
    length = len(data)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


_PGP_BLOCK = re.compile(r"-----BEGIN PGP PUBLIC KEY BLOCK-----[\s\S]{20,200000}?-----END PGP PUBLIC KEY BLOCK-----")


def is_likely_binary(data: bytes) -> bool:
    """In-process binary sniffing (no subprocess): NUL bytes + UTF-8 decode + control-byte ratio."""
    if not data:
        return False
    sample = data[:8192]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
        return False
    except UnicodeDecodeError as exc:
        # A valid multi-byte UTF-8 character (e.g. CJK/zh-TW) may straddle the 8192-byte slice boundary
        if exc.reason == "unexpected end of data" and exc.start >= len(sample) - 4:
            try:
                sample[: exc.start].decode("utf-8")
                return False
            except UnicodeDecodeError:
                pass
        # For non-UTF8 payloads (e.g. compressed data vs legacy single-byte text), check control bytes & entropy
        control_bytes = sum(1 for b in sample if b < 32 and b not in (9, 10, 13))
        if (control_bytes / len(sample)) > 0.15:
            return True
        return shannon_entropy(sample) > 5.5


_HELM_DEPENDENCY = re.compile(r"(?:^|/)charts/[\w.-]+-\d[\w.+-]*\.tgz!/")
_YAML_BLOCK_KEY = re.compile(r"^(\s*)([\w.-]*(?:password|passwd|secret|token|api[_-]?key)[\w.-]*)\s*:\s*[|>][-+]?\s*$", re.I)
_YAML_BLOCK_ANYWHERE = re.compile(r"(?im)(?:password|passwd|secret|token|api[_-]?key)[\w.-]*\s*:\s*[|>][-+]?\s*$")
_YAML_BLOCK_VALUE = re.compile(r"^\s+(\S{12,200})\s*$")
_K8S_SECRET = re.compile(r"(?m)^kind:\s*[\"']?Secret[\"']?\s*$")
_K8S_DATA_LINE = re.compile(r"^\s+([\w.-]+):\s+[\"']?([A-Za-z0-9+/]{8,}={0,2})[\"']?\s*$")


# A long base64 value standing alone: at least 40 characters, so short ids and words never decode by accident.
_B64_BLOB = re.compile(r"(?<![A-Za-z0-9+/=_.-])([A-Za-z0-9+/]{40,}={0,2})(?![A-Za-z0-9+/=_.-])")
_DECODED_RULES = tuple(r for r in SECRET_RULES if not r.generic and r.rule_id != "secret-private-key-encoded")
_ESCAPE = re.compile(r"\\u00([2-7][0-9a-fA-F])|\\x([2-7][0-9a-fA-F])|&#(?:x([2-7][0-9a-fA-F])|(3[2-9]|[4-9]\d|1[01]\d|12[0-6]));")


def _unescape(m: re.Match[str]) -> str:
    hexed = m.group(1) or m.group(2) or m.group(3)
    return chr(int(hexed, 16)) if hexed else chr(int(m.group(4)))


_DIGIT_RUN = re.compile(r"\d(?:[ .()-]{0,2}\d){6,}")


def _mask_run(m: re.Match[str]) -> str:
    return m.group(0)[:2] + "••••••" + m.group(0)[-2:]


_BINARY_KEY_BYTES = 16 * 1_048_576  # a database or a program: keys are read from its first 16 MB
_PRINTABLE = bytes(range(0x20, 0x7f))
_ASCII_RUN = re.compile(rb"[\x20-\x7e]{20,}")  # readable text inside a binary file; keys are at least 20 characters
_UTF16_RUN = re.compile(rb"(?:[\x20-\x7e]\x00){20,}")  # the same, as Windows programs store it
_BUILD_OUTPUT = re.compile(r"(?:^|/)(?:dist|build|target)/")
_GENERIC_IDS = frozenset(r.rule_id for r in SECRET_RULES if r.generic)
_LARGE_TEXT_BYTES = 64 * 1_048_576
_WINDOW, _OVERLAP = 65_536, 1_024


def _windowed_secrets(text: str, rules: tuple[SecretRule, ...]):
    """find_secrets over a huge text in overlapping windows, so the cost stays linear; positions are absolute."""
    seen: set[int] = set()
    for base in range(0, max(len(text), 1), _WINDOW - _OVERLAP):
        chunk = text[base:base + _WINDOW]
        for hit in find_secrets(chunk, rules):
            start = base + hit.start
            if start in seen or (hit.end == len(chunk) and base + _WINDOW < len(text)):
                continue  # seen in the previous window, or cut by this window's edge: the next window has it whole
            seen.add(start)
            yield type(hit)(hit.rule, hit.value, start, base + hit.end)
        if base + _WINDOW >= len(text):
            break


_GENERIC_RULE = next(r for r in SECRET_RULES if r.rule_id == "secret-generic-assignment")
_AUTH_HEADER_RULE = next(r for r in SECRET_RULES if r.rule_id == "secret-auth-header")


def _b64_text(value: str) -> str | None:
    """The text a base64 value holds, or None when it holds bytes (a certificate, a binary key)."""
    import base64
    import binascii
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
    except (binascii.Error, ValueError):
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return text if text and all(c.isprintable() or c in "\n\r\t" for c in text) else None


def _looks_like_archive(raw: bytes) -> bool:
    return raw[:4] == b"PK\x03\x04" or raw[:2] == b"\x1f\x8b" or raw[:3] == b"BZh" or raw[:6] == b"\xfd7zXZ\x00" or (
        len(raw) > 262 and raw[257:262] == b"ustar")


def is_archive_path(rel_path: str) -> bool:
    lower = rel_path.lower()
    return any(lower.endswith(ext) for ext in _ARCHIVE_EXTENSIONS)


_EXAMPLE_WORDS = re.compile(r"(?i)\be\.\s?g\.|\bfor example\b|\bexample:|\bsuch as\b|\bz\.\s?b\.|\bp\.\s?ex\."
                            r"|\bzum beispiel\b|\bpor ejemplo\b|\bpar exemple\b|\bad esempio\b|\bpor exemplo\b|например"
                            r"|例如|比如|例えば|たとえば|예를 들어|예:")
# Words that mark a line as a sample: a form placeholder, "typically". Not example.com: people swap their own domain
# for it and leave the real address beside it.
_SAMPLE_LINE = re.compile(
    r"(?i)\bplaceholder\s*[=:]|\btypically\b|\busually\b|\bi\.e\.?\s"
    r"|\b(?:my|your)-?domain\.(?:com|org|net|tld)\b")
# Program code (not settings): addresses in its comments and the ranges it defines are documentation and constants.
_PROGRAM_FILE = re.compile(r"(?i)\.(?:m?[jt]sx?|cjs|vue|svelte|py|go|rs|java|kt|cs|swift|rb|php|dart|scala|c|cc|cpp|h|hpp|m|mm)$")
_COMMENT_START = re.compile(r"^\s*(?://|#(?!!|\s*(?:define|include|if|ifdef|ifndef|elif|else|endif|undef|pragma)\b)|/?\*|--|;)")
_DEFAULT_HOMELAB: dict = DEFAULT_CONFIG.get("homelab_leaks") or {}
_NETWORK_RULES = frozenset({"homelab-lan-ip", "homelab-tailscale-ip", "homelab-ipv6-ula"})
# Only the built-in generic checks can be softened as samples; rules from your own settings never are.
_SAMPLE_RULES = _NETWORK_RULES | {"homelab-local-path", "homelab-windows-user-path", "homelab-local-domain"}
# Third-party licence lists name other people, not the owner.
_THIRD_PARTY_FILE = re.compile(r"(?i)(?:^|/)(?:NOTICES?(?:\.\w+)?|THIRD[-_ ]?PARTY[^/]*|third_party/|vendor/|node_modules/"
                               r"|ACKNOWLEDG[^/]*|CREDITS(?:\.\w+)?)$|(?:^|/)(?:third_party|vendor|node_modules)/"
                               r"|./(?:LICEN[CS]E|COPYING)[^/]*$|\.LICEN[CS]E\.txt$")
# Code and themes copied in from other people: Hugo and Jekyll themes, vendored libraries.
_RELEASE_KEY = re.compile(r"(?i)\b(?:release|signing|repository|repo|archive|packag\w*|automatic|apt|rpm|deb|builds?)\b")
_VENDORED = re.compile(r"(?i)(?:^|/)(?:themes/[^/]+/|exampleSite/|vendor/|vendors/|third[-_]?party/|bower_components/|\.obsidian/plugins/"
                       r"|node_modules/|site-packages/|\.?venv/|Pods/|Carthage/|custom_components/hacs/|\.stubs/)")
# Settings of secret scanners hold patterns and allow lists, not secrets.
_SCANNER_CONFIG = re.compile(r"(?i)(?:^|/)(?:\.?gitleaks(?:\.toml|ignore)|\.secrets\.baseline|\.trufflehog[\w.-]*|\.talismanrc|\.gitguardian\.ya?ml)$")
# Documentation pages: a made-up setting in a tutorial is the usual sample there.
# Files where a value is written without quotes: .env, shell, YAML, compose, properties and the like.
_SETTINGS_FILE = re.compile(r"(?i)(?:^|/)(?:\.env[\w.-]*|[\w.-]+\.env|[\w.-]+\.(?:ya?ml|properties|toml|ini|conf|cfg|sh|bash|zsh)"
                            r"|Dockerfile[\w.-]*|\.?(?:bash|zsh)rc|\.?(?:bash_)?profile|\.zshenv|\.pypirc|\.npmrc|kubeconfig|\.kube/config|[\w.-]*\.tfvars|\.envrc|[\w.-]*\.hcl|[\w.-]*\.(?:bat|cmd)"
                            r"|\.aws/(?:credentials|config)|[\w .-]*\.(?:bru|http|rest))$")
_DOCS_FILE = re.compile(r"(?i)(?:^|/)(?:docs?|docs_src|documentation|tutorials?|examples?)/|\.(?:rst|md|mdx|adoc|txt)$")


_CLOUD_NETWORK_KEY = re.compile(r"(?i)\b(?:CidrBlock|cidr_blocks?|address_?prefix(?:es)?|address_space|ip_cidr_range|vpc_?cidr|VpcCidr)\b")
_SERVICE_DIR = re.compile(r"(?<![\w.])/(?:etc|var/lib|var/log|opt|srv|usr/share)/([a-z_][a-z0-9_-]{2,31})\b")
_CONTAINER_NETWORK = re.compile(r"(?i)\b(?:gateway|subnet|ipv4_address|ip_range|ipam)\b|^\s*[\w-]+:\s*\d")
_DOCKER_RANGE = ipaddress.ip_network("172.16.0.0/12")


def _in_docker_range(ip_str: str) -> bool:
    try:
        return ipaddress.ip_address(ip_str) in _DOCKER_RANGE
    except ValueError:
        return False


_URL_BASE = re.compile(r"(?:\bnew\s+URL\([^\n]*?,\s*|(?:origin|location|host)\S*\s*(?:\|\||\?\?)\s*)[\"'`]https?://$")
_MINIFIED = re.compile(r"(?i)\.(?:min|bundle)\.js$")
_MOUNT_LINE = re.compile(r"(?i)(?:^|\s)(?:-v|--volume)[\s=]|\bVolume=|^\s*#?\s*-\s+[\"']?(?:\.{0,2}/|~|\$\{?\w+|[\w.-]+:/)|\bbind\b|--mount")


@functools.lru_cache(maxsize=256)
def _example_words(line: str) -> bool:
    """"for example", "e.g." and the same words in other languages: cached, as a line can hold hundreds of addresses."""
    return _EXAMPLE_WORDS.search(line) is not None


def _in_svg_drawing(line: str, start: int) -> bool:
    """Inside path or point data ("M10.5 3.2 4.7-1.8 ..."), where any four numbers can look like an address.
    An address in a diagram's text is real and stays."""
    before = line[:start]
    at = max(before.rfind(' d="'), before.rfind("points=\""), before.rfind(" d='"), before.rfind("points='"))
    return at >= 0 and '"' not in before[at + 5:] and "'" not in before[at + 5:]


def _mount_target(before: str) -> bool:
    """"./data:" or "%h/x:" right before the folder: the side of a mount that lives inside a container."""
    token = before.rsplit(None, 1)[-1] if before.strip() else ""
    return len(token) > 1 and token.endswith(":") and ":" not in token[:-1].split("=", 1)[-1]


_CLOUD_PATH = re.compile(r"(?i)(?:^|/)[^/]*(?:aws|ec2|azure|gcp|gce|lightsail|digitalocean|linode|hetzner|scaleway|vultr|cloudformation)[^/]*/")
_ENV_REFERENCE = re.compile(
    r"""(?i)^["']?(?:|\$\{?\w+\}?.*|op://.*|vault:.*|\{\{.*\}\}|<[^>]*>|changeme|change[-_]?me|xxx+|\*+|your[-_].*|replace[-_].*)["']?$""")


def _only_references(text: str) -> bool:
    """An env file whose every value points at a password manager or another variable holds no secret itself."""
    values = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        values.append(line.split("=", 1)[1].split(" #", 1)[0].strip())
    return bool(values) and all(_ENV_REFERENCE.match(v) for v in values)


# Settings a web build hands to every visitor's browser (Vite, Next.js, Expo, Create React App), and plain settings
# that are not credentials. A name that still says secret, private or service role is a mistake, not public.
_PUBLIC_ENV_NAME = re.compile(r"(?i)^(?:export\s+)?(?:(?:VITE|NEXT_PUBLIC|PUBLIC|EXPO_PUBLIC|REACT_APP|NUXT_PUBLIC|GATSBY)_\w+|"
                              r"\w*(?:_URL|_HOST|_PORT|_MODE|_DEBUG\w*|_ENV|_PROJECT_ID|_REGION|_LOG_LEVEL)|PORT|HOST|NODE_ENV|DEBUG)$")
_NOT_PUBLIC_NAME = re.compile(r"(?i)secret|private|service_?role|password|passwd|_pass\b|admin")


def _only_public_settings(text: str) -> bool:
    """An env file holding only settings that a web build ships to the browser anyway (VITE_SUPABASE_URL and its
    publishable key, as app builders generate them), or plain non-secret settings."""
    names = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        names.append(line.split("=", 1)[0].strip())
    return bool(names) and all(_PUBLIC_ENV_NAME.match(n) and not _NOT_PUBLIC_NAME.search(n) for n in names)


_PREFIXES = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,3})\b")


@functools.lru_cache(maxsize=256)
def _prefixes_on(line: str) -> dict[str, str]:
    """Each address written with /bits on a line, mapped to the bits of its first such spelling."""
    found: dict[str, str] = {}
    for m in _PREFIXES.finditer(line):
        for cut in range(len(m.group(1))):  # "110.0.0.0/8" also holds "10.0.0.0/8", as a plain text search sees it
            found.setdefault(m.group(1)[cut:], m.group(2))
    return found


@functools.lru_cache(maxsize=256)
def _has_marker(marker: str, line: str) -> bool:
    return marker in line


@functools.lru_cache(maxsize=1024)
def _line_has(pattern: re.Pattern[str], line: str) -> bool:
    """A whole-line test, once per line: a minified line can hold thousands of findings."""
    return pattern.search(line) is not None


def _defines_range(line: str, matched: str, home_kind: bool = False) -> bool:
    """"MustParsePrefix("100.64.1.0/24")": code that names a whole network, not one machine."""
    if ":" in matched:
        return False  # an IPv6 prefix in code is as likely your own: made-up ones are caught as samples instead
    bits = _prefixes_on(line).get(matched)  # read once per line: a long line can hold thousands of findings
    if bits is None or int(bits) > (20 if home_kind else 24):  # a LAN /24 in code may well be the home network
        return False
    try:  # the network itself (10.2.0.0/16), not one machine written with its mask (192.168.40.156/24)
        return ipaddress.ip_network(f"{matched}/{bits}", strict=True) is not None
    except ValueError:
        return False


def _in_template_expression(line: str, col: int) -> bool:
    """True when the text at col sits inside an unclosed {{ ... }} or {% ... %} template expression."""
    lo = max(0, col - 2000)  # a template expression is short; looking further back only costs time on long lines
    return line.rfind("{{", lo, col) > line.rfind("}}", lo, col) or line.rfind("{%", lo, col) > line.rfind("%}", lo, col)


def _in_trailing_comment(line: str, col: int) -> bool:
    """True when the text at col sits after a // comment marker that is not part of a URL."""
    if col > 4000:
        return False  # minified code: no comments worth reading, and the scan below grows with the line
    for m in re.finditer(r"(?<!:)//", line[:col]):
        if line[:m.start()].count('"') % 2 == 0 and line[:m.start()].count("`") % 2 == 0:
            return True
    return False


def _is_version_number(line: str, start: int, end: int) -> bool:
    """"pkg==10.3.3.141" or conda's "libcufft=10.7.2.124=h4fbf590_0": a version that looks like an address."""
    before, after = line[:start], line[end:]
    return before.endswith(("==", "~=", ">=", "<=", "!=")) or after.startswith("=") or (
        before.endswith(("v", "V")) and (len(before) == 1 or not before[-2].isalnum())) or (
        before.endswith("(") and after.startswith(")") and "requirement already satisfied" in line.lower())


def _quiet_ula(ip_str: str) -> bool:
    """ULA prefixes are meant to be random; "fd00:ec2::" or a tailnet service address like "fd7a:115c:a1e0::53" are not a home."""
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if addr.version != 6:
        return False
    global_id = f"{int(addr) >> 80:010x}"[-10:]
    if sum(ch != "0" for ch in global_id) <= 4 or global_id.startswith("123456") or len(set(global_id)) == 1:
        return True  # fd00:ec2::, fd12:3456:: (the textbook sample)
    if any(word in global_id for word in ("1234", "abcd", "dead", "beef", "cafe")):
        return True  # fd42:1234:5678::, fd00:dead:beef:: are typed by hand; a random ID holds one about once in 2,000
    return addr in _TAILSCALE_ULA and int(addr) & 0xFFFFFFFFFFFFFFFF <= 0xFFFF


_TAILSCALE_ULA = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def _is_large_pool(ip_str: str, rest: str) -> bool:
    """"10.212.0.0/16": a whole block handed out to containers, clusters or VPN clients. Home networks are /24."""
    m = re.match(r"/(\d{1,2})(?!\d)", rest)
    if not m or not 8 <= int(m.group(1)) <= 16:
        return False
    try:
        return ipaddress.ip_network(f"{ip_str}/{m.group(1)}", strict=True).network_address == ipaddress.ip_address(ip_str)
    except ValueError:
        return False


def _soften_samples(findings: list[Finding], lines: list[str], rel_path: str) -> None:
    """Sample addresses and folders: lines marked as examples, comments and ranges in program code, made-up ULAs."""
    program = _PROGRAM_FILE.search(rel_path) is not None
    folders = [p.lower() for p in rel_path.split("/")[:-1]]
    service_dirs: set[str] | None = None
    example_lines: dict[int, bool] = {}
    for f in findings:
        if f.severity == "info" or f.rule_id.startswith("yours-") or not 0 < f.line_number <= len(lines):
            continue
        line = lines[f.line_number - 1]
        matched = str(f.metadata.get("matched") or "")
        why = ""
        if f.rule_id not in _SAMPLE_RULES or f.metadata.get("own"):
            continue  # your own names (private rules, tailnet names) are leaks even on a line that says "for example"
        if f.line_number not in example_lines:  # once per line: a line can hold hundreds of findings
            example_lines[f.line_number] = bool(_example_words(line) or _SAMPLE_LINE.search(line))
        if example_lines[f.line_number]:
            why = "example"
        elif program and f.rule_id != "homelab-lan-ip" and f.rule_id in _NETWORK_RULES and (
                _COMMENT_START.match(line) or _in_trailing_comment(line, f.column - 1)):
            why = "program comment"  # VPN and IPv6 addresses in code comments are format samples; home LAN ones are not
        elif program and f.rule_id in _NETWORK_RULES and _defines_range(line, matched, f.rule_id == "homelab-lan-ip"):
            why = "program range"
        elif f.rule_id in _NETWORK_RULES and _in_template_expression(line, f.column - 1):
            why = "template default"  # {{ '172.16.0.1' | ipmath(...) }}: a value the project computes for everyone
        elif f.rule_id in _NETWORK_RULES and (_line_has(_CLOUD_NETWORK_KEY, line) or (
                _CLOUD_PATH.search(rel_path) and re.search(r"(?i)cidr|subnet", line))):
            why = "cloud network"  # a VPC or virtual network in a cloud account, not a home

        elif f.rule_id == "homelab-ipv6-ula" and _quiet_ula(matched):
            why = "not a random home prefix"
        elif f.rule_id == "homelab-local-path" and _mount_target(line[:max(f.column - 1, 0)]) and (
                _line_has(_MOUNT_LINE, line)):
            why = "inside a container"  # -v ./data:/home/app/data, Volume=%h/x:/home/deno/functions
        elif f.rule_id == "homelab-local-path":
            user = matched.rstrip("/").rsplit("/", 1)[-1].lower()
            if service_dirs is None:
                service_dirs = {m.group(1).lower() for line in lines for m in _SERVICE_DIR.finditer(line)}
            if len(user) >= 3 and (any(user in part for part in folders) or user in service_dirs):
                why = "named after the project"  # /home/hubot in docker-hubot/, /home/derp in cmd/derper/, /etc/<app>
        elif f.rule_id == "homelab-local-domain" and program and _URL_BASE.search(line[max(f.column - 400, 0):max(f.column - 1, 0)]):
            why = "placeholder base address"  # new URL(path, "http://bridge.local"): only there to parse a path
        elif f.rule_id == "homelab-local-domain" and "reply" in line.lower() and re.search(
                r"(?i)\bno-?reply@|do-?not-?reply@|@no-?reply\.", line):
            why = "no-reply address"
        elif f.rule_id == "homelab-local-domain" and "UID:" in line[max(f.column - 200, 0):max(f.column - 1, 0)]:
            why = "calendar event ID"  # UID:<code>@app.local: a calendar file needs a unique name, not a host
        elif f.rule_id == "homelab-local-domain" and re.match(
                r"/[\w.-]+(?:\s*[:=]|\s+(?:notin|in|exists)\b)", line[f.column - 1 + len(matched):]) and (
                "://" not in line[:f.column - 1]):
            why = "label name"  # substitution.flux.home.arpa/disabled: a Kubernetes label, not a host
        elif f.rule_id == "homelab-local-domain" and matched.split(".", 1)[0].lower() in folders and "@" in line:
            why = "named after the project"  # admin@doory.local in apps/doory/: the app's own default login
        elif f.rule_id == "homelab-local-domain" and re.search(r"(?i)(?:^|\.)example\.|^vsphere\.local$", matched):
            why = "example"  # pve1.example.lan; vsphere.local is VMware's built-in sign-in domain
        elif f.rule_id == "homelab-lan-ip" and _line_has(_CONTAINER_NETWORK, line) and _in_docker_range(matched) and (
                re.search(r"(?i)compose|network|docker|container", rel_path)):
            why = "container network"
        if why:
            f.severity = "info"
            f.metadata["softened"] = why


def _soften_inline_tests(findings: list[Finding], lines: list[str]) -> None:
    """Rust keeps unit tests in the source file, after #[cfg(test)]: what is there is test data, as in a tests folder."""
    start = next((n for n, line in enumerate(lines, 1) if line.strip().startswith("#[cfg(test)]")), None)
    if start is None:
        return
    for f in findings:
        if f.line_number < start or f.rule_id.startswith("yours-") or f.severity == "info":
            continue
        if f.checker == "secrets":
            if f.severity == "error":
                f.severity, f.metadata["softened"] = "warning", "sample location"
        else:
            f.severity = "info"


# Interface text in other languages: a phone number there is the format example shown under a phone field.
_TRANSLATION_FILE = re.compile(r"(?i)(?:^|/)(?:lang|langs|languages|locale|locales|i18n|l10n|translations?|messages)/"
                               r"|\.(?:po|pot|xliff|xlf|strings|resx|arb)$")
_USERADD_LINE = re.compile(r"(?im)\b(?:useradd|adduser)\b([^\n]*)")
_USER_SET = re.compile(r"(?im)(?:^\s*USER\s+|--chown=|\bchown\s+(?:-R\s+)?|\bsu\s+-\s+|\bsudo\s+-u\s+)([a-z_][a-z0-9_-]{0,31})\b")
_NAME_TOKEN = re.compile(r"(?<![\w/-])[a-z_][a-z0-9_-]{0,31}(?![\w/])")


_ADMIN_USER = re.compile(r"""(?i)["']?admin_?user(?:name)?["']?\s*[:=]\s*["']([a-z_][a-z0-9_-]{0,31})["']""")


def _users_created(text: str) -> set[str]:
    """Accounts a Dockerfile or setup script makes for itself; their home folders are not a person's."""
    if not any(word in text for word in ("useradd", "adduser", "USER", "chown", "su -", "sudo -u", "dminUser", "dmin_user")):
        return set()
    names = {m.group(1) for m in _USER_SET.finditer(text)}
    names.update(m.group(1) for m in _ADMIN_USER.finditer(text))
    for m in _USERADD_LINE.finditer(text):
        names.update(_NAME_TOKEN.findall(m.group(1).split("&&", 1)[0]))
    return names


def _never_crash(method):  # type: ignore[no-untyped-def]
    """One file must never stop a whole audit: an unexpected error while checking it becomes a note on that file, and
    the scan goes on. SELFDOX_DEBUG=1 raises it instead."""
    @functools.wraps(method)
    def guarded(self, rel_path, *args, **kwargs):  # type: ignore[no-untyped-def]
        try:
            return method(self, rel_path, *args, **kwargs)
        except (KeyboardInterrupt, MemoryError):
            raise
        except Exception as exc:  # noqa: BLE001 - reported to the user, never silent
            if os.environ.get("SELFDOX_DEBUG"):
                raise
            note = Finding(checker="selfdox", rule_id="scan-error", severity="info", file_path=str(rel_path), line_number=1,
                           message=f"selfdox could not finish checking this file ({type(exc).__name__}). "
                                   "Please report it: github.com/kumimodev/selfdox/issues", snippet="")
            return ([note], 0) if method.__name__ == "scan_text" else ([note], 0, False)
    return guarded


_NAME_FIELDS = ("name", "key", "display_name", "label", "id")


def _json_name_value_pairs(rel_path: str, lines: list[str]) -> dict[int, list[tuple[str, str]]]:
    """(line number -> [(name, value)]) for JSON objects that keep a setting's name and its value in separate fields,
    as workflow exports do: {"name": "Authorization", "value": "Bearer …"}, or a field named for a key holding
    {"password": true, "value": "…"}. Only for .json files up to 5 MB that have "value" fields."""
    if not rel_path.lower().endswith(".json"):
        return {}
    text = "\n".join(lines)
    if '"value"' not in text or len(text) > 5_000_000:
        return {}
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return {}
    found: list[tuple[str, str]] = []
    stack: list[tuple[object, str]] = [(data, "")]
    while stack and len(found) < 2000:
        node, parent = stack.pop()
        if isinstance(node, dict):
            value = node.get("value")
            if isinstance(value, str) and 8 <= len(value) <= 300:
                names = [node[f] for f in _NAME_FIELDS if isinstance(node.get(f), str)]
                if node.get("password") is True or node.get("type") in ("password", "secret", "SecretStr"):
                    names.append(parent or "password")
                elif parent:
                    names.append(parent)
                for name in names:
                    if len(name) <= 60:
                        found.append((re.sub(r"[^\w.-]+", "_", name.strip()), value))
            stack.extend((v, k) for k, v in node.items() if isinstance(v, (dict, list)))
        elif isinstance(node, list):
            stack.extend((v, parent) for v in node if isinstance(v, (dict, list)))
    if not found:
        return {}
    where: dict[int, list[tuple[str, str]]] = {}
    for name, value in found:
        shown = json.dumps(value)[1:-1]
        for number, line in enumerate(lines, start=1):
            if shown in line and '"value"' in line:
                where.setdefault(number, []).append((name, value))
                break
    return where


class CustomRulesEngine:
    """Executes multi-brand separation and homelab IP/tailnet/path leak rules."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.ignore_marker = config.ignore_marker
        self.exclude_globs = config.exclude_globs
        self.max_file_size = config.max_file_size
        self._own_excludes = [g for g in self.exclude_globs if g not in DEFAULT_EXCLUDE_GLOBS]

        # Compile brand separation config
        bs = config.brand_separation
        self.brand_enabled = bool(bs.get("enabled", True))
        self.cross_severity = str(bs.get("cross_contamination_severity", "error"))
        self.wrong_ctx_severity = str(bs.get("wrong_context_severity", "error"))
        self.check_file_level_mixing = bool(bs.get("check_file_level_mixing", True))
        self.repo_brand: str | None = bs.get("repo_brand")
        self.brand_allow_paths: list[str] = list(bs.get("allow_paths") or [])

        self.brands: dict[str, _CompiledBrand] = {}
        for key, bdef in (bs.get("brands") or {}).items():
            patterns = tuple(re.compile(p) for p in (bdef.get("patterns") or []))
            allowed = tuple(bdef.get("allowed_contexts") or [])
            self.brands[key] = _CompiledBrand(
                key=key,
                display_name=str(bdef.get("display_name", key)),
                patterns=patterns,
                allowed_contexts=allowed,
            )

        # Compile homelab leak config
        hl = config.homelab_leaks
        self.homelab_enabled = bool(hl.get("enabled", True))
        self.safe_networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in hl.get("safe_cidrs") or []:
            self.safe_networks.append(ipaddress.ip_network(cidr, strict=False))

        self.generic_networks = [
            ipaddress.ip_network(cidr, strict=False) for cidr in hl.get("generic_cidrs") or []
        ]
        self.test_severity: str | None = hl.get("test_severity")
        self.test_globs: list[str] = list(hl.get("test_globs") or [])
        self.secrets_enabled = bool((config.raw.get("secrets") or {}).get("enabled", True))
        self.metadata_enabled = bool((config.raw.get("metadata") or {}).get("enabled", True))

        self.pii_enabled = bool((config.raw.get("pii") or {}).get("enabled", True))
        self.code_enabled = bool((config.raw.get("code_privacy") or {}).get("enabled", True))
        self.risky_files_enabled = bool((config.raw.get("risky_files") or {}).get("enabled", True))

        self.traversal_safe_globs: list[str] = list(hl.get("traversal_safe_globs") or [])

        self.cidr_rules: list[_CompiledCidrRule] = []
        for item in hl.get("cidrs") or []:
            self.cidr_rules.append(
                _CompiledCidrRule(
                    network=ipaddress.ip_network(item["cidr"], strict=False),
                    rule_id=str(item.get("rule_id", "homelab-ip")),
                    severity=str(item.get("severity", "error")),
                    message=str(item.get("message", f"Internal IP in {item['cidr']} detected")),
                    builtin=item in _DEFAULT_HOMELAB.get("cidrs", []),
                )
            )

        ula = ipaddress.ip_network("fc00::/7")
        self._only_ula = all(
            r.network.subnet_of(ula) for r in self.cidr_rules if isinstance(r.network, ipaddress.IPv6Network)
        )
        self.cidr_rules.sort(key=lambda r: r.network.prefixlen, reverse=True)

        self.hostname_rules: list[_CompiledRegexRule] = [
            _CompiledRegexRule(
                rule_id=str(item.get("rule_id", "homelab-hostname")),
                severity=str(item.get("severity", "error")),
                pattern=re.compile(item["pattern"]),
                message=str(item.get("message", "Homelab hostname detected")),
                requires=_as_tuple(item.get("requires")),
                builtin=item in _DEFAULT_HOMELAB.get("hostnames", []),
            )
            for item in (hl.get("hostnames") or [])
        ]

        self.path_rules: list[_CompiledRegexRule] = [
            _CompiledRegexRule(
                rule_id=str(item.get("rule_id", "homelab-path")),
                severity=str(item.get("severity", "error")),
                pattern=re.compile(item["pattern"]),
                message=str(item.get("message", "Homelab local path detected")),
                requires=_as_tuple(item.get("requires")),
                builtin=item in _DEFAULT_HOMELAB.get("paths", []),
            )
            for item in (hl.get("paths") or [])
        ]

    def should_exclude(self, rel_path: str) -> bool:
        return matches_any_glob(rel_path, self.exclude_globs)

    def keys_only(self, rel_path: str) -> bool:
        """Committed build output (dist/, build/, target/) is skipped by default, but a key baked into a bundle there is
        published like any other: such files get the real-key-format check only. A folder you excluded yourself stays out."""
        return (_BUILD_OUTPUT.search(rel_path) is not None and self.should_exclude(rel_path)
                and not matches_any_glob(rel_path, self._own_excludes))

    @staticmethod
    def is_real_key(f: Finding) -> bool:
        return f.checker == "secrets" and f.rule_id not in _GENERIC_IDS

    def _is_line_suppressed(self, line: str, rule_id: str) -> bool:
        if not self.ignore_marker or not _has_marker(self.ignore_marker, line):
            return False
        idx = line.find(self.ignore_marker)
        tail = line[idx + len(self.ignore_marker) :].strip()
        if not tail or tail.startswith("#") or tail.startswith(")") or tail.startswith("]"):
            return True
        raw_tokens = [tok.strip("[]()") for tok in re.split(r"[\s,;]+", tail) if tok.strip("[]()")]
        if not raw_tokens:
            return True
        first = raw_tokens[0]
        if first in ("all", "*"):
            return True
        if any(first.startswith(prefix) for prefix in ("brand-", "homelab-", "secret-", "yours-", "personal-", "risky-")):
            return rule_id in raw_tokens
        return True

    def infer_brand_context(self, rel_path: str) -> str | None:
        """Infer owning brand from explicit repo_brand or file path allowed_contexts."""
        if self.repo_brand:
            return self.repo_brand
        normalized = rel_path.replace("\\", "/")
        while normalized.startswith("./"):
            normalized = normalized[2:]
        for key, brand in self.brands.items():
            if brand.allowed_contexts and matches_any_glob(normalized, list(brand.allowed_contexts)):
                return key
        parts = [p.lower() for p in Path(normalized).parts]
        for key in self.brands:
            if key.lower() in parts:
                return key
        return None

    @_never_crash
    def scan_text(self, rel_path: str, text: str, *, brands: bool = True, code: bool = True) -> tuple[list[Finding], int]:
        """Scan decoded text content and return (findings, suppressed_count)."""
        findings: list[Finding] = []
        suppressed = 0
        # Not splitlines(): form feeds etc. would shift line numbers away from what editors show.
        lines = text.replace("\r\n", "\n").split("\n")

        if brands and self.brand_enabled and self.brands and not matches_any_glob(rel_path, self.brand_allow_paths):
            b_findings, b_sup = self._scan_brands(rel_path, lines)
            findings.extend(b_findings)
            suppressed += b_sup

        if self.homelab_enabled:
            h_findings, h_sup = self._scan_homelab(rel_path, lines, text)
            findings.extend(h_findings)
            suppressed += h_sup

        if self.homelab_enabled and (tool := ai_files.instruction_tool(rel_path)):
            for number, line in enumerate(lines, 1):
                if (m := ai_files.private_note(line)) is None:
                    continue
                if self._is_line_suppressed(line, "ai-private-notes"):
                    suppressed += 1
                    continue
                findings.append(Finding(
                    checker="homelab-guard", rule_id="ai-private-notes", severity="warning", file_path=rel_path,
                    line_number=number, column=m.start() + 1,
                    message=f"Instructions for {tool} that say they are private, published with the project: "
                            "check that the file is meant to be public",
                    snippet=redact(excerpt(line, m.start()))[:160], metadata={"matched": m.group(0), "tool": tool}))
                break  # one per file: the advice is about the whole file

        if self.homelab_enabled and "AAAA" in text:
            for number, line in enumerate(lines, 1):
                for key in find_keys(line) if "AAAA" in line else ():
                    if self._is_line_suppressed(line, "ssh-public-key"):
                        suppressed += 1
                        continue
                    who = key.email or (f"{key.user or 'user'}@{key.host}" if key.host else key.user)
                    findings.append(Finding(
                        checker="homelab-guard", rule_id="ssh-public-key", severity="warning" if who else "info",
                        file_path=rel_path, line_number=number, column=key.start + 1,
                        message=f"SSH public key {key.fingerprint}" + (f", labelled {who}" if who else "")
                        + ": GitHub lists every account's keys, so it can lead to yours",
                        snippet=excerpt(line, key.start)[:120],
                        metadata={"matched": key.fingerprint, "fingerprint": key.fingerprint, "ssh_user": key.user or "",
                                  "ssh_host": key.host or "", "ssh_email": key.email or "", "label": key.label},
                    ))

        if self.pii_enabled:
            in_tests = matches_any_glob(rel_path, self.test_globs)  # tests set many zones on purpose
            telegram = is_telegram_code(text)
            site_file = not in_tests and is_site_file(rel_path)
            place = None if in_tests else find_config_location(rel_path, text)
            if place and not self._is_line_suppressed(lines[place[2] - 1], "config-location"):
                rounded = f"{place[0]:.1f}, {place[1]:.1f}"
                findings.append(Finding(
                    checker="pii", rule_id="config-location", severity="warning" if place[4] else "info",
                    file_path=rel_path, line_number=place[2], column=place[3],
                    message=f"Coordinates in a settings file, near {rounded}: a home or weather setting is usually home",
                    snippet=excerpt(lines[place[2] - 1], place[3] - 1)[:120],
                    metadata={"matched": rounded, "home": place[4]},
                ))
            for number, line in enumerate(lines, 1):
                for service, account, column in () if in_tests else find_chat_ids(line, telegram):
                    if not self._is_line_suppressed(line, "chat-account-id"):
                        findings.append(Finding(
                            checker="pii", rule_id="chat-account-id", severity="info", file_path=rel_path,
                            line_number=number, column=column,
                            message=f"{service} account number {account}: it leads straight to the account",
                            snippet=excerpt(line, column - 1)[:120], metadata={"matched": account, "service": service},
                        ))
                zone = None if in_tests else find_timezone(line, rel_path)
                if zone and not self._is_line_suppressed(line, "config-timezone"):
                    findings.append(Finding(
                        checker="pii", rule_id="config-timezone", severity="info", file_path=rel_path,
                        line_number=number, column=zone[1], message=f"Time zone setting: {zone[0]}",
                        snippet=excerpt(line, zone[1] - 1)[:120], metadata={"matched": zone[0]},
                    ))
                for coin, wallet, column in () if in_tests else find_wallets(line, rel_path.endswith("FUNDING.yml")):
                    if not self._is_line_suppressed(line, "crypto-wallet"):
                        findings.append(Finding(
                            checker="pii", rule_id="crypto-wallet", severity="info", file_path=rel_path,
                            line_number=number, column=column,
                            message=f"{coin} address {wallet[:12]}…: every payment to it, and every page that posts it, is public",
                            snippet=excerpt(line, column - 1)[:120], metadata={"matched": wallet, "service": coin},
                        ))
                avatar = None if in_tests else find_gravatar(line)
                if avatar and not self._is_line_suppressed(line, "gravatar-hash"):
                    findings.append(Finding(
                        checker="pii", rule_id="gravatar-hash", severity="info", file_path=rel_path,
                        line_number=number, column=avatar[1],
                        message=f"Gravatar picture {avatar[0][:12]}…: the address is a hash of an email, so a guess can be confirmed",
                        snippet=excerpt(line, avatar[1] - 1)[:120], metadata={"matched": avatar[0]},
                    ))
                site = find_site_domain(rel_path, line) if site_file else None
                if site and not self._is_line_suppressed(line, "site-domain"):
                    findings.append(Finding(
                        checker="pii", rule_id="site-domain", severity="info", file_path=rel_path,
                        line_number=number, column=site[1], message=f"Published at your domain: {site[0]}",
                        snippet=excerpt(line, site[1] - 1)[:120], metadata={"matched": site[0]},
                    ))
                for service, tracker, column in () if in_tests else find_trackers(line, rel_path):
                    if not self._is_line_suppressed(line, "tracking-id"):
                        findings.append(Finding(
                            checker="pii", rule_id="tracking-id", severity="info", file_path=rel_path,
                            line_number=number, column=column, message=f"{service} ID: {tracker}",
                            snippet=excerpt(line, column - 1)[:120], metadata={"matched": tracker, "service": service},
                        ))
                found_here = [*find_profiles(line), *find_owner_accounts(rel_path, line)] if len(line) < 20000 else []
                for site, profile, column in dict.fromkeys(found_here):
                    if self._is_line_suppressed(line, "public-profile"):
                        suppressed += 1
                        continue
                    findings.append(Finding(
                        checker="pii", rule_id="public-profile", severity="info", file_path=rel_path,
                        line_number=number, column=column, message=f"Public profile: {profile}",
                        snippet=excerpt(line, column - 1)[:120], metadata={"matched": profile, "site": site},
                    ))

        if self.homelab_enabled and "BEGIN PGP PUBLIC KEY BLOCK" in text:
            for m in _PGP_BLOCK.finditer(text):
                number = text.count("\n", 0, m.start()) + 1
                if self._is_line_suppressed(lines[number - 1], "pgp-public-key"):
                    suppressed += 1
                    continue
                ids, uids = public_key_block(m.group(0))
                if not ids:
                    continue
                emails = [u for u in uids if "@" in u]
                vendor = any(_RELEASE_KEY.search(u) for u in uids)  # "Docker Release (CE deb)": a vendor's package key
                findings.append(Finding(
                    checker="homelab-guard", rule_id="pgp-public-key", severity="warning" if emails and not vendor else "info",
                    file_path=rel_path, line_number=number,
                    message=f"PGP public key {ids[0]}" + (f" of {uids[0]}" if uids else "")
                    + ": it names its owner, and signed commits elsewhere lead back to it",
                    snippet="-----BEGIN PGP PUBLIC KEY BLOCK-----",
                    metadata={"matched": ids[0], "pgp_ids": ",".join(ids), "pgp_uids": "\n".join(uids[:5])},
                ))

        if self.pii_enabled:
            p_findings, p_sup = self._scan_pii(rel_path, lines, text)
            findings.extend(p_findings)
            suppressed += p_sup

        if code and self.code_enabled:
            for rule, number, column, matched in code_privacy.scan(rel_path, lines, text):
                if self._is_line_suppressed(lines[number - 1], rule.rule_id):
                    suppressed += 1
                    continue
                findings.append(Finding(
                    checker="code-privacy", rule_id=rule.rule_id, severity=rule.severity, file_path=rel_path,
                    line_number=number, column=column, message=f"{rule.name}: {rule.advice}",
                    snippet=excerpt(lines[number - 1], column - 1), metadata={"matched": matched},
                ))
                if rule.name == "Table without row-level security":
                    findings[-1].metadata["rls_table"] = matched
                    if {matched, "*"} & code_privacy.tables_with_rls(text):
                        findings.pop()  # switched on further down the same file

        active_secrets = rules_present(text) if self.secrets_enabled else ()
        if (self.secrets_enabled and not active_secrets and rel_path.lower().endswith((".yml", ".yaml"))
                and _YAML_BLOCK_ANYWHERE.search(text)):
            active_secrets = (_GENERIC_RULE,)  # password: | with the value on the next line
        pairs = _json_name_value_pairs(rel_path, lines) if self.secrets_enabled else {}
        if pairs and _GENERIC_RULE not in active_secrets:
            active_secrets = (*active_secrets, _GENERIC_RULE)
        if active_secrets:
            s_findings, s_sup = self._scan_secrets(rel_path, lines, active_secrets, pairs)
            findings.extend(s_findings)
            suppressed += s_sup
            # A leaked IP can share its line with a password: never print one while reporting the other.
            for f in findings:
                if f.checker != "secrets":
                    f.snippet = redact(f.snippet)
        if self.secrets_enabled and "Secret" in text and _K8S_SECRET.search(text[:50_000]):
            findings = self._decoded_secret_values(rel_path, lines, findings, matches_any_glob(rel_path, self.test_globs))
        elif self.secrets_enabled and _B64_BLOB.search(text):
            findings += self._decoded_blobs(rel_path, lines, findings)
        if self.secrets_enabled and ("\\u00" in text or "&#" in text or "\\x" in text):
            findings += self._unescaped_keys(rel_path, lines, findings)

        if findings and rel_path.endswith(".rs") and "#[cfg(test)]" in text:
            _soften_inline_tests(findings, lines)
        if findings and _MINIFIED.search(rel_path):
            for f in findings:  # a minified library's own settings (output_token: "NextToken"), not your key
                if f.rule_id == "secret-generic-assignment" and f.severity != "info" and not f.metadata.get("own"):
                    f.severity, f.metadata["softened"] = "info", "inside a minified library"
        if findings and _VENDORED.search(rel_path):
            for f in findings:  # someone else's theme or library: its author's folders and addresses, not yours
                if (f.checker != "secrets" or f.rule_id == "secret-generic-assignment") and not f.rule_id.startswith(
                        "yours-") and not f.metadata.get("own") and f.severity != "info":
                    f.severity, f.metadata["softened"] = "info", "someone else's code"
        if findings and _HELM_DEPENDENCY.search(rel_path):
            for f in findings:  # charts/<name>-<version>.tgz: a chart `helm dependency update` downloaded
                if f.severity != "info" and not f.metadata.get("own"):
                    f.severity, f.metadata["softened"] = "info", "a downloaded Helm chart"
        return findings, suppressed

    def _scan_pii(self, rel_path: str, lines: list[str], text: str) -> tuple[list[Finding], int]:
        rules = rules_in(text)
        if not rules:
            return [], 0
        findings: list[Finding] = []
        suppressed = 0
        in_tests = matches_any_glob(rel_path, self.test_globs)
        translated = _TRANSLATION_FILE.search(rel_path) is not None
        third_party = _THIRD_PARTY_FILE.search(rel_path) is not None
        for line_num, line in enumerate(lines, start=1):
            numbers_here: set[str] = set()  # one number written twice on a line (a tel: link and its text) is one leak
            for hit in find_pii(line, rules):
                if self._is_line_suppressed(line, hit.rule.rule_id):
                    suppressed += 1
                    continue
                if hit.rule.rule_id == "personal-phone":
                    tail = re.sub(r"\D", "", hit.value)[-9:]
                    if tail in numbers_here:
                        continue
                    numbers_here.add(tail)
                masked = mask_pii(hit.value, hit.rule.rule_id)
                findings.append(
                    Finding(
                        checker="personal-data",
                        rule_id=hit.rule.rule_id,
                        severity="info" if (in_tests or is_mock_line(line)
                                            or (translated and hit.rule.rule_id == "personal-phone")
                                            or (hit.rule.rule_id == "personal-email" and (
                                                third_party or line[:hit.start].lower().endswith("mailto:"))))
                        else hit.rule.severity,
                        file_path=rel_path,
                        line_number=line_num,
                        column=hit.start + 1,
                        message=f"{hit.rule.name}: {masked}",
                        # Every phone-length number on the line is masked: the same number often appears twice,
                        # written two ways (a tel: link and the text shown), and only one of them matched.
                        snippet=_DIGIT_RUN.sub(_mask_run, excerpt(line, hit.start).replace(hit.value, masked)),
                        metadata={"fingerprint": fingerprint(hit.value), "masked": masked},
                    )
                )
        return findings, suppressed

    def _scan_binary(self, rel_path: str, raw: bytes) -> list[Finding]:
        """Real key formats in the readable runs of a binary file (a SQLite database, a pickle, a compiled program),
        and home folders, which compilers bake into programs."""
        return self._binary_keys(rel_path, raw) + self._binary_paths(rel_path, raw)

    def _binary_keys(self, rel_path: str, raw: bytes) -> list[Finding]:
        raw = raw[:_BINARY_KEY_BYTES]
        if len(raw) - len(raw.translate(None, _PRINTABLE)) < 20:
            return []  # one fast pass: too few readable bytes for any key (a file of zeros, a packed image)
        runs = [m.group(0).decode("ascii") for m in _ASCII_RUN.finditer(raw)]
        runs += [m.group(0).decode("utf-16-le") for m in _UTF16_RUN.finditer(raw)] if b"\x00" in raw else []
        found = self._scan_large_text(rel_path, "\n".join(runs)) if runs else []
        for f in found:
            f.line_number = 1
            f.snippet = f"inside a binary file: {f.snippet}"
            f.metadata["binary"] = True
        return found

    def _binary_paths(self, rel_path: str, raw: bytes) -> list[Finding]:
        if not self.homelab_enabled or not (b"/home/" in raw or b"/Users/" in raw or b"\\Users\\" in raw):
            return []
        text = raw.decode("latin-1")
        seen: dict[tuple[str, str], Finding] = {}
        for rule in self.path_rules:
            for m in rule.pattern.finditer(text) if rule.in_text(text) else ():
                seen.setdefault((rule.rule_id, m.group(0)), Finding(
                    checker="homelab-guard", rule_id=rule.rule_id, severity=rule.severity, file_path=rel_path,
                    line_number=1, message=f"{rule.message}: {m.group(0)}", snippet="inside a compiled or binary file",
                    metadata={"matched": m.group(0), "binary": True},
                ))
        return list(seen.values())[:20]

    def _scan_secrets(
        self, rel_path: str, lines: list[str], rules: tuple[SecretRule, ...],
        pairs: dict[int, list[tuple[str, str]]] | None = None,
    ) -> tuple[list[Finding], int]:
        findings: list[Finding] = []
        suppressed = 0
        in_tests = matches_any_glob(rel_path, self.test_globs)
        in_docs = _DOCS_FILE.search(rel_path) is not None or _SCANNER_CONFIG.search(rel_path) is not None
        if UNQUOTED_RULE in rules and not _SETTINGS_FILE.search(rel_path):
            rules = tuple(r for r in rules if r is not UNQUOTED_RULE)
        if AI_SETTINGS_RULE in rules and not ai_files.is_settings_file(rel_path):
            rules = tuple(r for r in rules if r is not AI_SETTINGS_RULE)
        yaml = rel_path.lower().endswith((".yml", ".yaml"))
        pairs = pairs if pairs is not None and _GENERIC_RULE in rules else {}
        for line_num, line in enumerate(lines, start=1):
            if len(line) > 1_000_000:  # one huge minified line: read it in windows, real key formats only
                hits = list(_windowed_secrets(line, tuple(r for r in rules if not r.generic)))
            else:
                hits = list(find_secrets(line, rules))
            masked_here: set[str] = set()  # values that only count with the line above: mask them by hand
            masked_here.update(h.value for h in hits if h.rule is AI_SETTINGS_RULE)  # redact() does not know this rule
            if yaml and line_num > 1 and (block := _YAML_BLOCK_KEY.match(lines[line_num - 2])) and (
                    value := _YAML_BLOCK_VALUE.match(line)) and len(line) - len(line.lstrip()) > len(block.group(1)):
                # password: |  with the value on the next line: judge it as if it were written key: "value"
                shown = f'{block.group(2)}: "{value.group(1)}"'
                for hit in find_secrets(shown, (_GENERIC_RULE,)):
                    start = line.index(value.group(1))
                    hits.append(type(hit)(hit.rule, hit.value, start, start + len(hit.value)))
                    masked_here.add(hit.value)
            for name, value in pairs.get(line_num, ()):
                # {"name": "x-api-key", "value": "…"} (n8n headers) or "openai_api_key": {"password": true, "value": "…"}
                # (Langflow): judge the value as if it were written name: "value"
                header = name.lower() in ("authorization", "cookie", "proxy-authorization")
                shown = f"{name}: {value}" if header else f'{name}: "{value}"'
                for hit in find_secrets(shown, (_AUTH_HEADER_RULE,) if header else (_GENERIC_RULE,)):
                    if hit.value in line and not any(h.value == hit.value for h in hits):
                        start = line.index(hit.value)
                        hits.append(type(hit)(hit.rule, hit.value, start, start + len(hit.value)))
                        masked_here.add(hit.value)
            for hit in hits:
                if hit.rule.rule_id == "secret-private-key" and not _KEY_BODY_RE.search(
                    "\n".join([line[hit.end:], *lines[line_num : line_num + 6]]).replace("\\n", "\n").split("-----END", 1)[0]
                ):
                    continue  # a bare header is a placeholder or a parser, not a key
                if self._is_line_suppressed(line, hit.rule.rule_id):
                    suppressed += 1
                    continue
                severity = hit.rule.severity
                if hit.rule.rule_id == "secret-url-credentials" and re.search(r"(?i)@[\w.-]*\bexample\.(?:com|net|org)\b", line):
                    severity = "info"  # a sample connection string
                if hit.rule.generic and in_docs:
                    severity = "info"  # a made-up setting in a tutorial; real key formats keep their level
                if in_tests:
                    severity = "info" if hit.rule.generic else (
                        "warning" if hit.rule.rule_id == "secret-private-key" else severity
                    )
                source = line
                for value in masked_here:  # mask the whole line first, then cut: a long value never shows in part
                    source = source.replace(value, mask(value))
                shown = redact(excerpt(source, hit.start))
                findings.append(
                    Finding(
                        checker="secrets",
                        rule_id=hit.rule.rule_id,
                        severity=severity,
                        file_path=rel_path,
                        line_number=line_num,
                        column=hit.start + 1,
                        message=f"{hit.rule.name}: {mask(hit.value)}",
                        snippet=shown,
                        metadata={"fingerprint": fingerprint(hit.value)},
                    )
                )
        return findings, suppressed

    def _scan_large_text(self, rel_path: str, text: str) -> list[Finding]:
        if not self.secrets_enabled:
            return []
        rules = tuple(r for r in rules_present(text) if not r.generic)
        newlines = [i for i, c in enumerate(text) if c == "\n"] if "\n" in text else []
        findings = []
        for hit in _windowed_secrets(text, rules):
            if hit.rule.rule_id == "secret-private-key":
                continue  # needs the lines after it to tell a key from a header; a dump of keys is flagged by name
            line_num = bisect.bisect_left(newlines, hit.start) + 1
            line_start = newlines[line_num - 2] + 1 if line_num > 1 else 0
            line_end = newlines[line_num - 1] if line_num - 1 < len(newlines) else len(text)
            line = text[max(line_start, hit.start - 2000):min(line_end, hit.end + 2000)]
            column = hit.start - max(line_start, hit.start - 2000)
            if self._is_line_suppressed(line, hit.rule.rule_id):
                continue
            findings.append(Finding(
                checker="secrets", rule_id=hit.rule.rule_id, severity=hit.rule.severity, file_path=rel_path,
                line_number=line_num, column=column + 1, message=f"{hit.rule.name}: {mask(hit.value)}",
                snippet=redact(excerpt(line, column)), metadata={"fingerprint": fingerprint(hit.value), "large_file": True},
            ))
        if findings and matches_any_glob(rel_path, self.test_globs):
            for f in findings:  # test fixtures: same as in text files
                f.severity = "info" if f.severity != "error" else f.severity
        return findings

    def _unescaped_keys(self, rel_path: str, lines: list[str], findings: list[Finding]) -> list[Finding]:
        """A key written with escapes (\\u0067hp_…, &#103;hp_…, \\x67hp_…), as JSON encoders, HTML templates and
        string dumps do: the same key once the escapes are read."""
        known = {f.metadata.get("fingerprint") for f in findings}
        extra: list[Finding] = []
        for line_num, line in enumerate(lines, start=1):
            if len(line) > 200_000 or not _ESCAPE.search(line):
                continue
            plain = _ESCAPE.sub(_unescape, line)
            for hit in find_secrets(plain, _DECODED_RULES):
                fp = fingerprint(hit.value)
                if fp in known or hit.value in line or self._is_line_suppressed(line, hit.rule.rule_id):
                    continue  # already found as written
                known.add(fp)
                extra.append(Finding(
                    checker="secrets", rule_id=hit.rule.rule_id, severity=hit.rule.severity, file_path=rel_path,
                    line_number=line_num, column=1, message=f"{hit.rule.name} (written with escapes): {mask(hit.value)}",
                    snippet=redact(f"written with escapes: {mask(hit.value)}"),
                    metadata={"fingerprint": fp, "decoded": True},
                ))
        return extra

    def _decoded_blobs(self, rel_path: str, lines: list[str], findings: list[Finding]) -> list[Finding]:
        """A long base64 value that decodes to text (a CI variable holding a whole .env or a cloud service-account
        file) is checked for real key formats. Pictures, hashes and other bytes decode to no text and are skipped."""
        known = {f.metadata.get("fingerprint") for f in findings}
        in_tests = matches_any_glob(rel_path, self.test_globs)
        extra: list[Finding] = []
        decoded = 0
        for line_num, line in enumerate(lines, start=1):
            if len(line) > 200_000 or decoded >= 200 or not _B64_BLOB.search(line):
                continue
            for m in _B64_BLOB.finditer(line):
                if decoded >= 200 or self._is_line_suppressed(line, "secret"):
                    break
                plain = _b64_text(m.group(1)[:400_000])
                if plain is None:
                    continue
                decoded += 1
                for sub in plain.replace("\\n", "\n").split("\n")[:2000]:
                    for hit in find_secrets(sub, _DECODED_RULES):
                        value = hit.value
                        if hit.rule.rule_id == "secret-private-key":
                            if "PRIVATE KEY" not in sub or len(plain) < 200:
                                continue
                        fp = fingerprint(value)
                        if fp in known:
                            continue
                        known.add(fp)
                        severity = hit.rule.severity
                        if in_tests and hit.rule.rule_id != "secret-private-key":
                            severity = "info" if severity != "error" else severity
                        name = line[max(0, m.start() - 60):m.start()].rstrip(" =:\"'").rsplit(None, 1)[-1:] or ["value"]
                        extra.append(Finding(
                            checker="secrets", rule_id=hit.rule.rule_id, severity=severity, file_path=rel_path,
                            line_number=line_num, column=m.start(1) + 1,
                            message=f"{hit.rule.name} (base64-encoded): {mask(value)}",
                            snippet=redact(f"{name[0][-40:]}: base64 of {mask(value)}"),
                            metadata={"fingerprint": fp, "decoded": True},
                        ))
        return extra

    def _decoded_secret_values(self, rel_path: str, lines: list[str], findings: list[Finding],
                               in_tests: bool) -> list[Finding]:
        """A Kubernetes Secret stores its values base64-encoded: decode each one and check what is really there,
        including the logins inside a registry config (.dockerconfigjson). The encoded text alone says little."""
        decoded_lines: set[int] = set()
        extra: list[Finding] = []
        for line_num, line in enumerate(lines, start=1):
            m = _K8S_DATA_LINE.match(line)
            if not m or self._is_line_suppressed(line, "secret"):
                continue
            key, plain = m.group(1), _b64_text(m.group(2))
            if plain is None:
                continue
            decoded_lines.add(line_num)  # judged by what it holds from here on, as if it were written in plain text
            texts = [f"{key}: {plain}" if "\n" not in plain else plain]
            for auth in re.findall(r'"auth"\s*:\s*"([A-Za-z0-9+/=]{8,})"', plain):  # registry logins: user:token
                if (inner := _b64_text(auth)) and ":" in inner:
                    user, _, token = inner.partition(":")
                    texts.append(f"https://{user}:{token}@registry\ntoken: \"{token}\"")
            for text in texts:
                for sub in text.split("\n")[:50]:
                    for hit in find_secrets(sub):
                        if hit.rule.rule_id in ("secret-private-key", "secret-private-key-encoded"):
                            continue  # the encoded-key rule already reports keys stored this way
                        severity = hit.rule.severity
                        if in_tests:
                            severity = "info" if hit.rule.generic else severity
                        extra.append(Finding(
                            checker="secrets", rule_id=hit.rule.rule_id, severity=severity, file_path=rel_path,
                            line_number=line_num, column=m.start(2) + 1,
                            message=f"{hit.rule.name} (base64-encoded in a Kubernetes Secret): {mask(hit.value)}",
                            snippet=redact(f"{key}: base64 of {mask(hit.value)}"),
                            metadata={"fingerprint": fingerprint(hit.value), "decoded": True},
                        ))
        # What the decoded value says replaces the guess made from its encoded form.
        kept = [f for f in findings if not (f.line_number in decoded_lines and f.rule_id == "secret-generic-assignment")]
        seen: set[tuple[int, str]] = set()
        for f in extra:
            if (f.line_number, f.metadata["fingerprint"]) not in seen:
                seen.add((f.line_number, f.metadata["fingerprint"]))
                kept.append(f)
        return kept

    def is_metadata_path(self, rel_path: str) -> bool:
        """Photos and documents are inspected for metadata even though text scanning skips them."""
        if not self.metadata_enabled or not has_metadata_support(rel_path):
            return False
        path_globs = [g for g in self.exclude_globs if not (g.startswith("*.") and "/" not in g)]
        return not matches_any_glob(rel_path, path_globs)

    def is_lock_path(self, rel_path: str) -> bool:
        """Lock files are skipped as noise, except for the server they download from (it can name your employer)."""
        if PurePosixPath(rel_path).name not in LOCK_FILE_NAMES:
            return False
        return not matches_any_glob(rel_path, [g for g in self.exclude_globs if "/" in g])

    def scan_lock_file(self, rel_path: str, raw: bytes) -> list[Finding]:
        """One finding per private package server named in a lock file."""
        rules = [r for r in self.hostname_rules if r.rule_id == "work-package-server"]
        text = raw[:MAX_METADATA_BYTES].decode("utf-8", errors="ignore")
        if not rules or not rules[0].in_text(text):
            return []
        found: dict[str, Finding] = {}
        for line_num, line in enumerate(text.split("\n"), start=1):
            if len(line) > 4000 or "//" not in line:
                continue
            for match in rules[0].pattern.finditer(line):
                host = match.group("host").lower()
                if host in found or self._is_line_suppressed(line, rules[0].rule_id):
                    continue
                found[host] = Finding(
                    checker="homelab-guard", rule_id=rules[0].rule_id, severity=rules[0].severity,
                    file_path=rel_path, line_number=line_num, column=match.start("host") + 1,
                    message=f"{rules[0].message}: {match.group('host')}", snippet=excerpt(line, match.start("host")),
                    metadata={"matched": match.group("host")},
                )
        return list(found.values())

    @_never_crash
    def scan_file(
        self,
        abs_path: Path,
        rel_path: str,
        scan_binaries: bool = False,
        scan_archives: bool = False,
    ) -> tuple[list[Finding], int, bool]:
        """Scan a single file on disk. Returns (findings, suppressed_count, skipped)."""
        try:
            if abs_path.is_symlink():
                # The link target is what git stores (and leaks); never follow it out of the repo.
                raw = os.fsencode(os.readlink(abs_path))
                return self.scan_bytes(rel_path, raw, scan_binaries=scan_binaries)
            size = abs_path.stat().st_size
            if self.is_metadata_path(rel_path):
                if size > MAX_METADATA_BYTES:
                    return [], 0, True
                return self.scan_bytes(rel_path, abs_path.read_bytes())
            if self.is_lock_path(rel_path):
                return self.scan_lock_file(rel_path, abs_path.read_bytes()[:MAX_METADATA_BYTES]), 0, False
            if self.should_exclude(rel_path):
                if self.keys_only(rel_path) and size <= _LARGE_TEXT_BYTES:
                    return self.scan_bytes(rel_path, abs_path.read_bytes())
                return [], 0, True
            if is_archive_path(rel_path) and size <= (_LARGE_ARCHIVE_BYTES if scan_archives else _DEFAULT_ARCHIVE_BYTES):
                return self._scan_archive(abs_path.read_bytes(), rel_path)
            if size > MAX_METADATA_BYTES:
                return [], 0, True
            raw = abs_path.read_bytes()
        except OSError:
            return [], 0, True
        return self.scan_bytes(rel_path, raw, scan_binaries=scan_binaries)

    @_never_crash
    def scan_bytes(
        self, rel_path: str, raw: bytes, *, scan_binaries: bool = False
    ) -> tuple[list[Finding], int, bool]:
        """Scan file content that is already in memory (index and commit blobs)."""
        if self.is_metadata_path(rel_path):
            words = embedded_text(rel_path, raw[:MAX_METADATA_BYTES])
            inside = self.scan_text(rel_path, words, code=False)[0] if words else []
            for f in inside:
                f.metadata["embedded"] = True
                where = "document" if rel_path.lower().endswith((".pdf", *OFFICE_EXTENSIONS)) else "picture"
                f.snippet = f"saved inside the {where}: {f.snippet}"
            return scan_metadata(rel_path, raw) + inside, 0, False
        if self.is_lock_path(rel_path):
            return self.scan_lock_file(rel_path, raw), 0, False
        if self.should_exclude(rel_path):
            if self.keys_only(rel_path) and not is_likely_binary(raw[:8192]):
                found = self._scan_large_text(rel_path, raw[:_LARGE_TEXT_BYTES].decode("utf-8", errors="ignore"))
                return found, 0, not found
            return [], 0, True
        by_name = check_file_name(rel_path) if self.risky_files_enabled else None
        if by_name and matches_any_glob(rel_path, self.test_globs):
            by_name.severity = "info"
        named = [by_name] if by_name else []
        if is_archive_path(rel_path) and len(raw) <= _DEFAULT_ARCHIVE_BYTES and _looks_like_archive(raw):
            inside, suppressed, _ = self._scan_archive(raw, rel_path)
            return named + inside, suppressed, not (named or inside)
        if len(raw) > self.max_file_size:
            if is_likely_binary(raw):
                found = named + self._scan_binary(rel_path, raw)
            else:  # a big text file (a bundle, a dump, a log): real key formats only, read in windows
                found = named + self._scan_large_text(rel_path, raw[:_LARGE_TEXT_BYTES].decode("utf-8", errors="ignore"))
            return found, 0, not found
        if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):  # PowerShell and Notepad love UTF-16
            text = raw.decode("utf-16", errors="ignore")
        elif is_likely_binary(raw) and not scan_binaries:
            found = named + self._scan_binary(rel_path, raw)
            return found, 0, not found
        else:
            text = raw.decode("utf-8", errors="ignore")
        if by_name and by_name.rule_id == "risky-env-file" and by_name.severity != "info" and _only_references(text):
            by_name.severity = "info"
            by_name.metadata["softened"] = "only references to a password manager or other variables"
        elif by_name and by_name.rule_id == "risky-env-file" and by_name.severity != "info" and _only_public_settings(text):
            by_name.severity = "info"
            by_name.metadata["softened"] = "only settings a web build shows every visitor anyway"
            by_name.message += " (only browser-public settings here, such as VITE_ or NEXT_PUBLIC_ ones)"
        findings, suppressed = self.scan_text(rel_path, text)
        return named + findings, suppressed, False

    def _scan_member(self, member_path: str, data: bytes) -> tuple[list[Finding], int]:
        """One file inside an archive gets the same checks as a file on disk."""
        inner = member_path.rsplit("!/", 1)[-1]
        named = check_file_name(inner) if self.risky_files_enabled else None
        found = [named] if named else []
        for f in found:
            f.file_path = member_path
        if self.is_metadata_path(inner):
            return found + [_relocate(f, member_path) for f in scan_metadata(inner, data)], 0
        if is_likely_binary(data):
            return found + [_relocate(f, member_path) for f in self._scan_binary(inner, data)], 0
        text_findings, suppressed = self.scan_text(member_path, data.decode("utf-8", errors="ignore"))
        return found + text_findings, suppressed

    def _scan_archive(self, raw: bytes, rel_path: str, depth: int = 0,
                      budget: list[int] | None = None) -> tuple[list[Finding], int, bool]:
        """Look inside zip, tar and gzip files: every member gets the same checks as a file, one nested archive deep.
        Member count, member size and the total unpacked size are capped, so a hostile archive cannot stall a scan."""
        findings: list[Finding] = []
        suppressed = 0
        budget = budget if budget is not None else [_MAX_UNPACKED_BYTES]  # shared with nested archives

        def visit(name: str, data: bytes) -> None:
            nonlocal suppressed
            member = f"{rel_path}!/{name}"
            if depth == 0 and is_archive_path(name) and _looks_like_archive(data):
                inner, sup, _ = self._scan_archive(data, member, depth + 1, budget)
                named = check_file_name(name) if self.risky_files_enabled else None
                if named:
                    named.file_path = member
                    findings.append(named)
                findings.extend(inner)
                suppressed += sup
                return
            f_list, sup = self._scan_member(member, data)
            findings.extend(f_list)
            suppressed += sup

        def read_capped(stream: Any) -> bytes | None:
            data = stream.read(min(_MAX_ARCHIVE_MEMBER_BYTES, budget[0]) + 1)
            if len(data) > _MAX_ARCHIVE_MEMBER_BYTES:
                return None  # bigger than a member may be, whatever its header said
            budget[0] -= len(data)
            return data

        stream = io.BytesIO(raw)
        try:
            if zipfile.is_zipfile(stream):
                with zipfile.ZipFile(stream, "r") as zf:
                    for count, info in enumerate(zf.infolist()):
                        if count >= _MAX_ARCHIVE_MEMBERS or budget[0] <= 0:
                            break
                        if info.is_dir() or info.file_size > _MAX_ARCHIVE_MEMBER_BYTES or info.flag_bits & 0x1:
                            continue  # folders, big members and encrypted members
                        with zf.open(info) as member:
                            data = read_capped(member)
                        if data is not None:
                            visit(info.filename, data)
                return findings, suppressed, False
            stream.seek(0)
            single = {b"\x1f\x8b": (lambda f: gzip.GzipFile(fileobj=f), ".gz"), b"BZh": (bz2.BZ2File, ".bz2"), b"\xfd7zXZ": (lzma.LZMAFile, ".xz")}
            opener = next((v for k, v in single.items() if raw.startswith(k)), None)
            if opener and not rel_path.lower().endswith((".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
                with opener[0](stream) as one:  # one compressed file: dump.sql.gz, access.log.bz2, backup.sql.xz
                    data = read_capped(one)
                if data is not None:
                    name = rel_path.rsplit("!/", 1)[-1].rsplit("/", 1)[-1]
                    inner = (name[:-len(opener[1])] if name.lower().endswith(opener[1]) else name) or "file"
                    visit(inner, data)
                    # The compressed file's own name was already judged: dump.sql.gz, not again as dump.sql.
                    findings[:] = [f for f in findings if f.checker != "risky-files"]
                return findings, suppressed, False
            with tarfile.open(fileobj=stream, mode="r:*") as tf:
                for count, member in enumerate(tf):
                    if count >= _MAX_ARCHIVE_MEMBERS or budget[0] <= 0:
                        break
                    if not member.isfile() or member.size > _MAX_ARCHIVE_MEMBER_BYTES:
                        continue
                    extracted = tf.extractfile(member)
                    if extracted is None:
                        continue
                    data = read_capped(extracted)
                    if data is not None:
                        visit(member.name, data)
                return findings, suppressed, False
        except (OSError, EOFError, zipfile.BadZipFile, zipfile.LargeZipFile, tarfile.TarError, NotImplementedError,
                RuntimeError, ValueError, lzma.LZMAError):
            return findings, suppressed, not findings

    def _brand_names_with_words(self, keys: list[str], words: dict[str, str]) -> str:
        """"Brand A ('word'), Brand B ('word')": a brand can count because of a word that does not look like its name."""
        out = []
        for k in keys:
            name, word = self.brands[k].display_name, words.get(k, "")
            flat_word, flat_name = re.sub(r"\W|_", "", word.lower()), re.sub(r"\W|_", "", name.lower())
            plain = not word or flat_name in flat_word or flat_word in flat_name
            out.append(name if plain else f"{name} (from '{word}')")
        return ", ".join(out)

    def _scan_brands(self, rel_path: str, lines: list[str]) -> tuple[list[Finding], int]:
        findings: list[Finding] = []
        suppressed = 0
        owner_brand = self.infer_brand_context(rel_path)

        # Track first occurrence of each brand across the entire file for file-level mixing
        file_brand_first_line: dict[str, tuple[int, str]] = {}
        brand_word: dict[str, str] = {}  # the word that made each brand count, so a report can say why

        for line_num, line in enumerate(lines, start=1):
            matched_brands: dict[str, int] = {}
            for key, brand in self.brands.items():
                for pat in brand.patterns:
                    m = pat.search(line)
                    if m:
                        matched_brands[key] = m.start() + 1
                        brand_word.setdefault(key, m.group(0).strip()[:40])
                        break

            if not matched_brands:
                continue

            # Record unsuppressed brand presence for file-level check
            for b_key in matched_brands:
                if b_key not in file_brand_first_line and not self._is_line_suppressed(
                    line, "brand-file-mixing"
                ):
                    file_brand_first_line[b_key] = (line_num, line.strip())

            # Rule 1: Same-line cross-brand contamination (2+ brands on the same line)
            if len(matched_brands) >= 2:
                rule_id = "brand-cross-contamination"
                if self._is_line_suppressed(line, rule_id):
                    suppressed += 1
                else:
                    names = self._brand_names_with_words(sorted(matched_brands), brand_word)
                    findings.append(
                        Finding(
                            checker="brand-separation",
                            rule_id=rule_id,
                            severity=self.cross_severity,
                            file_path=rel_path,
                            line_number=line_num,
                            column=min(matched_brands.values()),
                            message=f"Cross-brand contamination on same line ({names})",
                            snippet=line.strip(),
                            metadata={"brands": sorted(matched_brands)},
                        )
                    )

            # Rule 2: Foreign brand mentioned inside an owning brand's context
            if owner_brand:
                for b_key, col in sorted(matched_brands.items()):
                    if b_key == owner_brand:
                        continue
                    rule_id = f"brand-wrong-context:{b_key}"
                    if self._is_line_suppressed(line, rule_id):
                        suppressed += 1
                        continue
                    owner_name = self.brands[owner_brand].display_name
                    foreign_name = self.brands[b_key].display_name
                    findings.append(
                        Finding(
                            checker="brand-separation",
                            rule_id=rule_id,
                            severity=self.wrong_ctx_severity,
                            file_path=rel_path,
                            line_number=line_num,
                            column=col,
                            message=(
                                f"Brand '{foreign_name}' referenced inside "
                                f"'{owner_name}' context"
                            ),
                            snippet=line.strip(),
                            metadata={"owner_brand": owner_brand, "foreign_brand": b_key},
                        )
                    )

        # Rule 3: File-level brand mixing (different brands on different lines of the same file)
        if self.check_file_level_mixing and len(file_brand_first_line) >= 2:
            # Only emit file-level mixing if we didn't already report same-line cross-contamination
            # covering the exact same set of brands
            already_same_line = any(
                f.rule_id == "brand-cross-contamination"
                and set(f.metadata.get("brands", [])) == set(file_brand_first_line.keys())
                for f in findings
            )
            if not already_same_line:
                ordered = sorted(file_brand_first_line.items(), key=lambda kv: kv[1][0])
                second_line, second_snippet = ordered[1][1]
                names = self._brand_names_with_words([k for k, _ in ordered], brand_word)
                findings.append(
                    Finding(
                        checker="brand-separation",
                        rule_id="brand-file-mixing",
                        severity=self.cross_severity,
                        file_path=rel_path,
                        line_number=second_line,
                        column=1,
                        message=f"Multiple separate brands mixed in the same file ({names})",
                        snippet=second_snippet,
                        metadata={
                            "brands": [k for k, _ in ordered],
                            "lines": {k: pos[0] for k, pos in ordered},
                        },
                    )
                )

        return findings, suppressed

    def _match_ip(self, raw_ip: str) -> _CompiledCidrRule | None:
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            return None
        for safe_net in self.safe_networks:
            if addr.version == safe_net.version and addr in safe_net:
                return None
        for rule in self.cidr_rules:
            if addr.version == rule.network.version and addr in rule.network:
                return rule
        return None

    @staticmethod
    def _resolve_template_ip(candidate: str) -> str | None:
        """Turn a templated quad into a concrete probe address (templates -> 1), or None if not templated."""
        octets = candidate.split(".")
        if len(octets) != 4:
            return None
        probe: list[str] = []
        templated = False
        for octet in octets:
            if octet.isdigit():
                if int(octet) > 255:
                    return None
                probe.append(octet)
            else:
                templated = True
                probe.append("77")  # not .1: a router's own factory address is generic, the subnet is not
        return ".".join(probe) if templated else None

    def _is_benign_traversal(self, rel_path: str, line: str, match_start: int) -> bool:
        """True for sensitive paths reached through ../ inside test files (security test payloads)."""
        if not self.traversal_safe_globs or not matches_any_glob(rel_path, self.traversal_safe_globs):
            return False
        return line[:match_start].endswith("..")

    def _scan_homelab(self, rel_path: str, lines: list[str], text: str) -> tuple[list[Finding], int]:
        findings: list[Finding] = []
        suppressed = 0

        # Run each rule over the whole file once; only rules that hit are repeated per line.
        ipv4_hit = _IPV4_RE.search(text) is not None
        template_hit = _IPV4_TEMPLATE_RE.search(text) is not None
        ipv6_hit = (not self._only_ula or _ULA_HINT_RE.search(text) is not None) and any(self._match_ip(m.group(1)) for m in _IPV6_RE.finditer(text))
        hostname_rules = [r for r in self.hostname_rules if r.in_text(text)]
        path_rules = [r for r in self.path_rules if r.in_text(text)]
        if not (ipv4_hit or template_hit or ipv6_hit or hostname_rules or path_rules):
            return findings, suppressed
        made_here = _users_created(text) if path_rules else set()
        svg = rel_path.lower().endswith(".svg")

        for line_num, line in enumerate(lines, start=1):
            # 1. IPv4 CIDR checks
            for match in _IPV4_RE.finditer(line) if ipv4_hit else ():
                ip_str = match.group(1)
                rule = self._match_ip(ip_str)
                if rule is None or self._names_whole_range(rule, ip_str, line[match.end(1):]):
                    continue
                if _is_version_number(line, match.start(1), match.end(1)) or (svg and _in_svg_drawing(line, match.start(1))):
                    continue
                if self._is_line_suppressed(line, rule.rule_id):
                    suppressed += 1
                    continue
                severity = self._ip_severity(rule, ip_str)
                if rule.builtin and rule.rule_id == "homelab-lan-ip" and (
                        _is_large_pool(ip_str, line[match.end(1):]) or _example_words(line)):
                    severity = Severity.INFO.value  # a /16 pool for containers or VPN clients, or an address given as an example
                findings.append(
                    Finding(
                        checker="homelab-guard",
                        rule_id=rule.rule_id,
                        severity=severity,
                        file_path=rel_path,
                        line_number=line_num,
                        column=match.start(1) + 1,
                        message=f"{rule.message}: {ip_str}",
                        snippet=excerpt(line, match.start()),
                        metadata={"matched": ip_str, "cidr": str(rule.network), **({} if rule.builtin else {"own": True})},
                    )
                )

            # 1b. Templated private subnets (192.168.50.{host}, 192.168.50.X, ...)
            for match in _IPV4_TEMPLATE_RE.finditer(line) if template_hit else ():
                template = match.group(1)
                probe = self._resolve_template_ip(template)
                if probe is None:
                    continue
                rule = self._match_ip(probe)
                if rule is None:
                    continue
                if self._is_line_suppressed(line, rule.rule_id):
                    suppressed += 1
                    continue
                loose = sum(not o.isdigit() for o in template.split(".")) >= 2 or (  # 192.168.x.x says nothing
                    _in_docker_range(probe))  # 172.18.0.x: a Docker network
                findings.append(
                    Finding(
                        checker="homelab-guard",
                        rule_id=rule.rule_id,
                        severity=Severity.INFO.value if loose else self._ip_severity(rule, probe),
                        file_path=rel_path,
                        line_number=line_num,
                        column=match.start(1) + 1,
                        message=f"{rule.message} (templated subnet): {template}",
                        snippet=excerpt(line, match.start()),
                        metadata={"matched": template, "cidr": str(rule.network), "templated": True,
                                  **({} if rule.builtin else {"own": True})},
                    )
                )

            # 2. IPv6 ULA CIDR checks
            for match in _IPV6_RE.finditer(line) if ipv6_hit else ():
                ip_str = match.group(1)
                rule = self._match_ip(ip_str)
                if rule is None or self._names_whole_range(rule, ip_str, line[match.end(1):]):
                    continue
                if self._is_line_suppressed(line, rule.rule_id):
                    suppressed += 1
                    continue
                findings.append(
                    Finding(
                        checker="homelab-guard",
                        rule_id=rule.rule_id,
                        severity=self._ip_severity(rule, ip_str),
                        file_path=rel_path,
                        line_number=line_num,
                        column=match.start(1) + 1,
                        message=f"{rule.message}: {ip_str}",
                        snippet=excerpt(line, match.start()),
                        metadata={"matched": ip_str, "cidr": str(rule.network), **({} if rule.builtin else {"own": True})},
                    )
                )

            # 3. Tailscale / homelab hostname checks
            for hrule in hostname_rules:
                for match in hrule.pattern.finditer(line):
                    if self._is_line_suppressed(line, hrule.rule_id):
                        suppressed += 1
                        continue
                    # A rule may name the part to report, so its pattern can include the words around it.
                    part = "host" if "host" in hrule.pattern.groupindex and match.group("host") else 0
                    findings.append(
                        Finding(
                            checker="homelab-guard",
                            rule_id=hrule.rule_id,
                            severity=hrule.severity,
                            file_path=rel_path,
                            line_number=line_num,
                            column=match.start(part) + 1,
                            message=f"{hrule.message}: {match.group(part)}",
                            snippet=excerpt(line, match.start(part)),
                            metadata={"matched": match.group(part), **({} if hrule.builtin else {"own": True})},
                        )
                    )

            # 4. Homelab / sensitive local path checks
            for prule in path_rules:
                for match in prule.pattern.finditer(line):
                    if self._is_benign_traversal(rel_path, line, match.start()):
                        continue
                    if made_here and match.group(0).rstrip("/").rsplit("/", 1)[-1] in made_here:
                        continue  # the file creates this account itself, so the folder lives in a container or VM
                    if self._is_line_suppressed(line, prule.rule_id):
                        suppressed += 1
                        continue
                    findings.append(
                        Finding(
                            checker="homelab-guard",
                            rule_id=prule.rule_id,
                            severity=prule.severity,
                            file_path=rel_path,
                            line_number=line_num,
                            column=match.start() + 1,
                            message=f"{prule.message}: {match.group(0)}",
                            snippet=excerpt(line, match.start()),
                            metadata={"matched": match.group(0), **({} if prule.builtin else {"own": True})},
                        )
                    )

        if findings:
            _soften_samples(findings, lines, rel_path)

        # Fixtures and tests are full of invented addresses: keep them visible but non-blocking.
        if self.test_severity and findings and matches_any_glob(rel_path, self.test_globs):
            cap = _SEVERITY_ORDER.index(Severity.from_str(self.test_severity).value)
            for f in findings:
                if f.rule_id.startswith("yours-"):
                    continue  # your real details are a leak wherever they appear
                f.severity = _SEVERITY_ORDER[min(cap, _SEVERITY_ORDER.index(f.severity))]

        return findings, suppressed

    @staticmethod
    def _names_whole_range(rule: _CompiledCidrRule, ip_str: str, rest: str) -> bool:
        """True for "10.0.0.0/8" style text that names a standard range rather than a real network."""
        if ipaddress.ip_address(ip_str) == rule.network.network_address and (
                rest.startswith("-") or (rule.network.prefixlen <= 16 and not rest.startswith(("/", ":")))):
            return True  # "fc00::-fdff:ffff:..." or a bare "172.16.0.0" in a list of reserved ranges
        mask = re.match(r"/(255\.\d{1,3}\.\d{1,3}\.\d{1,3})\b", rest)
        if mask:  # 172.16.0.0/255.240.0.0
            try:
                rest = f"/{ipaddress.ip_network(f'0.0.0.0/{mask.group(1)}').prefixlen}"
            except ValueError:
                return False
        m = re.match(r"/(\d{1,3})(?!\d)", rest)
        return bool(m) and int(m.group(1)) == rule.network.prefixlen and (
            ipaddress.ip_address(ip_str) == rule.network.network_address
        )

    def _ip_severity(self, rule: _CompiledCidrRule, ip_str: str) -> str:
        addr = ipaddress.ip_address(ip_str)
        if rule.builtin and not rule.rule_id.startswith("yours-") and any(
            addr.version == net.version and addr in net for net in self.generic_networks
        ):
            return Severity.INFO.value
        return rule.severity
