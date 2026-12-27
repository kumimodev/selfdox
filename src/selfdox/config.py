"""Configuration loading, validation, and fingerprinting for selfdox v2."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from . import __version__


class ConfigError(ValueError):
    """Raised when configuration file cannot be loaded or is invalid."""


DEFAULT_EXCLUDE_GLOBS: list[str] = [
    ".git/**",
    ".selfdox/**",
    "node_modules/**",
    "target/**",
    "dist/**",
    "build/**",
    "__pycache__/**",
    ".venv/**",
    "venv/**",
    ".pytest_cache/**",
    ".mypy_cache/**",
    ".ruff_cache/**",
    "vendor/**",
    "**/node_modules/**",
    "**/__pycache__/**",
    "**/.venv/**",
    "**/site-packages/**",
    "*.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "poetry.lock",
    "uv.lock",
    "*.min.css",
    "*.pyc",
    "*.pyo",
    "*.png",
    "*.jpg",
    "*.jpeg",
    "*.gif",
    "*.webp",
    "*.ico",
    "*.woff",
    "*.woff2",
    "*.ttf",
    "*.otf",
    "*.pdf",
    "*.mp3",
    "*.mp4",
    "*.wav",
    "*.ogg",
]

DEFAULT_TEST_GLOBS: list[str] = [
    "tests/**",
    "test/**",
    "**/tests/**",
    "**/test/**",
    "**/__tests__/**",
    "**/test_*.py",
    "**/*_test.py",
    "**/*.test.*",
    "**/*.spec.*",
    "**/*_test.*",
    "**/testdata/**",
    "**/fixtures/**",
    "**/__mocks__/**",
    "**/mocks/**",
    "**/e2e/**",
    "**/*-test/**",
    "**/*-tests/**",
    "**/*_tests/**",
    "**/testing/**",
    "**/testutil/**",
    "**/tests.rs",
    "**/test.rs",
    "**/*.bats",
    ".github/workflows/*test*",
    ".github/workflows/*e2e*",
]

# Email domains treated as "personal" mailbox providers when found in git author/committer identities.
DEFAULT_PERSONAL_EMAIL_DOMAINS: list[str] = [
    "gmail.com",
    "googlemail.com",
    "outlook.com",
    "hotmail.com",
    "live.com",
    "yahoo.com",
    "icloud.com",
    "me.com",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "163.com",
]

# Case-insensitive patterns for AI-assistant attribution trailers in commit messages.
DEFAULT_AI_TRAILER_PATTERNS: list[str] = [
    r"(?im)^\s*co-authored-by:.*\b(?:claude|anthropic|copilot|chatgpt|openai|gemini|codex|cursor|aider)\b.*$",
    r"(?im)^\s*co-authored-by:.*@(?:anthropic\.com|openai\.com)\b.*$",
    r"(?im)^\s*(?:generated|created) (?:with|by) .*\b(?:claude|chatgpt|copilot|gemini)\b.*$",
]

# Public package registries and their well-known mirrors: downloading from them says nothing about you.
_PUBLIC_PACKAGE_HOSTS = (
    r"(?:npmjs\.org|npmjs\.com|yarnpkg\.com|npmmirror\.com|taobao\.org|pypi\.org|pythonhosted\.org|python\.org"
    r"|pytorch\.org|pyg\.org|anaconda\.org|anaconda\.com|nvidia\.com|github\.com|githubusercontent\.com|gitlab\.com"
    r"|bitbucket\.org|crates\.io|golang\.org|go\.dev|maven\.org|apache\.org|gradle\.org|google\.com|googleapis\.com"
    r"|jitpack\.io|jsr\.io|deno\.land|rubygems\.org|nuget\.org|packagist\.org|jsdelivr\.net|unpkg\.com|tuna\.tsinghua\.edu\.cn"
    r"|ustc\.edu\.cn|aliyun\.com|huaweicloud\.com|tencent\.com|douban\.com|cloudflare\.com|sourceforge\.net"
    r"|example\.(?:com|org|net)|localhost|verdaccio\.org"
    r"|aiinfra\.pkgs\.visualstudio\.com|openvinotoolkit\.org|intel\.com|amd\.com|microsoft\.com|azureedge\.net"
    r"|huggingface\.co|mozilla\.org|apple\.com)"
)
_GENERIC_HOST_LABELS = (
    r"example|metadata|docker|host|hosts|server|localhost|foo|bar|dev|test|app|home|homeassistant|raspberrypi|"
    r"cluster|registry|your-?[a-z-]*|my-?[a-z-]*|laptop|desktop|computer|pc|workstation|macbook|mbp|imac|nas|router|"
    r"openwrt|network|dhcp|firewall|wireless|system|uhttpd|luci|"  # OpenWrt's own name and its uci sections (dhcp.lan)
    r"truenas|lgwebostv|pihole|pi\.hole|homebridge|octopi|hassio"  # names devices and systems give themselves
)

# Account names that identify nobody: docs placeholders, CI runners, container and distro defaults.
PLACEHOLDER_USERS = (
    r"(?i:user(?:name|s|\d*)?|you|your[-_]?[a-z]*|the[-_]?user|user[-_]name|foo[a-z]*|me|my[-_]?[a-z]*|name|someone|somebody|example[-_a-z]*|test[a-z0-9_-]*|"
    r"foo|bar|baz|alice|bob|carol|john|jane|johndoe|janedoe|jdoe|jsmith|joe|hello|"
    r"runner(?:admin)?|ubuntu|debian|fedora|centos|arch|kali|vagrant|ec2-user|opc|azureuser|"
    r"node|app|web|www|docker|container|vscode|codespace|gitpod|coder|project|sandbox|jovyan|jupyterlab|galaxy|linuxbrew|circleci|travis|jenkins|"
    r"builder|build|ci|dev|developer|git|admin|administrator|root|guest|pi|steam|postgres|airflow|nonroot|deploy|deployer|[a-z]{2,}user|temp|tmp|tu[-_]?usuario|seu[-_]?usuario|usuario|utilisateur|votre[-_]?nom|benutzer(?:name)?|"
    r"httpd|nginx|apache|www-data|nobody|daemon|mysql|redis|mongodb|elasticsearch|grafana|prometheus|nextcloud|plex|"
    r"syncthing|transmission|deluge|jellyfin|homeassistant|hass|frappe|odoo|gitlab|gitea|minecraft|"
    r"public|default|shared|all users)"
)

DEFAULT_CONFIG: dict[str, Any] = {
    "version": 2,
    "general": {
        "max_file_size": 5_242_880,
        "ignore_marker": "selfdox:ignore",
        "drift_max_commits": 25,
        "drift_max_hours": 12,
        "exclude_globs": list(DEFAULT_EXCLUDE_GLOBS),
    },
    "oss": {
        "gitleaks": {"enabled": True, "severity": "error"},
        # Off by default: verification sends candidate secrets to the provider's API to test them.
        "trufflehog": {"enabled": False, "severity": "error", "only_verified": True},
        # Optional archive/binary stage; runs only when the trufflehog binary is on PATH.
        "trufflehog_archive": {"enabled": True, "severity": "error", "only_verified": False},
        # Linters are opt-in: style findings would bury real leaks.
        "ruff": {
            "enabled": False,
            "severity": "warning",
            "select": ["S", "FLY", "T20"],
            "error_prefixes": ["S"],
        },
        "semgrep": {"enabled": False, "severity": "warning", "configs": ["auto", "p/secrets"]},
        "biome": {"enabled": False, "severity": "warning"},
    },
    "secrets": {"enabled": True},
    "metadata": {"enabled": True},
    "pii": {"enabled": True},
    "code_privacy": {"enabled": True},
    "risky_files": {"enabled": True},
    "brand_separation": {
        "enabled": True,
        "cross_contamination_severity": "error",
        "wrong_context_severity": "error",
        "check_file_level_mixing": True,
        "repo_brand": None,
        "infer_repo_brand": True,  # a repo under a brand's own account (github.com/<brand>/...) belongs to that brand
        "allow_paths": [],
        # No brands by default: `selfdox init` or a private overlay defines yours.
        "brands": {},
    },
    "homelab_leaks": {
        "enabled": True,
        # Private addresses are hints, so they warn. Your own networks (see whoami.py) block.
        "cidrs": [
            {
                "cidr": cidr,
                "rule_id": rule_id,
                "severity": "warning",
                "message": message,
            }
            for cidr, rule_id, message in (
                ("192.168.0.0/16", "homelab-lan-ip", "Private network address"),
                ("10.0.0.0/8", "homelab-lan-ip", "Private network address"),
                ("172.16.0.0/12", "homelab-lan-ip", "Private network address"),
                ("100.64.0.0/10", "homelab-tailscale-ip", "Tailscale address"),
                ("fd00::/8", "homelab-ipv6-ula", "Private IPv6 address"),
            )
        ],
        "safe_cidrs": [
            "127.0.0.0/8",
            "fd00:ec2::254/128",  # the AWS metadata address, the same for everyone
            "fd7a:115c:a1e0::/128",  # Tailscale's address prefix written on its own, the same for everyone
            "0.0.0.0/8",
            "192.0.2.0/24",
            "198.51.100.0/24",
            "203.0.113.0/24",
            "::1/128",
            "::/128",
        ],
        # Factory-default subnets that millions of networks share: reported as info, never blocking.
        "generic_cidrs": [
            "192.168.0.0/24",
            "192.168.1.0/24",
            "10.0.0.0/24",
            "10.0.2.0/24",
            "10.96.0.0/16",
            "10.244.0.0/16",
            "172.17.0.0/16",
            "100.100.100.100/32", "100.100.100.200/32",  # Tailscale's own DNS and metadata addresses
            "100.101.102.103/32",  # Tailscale's public hello.ts.net demo node
            "100.64.0.0/28",  # the first addresses Headscale hands out, and the usual sample tailnet address
            "100.115.92.0/23",  # ChromeOS Android and Linux containers
            "192.168.2.1/32", "192.168.8.1/32", "192.168.100.1/32",  # router and modem factory addresses
            "10.5.0.2/32", "10.2.0.2/32", "10.64.0.1/32",  # NordVPN, Proton VPN and Mullvad give every customer these
            "172.16.42.1/32",  # postmarketOS phones over USB
            "fd00:a9fe:a9fe::/48", "fd00:ec2::/32",  # cloud metadata services over IPv6
            "10.8.0.0/24",  # OpenVPN and wg-easy default client network
            "10.13.13.0/24",  # the linuxserver.io WireGuard image's default network
            "10.66.66.0/24",  # the wireguard-install script's default network
            # Defaults that tools hand out to everyone, so they say nothing about your own network:
            "10.42.0.0/16", "10.43.0.0/16",  # k3s pods and services
            "10.1.0.0/16", "10.152.183.0/24",  # MicroK8s pods and services
            "10.88.0.0/16", "10.89.0.0/16",  # Podman's default and the networks it creates
            "192.168.49.0/24",  # minikube
            "192.168.56.0/24",  # VirtualBox host-only network (Vagrant)
            "192.168.65.0/24",  # Docker Desktop
            "192.168.99.0/24",  # Docker Toolbox / docker-machine
            "192.168.59.103/32",  # boot2docker's VM, the same for everyone
            "10.255.255.254/32",  # the DNS address WSL 2 gives every Linux install
            "192.168.122.0/24",  # libvirt
        ],
        # Findings in test files are capped at this severity (null = no cap).
        "test_severity": "info",
        "test_globs": list(DEFAULT_TEST_GLOBS),
        "hostnames": [
            {
                "rule_id": "homelab-tailnet-domain",
                "severity": "error",
                "requires": ".ts.net",
                "pattern": (
                    r"(?i)\b(?!(?:[a-z0-9-]+\.)?(?:example[a-z-]*|your-?[a-z-]*|my-?[a-z-]*|[a-z-]*tailnet[a-z-]*|tailxxx[a-z0-9]*|"
                    r"tail0{4,}|tail0*12345?6?7?8?|tail(?:abcd|dead|beef|cafe|f00)[0-9a-f]*|tails?-scales?|acme-[a-z]+|foo-bar|"
                    r"yak-bebop|pango-lin)\.ts\.net)"
                    r"(?:[a-z0-9-]+\.)?(?:tail[0-9a-f]{4,8}|(?![a-z]+-names?\.ts\.net|user-|[a-z-]*x{3})[a-z]{3,}-[a-z]{3,})\.ts\.net\b"
                ),
                "message": "Tailscale hostname",
            },
            {
                "rule_id": "homelab-local-domain",
                "requires": [".local", ".lan", ".home.arpa", ".internal"],
                "severity": "warning",
                # Only when used as an address (scheme, user@ or :port) so `threading.local` never matches.
                "pattern": (
                    r"(?i)(?:(?<=://)|(?<=@))(?!(?:" + _GENERIC_HOST_LABELS + r")\.)"
                    r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*(?<!\.svc\.cluster)\.(?:local|lan|home\.arpa|internal|localdomain)\b(?!\s*\(|\.example\.)"
                    r"|\b(?!(?:" + _GENERIC_HOST_LABELS + r"|self|this|cls|ctx|obj|config|settings|args|opts|options|props)\.)"
                    r"[a-z0-9][a-z0-9-]*\.(?:lan|home\.arpa)\b(?=:[\d/~]|/|\s|$|[\"'`])"
                ),
                "message": "Internal hostname",
            },
            {
                "rule_id": "homelab-shell-prompt",
                "requires": ["@"],
                "severity": "warning",
                # A pasted terminal prompt, `alice@alices-mbp:~/code$`, shows a login name and a computer name.
                # Container ids, cloud defaults and placeholder names are skipped.
                "pattern": (
                    r"(?<![\w.@/-])(?P<host>(?!(?:" + PLACEHOLDER_USERS + r")@)[a-z_][a-z0-9_.-]{0,31}"
                    r"@(?!(?:" + _GENERIC_HOST_LABELS + r"|[0-9a-f]{12}|ip-[\d-]+|hostname|machine|box|vm|ubuntu|debian"
                    r"|raspberry|codespaces-\w+|buildkitsandbox|runner|localhost\.localdomain)(?:[:\s]))"
                    r"[A-Za-z0-9][A-Za-z0-9-]{0,62})(?::(?:~|/)[^\s$#%]{0,200}\s?[$#%]|\s(?:~|/)?[^\s$#%@]{0,200}\s%)(?=\s|$)"
                ),
                "message": "Pasted shell prompt with a login name and computer name",
            },
            {
                "rule_id": "work-tool-link",
                "requires": ["slack.com", "atlassian.net", "sharepoint.com", "service-now.com", "zendesk.com", "force.com",
                             "monday.com", "zoom.us", "linear.app"],
                "severity": "warning",
                # Links that only work inside a company: a Slack message, a Jira ticket, a SharePoint file, a
                # company Zoom room. Community Slack invites and help pages are not matched.
                "pattern": (
                    r"(?i)(?<![\w.-])(?:https?://)?(?P<host>(?!(?:www|app|api|status|support|help|docs|developer|community"
                    r"|join|us\d+web|example|contoso|fabrikam|your[a-z0-9-]*|my[a-z0-9-]*|company|tenant|workspace|team|xxx+)\.)"
                    r"[a-z0-9][a-z0-9-]*(?:\.slack\.com(?=/archives/)|\.atlassian\.net(?=/(?:browse|wiki|jira)/)"
                    r"|(?:-my)?\.sharepoint\.com(?=/)|\.service-now\.com\b|\.zendesk\.com(?=/agent/)|\.lightning\.force\.com\b"
                    r"|\.my\.salesforce\.com\b|\.monday\.com(?=/boards/)|\.zoom\.us(?=/[jw]/))"
                    r"|linear\.app/(?!(?:your|my|example|team|workspace)[a-z0-9-]*/)[a-z0-9-]+(?=/issue/))"
                ),
                "message": "Link to a company's own work tool, which names where you work",
            },
            {
                "rule_id": "work-package-server",
                "requires": ["resolved", "index-url", "registry", "tarball", "_authToken", "RegistryServer"],
                "severity": "warning",
                # Where a lock file or package setting downloads from. Public registries and mirrors are fine; a
                # company's own server (npm.acme.com, acme.jfrog.io) names the employer.
                "pattern": (
                    r"(?i)(?:\"resolved\"\s*:\s*\"|\bresolved\s+\"|\btarball:\s*|--(?:extra-)?index-url[=\s]+"
                    r"|^\s*(?:extra-)?index-url\s*=\s*[\"']?|\bregistry\s*=\s*[\"']?|\bregistry\s+(?=[\"']https?:)[\"']|\bnpmRegistryServer\s*:\s*[\"']?|^\s*(?=//[^/\s]+/:_auth))"
                    r"(?:https?:)?//(?:[^/@\s\"']+@)?"
                    r"(?!(?:[a-z0-9-]+\.)*" + _PUBLIC_PACKAGE_HOSTS + r"(?:[:/\"'\s]|$))"
                    r"(?P<host>[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)*\.[a-z]{2,})(?=[:/\"'\s]|$)"
                ),
                "message": "Private package server, which names where you work",
            },
        ],
        # Test files may embed path-traversal payloads (e.g. "x/../../etc/shadow") as security fixtures.
        "traversal_safe_globs": list(DEFAULT_TEST_GLOBS),
        "paths": [
            {
                "rule_id": "homelab-local-path",
                "requires": ["/home/", "/Users/"],
                "severity": "warning",
                # A real person's home directory, minus placeholder names and shared/container accounts.
                "pattern": (
                    r"(?<![\w.)\]}~*-])/(?:home|Users)/(?!(?:" + PLACEHOLDER_USERS + r")(?:/|\b(?![-_.\w])))"
                    r"[A-Za-z][A-Za-z0-9._-]{1,31}(?=/[\w.@+-])"
                ),
                "message": "Personal home directory path",
            },
            {
                "rule_id": "homelab-windows-user-path",
                "requires": [":\\Users", ":\\\\Users", ":/Users"],
                "severity": "warning",
                "pattern": (
                    r"(?<![\w])[A-Za-z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)(?!(?:" + PLACEHOLDER_USERS + r")(?:[\\/]|\b))"
                    r"[A-Za-z0-9][A-Za-z0-9._-]{0,31}(?=[\\/])"
                ),
                "message": "Personal Windows profile path",
            },
        ],
    },
    "git_identity": {
        "enabled": True,
        "max_commits": 5000,
        "personal_email_domains": list(DEFAULT_PERSONAL_EMAIL_DOMAINS),
        # Identities matching these globs (fnmatch, case-insensitive, against the email) are never flagged
        "allowed_emails": ["*@example.com", "*@example.org", "*@example.net"],
        # Extra patterns (regex, matched against "Name <email>") that must never appear in history
        "blocked_patterns": [],
        "local_domain_suffixes": [".local", ".lan", ".internal", ".localdomain", ".home.arpa", ".ts.net"],
        "ai_trailer_patterns": list(DEFAULT_AI_TRAILER_PATTERNS),
        "severity": {
            # Many people publish under a personal address on purpose, so this informs, not blocks.
            "personal_email": "warning",
            "local_domain": "error",
            "cross_brand": "error",
            "blocked": "error",
            "ai_trailer": "info",
        },
    },
}


@dataclass
class Config:
    """Validated runtime configuration."""

    raw: dict[str, Any] = field(default_factory=dict)
    source_path: str | None = None
    overlay_paths: list[str] = field(default_factory=list)

    @property
    def general(self) -> dict[str, Any]:
        return self.raw.get("general", {})

    @property
    def oss(self) -> dict[str, Any]:
        return self.raw.get("oss", {})

    @property
    def brand_separation(self) -> dict[str, Any]:
        return self.raw.get("brand_separation", {})

    @property
    def homelab_leaks(self) -> dict[str, Any]:
        return self.raw.get("homelab_leaks", {})

    @property
    def git_identity(self) -> dict[str, Any]:
        return self.raw.get("git_identity", {})

    @property
    def exclude_globs(self) -> list[str]:
        return list(self.general.get("exclude_globs", DEFAULT_EXCLUDE_GLOBS))

    @property
    def max_file_size(self) -> int:
        return int(self.general.get("max_file_size", 5_242_880))

    @property
    def ignore_marker(self) -> str:
        return str(self.general.get("ignore_marker", "selfdox:ignore"))

    @property
    def drift_max_commits(self) -> int:
        return int(self.general.get("drift_max_commits", 25))

    @property
    def drift_max_hours(self) -> float:
        return float(self.general.get("drift_max_hours", 12))

    def rules_fingerprint(self) -> str:
        """Stable SHA-256 fingerprint of custom rule definitions for cache invalidation."""
        relevant = {
            "engine": __version__,
            "secrets": self.raw.get("secrets", {}),
            "metadata": self.raw.get("metadata", {}),
            "pii": self.raw.get("pii", {}),
            "code_privacy": self.raw.get("code_privacy", {}),
            "risky_files": self.raw.get("risky_files", {}),
            "max_file_size": self.max_file_size,
            "brand_separation": self.brand_separation,
            "homelab_leaks": self.homelab_leaks,
            "git_identity": self.git_identity,
            "ignore_marker": self.ignore_marker,
        }
        canonical = json.dumps(relevant, sort_keys=True, ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(canonical).hexdigest()[:24]


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = {}
    for key, val in base.items():
        if isinstance(val, dict):
            merged[key] = _deep_merge(val, {})
        elif isinstance(val, list):
            merged[key] = list(val)
        else:
            merged[key] = val
    for key, val in override.items():
        if isinstance(val, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], val)
        else:
            merged[key] = val
    return merged


PRIVATE_CONFIG_ENV = "SELFDOX_PRIVATE_CONFIG"
REPO_LOCAL_OVERLAY_NAME = ".selfdox.yaml"


def _read_yaml_mapping(path: Path) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise ConfigError(f"Failed to parse config {path}: {exc}") from exc
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ConfigError(f"Config root must be a YAML mapping: {path}")
    return parsed


def _get_path(data: dict[str, Any], dotted: str) -> tuple[dict[str, Any], str] | None:
    node: Any = data
    parts = dotted.split(".")
    for part in parts[:-1]:
        node = node.get(part) if isinstance(node, dict) else None
        if not isinstance(node, dict):
            return None
    return node, parts[-1]


def _extend_overlay(base: dict[str, Any], overlay: dict[str, Any]) -> dict[str, Any]:
    """Merge an *additive* overlay: mappings merge recursively, lists are appended, scalars override.

    An overlay may list dotted keys under a top-level ``replace:`` sequence
    (e.g. ``brand_separation.brands``) to replace that value instead of extending it.
    """
    overlay = dict(overlay)
    replace_keys = [str(k) for k in (overlay.pop("replace", None) or [])]
    merged = _deep_merge(base, {})

    def _merge(dst: dict[str, Any], src: dict[str, Any]) -> None:
        for key, val in src.items():
            cur = dst.get(key)
            if isinstance(val, dict) and isinstance(cur, dict):
                _merge(cur, val)
            elif isinstance(val, list) and isinstance(cur, list):
                cur.extend(item for item in val if item not in cur)
            else:
                dst[key] = val

    _merge(merged, overlay)
    for dotted in replace_keys:
        src_loc = _get_path(overlay, dotted)
        dst_loc = _get_path(merged, dotted)
        if src_loc and dst_loc and src_loc[1] in src_loc[0]:
            dst_loc[0][dst_loc[1]] = src_loc[0][src_loc[1]]
    return merged


def default_private_config_path() -> Path:
    return Path.home() / ".config" / "selfdox" / "private-rules.yaml"


def _existing_private_config() -> Path | None:
    """The default file, or the one written before the project was renamed from PortfolioGuard."""
    old = Path.home() / ".config" / "portfolioguard" / "private-rules.yaml"
    return next((p for p in (default_private_config_path(), old) if p.is_file()), None)


def resolve_private_config_path(explicit_path: str | Path | None = None) -> Path | None:
    """Resolve the private overlay: explicit argument, environment, then the default location.

    ``none`` disables the overlay. The default location is optional; a named file must exist.
    """
    raw = str(explicit_path) if explicit_path else os.environ.get(PRIVATE_CONFIG_ENV, "")
    if raw.strip().lower() == "none":
        return None
    if not raw:
        found = _existing_private_config()
        return found.resolve() if found else None
    p = Path(raw).expanduser()
    if not p.is_file():
        raise ConfigError(f"Private config file not found: {p}")
    return p.resolve()


def repo_private_config_path(repo_root: Path) -> Path | None:
    """``.git/selfdox.yaml``, also for worktrees and submodules where ``.git`` is a pointer file."""
    git = repo_root / ".git"
    if git.is_dir():
        return git / "selfdox.yaml"
    if git.is_file():
        line = git.read_text(encoding="utf-8", errors="replace").strip()
        if line.startswith("gitdir:"):
            target = Path(line[7:].strip())
            return (target if target.is_absolute() else repo_root / target) / "selfdox.yaml"
    return None


def resolve_config_path(explicit_path: str | Path | None = None, repo_root: Path | None = None) -> Path | None:
    """Resolve config path in priority order:

    1. Explicit `--config` argument (must exist if provided)
    2. `SELFDOX_CONFIG` environment variable
    3. `<repo_root>/custom-rules.yaml` or `<repo_root>/.selfdox.yaml`
    4. `~/.config/selfdox/rules.yaml`

    Otherwise the built-in defaults apply, so a source checkout behaves exactly like an install.
    """
    if explicit_path is not None:
        p = Path(explicit_path).expanduser()
        if not p.exists():
            raise ConfigError(f"Config file not found: {p}")
        return p.resolve()

    env_path = os.environ.get("SELFDOX_CONFIG")
    if env_path:
        p = Path(env_path).expanduser()
        if not p.exists():
            raise ConfigError(f"SELFDOX_CONFIG file not found: {p}")
        return p.resolve()

    candidates: list[Path] = []
    if repo_root is not None:
        candidates.extend(
            [
                repo_root / "custom-rules.yaml",
                repo_root / ".selfdox.yaml",
            ]
        )
    candidates.append(Path.home() / ".config" / "selfdox" / "rules.yaml")

    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def load_config(
    explicit_path: str | Path | None = None,
    repo_root: Path | None = None,
    repo_brand_override: str | None = None,
    private_config: str | Path | None = None,
    detect_self: bool = False,
) -> Config:
    """Load and validate selfdox YAML configuration.

    After the base config is resolved, two additive overlays are applied (lists extend, see
    ``_extend_overlay``): the repo-local ``.selfdox.yaml`` (if it is not itself the base) and
    the private rules file given by ``private_config`` or ``SELFDOX_PRIVATE_CONFIG``. The private
    file is meant to live OUTSIDE the repository and hold personal brand / homelab identifiers.
    """
    resolved = resolve_config_path(explicit_path=explicit_path, repo_root=repo_root)
    if resolved is None:
        merged = _deep_merge(DEFAULT_CONFIG, {})
        source_path = None
    else:
        try:
            text = resolved.read_text(encoding="utf-8")
            parsed = yaml.safe_load(text)
        except (OSError, yaml.YAMLError) as exc:
            raise ConfigError(f"Failed to parse config {resolved}: {exc}") from exc

        if parsed is None:
            parsed = {}
        if not isinstance(parsed, dict):
            raise ConfigError(f"Config root must be a YAML mapping: {resolved}")

        # Keep user-provided lists intact (e.g. brand definitions) while merging top-level defaults
        merged = _deep_merge(DEFAULT_CONFIG, parsed)
        if "brand_separation" in parsed and "brands" in (parsed["brand_separation"] or {}):
            merged["brand_separation"]["brands"] = parsed["brand_separation"]["brands"]
        if "homelab_leaks" in parsed:
            hl = parsed["homelab_leaks"] or {}
            for key in ("cidrs", "safe_cidrs", "generic_cidrs", "hostnames", "paths"):
                if key in hl:
                    merged["homelab_leaks"][key] = hl[key]
        source_path = str(resolved)

    overlays: list[Path] = []
    if repo_root is not None:
        local = repo_root / REPO_LOCAL_OVERLAY_NAME
        if local.is_file() and (resolved is None or local.resolve() != resolved):
            overlays.append(local.resolve())
    private = resolve_private_config_path(private_config)
    if private is not None:
        overlays.append(private)
        # Per-project private settings live inside .git, so they can never be committed by accident.
        in_git = repo_private_config_path(repo_root) if repo_root is not None else None
        if in_git is not None and in_git.is_file():
            overlays.append(in_git)
    for overlay_path in overlays:
        merged = _extend_overlay(merged, _read_yaml_mapping(overlay_path))
    applied = [str(p) for p in overlays]
    if detect_self:
        from .whoami import identity_overlay, quick_identity

        merged = _extend_overlay(merged, identity_overlay(quick_identity()))

    if (repo_brand_override is None and repo_root is not None and not merged["brand_separation"].get("repo_brand")
            and merged["brand_separation"].get("infer_repo_brand", True)):
        guessed = _brand_from_remote(repo_root, merged["brand_separation"].get("brands") or {})
        if guessed:
            merged["brand_separation"]["repo_brand"] = guessed
            merged["brand_separation"]["repo_brand_source"] = "remote"
    if repo_brand_override is not None:
        if repo_brand_override.lower() in ("none", "neutral", ""):
            merged["brand_separation"]["repo_brand"] = None
        else:
            merged["brand_separation"]["repo_brand"] = repo_brand_override.lower()

    _validate_config(merged)
    _validate_rules(merged)
    return Config(raw=merged, source_path=source_path, overlay_paths=applied)


def _brand_from_remote(repo_root: Path, brands: dict[str, Any]) -> str | None:
    """The brand whose patterns match the account that owns the repo (github.com/<owner>/...), if exactly one does.

    A repo under a brand's own account belongs to that brand: its own names are not leaks there, and every other
    brand's are."""
    import subprocess

    try:
        url = subprocess.run(["git", "-C", str(repo_root), "remote", "get-url", "origin"], capture_output=True,
                             text=True, timeout=10).stdout.strip()
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"[:/]([^/:]+)/([^/]+?)(?:\.git)?/?$", url)
    if not url or not m:
        return None
    owner = m.group(1)
    hits = []
    for key, bdef in brands.items():
        for pat in (bdef or {}).get("patterns") or []:
            try:
                if re.search(pat, owner):
                    hits.append(key)
                    break
            except re.error:
                continue
    return hits[0] if len(hits) == 1 else None


def _validate_config(cfg: dict[str, Any]) -> None:
    if not isinstance(cfg.get("general"), dict):
        raise ConfigError("'general' section must be a mapping")
    if not isinstance(cfg.get("brand_separation"), dict):
        raise ConfigError("'brand_separation' section must be a mapping")
    if not isinstance(cfg.get("homelab_leaks"), dict):
        raise ConfigError("'homelab_leaks' section must be a mapping")

    brands = cfg["brand_separation"].get("brands") or {}
    if not isinstance(brands, dict):
        raise ConfigError("'brand_separation.brands' must be a mapping")
    repo_brand = cfg["brand_separation"].get("repo_brand")
    if repo_brand is not None and repo_brand not in brands:
        valid = ", ".join(sorted(brands.keys()))
        raise ConfigError(f"Unknown repo_brand '{repo_brand}'. Valid brands: {valid}")


def _validate_rules(cfg: dict[str, Any]) -> None:
    """Turn a typo in a regex or CIDR into a config error (exit 2) instead of a traceback."""
    hl = cfg["homelab_leaks"]
    patterns: list[tuple[str, Any]] = []
    for section in ("hostnames", "paths"):
        for item in hl.get(section) or []:
            if not isinstance(item, dict) or "pattern" not in item:
                raise ConfigError(f"homelab_leaks.{section}: every rule needs a 'pattern'")
            patterns.append((f"homelab_leaks.{section}", item["pattern"]))
    for key, brand in (cfg["brand_separation"].get("brands") or {}).items():
        if not isinstance(brand, dict):
            raise ConfigError(f"brand_separation.brands.{key} must be a mapping")
        patterns += [(f"brand_separation.brands.{key}", p) for p in brand.get("patterns") or []]
    gi = cfg.get("git_identity") or {}
    for section in ("blocked_patterns", "ai_trailer_patterns"):
        patterns += [(f"git_identity.{section}", p) for p in gi.get(section) or []]
    for where, pattern in patterns:
        try:
            re.compile(str(pattern))
        except re.error as exc:
            raise ConfigError(f"{where}: invalid regex {pattern!r}: {exc}") from exc
    networks = [item.get("cidr") for item in hl.get("cidrs") or []]
    networks += [*(hl.get("safe_cidrs") or []), *(hl.get("generic_cidrs") or [])]
    for net in networks:
        try:
            ipaddress.ip_network(str(net), strict=False)
        except ValueError as exc:
            raise ConfigError(f"homelab_leaks: invalid network {net!r}: {exc}") from exc
