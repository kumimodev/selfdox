"""SSH public keys: safe to publish as keys, but they still identify you.

GitHub shows the public keys of every account (github.com/<name>.keys), so a key in an anonymous project can be
matched to an account. The comment after the key is usually user@machine.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import re
import struct
from collections.abc import Iterator
from dataclasses import dataclass

_TYPES = ("ssh-ed25519", "ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
          "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com")
KEY_RE = re.compile(
    r"(?<![\w-])(" + "|".join(re.escape(t) for t in _TYPES) + r")\s+(AAAA[A-Za-z0-9+/]{40,8000}={0,3})(?![A-Za-z0-9+/=])"
    r"(?:[ \t]+([^\s\"'`<>,;\]\[{}]{1,100}))?"
)
_USER_AT_HOST = re.compile(r"^([A-Za-z_][\w.-]{0,31})@([A-Za-z0-9][\w.-]{0,62})$")
_EMAIL_HOST = re.compile(r"(?i)\.(?:com|net|org|io|dev|me|co|edu|gov|app|uk|de|fr|jp|cn|sg|my|au|ca|info|xyz)$")
GENERIC_USERS = frozenset({
    "root", "admin", "administrator", "user", "ubuntu", "pi", "deploy", "deployer", "git", "ec2-user", "vagrant", "core",
    "debian", "centos", "fedora", "ansible", "jenkins", "runner", "build", "ci", "test", "demo", "example", "you",
    "your_email", "your-email", "youremail", "me", "username", "name", "foo", "bar", "nixos", "arch", "docker",
})
GENERIC_HOSTS = frozenset({
    "localhost", "host", "hostname", "example", "example.com", "example.org", "server", "machine", "computer",
    "laptop", "desktop", "workstation", "pc", "mac", "macbook", "my-laptop", "mylaptop", "domain", "domain.com",
    "email.com", "mail.com", "users.noreply.github.com", "github.com",
})
# Keys shipped publicly on purpose: they identify nobody.
_PUBLIC_KEYS = frozenset({
    # Vagrant's well-known insecure key
    "SHA256:1M4RzhMyWuFS/86uPY/ce2prh/dVTHW7iD2RhpquOZA", "SHA256:WkvqjnyPAeC0cbPErYiGP9vqHdgL1MqqvPdIe3lvHgI",
})


@dataclass(frozen=True)
class SshKey:
    kind: str
    fingerprint: str
    start: int
    end: int
    user: str | None
    host: str | None
    email: str | None
    label: str = ""


def fingerprint(blob: bytes) -> str:
    """The SHA256 fingerprint that ssh-keygen -l and GitHub's settings page show."""
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def _valid(kind: str, blob: bytes) -> bool:
    """A real key starts with its own type name. Placeholders and cut-off examples do not decode to that."""
    if len(blob) < 4 + len(kind):
        return False
    size = struct.unpack(">I", blob[:4])[0]
    if size != len(kind) or blob[4:4 + size] != kind.encode():
        return False
    if kind == "ssh-ed25519" and len(blob) != 51:  # name, then exactly one 32-byte key
        return False
    tail = blob[4 + size:]
    return len(set(tail)) >= 16  # filler such as xxxx… or AAAA… is not a key


def find_keys(line: str) -> Iterator[SshKey]:
    if "AAAA" not in line:
        return
    for m in KEY_RE.finditer(line):
        kind, body, comment = m.group(1), m.group(2), m.group(3)
        try:
            blob = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if not _valid(kind, blob):
            continue
        fp = fingerprint(blob)
        if fp in _PUBLIC_KEYS:
            continue
        user = host = email = None
        who = _USER_AT_HOST.match(comment or "")
        if who:
            u, h = who.group(1), who.group(2).rstrip(".").lower()
            if _EMAIL_HOST.search(h) and not h.endswith((".local", ".lan", ".home", ".internal")):
                email = None if h in GENERIC_HOSTS or u.lower() in GENERIC_USERS else f"{u}@{h}".lower()
            else:
                user = None if u.lower() in GENERIC_USERS else u
                host = None if h in GENERIC_HOSTS or h.split(".")[0] in GENERIC_HOSTS else h
        yield SshKey(kind, fp, m.start(), m.end(), user, host, email, comment if (user or host or email) else "")
