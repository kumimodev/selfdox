"""Keys that signed your commits. A signature names its key, and GitHub shows which account each signing key is on.

Read straight from the raw commits (git rev-list --header): no gpg, no network.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import struct
import subprocess
import tempfile
from collections import Counter
from collections.abc import Iterator
from pathlib import Path

from .ssh_keys import fingerprint

# GitHub signs commits made on its website with its own key: those say nothing about you.
_GITHUB_WEB_FLOW = frozenset({"4AEE18F83AFDEB23", "B5690EEEBB952194"})


def _string(data: bytes, at: int) -> tuple[bytes, int]:
    size = struct.unpack(">I", data[at:at + 4])[0]
    return data[at + 4:at + 4 + size], at + 4 + size


def ssh_signer(armored: str) -> str | None:
    """The fingerprint of the key in an SSH signature (ssh-keygen -Y sign, git's gpg.format=ssh)."""
    body = "".join(line.strip() for line in armored.splitlines() if line.strip() and "SSH SIGNATURE" not in line)
    try:
        blob = base64.b64decode(body, validate=True)
        if not blob.startswith(b"SSHSIG"):
            return None
        key, _ = _string(blob, 10)  # magic (6) and version (4) come first
        return fingerprint(key) if key else None
    except (binascii.Error, ValueError, struct.error):
        return None


def _subpackets(data: bytes) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at < len(data):
        first = data[at]
        if first < 192:
            size, at = first, at + 1
        elif first < 255:
            size, at = ((first - 192) << 8) + data[at + 1] + 192, at + 2
        else:
            size, at = struct.unpack(">I", data[at + 1:at + 5])[0], at + 5
        if size == 0 or at + size > len(data):
            return
        yield data[at] & 0x7F, data[at + 1:at + size]
        at += size


def pgp_signer(armored: str) -> str | None:
    """The long key ID (16 hex digits) that made an OpenPGP signature."""
    lines = armored.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if not line.strip()) + 1  # armor headers end at a blank line
    except StopIteration:
        start = 1
    body = "".join(line.strip() for line in lines[start:] if line.strip() and not line.startswith(("=", "-----")))
    try:
        data = base64.b64decode(body, validate=True)
        tag = data[0]
        if tag & 0x40:  # new packet format
            first = data[1]
            at = 2 if first < 192 else 3 if first < 224 else 6
        else:
            at = 1 + (1, 2, 4, 0)[tag & 0x03]
        if data[at] not in (4, 5):
            return None
        hashed = struct.unpack(">H", data[at + 4:at + 6])[0]
        area = data[at + 6:at + 6 + hashed]
        rest = at + 6 + hashed
        unhashed = data[rest + 2:rest + 2 + struct.unpack(">H", data[rest:rest + 2])[0]]
        found = None
        for kind, value in [*_subpackets(area), *_subpackets(unhashed)]:
            if kind == 33 and len(value) >= 21:
                return value[-8:].hex().upper()  # issuer fingerprint: its last 8 bytes are the long key ID
            if kind == 16 and len(value) == 8:
                found = value.hex().upper()
        return found
    except (binascii.Error, ValueError, IndexError, struct.error):
        return None


def signing_keys(repo: Path, mine: set[str], revs: tuple[str, ...] = ("--all",)) -> tuple[Counter[str], Counter[str]]:
    """(SSH key fingerprints, PGP long key IDs) that signed commits committed by one of your email addresses."""
    ssh: Counter[str] = Counter()
    pgp: Counter[str] = Counter()
    with tempfile.TemporaryFile() as errors, subprocess.Popen(
        ["git", "-C", str(repo), "rev-list", "--header", *revs], stdout=subprocess.PIPE, stderr=errors,
    ) as proc:
        pending = b""
        for chunk in iter(lambda: proc.stdout.read(1 << 16) if proc.stdout else b"", b""):
            pending += chunk
            *done, pending = pending.split(b"\0")
            for raw in done:
                _one(raw.decode("utf-8", "replace"), mine, ssh, pgp)
        if pending.strip():
            _one(pending.decode("utf-8", "replace"), mine, ssh, pgp)
    return ssh, pgp


def _one(commit: str, mine: set[str], ssh: Counter[str], pgp: Counter[str]) -> None:
    if "gpgsig" not in commit:
        return
    committer = ""
    signature: list[str] = []
    in_sig = False
    for line in commit.split("\n"):
        if not line.strip() and not in_sig:
            break  # the message starts
        if line.startswith(("gpgsig ", "gpgsig-sha256 ")):
            in_sig = True
            signature.append(line.split(" ", 1)[1])
        elif in_sig and line.startswith(" "):
            signature.append(line[1:])
        else:
            in_sig = False
            if line.startswith("committer "):
                committer = line[line.find("<") + 1:line.find(">")].lower()
    if not signature or (mine and committer not in mine):
        return
    armored = "\n".join(signature)
    if "SSH SIGNATURE" in armored:
        key = ssh_signer(armored)
        if key:
            ssh[key] += 1
    elif "PGP SIGNATURE" in armored:
        key = pgp_signer(armored)
        if key and key not in _GITHUB_WEB_FLOW:
            pgp[key] += 1


def _packets(data: bytes) -> Iterator[tuple[int, bytes]]:
    at = 0
    while at < len(data) and data[at] & 0x80:
        head = data[at]
        if head & 0x40:  # new format
            tag, first = head & 0x3F, data[at + 1]
            if first < 192:
                size, at = first, at + 2
            elif first < 224:
                size, at = ((first - 192) << 8) + data[at + 2] + 192, at + 3
            elif first == 255:
                size, at = struct.unpack(">I", data[at + 2:at + 6])[0], at + 6
            else:
                return  # partial lengths do not occur in key blocks
        else:
            tag, kind = (head >> 2) & 0x0F, head & 0x03
            width = (1, 2, 4, 0)[kind]
            if not width:
                return
            size = int.from_bytes(data[at + 1:at + 1 + width], "big")
            at += 1 + width
        if at + size > len(data):
            return
        yield tag, data[at:at + size]
        at += size


def public_key_block(armored: str) -> tuple[list[str], list[str]]:
    """(long key IDs of the key and its subkeys, user IDs such as 'Ann Lee <ann@example.org>') in an armored block."""
    lines = armored.splitlines()
    try:
        start = next(i for i, line in enumerate(lines) if not line.strip()) + 1
    except StopIteration:
        return [], []
    body = "".join(line.strip() for line in lines[start:] if line.strip() and not line.startswith(("=", "-----")))
    try:
        data = base64.b64decode(body, validate=True)
    except (binascii.Error, ValueError):
        return [], []
    ids: list[str] = []
    uids: list[str] = []
    try:
        for tag, packet in _packets(data):
            if tag in (6, 14) and packet[:1] == b"\x04":
                # OpenPGP v4 defines the fingerprint as SHA-1: an identifier here, not a security check.
                digest = hashlib.sha1(b"\x99" + struct.pack(">H", len(packet)) + packet, usedforsecurity=False)
                ids.append(digest.hexdigest()[-16:].upper())
            elif tag == 13 and len(packet) < 300:
                uids.append(packet.decode("utf-8", "replace"))
    except (IndexError, struct.error):
        pass
    return ids, uids
