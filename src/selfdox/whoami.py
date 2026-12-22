"""Work out what is *yours* on this machine, so those exact values can be blocked with certainty.

A private IP in a README may be a tutorial. *Your* subnet, username or hostname never is. Everything
is read locally and used in memory; nothing is sent anywhere, and nothing is written unless the user
runs ``selfdox init``.
"""

from __future__ import annotations

import functools
import getpass
import ipaddress
import json
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import DEFAULT_CONFIG, PLACEHOLDER_USERS

_GENERIC_HOSTS = re.compile(
    r"(?i)^(?:localhost.*|ubuntu.*|debian.*|fedora.*|raspberrypi|homeassistant|desktop|laptop|server|"
    r"home|nas|proxmox|pve|docker|buildkitsandbox|runner.*|fv-az.*|codespaces.*|[0-9a-f]{12}|"
    r"mac|macbook(?:-?(?:pro|air))?|imac|mac-?mini|dev|test|web|app|host|node|main|build|example)$"
)
_VIRTUAL_INTERFACES = re.compile(r"^(?:lo|docker|br-|veth|virbr|cni|flannel|podman|lxc|cali|vmnet|vbox)")
_RULE_PREFIX = "yours-"


@dataclass
class Identity:
    usernames: list[str] = field(default_factory=list)
    hostnames: list[str] = field(default_factory=list)
    networks: list[str] = field(default_factory=list)
    tailnets: list[str] = field(default_factory=list)
    ssh_hosts: list[str] = field(default_factory=list)
    wifi: list[str] = field(default_factory=list)  # saved Wi-Fi network names: they are on public maps

    def is_empty(self) -> bool:
        return not any((self.usernames, self.hostnames, self.networks, self.tailnets, self.ssh_hosts, self.wifi))


def _run(cmd: list[str]) -> str:
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False, timeout=3)
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return proc.stdout if proc.returncode == 0 else ""


def _usable_hostname(name: str) -> str | None:
    short = name.split(".")[0].strip()
    # Short or everyday names would match ordinary words in any repository.
    if len(short) < 4 or _GENERIC_HOSTS.match(short) or short.isdigit():
        return None
    return short


def _networks() -> list[str]:
    raw: list[tuple[str, str]] = []
    if shutil.which("ip"):
        try:
            for iface in json.loads(_run(["ip", "-j", "-4", "addr"]) or "[]"):
                raw += [
                    (str(iface.get("ifname", "")), f"{a['local']}/{a['prefixlen']}")
                    for a in iface.get("addr_info") or [] if "local" in a and "prefixlen" in a
                ]
        except (json.JSONDecodeError, TypeError, AttributeError):
            pass
    elif shutil.which("ifconfig"):
        name = ""
        for line in _run(["ifconfig"]).splitlines():
            if line[:1].strip():
                name = line.split(":")[0]
            m = re.search(r"inet (\d+\.\d+\.\d+\.\d+) netmask 0x([0-9a-f]{8})", line)
            if m:
                raw.append((name, f"{m.group(1)}/{bin(int(m.group(2), 16)).count('1')}"))
    generic = [ipaddress.ip_network(c) for c in DEFAULT_CONFIG["homelab_leaks"]["generic_cidrs"]]
    found: list[str] = []
    for ifname, cidr in raw:
        iface = ipaddress.ip_interface(cidr)
        net = iface.network
        if _VIRTUAL_INTERFACES.match(ifname) or not (iface.is_private or iface.ip in _CGNAT):
            continue
        if iface.is_loopback or iface.is_link_local:
            continue
        if net.prefixlen < 24:  # a /16 would claim far more than the user really has
            net = ipaddress.ip_network(f"{iface.ip}/24", strict=False) if iface.ip not in _CGNAT else net
        if any(net.subnet_of(g) for g in generic if g.version == net.version):
            continue
        found.append(str(net))
    return sorted(set(found))


_CGNAT = ipaddress.ip_network("100.64.0.0/10")


@functools.lru_cache(maxsize=1)
def quick_identity() -> Identity:
    """Cheap facts gathered on every scan (a few milliseconds)."""
    me = Identity(networks=_networks())
    try:
        user = getpass.getuser()
    except (OSError, KeyError):
        user = ""
    if len(user) >= 3 and not re.fullmatch(PLACEHOLDER_USERS, user):
        me.usernames.append(user)
    host = _usable_hostname(socket.gethostname())
    if host:
        me.hostnames.append(host)
    return me


def full_identity() -> Identity:
    """Everything ``init`` can learn: adds the tailnet, its machines and SSH aliases."""
    quick = quick_identity()
    me = Identity(list(quick.usernames), list(quick.hostnames), list(quick.networks))
    if shutil.which("tailscale"):
        try:
            status = json.loads(_run(["tailscale", "status", "--json"]) or "{}")
        except json.JSONDecodeError:
            status = {}
        suffix = str(status.get("MagicDNSSuffix") or "")
        if suffix.endswith(".ts.net"):
            me.tailnets.append(suffix)
        for peer in [status.get("Self"), *(status.get("Peer") or {}).values()]:
            host = _usable_hostname(str((peer or {}).get("HostName") or ""))
            if host:
                me.hostnames.append(host)
    try:
        ssh_config = (Path.home() / ".ssh" / "config").read_text(encoding="utf-8", errors="ignore")
    except OSError:
        ssh_config = ""
    for line in ssh_config.splitlines():
        m = re.match(r"(?i)\s*Host\s+(.+)", line)
        for alias in m.group(1).split() if m else []:
            if "*" not in alias and "?" not in alias and "." not in alias and _usable_hostname(alias):
                me.ssh_hosts.append(alias)
    me.wifi = saved_wifi_names()
    me.hostnames = sorted({h.lower() for h in me.hostnames})
    me.ssh_hosts = sorted({h.lower() for h in me.ssh_hosts} - set(me.hostnames))
    return me


# Names shared by thousands of networks identify nobody.
_GENERIC_WIFI = re.compile(
    r"(?i)^(?:.{0,3}|.*(?:free|guest|public|hotspot|airport|starbucks|mcdonald|hotel|wifi4eu|eduroam|xfinity|"
    r"linksys|netgear|tp-link|dlink|android|iphone|default|setup).*)$"
)


def saved_wifi_names() -> list[str]:
    """Wi-Fi networks this computer has joined. Only `selfdox init` asks, and the answer stays in the private file."""
    names: list[str] = []
    if shutil.which("nmcli"):
        for line in _run(["nmcli", "-t", "-f", "NAME,TYPE", "connection", "show"]).splitlines():
            name, _, kind = line.rpartition(":")
            if kind.endswith("wireless") and name:
                names.append(name.replace("\\:", ":"))
    elif shutil.which("networksetup"):
        out = _run(["networksetup", "-listpreferredwirelessnetworks", "en0"])
        names += [line.strip() for line in out.splitlines()[1:] if line.strip()]
    elif shutil.which("netsh"):
        names += re.findall(r"(?m):\s*(\S.*?)\s*$", _run(["netsh", "wlan", "show", "profiles"]))
    return sorted({n for n in names if not _GENERIC_WIFI.match(n)})


def identity_overlay(me: Identity) -> dict[str, Any]:
    """Express an identity as ordinary rules, in the same format as a private rules file."""
    hostnames: list[dict[str, str]] = []
    paths: list[dict[str, str]] = []
    if me.usernames:
        names = "|".join(re.escape(u) for u in me.usernames)
        paths.append({
            "rule_id": f"{_RULE_PREFIX}home-path", "severity": "error",
            "pattern": rf"(?:/home/|/Users/|(?i:\b[A-Z]:[\\/]{{1,2}}Users[\\/]{{1,2}}))(?:{names})(?![\w.-])",
            "message": "Your home directory",
        })
    hosts = [*me.hostnames, *me.ssh_hosts]
    if hosts:
        names = "|".join(re.escape(h) for h in hosts)
        hostnames.append({
            "rule_id": f"{_RULE_PREFIX}hostname", "severity": "error",
            "pattern": rf"(?i)(?<![\w.-])(?:{names})(?![\w-])", "message": "Your machine name",
        })
    if me.tailnets:
        names = "|".join(re.escape(t) for t in me.tailnets)
        hostnames.append({
            "rule_id": f"{_RULE_PREFIX}tailnet", "severity": "error",
            "pattern": rf"(?i)(?:[a-z0-9-]+\.)?(?:{names})\b", "message": "Your tailnet",
        })
    if me.wifi:
        names = "|".join(re.escape(w) for w in me.wifi)
        hostnames.append({
            "rule_id": f"{_RULE_PREFIX}wifi", "severity": "error",
            "pattern": rf"(?<![\w-])(?:{names})(?![\w-])", "message": "Your Wi-Fi network name",
        })
    return {"homelab_leaks": {
        "cidrs": [{"cidr": net, "rule_id": f"{_RULE_PREFIX}network", "severity": "error",
                   "message": "Address on your own network"} for net in me.networks],
        "hostnames": hostnames, "paths": paths,
    }}
