"""Recall check: a made-up person's home-lab repo with planted personal leaks. Every value is a benign unit-test mock.

Noise fixes must never hide one of these: each must still be reported as a warning or a block.
"""

from __future__ import annotations

import pytest

from selfdox.config import load_config
from selfdox.rules_engine import CustomRulesEngine

PLANTED = [
    ("ansible/inventory.ini", "[nas]\nvault ansible_host=192.168.37.21 ansible_user=mquill\n", "homelab-lan-ip"),
    ("compose/media.yml", "services:\n  jellyfin:\n    volumes:\n      - /home/mquill/media:/media\n", "homelab-local-path"),
    ("scripts/backup.sh", "#!/bin/sh\nrsync -a /srv/data nas.quill.lan:/backups\n", "homelab-local-domain"),
    ("scripts/sync.ps1", "Copy-Item C:\\Users\\marjorie\\Documents\\keys D:\\\n", "homelab-windows-user-path"),
    ("ha/configuration.yaml", "homeassistant:\n  latitude: 51.50722\n  longitude: -0.12750\n", "config-location"),
    ("ha/secrets.yaml", 'wifi_ssid: "QuillNest-5G"\n', "personal-wifi-name"),
    ("notes/vpn.md", "Phone connects to 100.97.14.52 over the tailnet\n", "homelab-tailscale-ip"),
    ("notes/hosts.md", "dashboard at https://grafana.tail4f2a9c.ts.net\n", "homelab-tailnet-domain"),
    ("router/dhcp.conf", "host printer { hardware ethernet 3c:52:82:4a:7e:19; }\n", "personal-mac-address"),
    ("net/ula.conf", "prefix fd3b:9a41:c07e:10::/64\n", "homelab-ipv6-ula"),
    ("about.md", "Write to me at marjorie.quill.home@gmail.com\n", "personal-email"),
    ("contact.txt", "Mobile: +44 7911 384756\n", "personal-phone"),
    ("dotfiles/.zshrc", "export PATH=/home/mquill/.local/bin:$PATH\n", "homelab-local-path"),
    ("dotfiles/.gitconfig", "[user]\n  email = marjorie.quill.home@gmail.com\n", "personal-email"),
    ("k8s/ingress.yaml", "spec:\n  loadBalancerIP: 192.168.37.200\n", "homelab-lan-ip"),
    ("k8s/nfs.yaml", "nfs:\n  server: 192.168.37.21\n  path: /volume1/k8s\n", "homelab-lan-ip"),
    ("docs/setup.md", "SSH in with `ssh mquill@quill-nas.local`\n", "homelab-local-domain"),
    ("terraform/proxmox.tfvars", 'pm_api_url = "https://192.168.37.10:8006/api2/json"\n', "homelab-lan-ip"),
    ("logs/app.log", 'Traceback: File "/Users/marjorie/code/app/main.py", line 4\n', "homelab-local-path"),
    ("src/notify.py", "import logging\nlog = logging.getLogger()\ndef f(user):\n    log.info(f\"login {user.email}\")\n",
     "code-logs-personal-data"),
    ("ssh/authorized_keys", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGq7Lk2vR9xW4mT1nB8cZ3yH6jD0fG5sA2eK9pU4iOq7 marjorie@quill-laptop\n",
     "ssh-public-key"),
    ("scripts/mount.sh", "mount -t cifs //192.168.37.21/share /mnt/share\n", "homelab-lan-ip"),
    ("prometheus.yml", "targets: ['192.168.37.21:9100', '192.168.37.22:9100']\n", "homelab-lan-ip"),
    ("ha/known_devices.yaml", "phone:\n  mac: AC:BC:32:7F:11:9E\n", "personal-mac-address"),
    ("README.md", "My NAS lives at 192.168.37.21 in the hallway cupboard.\n", "homelab-lan-ip"),
    ("docs/edge.md", "openssl s_client -connect 192.168.37.64:443 -servername edge.example.com\n", "homelab-lan-ip"),
    ("src/lib/monitor.ts", "// poll the Mac Mini (192.168.37.2) every 15 s\n", "homelab-lan-ip"),
    ("apps/firewall.py", 'RULE = "ip saddr 192.168.37.0/24 tcp dport 22 accept"\n', "homelab-lan-ip"),
    ("esphome/porch.yaml", 'wifi:\n  ssid: "QuillNest-5G"\n  password: "plum-Orchard-88-lantern"\n', "secret-generic-assignment"),
]


@pytest.fixture(scope="module")
def engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


@pytest.mark.parametrize(("path", "text", "rule"), PLANTED, ids=[p for p, _, _ in PLANTED])
def test_planted_leak_is_reported(engine: CustomRulesEngine, path: str, text: str, rule: str) -> None:
    found = [(f.rule_id, f.severity) for f in engine.scan_bytes(path, text.encode())[0]]
    assert any(r == rule and level != "info" for r, level in found), found
