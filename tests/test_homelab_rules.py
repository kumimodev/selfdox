"""Unit tests for homelab IP, Tailscale tailnet, hostname, and local path leak rules."""

from __future__ import annotations

import zipfile
from pathlib import Path

from selfdox.rules_engine import CustomRulesEngine

from .conftest import FIXTURES_DIR


def test_homelab_network_leak_fixture_detects_all_vectors(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    leak_file = FIXTURES_DIR / "leaks" / "homelab_network.yaml"
    findings, _, skipped = engine.scan_file(leak_file, "homelab_network.yaml")
    assert not skipped

    rule_ids = {f.rule_id for f in findings}
    matched_values = {f.metadata.get("matched") for f in findings}

    assert "homelab-lan-ip" in rule_ids
    assert "homelab-tailscale-ip" in rule_ids
    assert "homelab-ipv6-ula" in rule_ids
    assert "homelab-tailnet-domain" in rule_ids
    assert "homelab-node-hostname" in rule_ids
    assert "homelab-internal-endpoint" in rule_ids

    assert "192.168.50.10" in matched_values
    assert "10.42.0.5" in matched_values
    assert "172.20.1.9" in matched_values
    assert "100.101.202.30" in matched_values
    assert "fd7a:115c:a1e0::1" in matched_values
    assert "node01.tail12345.ts.net" in matched_values
    assert "node-a" in matched_values
    assert "node-a:8080" in matched_values


def test_homelab_paths_leak_fixture_detects_all_vectors(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    leak_file = FIXTURES_DIR / "leaks" / "homelab_paths.sh"
    findings, _, skipped = engine.scan_file(leak_file, "homelab_paths.sh")
    assert not skipped

    rule_ids = [f.rule_id for f in findings]
    assert rule_ids.count("homelab-local-path") == 2
    assert "homelab-sensitive-path" in rule_ids
    assert "homelab-windows-user-path" in rule_ids


def test_safe_ips_public_ips_and_semver_not_flagged(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    text = "\n".join(
        [
            "loopback = 127.0.0.1",
            "bind_all = 0.0.0.0",
            "ipv6_loopback = ::1",
            "rfc5737_a = 192.0.2.15",
            "rfc5737_b = 198.51.100.44",
            "rfc5737_c = 203.0.113.88",
            "public_dns = 8.8.8.8",
            "cloudflare = 1.1.1.1",
            "non_cgnat_100 = 100.1.2.3",
            "non_rfc1918_172 = 172.32.0.1",
            "version_tag = v10.0.1.2",
            "math_pi = math.pi",
            "server_name = server.example.com",
            "win_public = C:\\Users\\Public\\AppData",
        ]
    )
    findings, _ = engine.scan_text("safe_net.py", text)
    assert findings == [], f"Unexpected false positives: {findings}"


def test_binary_file_skipped_by_default_and_archive_scanned_when_enabled(
    default_config, tmp_path: Path
) -> None:
    engine = CustomRulesEngine(default_config)

    bin_file = tmp_path / "payload.bin"
    bin_file.write_bytes(b"\x00\x01\x02\x03192.168.50.99\x00\xff")
    findings, _, skipped = engine.scan_file(bin_file, "payload.bin", scan_binaries=False)
    assert skipped is True
    assert findings == []

    # Archive containing a hidden homelab leak
    archive_path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive_path, "w") as zf:
        zf.writestr("config/host.env", "API_HOST=http://192.168.99.5:8080\n")

    # Small archives are opened in every scan now; --scan-archives only lifts the size limit.
    findings_no_arch, _, skipped_no_arch = engine.scan_file(
        archive_path, "bundle.zip", scan_archives=False
    )
    assert skipped_no_arch is False
    assert any("192.168.99.5" in str(f.metadata.get("matched")) for f in findings_no_arch)

    findings_arch, _, skipped_arch = engine.scan_file(
        archive_path, "bundle.zip", scan_archives=True
    )
    assert skipped_arch is False
    assert len(findings_arch) == 1
    assert findings_arch[0].rule_id == "homelab-lan-ip"
    assert findings_arch[0].file_path == "bundle.zip!/config/host.env"


def test_exclude_globs_preserve_leading_dots(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    assert engine.should_exclude(".selfdox/cache.db") is True
    assert engine.should_exclude(".git/config") is True
    assert engine.should_exclude(".venv/lib/site.py") is True
    assert engine.should_exclude("./src/app.py") is False


def test_sentence_ending_ip_oid_and_bare_home_path(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    text = "\n".join(
        [
            "Connect to 192.168.50.20.",
            "OID example: 10.1.2.3.4",
            "export HOME=/home/example-user",
            "DASH=http://node-a:8006/api/state",
        ]
    )
    findings, _ = engine.scan_text("notes.md", text)
    rule_ids = [f.rule_id for f in findings]
    matched = [f.metadata.get("matched") for f in findings]
    assert "homelab-lan-ip" in rule_ids
    assert "192.168.50.20" in matched
    assert "10.1.2.3" not in matched
    assert "homelab-local-path" in rule_ids
    assert "homelab-internal-endpoint" in rule_ids
    assert "node-a:8006" in matched


def test_utf8_cjk_straddling_8192_byte_boundary_is_not_treated_as_binary(
    default_config, tmp_path: Path
) -> None:
    engine = CustomRulesEngine(default_config)
    # Place a 3-byte UTF-8 CJK character so it straddles byte index 8192
    prefix = ("a" * 8191).encode("utf-8") + "ブランドガンマ\n".encode("utf-8")
    payload = prefix + "Follow @brand-beta and host 192.168.50.110\n".encode("utf-8")
    cjk_file = tmp_path / "zh_notes.md"
    cjk_file.write_bytes(payload)

    findings, _, skipped = engine.scan_file(cjk_file, "zh_notes.md")
    assert skipped is False
    rule_ids = {f.rule_id for f in findings}
    assert "brand-file-mixing" in rule_ids
    assert "homelab-lan-ip" in rule_ids


def test_bracketed_and_multi_rule_inline_suppression(default_config) -> None:
    engine = CustomRulesEngine(default_config)
    text = (
        "host=192.168.50.20 path=/home/example-user/kb/  "
        "# selfdox:ignore [homelab-lan-ip, homelab-local-path]\n"
        "host2=192.168.50.21 path2=/home/example-user/kb/  "
        "# selfdox:ignore [homelab-lan-ip]\n"
    )
    findings, suppressed = engine.scan_text("suppressed.sh", text)
    assert suppressed == 3
    assert len(findings) == 1
    assert findings[0].rule_id == "homelab-local-path"
    assert findings[0].line_number == 2


