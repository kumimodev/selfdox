"""Lock files and package settings that name a company's private package server. Hosts are benign unit-test mocks."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

from selfdox import exposure
from selfdox.config import load_config
from selfdox.dossier import write
from selfdox.rules_engine import CustomRulesEngine
from selfdox.scanner import Scanner


def engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


def servers(path: str, text: str) -> list[str]:
    found, _, _ = engine().scan_bytes(path, text.encode())
    return [f.metadata["matched"] for f in found if f.rule_id == "work-package-server"]


@pytest.mark.parametrize(("path", "line", "host"), [
    ("package-lock.json", '      "resolved": "https://npm.acme-corp.com/repository/npm/a/-/a-1.0.0.tgz",', "npm.acme-corp.com"),
    ("yarn.lock", '  resolved "https://acme.jfrog.io/artifactory/api/npm/npm/a/-/a-1.0.0.tgz#abc"', "acme.jfrog.io"),
    ("pnpm-lock.yaml", "    resolution: {integrity: sha512-x, tarball: https://nexus.acme.io/repository/a.tgz}", "nexus.acme.io"),
    ("uv.lock", 'source = { registry = "https://artifactory.bigbank.co.uk/api/pypi/simple" }', "artifactory.bigbank.co.uk"),
    ("requirements.txt", "--extra-index-url https://pypi.acme.com/simple", "pypi.acme.com"),
    (".npmrc", "//npm.acme-corp.com/:_authToken=${NPM_TOKEN}", "npm.acme-corp.com"),
    (".yarnrc.yml", 'npmRegistryServer: "https://npm.acme-corp.com"', "npm.acme-corp.com"),
    (".yarnrc", 'registry "https://npm.acme-corp.com/"', "npm.acme-corp.com"),
    (".npmrc", "@acme:registry=https://npm.acme-corp.com/", "npm.acme-corp.com"),
])
def test_a_company_package_server_is_found(path: str, line: str, host: str) -> None:
    assert servers(path, line + "\n") == [host]


@pytest.mark.parametrize(("path", "line"), [
    ("package-lock.json", '      "resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",'),
    ("yarn.lock", '  resolved "https://registry.yarnpkg.com/a/-/a-1.0.0.tgz#abc"'),
    ("requirements.txt", "--index-url https://download.pytorch.org/whl/cu121"),
    ("pip.conf", "index-url = https://pypi.tuna.tsinghua.edu.cn/simple"),
    (".npmrc", "registry=https://registry.npmmirror.com/"),
    (".npmrc", "@acme:registry=https://npm.pkg.github.com"),
    ("index.js", "// see https://docs.npmjs.com/cli/registry"),
    ("values.yaml", 'registry: "https://registry.example.com"'),
    ("llms.txt", "- Machine-readable registry: https://tools.acme-corp.com/registry.json"),
    ("package-lock.json", '      "resolved": "http://localhost:4873/a/-/a-1.0.0.tgz",'),
])
def test_public_registries_and_mirrors_are_fine(path: str, line: str) -> None:
    assert servers(path, line + "\n") == []


def test_a_long_lock_file_gives_one_finding_per_server() -> None:
    lines = [f'      "resolved": "https://npm.acme-corp.com/repository/npm/p{i}/-/p{i}-1.0.0.tgz",' for i in range(500)]
    lines += ['      "resolved": "https://registry.npmjs.org/x/-/x-1.0.0.tgz",'] * 500
    assert servers("package-lock.json", "\n".join(lines)) == ["npm.acme-corp.com"]


def test_lock_files_still_skip_everything_else() -> None:
    # A lock file is full of hashes and URLs: only the server name is worth reporting.
    text = '"resolved": "https://registry.npmjs.org/a.tgz", "integrity": "sha512-AKIAIOSFODNN7EXAMPLE"\n/home/alice/x\n'
    found, _, _ = engine().scan_bytes("package-lock.json", text.encode())
    assert found == []


def test_lock_files_inside_dependencies_are_left_alone() -> None:
    line = '"resolved": "https://npm.acme-corp.com/a.tgz"\n'
    assert servers("node_modules/a/package-lock.json", line) == []


def test_the_dossier_names_the_company_and_two_projects_get_a_hint(tmp_path: Path) -> None:
    repos = []
    for name in ("app", "side-project"):
        repo = tmp_path / name
        repo.mkdir()
        (repo / "package-lock.json").write_text('{"x": {"resolved": "https://npm.acme-corp.com/a/-/a-1.0.0.tgz"}}\n')
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        config = load_config(private_config="none", detect_self=False)
        result = Scanner(config, run_oss=False, use_cache=False, read_only=True).scan(repo, mode="full")
        assert [f.rule_id for f in result.findings] == ["work-package-server"]
        repos.append(exposure.collect(name, repo, result))
    text = " ".join(line.text for line in write(repos))
    assert "package server ⟦npm.acme-corp.com⟧" in text
    links = [x for x in exposure.find_links(repos) if x.kind == "workplace"]
    assert len(links) == 1 and not links[0].strong  # colleagues share a company server too


@pytest.mark.parametrize(("line", "host"), [
    ("# see https://acme.slack.com/archives/C024BE91L/p1700000000", "acme.slack.com"),
    ("Fixes https://acme.atlassian.net/browse/ACME-123", "acme.atlassian.net"),
    ("<!-- spec: https://acme-my.sharepoint.com/personal/x/doc.docx -->", "acme-my.sharepoint.com"),
    ("standup: https://acme.zoom.us/j/123456", "acme.zoom.us"),
    ("// https://linear.app/acme/issue/ACM-12/fix-login", "linear.app/acme"),
])
def test_links_to_a_company_tool_are_found(line: str, host: str) -> None:
    found, _, _ = engine().scan_bytes("notes.md", (line + "\n").encode())
    assert [f.metadata["matched"] for f in found if f.rule_id == "work-tool-link"] == [host]


@pytest.mark.parametrize("line", [
    "Join us on https://kubernetes.slack.com",
    "https://join.slack.com/t/acme/shared_invite/zt-mock",
    "https://acme.atlassian.net",
    "https://contoso.sharepoint.com/sites/x",
    "https://us02web.zoom.us/j/123",
    "https://support.zendesk.com/hc/en-us",
])
def test_community_and_help_links_are_fine(line: str) -> None:
    found, _, _ = engine().scan_bytes("README.md", (line + "\n").encode())
    assert [f for f in found if f.rule_id == "work-tool-link"] == []


def test_the_dossier_says_a_work_link_points_to_the_employer() -> None:
    from collections import Counter

    from selfdox.models import ScanResult

    repo = exposure.RepoExposure(name="side", path=Path("."), result=ScanResult())
    repo.facts["worktool"] = Counter({"acme.slack.com": 2})
    text = " ".join(line.text for line in write([repo]))
    assert "only work inside a company: ⟦acme.slack.com⟧" in text


def test_each_work_finding_says_what_to_do() -> None:
    from selfdox.ui import fix_hint

    assert "registry.npmjs.org" in (fix_hint("work-package-server") or "")
    assert fix_hint("work-tool-link")


def office_file(company: str) -> bytes:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("docProps/app.xml", f"<Properties><Company>{company}</Company></Properties>")
        zf.writestr("word/document.xml", "<w:document/>")
    return buf.getvalue()


@pytest.mark.parametrize(("company", "found"), [
    ("Northwind Traders Ltd", ["Northwind Traders Ltd"]),
    ("Smith &amp; Sons", ["Smith & Sons"]),
    ("Hewlett-Packard", []),
    ("Dell Inc.", []),
    ("Microsoft", []),
    ("", []),
])
def test_the_company_office_saves_in_documents(company: str, found: list[str]) -> None:
    # Benign unit-test mock company names; computer makers' defaults say nothing about you.
    from selfdox.file_metadata import scan_metadata

    hits = [f for f in scan_metadata("specs/plan.docx", office_file(company)) if f.rule_id == "document-company-metadata"]
    assert [f.metadata["matched"] for f in hits] == found


def test_the_dossier_names_the_company_from_an_office_file() -> None:
    from collections import Counter

    from selfdox.models import ScanResult

    repo = exposure.RepoExposure(name="side", path=Path("."), result=ScanResult())
    repo.facts["employer"] = Counter({"Northwind Traders Ltd": 1})
    assert "Works at, or for, ⟦Northwind Traders Ltd⟧" in " ".join(line.text for line in write([repo]))


def test_cleaning_removes_the_company() -> None:
    import io
    import zipfile

    from selfdox.strip import strip_metadata

    clean = strip_metadata("plan.docx", office_file("Northwind Traders Ltd"))
    assert b"Northwind" not in zipfile.ZipFile(io.BytesIO(clean)).read("docProps/app.xml")


@pytest.mark.parametrize(("path", "rule"), [
    ("App.xcodeproj/xcuserdata/mquill.xcuserdatad/xcschemes/xcschememanagement.plist", "risky-ide-user-data"),
    ("App.xcworkspace/xcuserdata/mquill.xcuserdatad/UserInterfaceState.xcuserstate", "risky-ide-user-data"),
    (".idea/workspace.xml", "risky-ide-user-data"),
    ("src/App.csproj.user", "risky-ide-user-data"),
    ("deploy/known_hosts", "risky-ssh-hosts"),
    ("dotfiles/.ssh/config", "risky-ssh-hosts"),
])
def test_personal_editor_and_ssh_files(path: str, rule: str) -> None:
    from selfdox.risky_files import check_file_name

    found = check_file_name(path)
    assert found is not None and found.rule_id == rule


@pytest.mark.parametrize("path", [".idea/misc.xml", "App.xcodeproj/project.pbxproj", "docs/ssh-config.md", "config"])
def test_shared_project_files_are_fine(path: str) -> None:
    from selfdox.risky_files import check_file_name

    assert check_file_name(path) is None


def test_the_xcode_folder_gives_away_your_mac_login() -> None:
    from collections import Counter

    from selfdox.models import Finding

    f = Finding(checker="risky-files", rule_id="risky-ide-user-data", severity="warning", file_path="x", line_number=1,
                message="m", metadata={"matched": "App.xcodeproj/xcuserdata/mquill.xcuserdatad/x.plist"})
    facts: dict = __import__("collections").defaultdict(Counter)
    exposure.add_facts(facts, [f])
    assert facts["username"] == Counter({"mquill": 1})


@pytest.mark.parametrize(("name", "rule"), [
    (".git-credentials", "risky-credential-store"), (".docker/config.json", "risky-credential-store"),
    (".vscode/sftp.json", "risky-credential-store"), ("sitemanager.xml", "risky-credential-store"),
    ("rclone.conf", "risky-credential-store"), ("token.pickle", "risky-credential-store"),
    ("client_secret_1.apps.googleusercontent.com.json", "risky-credential-store"),
    (".vault_pass", "risky-credential-file"), ("secring.gpg", "risky-credential-file"),
    ("core.12345", "risky-memory-dump"), ("heapdump.hprof", "risky-memory-dump"),
    ("backup-2025-03-01.sql.gz", "risky-database-copy"), ("db.sqlite3", "risky-database-copy"),
    (".histfile", "risky-shell-history"), (".recently-used.xbel", "risky-editor-history"),
    ("schema.sql", None), ("sql/backup_procs.sql", None), ("core", None), ("src/core.py", None),
    ("docker/config.json", None), ("token.json", None), ("seed.sql", None),
])
def test_more_files_that_should_stay_home(name: str, rule: str | None) -> None:
    found = [f.rule_id for f in engine().scan_bytes(name, b"benign unit-test mock\n")[0] if f.rule_id.startswith("risky")]
    assert found == ([rule] if rule else [])
