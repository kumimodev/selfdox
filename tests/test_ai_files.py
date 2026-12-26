"""AI coding tools: keys in their settings files, instruction files that say they are private, and the dossier line.

Every key below is a benign unit-test mock, built at run time so no full-shape key sits in the source.
"""

from __future__ import annotations

import subprocess

from selfdox import ai_files, dossier, exposure
from selfdox.config import load_config
from selfdox.models import ScanResult
from selfdox.risky_files import check_file_name
from selfdox.rules_engine import CustomRulesEngine

MOCK = "Wq8rTz4p" + "Lm2xN7vB5cK9"  # benign unit-test mock


def _engine() -> CustomRulesEngine:
    return CustomRulesEngine(load_config(private_config="none", detect_self=False))


def _scan(path: str, text: str):
    findings, _ = _engine().scan_text(path, text + "\n")
    return findings


def _ids(path: str, text: str) -> list[tuple[str, str]]:
    return [(f.rule_id, f.severity) for f in _scan(path, text)]


def test_key_in_mcp_env_block_is_an_error_and_masked():
    found = _scan(".mcp.json", f'      "env": {{"NOTION_KEY": "{MOCK}", "PORT": "3000"}}')
    assert [(f.rule_id, f.severity) for f in found] == [("secret-ai-tool-config", "error")]
    assert MOCK not in found[0].snippet and MOCK not in found[0].message


def test_flag_header_and_toml_forms():
    assert _ids(".cursor/mcp.json", f'"args": ["-y", "@x/server", "--api-key", "{MOCK}"]') == [("secret-ai-tool-config", "error")]
    assert _ids(".vscode/mcp.json", f'"headers": {{"Authorization": "Bearer {MOCK}"}}') == [("secret-ai-tool-config", "error")]
    assert _ids(".codex/config.toml", f'env = {{ "SERVICE_PAT" = "{MOCK}" }}') == [("secret-ai-tool-config", "error")]
    assert _ids(".continue/config.yaml", f"    apiKey: {MOCK}") == [("secret-ai-tool-config", "error")]
    assert _ids("claude_desktop_config.json", f'"BRAVE_API_KEY": "BSA{MOCK}"') == [("secret-ai-tool-config", "error")]


def test_references_and_placeholders_stay_quiet():
    assert _ids(".mcp.json", '"env": {"GITHUB_TOKEN": "${GITHUB_TOKEN}", "K": "${input:api-key}"}') == []
    assert _ids(".mcp.json", '"env": {"API_KEY": "your-api-key-here", "TOKEN": "<your token>"}') == []
    assert _ids(".mcp.json", '"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]') == []
    assert _ids(".cursor/mcp.json", '"env": {"PRIMARY_KEY_COLUMN": "id"}') == []


def test_rule_only_applies_to_ai_settings_files():
    assert _ids("app/config.json", f'"NOTION_KEY": "{MOCK}"') == []
    assert _ids("src/settings.py", f'auth = "{MOCK}"') == []


def test_known_key_format_keeps_its_own_rule():
    token = "ghp_" + "Zq8x7Lp2Xc9Rt7Yw1Bc6Hd3Mn4Vb5Kj6Gf7D"  # benign unit-test mock
    assert _ids(".mcp.json", f'"GITHUB_PERSONAL_ACCESS_TOKEN": "{token}"') == [("secret-github-token", "error")]


def test_settings_files_recognised():
    for path in (".mcp.json", "mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", "claude_desktop_config.json",
                 ".gemini/settings.json", ".codex/config.toml", ".continue/config.yaml", ".roo/mcp.json",
                 ".kiro/settings/mcp.json", "opencode.json", ".aider.conf.yml"):
        assert ai_files.is_settings_file(path), path
    for path in ("package.json", "config.toml", "mcp.json.example", "docs/mcp.md"):
        assert not ai_files.is_settings_file(path), path


def test_ai_login_and_state_files_by_name():
    assert check_file_name(".claude.json").rule_id == "risky-ai-local-settings"
    assert check_file_name("home/.gemini/oauth_creds.json").rule_id == "risky-credential-store"
    assert check_file_name(".config/github-copilot/hosts.json").rule_id == "risky-credential-store"
    assert check_file_name(".codex/auth.json").rule_id == "risky-credential-store"
    assert check_file_name(".specstory/history/2026-01-01.md").rule_id == "risky-ai-chat-log"


def test_instruction_tools():
    assert ai_files.instruction_tool("CLAUDE.md") == "Claude Code"
    assert ai_files.instruction_tool("pkg/AGENTS.md").startswith("an AGENTS.md agent")
    assert ai_files.instruction_tool(".cursor/rules/style.mdc") == "Cursor"
    assert ai_files.instruction_tool(".github/copilot-instructions.md") == "GitHub Copilot"
    assert ai_files.instruction_tool(".windsurfrules") == "Windsurf"
    assert ai_files.instruction_tool("README.md") is None
    assert ai_files.instruction_tool("docs/CLAUDE.md.bak") is None


def test_private_note_sentences():
    yes = ("This file is local-only and should never be committed.", "Never commit this file.",
           "`CLAUDE.md`, `HANDOFF.md` and `docs/handoff/` are local only (listed in exclude).",
           "> these notes are private", "Do not commit CLAUDE.md.", "Private notes: the NAS is at home.")
    no = ("Never commit secrets or .env files.", "Do not commit API keys.", "Keep the private key out of the repo.",
          "This file is the source of truth for coding style.", "Use private methods for internal helpers.",
          "Never push to main directly.", "This document describes the architecture.")
    for line in yes:
        assert ai_files.private_note(line), line
    for line in no:
        assert not ai_files.private_note(line), line


def test_private_note_warns_once_per_instruction_file_only():
    text = "# Notes\nThis file is local only.\nThese notes are private.\n"
    found = [f for f in _scan("CLAUDE.md", text) if f.rule_id == "ai-private-notes"]
    assert len(found) == 1 and found[0].severity == "warning" and found[0].line_number == 2
    assert "Claude Code" in found[0].message
    assert not [f for f in _scan("README.md", text) if f.rule_id == "ai-private-notes"]
    assert not [f for f in _scan("CLAUDE.md", "This file is local only. selfdox:ignore") if f.rule_id == "ai-private-notes"]


def test_hostile_line_is_fast():
    import time
    start = time.perf_counter()
    ai_files.private_note("this file " + "a, " * 5000 + "x")
    _scan(".mcp.json", '"key": "' + "a1" * 40000)
    assert time.perf_counter() - start < 2


def _git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)


def test_dossier_names_ai_tools(tmp_path):
    repo = tmp_path / "proj"
    repo.mkdir()
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "nightowl@example.com")
    _git(repo, "config", "user.name", "Marjorie Quill")
    (repo / "CLAUDE.md").write_text("Run the tests with pytest.\n")
    (repo / ".cursorrules").write_text("Use tabs.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-qm", "init")
    found = exposure.collect("proj", repo, ScanResult())
    assert found.facts["aitool"] == {"Claude Code": 1, "Cursor": 1}
    text = dossier.plain("\n".join(line.text for line in dossier.write([found])))
    assert "Codes with Claude Code and Cursor" in text or "Codes with Cursor and Claude Code" in text
