"""AI coding tools: keys in their settings files, instruction files that say they are private, and the dossier line.

Every key below is a benign unit-test mock, built at run time so no full-shape key sits in the source.
"""

from __future__ import annotations

import subprocess

import pytest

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


# Apps made with AI app builders (Lovable, Bolt, v0) commit a .env holding only what the browser gets anyway.
def test_env_file_with_only_browser_public_settings_is_a_note():
    engine = _engine()
    public = b"VITE_SUPABASE_PROJECT_ID=abcdefghijklmnop\nVITE_SUPABASE_PUBLISHABLE_KEY=eyJhbGciOi.x.y\nVITE_SUPABASE_URL=https://abc.supabase.co\n"
    found = engine.scan_bytes(".env", public)[0]
    assert [(f.rule_id, f.severity) for f in found if f.rule_id == "risky-env-file"] == [("risky-env-file", "info")]
    for secret in (b"VITE_SUPABASE_URL=https://abc.supabase.co\nSUPABASE_SERVICE_ROLE_KEY=x\n",
                   b"EMAIL_USER=a\nEMAIL_PASS=b\n", b"VITE_ADMIN_PASSWORD=x\n", b"PORT=3000\nJWT_SECRET=x\n"):
        found = engine.scan_bytes(".env", secret)[0]
        assert [f.severity for f in found if f.rule_id == "risky-env-file"] == ["warning"], secret


def test_mapbox_public_token_is_not_a_secret():
    token = "pk.eyJ1IjoibmlnaHRvd2wiLCJhIjoiY2x" + "4eHl6MTIzNDU2Nzg5MCJ9.AbCdEf123456"  # benign unit-test mock
    assert not [f for f in _scan("src/map.ts", f"const MAPBOX_ACCESS_TOKEN = '{token}';") if f.rule_id.startswith("secret")]


def test_facebook_token_shape_inside_base64_picture_is_quiet():
    blob = "AAP/EAA" + "B" + "A1b2C3d4" * 15 + "/AAAA+"  # base64 picture data, not a token
    assert not [f for f in _scan("public/favicon.svg", f'<image href="data:image/png;base64,{blob}"/>')
                if f.rule_id == "secret-facebook-token"]
    token = "EAA" + "B" + "z9Y8x7W6v5U4" * 10  # benign unit-test mock
    assert [f.rule_id for f in _scan("app.py", f'FB = "{token}"')] == ["secret-facebook-token"]


def test_bolt_webcontainer_home_is_nobody():
    # bolt.new and StackBlitz run every project in a browser container at /home/project.
    for line in ('* <diff path="/home/project/index.js">',
                 'import react from "file:///home/project/node_modules/@vitejs/plugin-react/dist/index.mjs";'):
        assert not [f for f in _scan("app/utils/diff.ts", line) if f.rule_id == "homelab-local-path" and f.severity != "info"]
    assert [f for f in _scan("notes.md", "see /home/marjorie/notes") if f.rule_id == "homelab-local-path"]


# Supabase: the browser holds the public key, so row-level security policies are all that guards the rows.
_SQL = '''create table public.profiles (id uuid primary key, email text);
alter table public.profiles disable row level security;
create policy "Anyone can update" on public.profiles for update using (true);
create policy "Read access for all users" on public.posts
  for select to public using (true);
create policy "own rows" on public.notes for update using (auth.uid() = user_id);
create policy "Allow authenticated users to update settings" on settings for update to authenticated using (true);
create policy "svc" on public.items for all to service_role using (true);
create policy "Enable all" on public.leads using (true);
create policy "Anyone can send feedback" on public.feedback for insert with check (true);
drop policy if exists "Enable all" on public.leads;
'''


def test_supabase_row_level_security():
    found = [(f.line_number, f.severity, f.message.split(":")[0]) for f in _scan("supabase/migrations/001.sql", _SQL)
             if f.rule_id == "code-open-database"]
    assert found == [
        (1, "warning", "Table without row-level security"),  # never switched on in this file
        (2, "warning", "Row-level security switched off"),
        (3, "warning", "Database policy lets anyone change rows"),
        (4, "info", "Database policy lets anyone read rows"),
        (7, "info", "Database policy lets any signed-in user change every row"),
        (9, "warning", "Database policy lets anyone change rows"),
        (10, "info", "Database policy lets anyone add rows"),
    ]


def test_supabase_policies_in_tests_are_notes():
    found = [f for f in _scan("tests/fixtures/schema.sql", _SQL) if f.rule_id == "code-open-database"]
    assert found and all(f.severity == "info" for f in found)


def test_sql_check_is_fast_on_a_huge_statement():
    import time
    start = time.perf_counter()
    _scan("x.sql", "create policy " + "x " * 200000 + " using (true)")
    _scan("y.sql", "alter table " + "t" * 100000 + " row level")
    assert time.perf_counter() - start < 2


# Secret keys shipped to the browser: build tools copy VITE_/NEXT_PUBLIC_… settings into the site's JavaScript.
@pytest.mark.parametrize("path,line,warns", [
    ("src/lib/ai.ts", "const openai = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY });", True),
    ("src/lib/ai.ts", "new Anthropic({ apiKey: key, dangerouslyAllowBrowser: true })", True),
    ("src/lib/supa.ts", "createClient(url, import.meta.env.VITE_SUPABASE_SERVICE_ROLE_KEY)", True),
    ("app/page.tsx", "const k = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY", True),
    ("src/g.ts", "new GoogleGenerativeAI(import.meta.env.VITE_GEMINI_API_KEY)", True),
    (".env", "VITE_OPENAI_API_KEY=sk-proj-abc", True),
    ("src/lib/supa.ts", "createClient(import.meta.env.VITE_SUPABASE_URL, import.meta.env.VITE_SUPABASE_ANON_KEY)", False),
    ("app/page.tsx", "const k = process.env.NEXT_PUBLIC_STRIPE_PUBLISHABLE_KEY", False),
    ("src/fb.ts", "apiKey: import.meta.env.VITE_FIREBASE_API_KEY,", False),
    ("app/api/chat/route.ts", "const k = process.env.OPENAI_API_KEY", False),
    ("src/x.ts", "const s = import.meta.env.VITE_RECAPTCHA_SITE_KEY", False),
    ("src/x.ts", "const u = import.meta.env.VITE_OPENAI_API_URL", False),
])
def test_secret_sent_to_the_browser(path: str, line: str, warns: bool):
    found = [f for f in _scan(path, line) if f.rule_id == "code-secret-in-browser"]
    assert bool(found) == warns and all(f.severity == "warning" for f in found), (path, line)


def test_secret_in_browser_in_an_example_env_is_a_note():
    found = [f for f in _scan(".env.example", "VITE_OPENAI_API_KEY=your-key") if f.rule_id == "code-secret-in-browser"]
    assert [f.severity for f in found] == ["info"]


def test_supabase_table_without_row_level_security(tmp_path):
    from selfdox.scanner import Scanner
    repo = tmp_path / "app"
    (repo / "supabase" / "migrations").mkdir(parents=True)
    _git_init = subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "supabase" / "migrations" / "001.sql").write_text(
        "create table public.profiles (id uuid primary key, email text);\n"
        'create table if not exists "public"."orders" (id int);\n'
        "create table private.secrets (id int);\n"
        "create table notes (id int);\nalter table notes enable row level security;\n")
    (repo / "supabase" / "migrations" / "002.sql").write_text("alter table public.profiles enable row level security;\n")
    (repo / "db.sql").write_text("create table plain (id int);\n")  # not a Supabase migration: a server-side database
    assert _git_init.returncode == 0
    result = Scanner(load_config(private_config="none", detect_self=False), run_oss=False, use_cache=False).scan(repo, mode="full")
    found = [(f.file_path, f.line_number) for f in result.findings if f.metadata.get("rls_table")]
    assert found == [("supabase/migrations/001.sql", 2)]


def test_row_level_security_switched_on_in_a_loop():
    from selfdox.code_privacy import tables_with_rls
    every = ("do $$ declare r record; begin for r in select tablename from pg_tables where schemaname = 'public' loop\n"
             "execute format('alter table public.%I enable row level security', r.tablename); end loop; end $$;")
    assert "*" in tables_with_rls(every)
    listed = ("do $$ declare t text; begin foreach t in array array['orders','Invoices'] loop\n"
              "execute format('alter table public.%I enable row level security',t); end loop; end $$;")
    assert {"orders", "invoices"} <= tables_with_rls(listed) and "*" not in tables_with_rls(listed)
    assert not [f for f in _scan("supabase/migrations/1.sql", "create table public.orders (id int);\n" + listed)
                if f.metadata.get("rls_table")]


def test_supabase_storage_policies():
    sql = ("create policy \"Anyone can upload\" on storage.objects for insert with check (bucket_id = 'avatars');\n"
           "create policy \"Public read\" on storage.objects for select using (bucket_id = 'avatars');\n"
           "create policy \"Own files\" on storage.objects for delete using (bucket_id = 'avatars' and auth.uid() = owner);\n"
           "create policy \"Signed-in upload\" on storage.objects for insert to authenticated with check (bucket_id = 'docs');\n"
           "create policy \"Not storage\" on public.items for update using (bucket_id = 'x');\n")
    found = [(f.line_number, f.severity, f.message.split(":")[0]) for f in _scan("supabase/migrations/2.sql", sql)
             if f.rule_id == "code-open-database"]
    assert found == [
        (1, "warning", "Storage policy lets anyone upload, replace or delete files"),
        (2, "info", "Database policy lets anyone read rows"),
        (4, "info", "Database policy lets any signed-in user change every row"),
    ]


# Workflow exports (n8n, Langflow, Flowise) keep a setting's name and value in separate JSON fields.
_K = "Xq7" + "Lm2Pz9Rt4Wv8Ny3Kd6Hs1Bf5"  # benign unit-test mock value


@pytest.mark.parametrize("text,found", [
    ('{"nodes":[{"data":{"node":{"template":{"api_key":{"type":"str","password":true,"value":"' + _K + '"}}}}}]}', True),
    ('{"template": {"openai_api_key": {\n "display_name": "OpenAI API Key",\n "password": true,\n "value": "' + _K + '"\n}}}', True),
    ('{"parameters":[{"name":"x-api-key","value":"' + _K + '"}]}', True),
    ('{"parameters":[{"name":"Authorization","value":"Bearer ' + _K + '"}]}', True),
    ('{"parameters":[{"name":"Authorization","value":"=Bearer {{ $json.token }}"}]}', False),
    ('{"parameters":[{"name":"model","value":"gpt-4o-mini-2024"},{"name":"Content-Type","value":"application/json"}]}', False),
    ('{"template":{"api_key":{"password":true,"value":""},"base_url":{"value":"https://api.openai.com/v1"}}}', False),
    ('{"template":{"api_key":{"password":true,"value":"OPENAI_API_KEY"}}}', False),
    ('[{"key":"reset_token_help","value":"We sent you a link"}]', False),
])
def test_keys_in_workflow_exports(text: str, found: bool):
    hits = [f for f in _scan("flows/export.json", text + "\n") if f.checker == "secrets"]
    assert bool(hits) == found, text
    assert all(_K not in (f.snippet or "") for f in hits)  # masked


def test_workflow_pairs_only_in_json_and_bounded():
    import time

    from selfdox.rules_engine import _json_name_value_pairs
    assert _json_name_value_pairs("a.yaml", ['{"name":"x-api-key","value":"' + _K + '"}']) == {}
    deep = "[" * 100000 + "]" * 100000
    start = time.perf_counter()
    assert _json_name_value_pairs("deep.json", ['{"value": 1, "x": ' + deep + "}"]) == {}
    assert time.perf_counter() - start < 2


@pytest.mark.parametrize("path,text", [
    ("bruno/get user.bru", "auth:bearer {\n  token: " + _K + "\n}"),
    ("requests.http", "GET https://api.example.com/x\nX-Api-Key: " + _K),
    ("api.postman_collection.json", '{"auth":{"type":"bearer","bearer":[{"key":"token","value":"' + _K + '"}]}}'),
])
def test_keys_in_api_client_files(path: str, text: str):
    assert [f for f in _scan(path, text) if f.checker == "secrets"], path


def test_api_client_variables_stay_quiet():
    assert not [f for f in _scan("bruno/get.bru", "auth:bearer {\n  token: {{accessToken}}\n}") if f.checker == "secrets"]
