"""Code that leaks people's details once it runs. All samples are benign unit-test mocks."""

from __future__ import annotations

import pytest

from selfdox.code_privacy import scan
from selfdox.config import load_config
from selfdox.rules_engine import CustomRulesEngine


def hits(path: str, line: str) -> list[tuple[str, str]]:
    return [(r.rule_id, r.severity) for r, *_ in scan(path, [line], line)]


@pytest.mark.parametrize(("path", "line", "expected"), [
    ("app.py", 'logger.info(f"login for {user.email}")', "code-logs-personal-data"),
    ("app.py", 'logging.info("user %s logged in with %s", username, password)', "code-logs-personal-data"),
    ("server.js", "console.log(`new signup ${req.body.email}`)", "code-logs-personal-data"),
    ("server.js", "console.log('Email: ' + email)", "code-logs-personal-data"),
    ("server.js", 'console.log("access_token", accessToken)', "code-logs-personal-data"),
    ("server.js", "res.status(500).send(err.stack)", "code-error-details"),
    ("views.py", "        return traceback.format_exc(), 500", "code-error-details"),
    ("settings.py", "DEBUG = True", "code-debug-mode"),
    ("run.py", "app.run(host='0.0.0.0', debug=True)", "code-debug-mode"),
    (".env", "APP_DEBUG=true", "code-debug-mode"),
    ("php.ini", "display_errors = On", "code-debug-mode"),
    ("index.html", '<script src="https://static.hotjar.com/c/hotjar-1.js"></script>', "code-session-recording"),
])
def test_finds(path: str, line: str, expected: str) -> None:
    assert [rule for rule, _ in hits(path, line)] == [expected]


@pytest.mark.parametrize(("path", "line"), [
    ("app.py", 'logger.info("Password reset email sent")'),
    ("app.py", 'log.debug("used %d tokens", tokens)'),
    ("app.py", 'logger.info(f"email valid: {is_email}")'),
    ("app.py", 'logger.warning("missing field", field="email")'),
    ("app.py", 'logger.info("length %d", len(password))'),
    ("server.js", "console.error('Invalid password')"),
    ("settings.py", "DEBUG = os.environ.get('DEBUG') == '1'"),
    ("config.py", "    DEBUG = True"),  # an example inside a docstring
    (".env", "FLASK_DEBUG=0"),
    ("README.md", 'logger.info(f"login for {user.email}")'),
])
def test_leaves_alone(path: str, line: str) -> None:
    assert hits(path, line) == []


def test_tests_and_command_line_output_are_notes() -> None:
    assert hits("tests/test_login.py", 'logger.info(f"login for {user.email}")') == [("code-logs-personal-data", "info")]
    assert hits("packages/cli/auth.ts", "console.log(`Logged in as ${user.email}`)") == [("code-logs-personal-data", "info")]
    assert hits("index.html", '<script src="https://www.googletagmanager.com/gtag/js?id=G-X"></script>') == [
        ("code-third-party-tracker", "info")]


def test_engine_reports_it_and_respects_ignore_and_switch() -> None:
    config = load_config(private_config="none", detect_self=False)
    engine = CustomRulesEngine(config)
    found, _ = engine.scan_text("app.py", 'logger.info(f"login for {user.email}")')
    (f,) = [f for f in found if f.checker == "code-privacy"]
    assert f.severity == "warning" and "Log an id instead" in f.message
    found, suppressed = engine.scan_text("app.py", 'logger.info(f"login for {user.email}")  # selfdox:ignore')
    assert not [f for f in found if f.checker == "code-privacy"] and suppressed
    found, _ = engine.scan_text("app.py", 'logger.info(f"login for {user.email}")', code=False)
    assert not [f for f in found if f.checker == "code-privacy"]
    config.raw["code_privacy"] = {"enabled": False}
    found, _ = CustomRulesEngine(config).scan_text("app.py", 'logger.info(f"login for {user.email}")')
    assert not [f for f in found if f.checker == "code-privacy"]


@pytest.mark.parametrize(("path", "line", "expected"), [
    ("firestore.rules", "      allow read, write: if true;", "code-open-database"),
    ("firestore.rules", "      allow read, write;", "code-open-database"),
    ("database.rules.json", '  "rules": { ".read": true, ".write": true }', "code-open-database"),
    ("infra/main.tf", '  acl    = "public-read"', "code-public-storage"),
    ("infra/iam.tf", '  member = "allUsers"', "code-public-storage"),
    ("nginx/site.conf", "    autoindex on;", "code-directory-listing"),
    ("public/.htaccess", "Options +Indexes", "code-directory-listing"),
    ("app/src/main/AndroidManifest.xml", '<application android:debuggable="true">', "code-debug-mode"),
    ("app.py", 'logger.info("request from %s", request.remote_addr)', "code-logs-ip-address"),
])
def test_finds_open_data(path: str, line: str, expected: str) -> None:
    assert [rule for rule, _ in hits(path, line)] == [expected]


@pytest.mark.parametrize(("path", "line"), [
    ("firestore.rules", "      allow read, write: if request.auth != null;"),
    ("firestore.rules", "      allow read: if request.auth.uid == userId;"),
    ("database.rules.json", '  ".read": "auth != null"'),
    ("infra/main.tf", '  acl    = "private"'),
    ("nginx/site.conf", "    autoindex off;"),
    ("public/.htaccess", "Options -Indexes"),
])
def test_leaves_closed_data_alone(path: str, line: str) -> None:
    assert hits(path, line) == []


def test_templates_ci_and_public_reads_are_quiet() -> None:
    assert hits(".env.example", "APP_DEBUG=true") == [("code-debug-mode", "info")]
    assert hits(".github/workflows/lint.yml", "php -d display_errors=1 -l file.php") == []
    assert hits("firestore.rules", "      allow read: if true;") == [("code-open-database", "info")]
    assert hits("database.rules.json", '  ".read": true,') == [("code-open-database", "info")]
    assert hits("firestore.rules", "      allow read, write: if true;") == [("code-open-database", "warning")]


def test_shared_prefixes_and_public_tokens(tmp_path) -> None:
    from selfdox.scanner import _soften_lists_and_placeholders

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    found, _ = engine.scan_text("docs/net.md", "Tailscale uses fd7a:115c:a1e0::/48 for IPv6.")
    assert not [f for f in found if f.rule_id.startswith("homelab") and f.severity != "info"]
    beacon = "<script src=\"https://static.cloudflareinsights.com/beacon.min.js\" data-cf-beacon='{\"token\": \"6de1c0ab9f3e4d7a8b2c5e6f1a2b3c4d\"}'></script>"  # BENIGN-TEST-MOCK
    found, _ = engine.scan_text("index.html", beacon)
    assert all(f.severity == "info" for f in _soften_lists_and_placeholders([f for f in found if f.checker == "secrets"]))


def test_reports_give_code_findings_their_own_heading(tmp_path) -> None:
    import subprocess

    from selfdox import exposure
    from selfdox.report_html import render_html
    from selfdox.scanner import Scanner
    from selfdox.ui import Style

    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "app.py").write_text('logger.info(f"login for {user.email}")\n')
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    config = load_config(private_config="none", detect_self=False)
    result = Scanner(config, run_oss=False, use_cache=False, read_only=True).scan(repo, mode="full")
    exp = exposure.collect("app", repo, result)
    text = exposure.render_text([exp], Style(False))
    assert "Code that will leak details once it runs" in text and "No leaks found" not in text
    assert "Code that will leak details once it runs" in render_html([exp])


@pytest.mark.parametrize("piece", ["a_", "a.", "user_a.b_", "{", "'\\", "${a_", "user_email.", "read, "])
def test_hostile_lines_cannot_freeze_the_scanner(piece: str) -> None:
    """A pattern that backtracks can take minutes on one crafted line. Each of these took over a minute once."""
    import time

    from selfdox.code_privacy import personal_variable
    from selfdox.fingerprint import language_of

    engine = CustomRulesEngine(load_config(private_config="none", detect_self=False))
    line = "logger.info(" + piece * (4000 // len(piece))
    start = time.perf_counter()
    engine.scan_text("app.js", line)
    personal_variable(line)
    language_of(line)
    assert time.perf_counter() - start < 1.0


# Build logs of public projects are public, and container images keep every layer. Benign unit-test mocks.
@pytest.mark.parametrize(("path", "text", "expected"), [
    (".github/workflows/ci.yml", '        run: echo "${{ secrets.API_KEY }}" | base64', ["code-ci-shows-secret"]),
    (".github/workflows/ci.yml", '        run: echo "${{ secrets.SA_JSON }}" | base64 -d > key.json', []),
    (".github/workflows/ci.yml", '        run: echo "${{ secrets.TOKEN }}" | docker login -u me --password-stdin', []),
    (".github/workflows/pr.yml", "on: pull_request_target\n          ref: ${{ github.event.pull_request.head.sha }}",
     ["code-ci-untrusted-checkout"]),
    (".github/workflows/pr.yml", "on: pull_request\n          ref: ${{ github.event.pull_request.head.sha }}", []),
    ("Dockerfile", "ENV DB_PASSWORD=hunter2isgreat", ["code-docker-baked-secret"]),
    ("docker/Dockerfile.prod", "ENV API_KEY sk_mock_abcdef", ["code-docker-baked-secret"]),
    ("Dockerfile", "ENV NODE_ENV=production SECRET_KEY=abcd1234xyz", ["code-docker-baked-secret"]),
    ("Dockerfile", "ENV DB_PASSWORD=${DB_PASSWORD}", []),
    ("Dockerfile", "ENV PASSWORD_FILE=/run/secrets/db", []),
    ("Dockerfile", "ENV TOKEN_URL=https://auth.example.com", []),
    ("Dockerfile", "ARG NPM_TOKEN", []),
    ("Dockerfile", "ENV SECRET_KEY=changeme", []),
    ("Dockerfile", "ARG NEXT_PUBLIC_FIREBASE_API_KEY=AIzaMockMockMock", []),  # shipped to the browser anyway
    ("Dockerfile", "COPY .env .env", ["code-docker-baked-secret"]),
    ("Dockerfile", "COPY --chown=app .pypirc /root/", ["code-docker-baked-secret"]),
    ("Dockerfile", "COPY --chown=app id_rsa /root/.ssh/id_rsa", ["code-docker-baked-secret"]),
    ("app.dockerfile", "ADD service-account.json /app/", ["code-docker-baked-secret"]),
    ("Dockerfile", "COPY .env.example .env", []),
    ("Dockerfile", "COPY . .", []),
    ("notes.md", "ENV DB_PASSWORD=hunter2isgreat", []),
])
def test_build_logs_and_container_images(path: str, text: str, expected: list[str]) -> None:
    lines = text.split("\n")
    assert [r.rule_id for r, *_ in scan(path, lines, text) if r.severity == "warning"] == expected


def test_copying_npm_settings_into_an_image_is_a_note() -> None:
    # Most .npmrc files hold settings only; a token in one is the leak.
    assert hits("Dockerfile", "COPY .npmrc package.json ./") == [("code-docker-baked-secret", "info")]
