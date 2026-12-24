"""Code that leaks other people's details, or yours, once it runs.

The other checks look at what a repository *contains*. These look at what the code will *do* when it runs: show stack
traces with your folder names to visitors, write users' emails and passwords into logs, or send every visitor to an
analytics company. They only warn, because the code may be meant for local use.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath

_CODE = {".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".php", ".rb", ".go", ".java",
         ".kt", ".cs", ".rs", ".swift", ".dart", ".scala"}
_WEB = {".html", ".htm", ".js", ".mjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".php", ".erb", ".twig", ".hbs",
        ".ejs", ".liquid", ".astro", ".njk"}
_CONFIG = {".ini", ".conf", ".cfg", ".toml", ".yaml", ".yml", ".json", ".env", ".properties"}

# Variable names that hold personal or secret data. Whole names only: `tokens` (counted words) and `email_sent` are fine.
_SENSITIVE = re.compile(
    r"(?i)(?<![\w])((?:[a-z][a-z0-9]*[._])*?)(e[-_]?mail(?:_?address)?|passw(?:or)?d|passwd|pwd|phone(?:_?number)?|mobile(?:_?number)?"
    r"|ssn|nric|date_?of_?birth|dob|birthday|credit_?card(?:_?number)?|card_?number|cvv|iban"
    r"|(?:access|auth|refresh|api|bearer|session|id)_?token|api_?key|secret_?key|client_?secret|otp"
    r"|remote_?addr|(?:client|remote|user|visitor)_?ip|x_?forwarded_?for)(?![\w])")
_HARMLESS = re.compile(r"(?i)(?:^|[._])(?:is|has|no|valid|validate|check|min|max|reset|new_?user|len|count|missing|invalid|field|label|placeholder)(?:[._]|$)")
_WRAPPED = re.compile(r"(?i)(?:mask|redact|hash|len|sha\d*|md5|bool|count|exists|isset|empty|type|anonymi[sz]e)\w*\s*\(\s*(?:[\w$]+\??\.)*$")
_STRING = re.compile(r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`")
_HOLE = re.compile(r"\$?\{([^{}]{1,80})\}|#\{([^{}]{1,80})\}")
_LOG_CALL_RE = (r"(?:\b(?:logger|logging|log|LOG|Log|console|logcat|slog|zap|winston|pino|syslog)\s*\.\s*"
             r"(?:debug|info|warn|warning|error|critical|log|trace|fatal|d|i|w|e|v|printf|println|Info|Debug|Warn|Error)"
             r"|\berror_log|\bLog::(?:debug|info|warning|error)|\bRails\.logger\.\w+|\bNSLog)\s*\(?")


@dataclass(frozen=True)
class CodeRule:
    rule_id: str
    name: str
    severity: str
    exts: frozenset[str]
    requires: tuple[str, ...]
    pattern: re.Pattern[str]
    advice: str
    file_name: re.Pattern[str] | None = None
    personal_args: bool = False  # the match is a log call: report it only if its arguments carry personal data
    also_needs: str = ""  # the file must contain this as well, anywhere


def _rule(rule_id: str, name: str, severity: str, exts: set[str], requires: tuple[str, ...], pattern: str,
          advice: str, file_name: str = "", personal_args: bool = False, also_needs: str = "") -> CodeRule:
    return CodeRule(rule_id, name, severity, frozenset(exts), requires, re.compile(pattern),
                    advice, re.compile(file_name, re.I) if file_name else None, personal_args, also_needs)


def personal_variable(args: str) -> str | None:
    """The first variable in a log call's arguments that holds personal data, ignoring words inside plain text."""
    args = args[:300]  # a log call's arguments; also keeps every pattern below fast on hostile lines
    holes = " ".join(a or b for a, b in _HOLE.findall(args))
    code = _STRING.sub(" ", args)
    for part in (holes, code):
        for m in _SENSITIVE.finditer(part):
            prefix, name = m.group(1), m.group(2)
            if _HARMLESS.search(prefix) or _WRAPPED.search(part[: m.start()]):
                continue
            after = part[m.end():m.end() + 3]
            if re.match(r"\s*\?(?![.?])|\$?/", part[m.end():m.end() + 4]):
                continue  # `${apiKey ? "set" : "unset"}` or /apiKey$/: only whether it is there
            if after.startswith("(") or re.match(r"\s*[:=](?!=)", after) and part is code:
                continue  # a function call or a keyword argument name, not the value
            return prefix + name
    return None


CODE_RULES: tuple[CodeRule, ...] = (
    _rule("code-debug-mode", "Debug mode left on", "warning", {".py"}, ("DEBUG",),
          r"^DEBUG\s*=\s*True\b",  # module level: an indented one is usually an example in a docstring
          "error pages then show your code, folder names and settings to anyone. Read it from the environment",
          file_name=r"(?:^|/)(?:settings|production|prod|config)[^/]*\.py$"),
    _rule("code-debug-mode", "Debug mode left on", "warning", {".py"}, ("debug",),
          r"\.run\([^)#]*\bdebug\s*=\s*True",
          "the debugger lets anyone who can reach the page run code on your computer. Use it only locally"),
    _rule("code-debug-mode", "Debug mode left on", "warning", {".ini", ".conf", ".php", ".htaccess"}, ("display_errors",),
          r"(?i)display_errors[\"'\s,=]+(?:on|1|true)\b",
          "error messages then show your folder names to visitors. Log errors instead"),
    _rule("code-debug-mode", "Debug mode left on", "warning", {".env"}, ("DEBUG",),
          r"^(?:FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG|DEBUG)\s*=\s*[\"']?(?:1|true|True|on)\b",
          "a committed .env with debug on usually ends up in production"),
    _rule("code-error-details", "Error details sent to the visitor", "warning", _CODE, ("stack", "traceback", "format_exc", "getTrace"),
          r"(?:res(?:ponse)?\s*\.\s*(?:send|json|write|end|status\([^)]*\)\s*\.\s*(?:send|json))\s*\([^;\n]*\b(?:err|error|e|ex)\.stack"
          r"|return\s+[^\n#]*traceback\.format_exc\(\)|(?:echo|print)\s+\$\w+->getTraceAsString\(\))",
          "a stack trace shows your folder names and code. Log it, and show the visitor a short message"),
    _rule("code-logs-personal-data", "Personal data or passwords written to logs", "warning", _CODE, ("log", "Log", "LOG", "console", "NSLog"),
          _LOG_CALL_RE + r"(?P<args>[^\n;]{0,200})",
          "logs are kept for years, copied to other services and read by many people. Log an id instead",
          personal_args=True),
    _rule("code-session-recording", "Session recording", "warning", _WEB, ("hotjar", "fullstory", "logrocket", "clarity.ms", "mouseflow", "smartlook", "inspectlet", "luckyorange"),
          r"(?i)\b(?:static\.hotjar\.com|hotjar\.com/c/|fullstory\.com/s/fs\.js|edge\.fullstory\.com|cdn\.logrocket\.(?:io|com)|LogRocket\.init|www\.clarity\.ms/tag|cdn\.mouseflow\.com|rec\.smartlook\.com|cdn\.inspectlet\.com|luckyorange\.(?:com|net))",
          "it records what every visitor types and clicks, and sends it to another company. Say so in your privacy policy"),
    _rule("code-third-party-tracker", "Analytics or advertising tracker", "info", _WEB, ("googletagmanager", "google-analytics", "connect.facebook.net", "fbq(", "mixpanel", "segment.com", "amplitude", "tiktok", "snap.licdn", "doubleclick"),
          r"(?i)\b(?:googletagmanager\.com/(?:gtag|gtm)|google-analytics\.com/(?:analytics|ga)\.js|connect\.facebook\.net/[^\"']*fbevents|fbq\(\s*[\"']init|cdn\.mxpnl\.com|cdn\.segment\.com/analytics|cdn\.amplitude\.com|analytics\.tiktok\.com|snap\.licdn\.com|doubleclick\.net)",
          "it tells another company about every visitor. Fine if you meant it; make sure your privacy policy says so"),
    _rule("code-open-database", "Database open to everyone", "warning", {".rules"}, ("if true", "allow read", "allow write"),
          r"allow\s+(?:\w+\s*,\s*)*(?:write|create|update|delete)(?:\s*,\s*\w+)*\s*(?::\s*if\s+true\s*)?;",
          "anyone on the internet can read or change every record, including your users' details. Check the user in the rule",
          file_name=r"(?:^|/)(?:firestore|storage)[^/]*\.rules$"),
    _rule("code-open-database", "Database open to everyone", "warning", {".json"}, (".read", ".write"),
          r"[\"']\.write[\"']\s*:\s*(?:true|[\"']true[\"'])",
          "anyone on the internet can read or change every record, including your users' details. Check auth in the rule",
          file_name=r"(?:^|/)(?:database|firebase)[^/]*rules[^/]*\.json$"),
    _rule("code-open-database", "Database anyone can read", "info", {".rules"}, ("allow read", "allow get", "allow list"),
          r"allow\s+(?:read|get|list)(?:\s*,\s*(?:read|get|list))*\s*(?::\s*if\s+true\s*)?;",
          "fine for public data such as posts. Make sure no user details are stored under it",
          file_name=r"(?:^|/)(?:firestore|storage)[^/]*\.rules$"),
    _rule("code-open-database", "Database anyone can read", "info", {".json"}, (".read",),
          r"[\"']\.read[\"']\s*:\s*(?:true|[\"']true[\"'])",
          "fine for public data such as posts. Make sure no user details are stored under it",
          file_name=r"(?:^|/)(?:database|firebase)[^/]*rules[^/]*\.json$"),
    _rule("code-public-storage", "Storage bucket open to everyone", "warning", {".tf", ".json", ".yaml", ".yml"}, ("public-read", "allUsers", "BlockPublicAcls"),
          r"(?:acl\s*[=:]\s*[\"']public-read(?:-write)?[\"']|[\"']?member[\"']?\s*[=:]\s*[\"']allUsers[\"']|BlockPublicAcls\s*[=:]\s*false)",
          "every file in it can be listed and downloaded by anyone. Make sure nothing personal goes there"),
    _rule("code-directory-listing", "Folder listing switched on", "warning", {".conf", ".htaccess"}, ("autoindex", "Indexes"),
          r"(?i)^\s*(?:autoindex\s+on\s*;|Options\s+[^#\n]*(?<![-\w])\+?Indexes\b)",
          "visitors can browse every file in the folder, including backups and uploads. Switch it off"),
    _rule("code-debug-mode", "Debug mode left on", "warning", {".xml"}, ("debuggable",),
          r"android:debuggable\s*=\s*[\"']true[\"']",
          "anyone with the app can read its data and settings. Let the build tool set it",
          file_name=r"AndroidManifest\.xml$"),
    _rule("code-ci-shows-secret", "Secret printed in a public build log", "warning", {".yml", ".yaml"}, ("secrets.",),
          r"\becho\s+[\"']?\$\{\{\s*secrets\.\w+\s*\}\}[\"']?\s*\|\s*(?:base64|xxd|od|rev|hexdump|sed|tr)\b[^|>\n]*$",
          "GitHub hides a secret in logs only while it looks the same. Encoded or reversed, anyone can read it in the log",
          file_name=r"(?:^|/)\.github/workflows/"),
    _rule("code-ci-untrusted-checkout", "Strangers' pull requests run with your secrets", "warning", {".yml", ".yaml"},
          ("pull_request.head",),
          r"\bref:\s*[\"']?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}",
          "pull_request_target runs with your secrets, and this step checks out the stranger's code. Use pull_request instead",
          file_name=r"(?:^|/)\.github/workflows/", also_needs="pull_request_target"),
    _rule("code-docker-baked-secret", "Password built into a container image", "warning", {".dockerfile"},
          ("ENV", "ARG"),
          r"(?i)^\s*(?:ENV|ARG)\s+(?:\w+=\S+\s+)*(?!(?:VITE|NEXT_PUBLIC|REACT_APP|EXPO_PUBLIC|PUBLIC|NUXT_PUBLIC)_)\w*(?:passw(?:or)?d|secret|token|api_?key|private_?key|access_?key)\w*(?<!_URL)(?<!_FILE)(?<!_PATH)(?<!_DIR)(?<!_HOST)(?<!_NAME)(?<!_ENDPOINT)"
          r"\s*(?:=|\s)\s*[\"']?(?!\$|changeme|change_me|password\b|secret\b|example|your[_-]|<|x{3,})[^\s\"'$]{4,}",
          "anyone who pulls the image can read it with docker history. Pass it in when the container starts"),
    _rule("code-docker-baked-secret", "Key file copied into a container image", "warning", {".dockerfile"},
          ("COPY", "ADD"),
          r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(?:\S+\s+)*?(?:\S*/)?(?:\.env|id_rsa|id_ed25519|\.pypirc|\.netrc"
          r"|\.aws|\.ssh|credentials\.json|service[-_]?account[\w-]*\.json"
          r"|(?![\w-]*(?:roots?|ca|cacert|ca-bundle|chain|fullchain|cert|certs|certificates?|public|pub)\.pem)[\w-]+\.pem)(?=/?\s+\S)",
          "the file stays in the image even if a later step deletes it. Use a build secret (RUN --mount=type=secret)"),
    _rule("code-docker-baked-secret", "Package settings copied into a container image", "info", {".dockerfile"},
          (".npmrc",),
          r"^\s*(?:COPY|ADD)\s+(?:--\S+\s+)*(?:\S+\s+)*?(?:\S*/)?\.npmrc(?=\s+\S)",
          "fine while it holds settings only. A login token in it would stay in the image: use a build secret for that"),
    _rule("code-public-source-maps", "Source maps published with the site", "info", {".js", ".mjs", ".cjs", ".ts", ".json", ".env"}, ("productionSourceMap", "GENERATE_SOURCEMAP", "productionBrowserSourceMaps"),
          r"(?:productionSourceMap|productionBrowserSourceMaps)\s*:\s*true|GENERATE_SOURCEMAP\s*=\s*true",
          "source maps publish your original code and often your home folder name"),
)

# A command-line tool's console output goes to the person running it, not to a log.
_CLI_PATH = re.compile(r"(?i)(?:^|/)(?:cli|commands?|bin|scripts?|tools?)/")
# Seed scripts fill a development database with made-up accounts and say which ones they made.
_SEED_PATH = re.compile(r"(?i)(?:^|/)(?:seeds?|seeders?)/|(?:^|/)seed(?:er|s|_data|-data)?\.\w+$")
_TEMPLATE = re.compile(r"(?i)\.(?:example|sample|template|dist|tpl)$|\.(?:example|sample)\.\w+$")
_TEST_PATH = re.compile(r"(?i)(?:^|/)(?:tests?|spec|__tests__|examples?|docs?|fixtures?)/|[._-](?:test|spec)\.\w+$|(?:^|/)test_[^/]*$")


def applies(rule: CodeRule, path: str) -> bool:
    p = PurePosixPath(path)
    ext = p.suffix.lower() if p.suffix else ("." + p.name.lstrip(".") if p.name.startswith(".") else "")
    if p.name.lower() == ".env" or p.name.lower().startswith(".env."):
        ext = ".env"
    if re.match(r"(?i)(?:docker|container)file(?:\.[\w-]+)?$|.+\.dockerfile$", p.name):
        ext = ".dockerfile"
    if ext not in rule.exts:
        return False
    return not rule.file_name or bool(rule.file_name.search(path))


def scan(path: str, lines: list[str], text: str) -> list[tuple[CodeRule, int, int, str]]:
    """Return (rule, line number, column, matched text) for each problem found."""
    rules = [r for r in CODE_RULES if any(s in text for s in r.requires) and applies(r, path)
             and (not r.also_needs or r.also_needs in text)]
    if not rules:
        return []
    # Tests, and templates people copy and edit (.env.example), describe code rather than run it.
    local = bool(_TEST_PATH.search(path) or _TEMPLATE.search(path) or _SEED_PATH.search(path))
    found: list[tuple[CodeRule, int, int, str]] = []
    taken: set[tuple[str, int]] = set()
    for number, line in enumerate(lines, start=1):
        if len(line) > 4000:
            continue
        for rule in rules:
            if (rule.rule_id, number) in taken:
                continue
            m = rule.pattern.search(line)
            if m and rule.personal_args:
                name = personal_variable(m.group("args"))
                if not name or re.search(rf"\b{re.escape(name)}\s*\.\s*(?:length|size|count)\b|\blen\(\s*[\w.]*\b{re.escape(name)}\s*\)",
                                         m.group("args"), re.I):
                    continue  # token.length: how long it is, not the token
                quiet = local or (_CLI_PATH.search(path) and "console" in m.group(0))
                if _IP_NAME.search(name):
                    found.append((_IP_NOTE, number, m.start() + 1, name))
                else:
                    found.append((rule if not quiet else _as_note(rule), number, m.start() + 1, name))
                taken.add((rule.rule_id, number))
                continue
            if m:
                taken.add((rule.rule_id, number))
                found.append((rule if not local else _as_note(rule), number, m.start() + 1, m.group(0)))
    return found


_IP_NAME = re.compile(r"(?i)(?:remote_?addr|_?ip|x_?forwarded_?for)$")
_IP_NOTE = CodeRule("code-logs-ip-address", "Visitors' IP addresses written to logs", "info", frozenset(), (), re.compile(""),
                    "normal for security logs, but they count as personal data in the EU: keep them for a short time")


def _as_note(rule: CodeRule) -> CodeRule:
    return CodeRule(rule.rule_id, rule.name, "info", rule.exts, rule.requires, rule.pattern, rule.advice, rule.file_name,
                    rule.personal_args, rule.also_needs)
