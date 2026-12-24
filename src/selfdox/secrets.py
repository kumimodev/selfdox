"""Built-in, high-confidence secret detection and redaction.

This is a safety net, not a gitleaks replacement: a scan must never look clean just because no
external scanner is installed. When gitleaks is on PATH its (much larger) ruleset runs as well and
duplicate findings are merged.
"""

from __future__ import annotations

import bisect
import hashlib
import math
import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass


@dataclass(frozen=True)
class SecretRule:
    rule_id: str
    name: str
    keywords: tuple[str, ...]  # cheap literal prefilter, lowercase
    pattern: re.Pattern[str]
    severity: str = "error"
    generic: bool = False  # generic rules get entropy checks


@dataclass(frozen=True)
class SecretMatch:
    rule: SecretRule
    value: str
    start: int
    end: int


def _r(rule_id: str, name: str, keywords: str, pattern: str, *, unicode: bool = False, **kw: object) -> SecretRule:
    # Keys are ASCII, so word edges are ASCII too: Chinese text runs into a key without a space ("密钥是ghp_…"),
    # and with Unicode edges "是" counts as a letter, so \b found no edge there.
    return SecretRule(rule_id, name, tuple(keywords.split()),  # type: ignore[arg-type]
                      re.compile(pattern, 0 if unicode else re.ASCII), **kw)


# Words for "password", "secret key" and "token" in other languages. Chinese, Japanese and Korean labels are often
# glued to other words (数据库密码, API密钥); the others stand alone. Words that also mean everyday things are left out
# (Russian "ключ" = key, Italian "parola" = word).
_CJK_LABELS = ("密码", "密碼", "口令", "密钥", "密鑰", "秘钥", "秘鑰", "私钥", "私鑰", "令牌", "凭证", "憑證", "授权码", "授權碼",
               "パスワード", "暗証番号", "秘密鍵", "トークン", "비밀번호", "비밀키", "토큰")
_LATIN_LABELS = ("пароль", "токен", "contraseña", "contrasena", "senha", "passwort", "kennwort", r"mot[ _-]?de[ _-]?passe",
                 "wachtwoord", "hasło", "haslo", "şifre", "sifre", r"kata[ _-]?laluan", r"kata[ _-]?sandi", r"mật[ _-]?khẩu",
                 r"mat[ _-]?khau", "รหัสผ่าน", "parolă", "lösenord", "losenord", "salasana", "adgangskode", "passord",
                 "heslo", "jelszó", "jelszo", "κωδικός", "סיסמה", "كلمة المرور", "पासवर्ड")
# The quick pre-check uses the last word of each phrase: "passe", not "mot" (in "format").
_OTHER_LANGUAGE_LABELS = (*_CJK_LABELS, *(re.sub(r"\[ _-\]\?", " ", w).split()[-1] for w in _LATIN_LABELS))


# Keys printed in tool and library docs (Hardhat/Anvil's first test accounts, the web3 docs example): public, worthless.
_PUBLIC_WALLET_KEYS = ("ac0974bec39a17e36ba4a6b4d238ff944bacb478", "59c6995e998f97a5a0044966f0945389dc9e86da",
                       "5de4111afa1a4b94908f83103eb1f1706367c2e6", "7c852118294e51e653712a81e05800f419141751",
                       "47e179ec197488593b187f80a00eb0da91f1b9d0", "4c0883a69102937d6231471b5dbb6204fe512961")


def _readable_base32(value: str) -> bool:
    import base64
    try:
        raw = base64.b32decode(value.upper() + "=" * (-len(value) % 8))
    except ValueError:
        return False
    return bool(raw) and sum(32 <= b < 127 for b in raw) >= 0.9 * len(raw)


def _jwt_claims(token: str) -> dict:
    import base64
    import json
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (ValueError, IndexError, UnicodeDecodeError):
        return {}
    return claims if isinstance(claims, dict) else {}


def _jwt_role(token: str) -> str:
    claims = _jwt_claims(token)
    if claims.get("iss") == "supabase-demo":
        return ""  # the local development key, the same on every machine and printed by `supabase start`
    return str(claims.get("role", ""))


# Group 1, when present, is the secret itself; otherwise the whole match is.
SECRET_RULES: tuple[SecretRule, ...] = (
    _r("secret-private-key", "Private key", "private",
       r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----"),
    _r("secret-aws-access-key", "AWS access key", "akia asia", r"\b((?:AKIA|ASIA)[A-Z2-7]{16})\b"),
    _r("secret-github-token", "GitHub token", "ghp_ gho_ ghu_ ghs_ ghr_ github_pat_",
       r"\b(gh[pousr]_[A-Za-z0-9]{36,251}|github_pat_[A-Za-z0-9_]{60,251})\b"),
    _r("secret-gitlab-token", "GitLab token", "glpat-", r"\b(glpat-[A-Za-z0-9_-]{20,})"),
    _r("secret-anthropic-key", "Anthropic API key", "sk-ant-", r"\b(sk-ant-[A-Za-z0-9_-]{32,})"),
    _r("secret-openai-key", "OpenAI API key", "sk-proj- sk-svcacct- t3blbkfj",
       r"\b(sk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{40,}|sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})"),
    _r("secret-huggingface-token", "Hugging Face token", "hf_", r"\b(hf_[A-Za-z0-9]{34,})\b"),
    _r("secret-google-api-key", "Google API key", "aiza", r"\b(AIza[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])"),
    _r("secret-slack-token", "Slack token", "xox xapp-", r"\b((?:xox[abeoprs]|xapp)-[A-Za-z0-9-]{20,})"),
    _r("secret-slack-webhook", "Slack webhook URL", "hooks.slack.com",
       r"(https://hooks\.slack\.com/services/T[A-Z0-9]{6,}/B[A-Z0-9]{6,}/[A-Za-z0-9]{20,})"),
    _r("secret-discord-webhook", "Discord webhook URL", "/api/webhooks/",
       r"(https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_-]{60,})"),
    _r("secret-discord-bot-token", "Discord bot token", "discord",
       r"(?<![\w-])([MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})(?![\w-])"),
    _r("secret-azure-storage-key", "Azure storage key", "accountkey",  # Eby8vdM0 is the public emulator key
       r"(?i:AccountKey)\s*=\s*(?!Eby8vdM0)([A-Za-z0-9+/]{86}==)"),
    _r("secret-azure-sas", "Azure shared access signature", "sig=",
       r"[?&]s[a-z]{1,2}=[^\s\"'<>]{0,300}?&sig=([A-Za-z0-9%/+]{40,}(?:%3[dD]|=))"),
    _r("secret-wifi-password", "Wi-Fi password", "psk",
       r"(?i)(?:^|[\s,{])(?:psk|wpa-psk|wpa_passphrase|wifi[_-]?psk)\s*[=:]\s*(?:\"([^\"\n]{8,63})\"|'([^'\n]{8,63})'|([^\s\"'#;,(){}]{8,63})\s*(?:#.*)?$)"),
    _r("secret-wifi-password", "Wi-Fi password (in Wi-Fi QR code text)", "wifi:",  # the text a guest Wi-Fi QR code holds
       r"(?i)(?<![\w-])WIFI:(?:[TSHIR]:(?:[^;\\\n]|\\.)*;)*?P:((?:[^;\\\n]|\\.){8,63});"),
    _r("secret-telegram-bot-token", "Telegram bot token", ":aa", r"(?<![\w/])(\d{8,10}:AA[A-Za-z0-9_-]{33})(?![\w-])"),
    _r("secret-stripe-key", "Stripe live key", "k_live_", r"\b([sr]k_live_[A-Za-z0-9]{20,})\b"),
    _r("secret-tailscale-key", "Tailscale key", "tskey-",
       r"\b(tskey-(?:auth|api|client|scim|webhook)-[A-Za-z0-9]{8,}-[A-Za-z0-9]{20,})\b"),
    _r("secret-cloudflare-tunnel-token", "Cloudflare tunnel token", "eyjhijoi",
       r"\b(eyJhIjoi[A-Za-z0-9+/=_-]{100,})"),
    _r("secret-npm-token", "npm token", "npm_", r"\b(npm_[A-Za-z0-9]{36})\b"),
    _r("secret-pypi-token", "PyPI token", "pypi-", r"\b(pypi-AgE[A-Za-z0-9_-]{50,})"),
    _r("secret-sendgrid-key", "SendGrid key", "sg.", r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})"),
    _r("secret-digitalocean-token", "DigitalOcean token", "dop_v1_", r"\b(dop_v1_[a-f0-9]{64})\b"),
    _r("secret-wireguard-key", "WireGuard private key", "privatekey",
       r"(?im)^\s*PrivateKey\s*=\s*([A-Za-z0-9+/]{43}=)"),
    _r("secret-google-oauth-secret", "Google OAuth client secret", "gocspx-",
       r"\b(GOCSPX-[A-Za-z0-9_-]{28})(?![A-Za-z0-9_-])"),
    _r("secret-shopify-token", "Shopify token", "shpat_ shpca_ shppa_ shpss_", r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b"),
    _r("secret-groq-key", "Groq API key", "gsk_", r"\b(gsk_[A-Za-z0-9]{52})\b"),
    _r("secret-xai-key", "xAI API key", "xai-", r"\b(xai-[A-Za-z0-9]{80})\b"),
    _r("secret-replicate-token", "Replicate token", "r8_", r"\b(r8_[A-Za-z0-9]{37})\b"),
    _r("secret-aws-secret-key", "AWS secret access key", "aws_secret_access_key secret_access_key awssecretaccesskey",
       r"(?i)(?:aws_?)?secret_?access_?key[\"']?\s*[=:]\s*[\"']?((?:[A-Za-z0-9+]|\\?/){40,48})(?![A-Za-z0-9/+=])"),
    # A private key stored base64-encoded: kubeconfig client-key-data, Kubernetes secrets, CI variables.
    _r("secret-private-key-encoded", "Private key (base64-encoded)", "ls0tls1crudjtib",
       r"\b((?:LS0tLS1CRUdJTiBQUklWQVRFIEtFWS0tLS0t|LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0t|LS0tLS1CRUdJTiBFQyBQUklWQVRFIEtFWS0tLS0t"
       r"|LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0t|LS0tLS1CRUdJTiBEU0EgUFJJVkFURSBLRVktLS0t"
       r"|LS0tLS1CRUdJTiBFTkNSWVBURUQgUFJJVkFURSBLRVktLS0t)[A-Za-z0-9+/]{200,}={0,2})"),
    _r("secret-npm-token", "npm token in .npmrc", "_authtoken",
       r"(?i):_authToken\s*=\s*([^\s\"'$]{20,200})", severity="error", generic=True),
    _r("secret-langsmith-key", "LangSmith API key", "lsv2_", r"\b(lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{8,12})\b"),
    _r("secret-pinecone-key", "Pinecone API key", "pcsk_", r"\b(pcsk_[A-Za-z0-9]{4,10}_[A-Za-z0-9]{40,90})\b"),
    _r("secret-tavily-key", "Tavily API key", "tvly-", r"\b(tvly-(?:dev-|prod-)?[A-Za-z0-9]{24,64})\b"),
    _r("secret-perplexity-key", "Perplexity API key", "pplx-", r"\b(pplx-[A-Za-z0-9]{40,64})\b"),
    _r("secret-linear-key", "Linear API key", "lin_api_", r"\b(lin_api_[A-Za-z0-9]{40})\b"),
    _r("secret-doppler-token", "Doppler token", "dp.pt. dp.st. dp.sa. dp.ct. dp.scim. dp.audit.",
       r"\b(dp\.(?:pt|st|sa|ct|scim|audit)\.(?:[a-z0-9_-]{1,40}\.)?[A-Za-z0-9]{40,44})\b"),
    _r("secret-vault-token", "HashiCorp Vault token", "hvs. hvb.", r"\b(hv[sb]\.[A-Za-z0-9_-]{90,})"),
    _r("secret-terraform-cloud-token", "Terraform Cloud token", ".atlasv1.",
       r"\b([A-Za-z0-9]{14}\.atlasv1\.[A-Za-z0-9_-]{60,})"),
    _r("secret-newrelic-key", "New Relic key", "nrak- nrii- nrjs-", r"\b(NRAK-[A-Z0-9]{27}|NRII-[A-Za-z0-9_-]{32}|NRJS-[a-f0-9]{19})\b"),
    _r("secret-notion-token", "Notion integration token", "secret_ ntn_",
       r"\b(secret_[A-Za-z0-9]{43}|ntn_[A-Za-z0-9]{40,50})\b"),
    _r("secret-airtable-token", "Airtable token", "pat", r"\b(pat[A-Za-z0-9]{14}\.[a-f0-9]{64})\b"),
    _r("secret-figma-token", "Figma token", "figd_ figu_", r"\b(fig[du]_[A-Za-z0-9_-]{40,})"),
    _r("secret-mailgun-key", "Mailgun key", "mailgun", r"(?i)mailgun.{0,60}?\b(key-[0-9a-f]{32})\b"),
    _r("secret-1password-token", "1Password service account token", "ops_eyj", r"\b(ops_eyJ[A-Za-z0-9_+/=-]{100,})"),
    _r("secret-pulumi-token", "Pulumi access token", "pul-", r"\b(pul-[a-f0-9]{40})\b"),
    _r("secret-sentry-token", "Sentry auth token", "sntrys_ sntryu_", r"\b(sntrys_eyJ[A-Za-z0-9_+/=-]{50,}|sntryu_[a-f0-9]{64})"),
    _r("secret-docker-token", "Docker Hub access token", "dckr_pat_ dckr_oat_", r"\b(dckr_(?:pat|oat)_[A-Za-z0-9_-]{27,})"),
    # A Supabase-style JWT whose own payload says it bypasses every access rule. The public "anon" key stays quiet.
    _r("secret-service-role-jwt", "Service-role token (full database access)", "eyj",
       r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,})"),
    # A two-factor seed: whoever has it gets your codes, so the second factor is gone.
    _r("secret-totp-seed", "Two-factor (TOTP) seed", "otpauth://",
       r"(?i)otpauth://[th]otp/[^\s\"'<>]*?[?&]secret=([A-Z2-7]{16,128})"),
    # A wallet's recovery words: whoever has them owns the wallet.
    _r("secret-seed-phrase", "Wallet recovery words (seed phrase)", "mnemonic seed recovery phrase",
       r"(?i)(?:mnemonic|seed[ _-]?phrase|seed[ _-]?words|recovery[ _-]?phrase|secret[ _-]?recovery[ _-]?phrase)[\"']?\s*[:=]?\s*[\"'`]?"
       r"((?:[a-z]{3,8}[ ,]+){11,23}[a-z]{3,8})\b"),
    _r("secret-browser-cookies", "Exported browser cookies (logged-in sessions)", "cookie file true false",
       r"(?im)^(?:#\s*(?:Netscape\s+)?HTTP\s+Cookie\s+File.*$|#HttpOnly_)?\.?[\w.-]+\.[a-z]{2,}\t(?:TRUE|FALSE)\t/[^\t]*\t(?:TRUE|FALSE)\t\d{1,12}\t[^\t\n]{1,100}\t([^\t\s]{16,4000})"),
    _r("secret-wallet-private-key", "Wallet private key", "private priv wallet",
       r"(?i)\b(?:[a-z_]*private[_-]?key|priv[_-]?key|wallet[_-]?key|deployer[_-]?key|signer[_-]?key)(?![a-z_]*(?:hash|sha|digest|fingerprint|_id|path|file))"
       r"(?:[\"']\s*:\s*|\s*(?:=|:=|=>)\s*|\s*:\s+)[\"'`]?(?:0x)?([0-9a-fA-F]{64})(?![0-9a-fA-F])"),
    _r("secret-auth-header", "Login header (Authorization or session cookie)", "authorization cookie:",
       r"(?i)(?:\bauthorization[\"']?\s*[:=]\s*[\"']?(?:bearer|basic|token)\s+([A-Za-z0-9._~+/-]{20,500}={0,2})"
       r"|\bcookie[\"']?\s*:\s*[\"']?(?:[^\n;]*;\s*)?[\w-]*(?:sess|sid|token|auth)[\w-]*=([^;\s\"']{16,500}))",
       severity="warning", generic=True),
    _r("secret-putty-key", "PuTTY private key", "private-lines", r"^(Private-Lines:\s*\d+)\s*$"),
    # The same settings, written the way other languages and formats write them.
    _r("secret-config-credential", "Hard-coded credential in a config file",
       "password passwd secret token apikey api_key api-key pwd connectionstring",
       r"(?i)(?:<[\w:.-]*(?:password|passwd|secret|token|api[_-]?key|apikey)(?![\w:.-]*?id>)[\w:.-]*>([^<\s]{8,200})</"
       r"|<add\s+key=\"[^\"]*(?:password|passwd|secret|token|api[_-]?key|apikey)[^\"]*\"\s+value=\"([^\"]{8,200})\""
       r"|\bdefine\(\s*['\"][A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|AUTH_KEY|SALT)[A-Z0-9_]*['\"]\s*,\s*['\"]([^'\"]{8,200})['\"]"
       r"|(?:server|data source|host|user id|uid|database|initial catalog)\s*=[^\"'\n<>]*?;\s*(?:password|pwd)\s*=\s*([^;\"'\s<>]{6,200})"
       r"|\b(?:password|pwd)\s*=\s*([^;\"'\s<>]{6,200})\s*;\s*(?:server|data source|host|user id|uid|database|initial catalog)\s*="
       r"|[?&](?:api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|client[_-]?secret|password|passwd|pwd)=([^&\s\"'#<>()\[\]\\{}]{12,200})"
       r"|\bmachine\s+\S+\s+login\s+\S+\s+password\s+(\S{6,200})"
       r"|ConvertTo-SecureString\s+(?:-String\s+)?[\"']([^\"']{8,200})[\"']\s+-AsPlainText)",
       severity="warning", generic=True),
    # A password typed on a command line in a script: mysql -pX, sshpass -p X, curl -u user:X, ansible_password=X.
    _r("secret-command-line-password", "Password on a command line", "mysql mysqldump sshpass curl ansible_ pass",
       r"(?:\bmysql(?:dump|admin)?\b[^\n|;]*?\s-p([^\s\"'$<>-][^\s\"'$<>]{5,100})"
       r"|\bsshpass\s+-p\s*[\"']?([^\s\"'$<>]{6,100})"
       r"|\bcurl\b[^\n|;]*?\s(?:-u|--user)\s+[\"']?[^\s:\"'$]{1,64}:([^\s\"'$<>@]{6,100})"
       r"|\bansible_(?:ssh_|become_)?pass(?:word)?\s*[=:]\s*[\"']?([^\s\"'$<>{]{6,100}))",
       severity="warning", generic=True),
    _r("secret-postman-key", "Postman API key", "pmak-", r"\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\b"),
    _r("secret-grafana-token", "Grafana token", "glc_ glsa_",
       r"\b(glc_[A-Za-z0-9+/]{32,400}={0,2}|glsa_[A-Za-z0-9]{32}_[a-f0-9]{8})(?![A-Za-z0-9+/_])"),
    _r("secret-mapbox-secret", "Mapbox secret token", "sk.eyj", r"\b(sk\.eyJ[A-Za-z0-9_-]{50,}\.[A-Za-z0-9_-]{20,})"),
    _r("secret-age-key", "age private key", "age-secret-key-1", r"\b(AGE-SECRET-KEY-1[0-9A-Z]{58})\b"),
    _r("secret-url-credentials", "Password inside a URL", "://",
       r"(?<=://)[^\s:/@\"'<>{}$]{1,64}:([^\s/@\"'<>{}$]{6,128})@[A-Za-z0-9.-]+",
       severity="warning", generic=True),
    _r("secret-generic-assignment", "Hard-coded credential",
       "password passwd secret token api_key apikey api-key",
       r"(?i)(?:password|passwd|secret|token|api[_-]?key)[a-z0-9_]{0,20}(?:\\?[\"'＂”」』])?\]?\s*(?::|=|:=|=>|：|＝)\s*"
       r"\\?[\"'＂“「『]((?:[^\s\"'<>\\＂“”「」『』]|\\(?![\"'])){12,200})\\?[\"'＂”」』]",
       severity="warning", generic=True),
    # The same in other languages (密码：…, パスワード=…, contraseña: …), quoted or not, with full-width punctuation and,
    # in Chinese, Japanese and Korean, "is" (密码是…). The value must be ASCII: secrets are, and so a placeholder
    # written in the language itself (请输入你的密码) never matches, and the value ends where the sentence goes on.
    _r("secret-generic-assignment", "Hard-coded credential (label in another language)",
       " ".join(_OTHER_LANGUAGE_LABELS),
       r"(?i)(?:(?:" + "|".join(_CJK_LABELS) + r")[\w-]{0,12}?(?:[\"'＂”」』])?\s*(?:[:=：＝]|:=|=>|是|为|為|は|는|은|이|(?=[「『“]))"
       r"|(?<![^\W\d_])(?:" + "|".join(_LATIN_LABELS) + r")(?![^\W\d_])[\w-]{0,20}?(?:[\"'＂”」』])?\s*(?:[:=：＝]|:=|=>))"
       r"\s*[\"'＂“「『]?([!#-&(-+\-./0-:=?-\[\]^_a-z{-~]{12,200})(?![!#-&(-+\-./0-:=?-\[\]^_a-z{-~])",
       severity="warning", generic=True, unicode=True),
    # The same, written without quotes, as .env files, shell exports, YAML and compose files do. Only those files
    # use it (see UNQUOTED_RULE): in program code a bare name after "=" is another variable.
    _r("secret-generic-assignment", "Hard-coded credential in a settings file",
       "password passwd secret token api_key apikey api-key",
       r"(?im)(?:^|[\s;])(?:export\s+)?[A-Za-z0-9_.-]*(?:password|passwd|secret(?:[_.-]?key)?|token|api[_.-]?key)"
       r"\s*[=:：＝]\s*([^\s\"'`#<>,;]{12,200})(?=\s|$)",
       severity="warning", generic=True),
)
UNQUOTED_RULE = SECRET_RULES[-1]
_OTHER_LANGUAGE_RULE = next(r for r in SECRET_RULES if r.name.endswith("(label in another language)"))

_PLACEHOLDER_RE = re.compile(
    r"(?i)example|placeholder|changeme|change[-_]?me|your[-_]|dummy|sample|redacted|replace|insert|"
    r"password|secret|notreal|fake|xxxx|\*{3,}|\.{3,}|0{8,}|1234567|abcd"
)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in (text.count(ch) for ch in set(text)))


def _plausible(rule: SecretRule, value: str) -> bool:
    if rule.rule_id == "secret-private-key":
        return True
    if rule.rule_id == "secret-totp-seed":
        # A real seed is random bytes. Examples spell words: "JBSWY3DP…" is "Hello", "GEZDGNBV…" is "12345".
        return not (value.upper().startswith(("JBSWY3DP", "GEZDGNBV", "KRSXG5C", "ORSXG5A")) or _readable_base32(value))
    if rule.rule_id == "secret-seed-phrase":
        words = value.replace(",", " ").split()
        return len(words) in (12, 15, 18, 21, 24) and len(set(words)) >= 9 and not _PLACEHOLDER_RE.search(value)
    if rule.rule_id == "secret-wallet-private-key":
        low = value.lower()
        return len(set(low)) >= 10 and not low.startswith(_PUBLIC_WALLET_KEYS)
    if rule.rule_id == "secret-service-role-jwt":
        return _jwt_role(value) == "service_role"
    if rule.rule_id == "secret-age-key":
        value = value[len("AGE-SECRET-KEY-1"):]  # the fixed prefix itself contains the word SECRET
    elif rule.rule_id == "secret-notion-token" and value.startswith("secret_"):
        value = value[len("secret_"):]
    if _PLACEHOLDER_RE.search(value) or len(set(value)) < 6:
        return False
    if "\\u" in value and re.search(r"\\u[0-9a-fA-F]{4}", value):
        # A JSON escape (Contrase\u00f1a) puts digits into a plain word: judge the word itself.
        value = re.sub(r"\\u[0-9a-fA-F]{4}", "u", value)
    if rule.rule_id == "secret-wifi-password" and re.search(r"[$%{<]|^[0-9a-f]{64}$", value):
        return False  # a variable, a template, or the hashed form wpa_passphrase writes
    if not rule.generic:
        return True
    if rule is _OTHER_LANGUAGE_RULE and "/" in value and not value.startswith("/"):
        value = value.rsplit("/", 1)[1]  # 账号/密码：admin/… is a login pair: judge the password part
        if len(value) < 12 or _PLACEHOLDER_RE.search(value) or len(set(value)) < 6:
            return False
    has_letter = any(c.isalpha() for c in value)
    has_digit = any(c.isdigit() for c in value)
    if not (has_letter and has_digit):
        return False
    if rule.rule_id == "secret-url-credentials":
        return True
    if value.startswith("$") or re.search(r"\$[{(]|\{\{|%\(|\w\(|\{\w*\}", value):
        return False  # template, variable or function call
    if value.startswith("eyJ") and value.count(".") == 2 and _jwt_claims(value).get("iss") == "supabase-demo":
        return False  # Supabase's local development key: public, identical on every machine
    # Encrypted with SOPS or Ansible Vault: storing a secret this way is the safe way.
    if value.startswith(("ENC[", "$ANSIBLE_VAULT")):
        return False
    # A blockchain address (0x + 40 hex: a token contract, a wallet) is public by design. Private keys are 64 hex.
    if re.fullmatch(r"0x[0-9a-fA-F]{40}", value):
        return False
    # Dotted identifiers, URLs, paths and plain slugs are config references, not credentials.
    if re.match(r"(?i)^(?:https?:|/|\./|[a-z_]+\.[a-z_.]+$)", value) or re.fullmatch(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+", value):
        return False  # a URL, a path, a dotted name, or the name of another variable (HIVE_E2E_TIMEOUT_MS)
    if re.fullmatch(r"[A-Za-z_$][\w$]{0,31}(?:\.[A-Za-z_$][\w$]{0,31}){2,}", value) and not value.startswith("eyJ"):
        return False  # process.env.DB_PASS1, settings.auth.Secret2: a reference in code, not the value
    if re.match(r"(?i)^[a-z]+(?:[-_][a-z0-9]{1,15})+$", value) and not (
            re.search(r"[-_]\d+(?:[-_]|$)", value) and re.search(r"[A-Z]", value) and re.search(r"[a-z]", value)):
        return False  # "client-RS256-tokens" is a slug; "plum-Orchard-88-lantern" (words, a capital, a number) is a passphrase
    return entropy(value) >= 3.5


# The setting's name ends in a word for something public: an address, a label or a location, not a credential.
_PUBLIC_NAME = re.compile(r"(?i)(?:address|addr|contract|symbol|decimals|name|label|type|url|uri|endpoint|path|file|"
                          r"header|field|param|ttl|expir\w*|length|limit|count)[\"']?\s*(?::|=|:=|=>)\s*[\"']?$")


def find_secrets(line: str, rules: Sequence[SecretRule] = SECRET_RULES) -> Iterator[SecretMatch]:
    """Yield plausible secrets in one line. Specific rules win over generic ones on overlap."""
    low = line.lower()
    taken: list[tuple[int, int]] = []  # sorted and never overlapping, so two neighbours answer "is this spot taken?"
    for rule in rules:
        if not any(k in low for k in rule.keywords):
            continue
        for m in rule.pattern.finditer(line):
            idx = next((i for i in range(1, m.re.groups + 1) if m.group(i) is not None), 0)
            start, end = m.span(idx)
            at = bisect.bisect_right(taken, (start, end))
            if (at and taken[at - 1][1] > start) or (at < len(taken) and taken[at][0] < end) or not _plausible(
                    rule, m.group(idx)):
                continue
            if rule.rule_id == "secret-generic-assignment" and _PUBLIC_NAME.search(line[m.start():start]):
                continue  # tokenAddress, secretName, apiKeyUrl: a name for something public, not the credential
            bisect.insort(taken, (start, end))
            yield SecretMatch(rule, m.group(idx), start, end)


def rules_present(text: str) -> tuple[SecretRule, ...]:
    """Rules that match somewhere in a file, so most files skip the per-line pass entirely."""
    low = text.lower()
    return tuple(
        r for r in SECRET_RULES if any(k in low for k in r.keywords) and r.pattern.search(text)
    )


def fingerprint(value: str) -> str:
    """Stable non-reversible id so reports can correlate a secret without printing it."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def mask(value: str) -> str:
    if value.startswith("-----BEGIN"):
        # Show only the header line ("-----BEGIN RSA PRIVATE KEY-----"): scanners such as gitleaks give the whole key.
        end = value.find("-----", 10)
        header = value[: end + 5] if end != -1 else value.split("\n", 1)[0][:60]
        return header if value.strip() == header else header + " ********"
    keep = 4 if len(value) >= 16 else 0
    return value[:keep] + "*" * 8


def redact(text: str) -> str:
    """Mask every secret in a snippet. Applied to all output, whatever rule produced it."""
    spans = [(m.start, m.end, m.value) for m in find_secrets(text)]
    for start, end, value in sorted(spans, reverse=True):
        text = text[:start] + mask(value) + text[end:]
    return text
