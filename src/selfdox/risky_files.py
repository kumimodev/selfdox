"""Files that should almost never be published, recognised by name alone."""

from __future__ import annotations

import re

from .models import Finding

_RULES: tuple[tuple[re.Pattern[str], str, str, str], ...] = tuple(
    (re.compile(rf"(?i)(?:^|/)(?:{pattern})$"), rule_id, severity, message)
    for pattern, rule_id, severity, message in (
        (r"\.(?:bash|zsh|python|node_repl|psql|mysql|sqlite|irb)_history|\.history|\.Rhistory|"
         r"ConsoleHost_history\.txt|fish_history|\.histfile|\.zhistory|\.zsh_sessions/.+\.history",
         "risky-shell-history", "error", "Command history: everything you typed, including passwords"),
        (r"\.viminfo|\.netrwhist|\.lesshst|\.python_history\.bak|\.?recently-used\.xbel",
         "risky-editor-history", "warning", "Editor history: lists files and folders you opened"),
        (r"\.aider\.(?:chat|input)\.history(?:\.md)?|\.specstory/history/.+|\.claude/projects/.+|\.codex/sessions/.+|"
         r"\.cursor/chats/.+|chatgpt[-_]export.*|conversations\.json",
         "risky-ai-chat-log", "warning", "AI chat log: may contain anything you pasted into it"),
        (r"\.claude/settings\.local\.json|CLAUDE\.local\.md|\.claude\.json|\.cursor/(?:cli-config|argv)\.json|"
         r"\.gemini/(?:google_accounts|installation_id)\.json|\.codex/history\.jsonl",
         "risky-ai-local-settings", "warning",
         "Personal AI assistant settings, meant to stay on your computer: your account, projects or history"),
        (r"\.gemini/oauth_creds\.json|(?:\.config/)?github-copilot/(?:hosts|apps)\.json|\.aider/oauth-keys\.env|"
         r"\.claude/\.credentials\.json|\.codex/auth\.json",
         "risky-credential-store", "warning", "An AI tool's saved login: a token that acts as you"),
        (r"debug\.keystore", "risky-credential-file", "warning",
         "Android debug signing key: Android Studio makes one for test builds, and published apps use another key"),
        (r"id_(?:rsa|dsa|ecdsa|ed25519)|.+\.(?:ppk|keystore|jks|p12|pfx|kdbx?)|wallet\.dat|\.netrc|\.pgpass|\.htpasswd",
         "risky-credential-file", "error", "Credential file"),
        (r"\.git-credentials|\.docker/config\.json|\.vscode/sftp\.json|sitemanager\.xml|recentservers\.xml|WinSCP\.ini|"
         r"rclone\.conf|\.s3cfg|\.boto|\.my\.cnf|\.aws/credentials|\.azure/accessTokens\.json|"
         r"gcloud/(?:credentials|access_tokens)\.db|token\.pickle|client_secret[\w.-]*\.json|\.pypirc|"
         r"\.vault-token|\.terraformrc|terraform\.rc|\.terraform\.d/credentials\.tfrc\.json|"
         r"serviceAccountKey\.json|[\w.-]*-firebase-adminsdk-[\w-]+\.json|service[-_]account[-_]key[\w.-]*\.json|"
         r"[\w.-]+\.postman_(?:environment|globals)\.json",
         "risky-credential-store", "warning", "A tool's saved logins: server addresses with passwords or tokens"),
        (r"bitwarden_export[\w.-]*\.(?:json|csv)|1PasswordExport[\w.-]*|.+\.1pux|.+\.1pif|lastpass[\w.-]*\.csv|"
         r"(?:chrome|edge|brave|firefox|google|safari|opera|vivaldi)[ _/-]?passwords?\.csv|keepass[\w.-]*export[\w.-]*",
         "risky-password-export", "error", "Password manager export: every password you saved, in plain text"),
        (r"passwords?\.csv", "risky-password-export", "warning", "Looks like an export of saved passwords"),
        (r"aegis-(?:backup|export)[\w.-]*\.(?:json|txt)|andotp[\w.-]*\.(?:json|aes)|.+\.2fas|"
         r"(?:[\w.-]*[-_])?(?:recovery|backup|2fa)[-_]codes?[\w.-]*\.txt",
         "risky-2fa-backup", "error", "Two-factor backup or recovery codes: whoever has them can pass your 2FA"),
        (r"(?:[\w.-]*[-_])?cookies\.txt", "risky-browser-profile", "error",
         "Exported browser cookies: logged-in sessions that anyone can reuse"),
        (r"\.config/gh/hosts\.yml|application_default_credentials\.json|"
         r"\.local/share/keyrings/.+|\.password-store/.+|\.gem/credentials|\.cargo/credentials(?:\.toml)?|"
         r"\.composer/auth\.json|\.m2/settings-security\.xml",
         "risky-credential-store", "warning", "A tool's saved login: a token that acts as you"),
        (r"AuthKey_[A-Z0-9]{10}\.p8", "risky-credential-file", "error", "Credential file"),
        (r"secring\.gpg|\.gnupg/private-keys-v1\.d/.+|\.vault[_-]pass(?:word)?(?:\.txt)?|vault[_-]password(?:\.txt)?",
         "risky-credential-file", "error", "Credential file"),
        (r"core\.\d{2,7}|.+\.(?:hprof|dmp|mdmp)", "risky-memory-dump", "warning",
         "Memory dump: holds whatever the program had in memory, often passwords and personal data"),
        (r"(?:(?:dump|backup|db|database)(?:[-_.](?:\d[\d._-]*|full|all|data|prod|production|latest|db|dump|backup))*|"
         r"(?:prod|production)[-_.]?(?:dump|backup|db|data)(?:[-_.][\w.-]*)?)\.sql(?:\.gz|\.bz2|\.xz|\.zip)?|.+\.sqlite3",
         "risky-database-copy", "warning", "Copy of a database: may hold real people's accounts and data"),
        (r"\.env(?:\.(?:local|prod|production|staging|development))?", "risky-env-file", "warning",
         "Environment file: usually holds secrets"),
        (r".+\.(?:ovpn|rdp|mobileconfig)", "risky-network-profile", "warning", "Connection profile for a private network"),
        (r"\.DS_Store|Thumbs\.db|desktop\.ini", "risky-folder-metadata", "warning",
         "System file listing the names of other files in this folder"),
        (r"Login Data|Cookies|Web Data|places\.sqlite|cookies\.sqlite|logins\.json|key[34]\.db|formhistory\.sqlite",
         "risky-browser-profile", "error", "Browser profile file: saved passwords, cookies or browsing history"),
        (r".+\.har", "risky-browser-recording", "warning",
         "Browser network recording: usually holds your cookies and login tokens"),
        (r".+\.(?:pcap|pcapng)", "risky-network-capture", "warning",
         "Network capture: shows your addresses, devices and often passwords"),
        (r"terraform\.tfstate(?:\.backup)?|.+\.tfstate", "risky-terraform-state", "warning",
         "Terraform state: stores passwords and keys in plain text"),
        (r"\.kube/config|kubeconfig(?:\.ya?ml)?", "risky-kubeconfig", "warning", "Kubernetes login file"),
        (r"xcuserdata/[^/]+\.xcuserdatad/.+", "risky-ide-user-data", "warning",
         "Xcode's personal settings, in a folder named after your Mac login"),
        (r"\.idea/(?:workspace\.xml|shelf/.+|usage\.statistics\.xml)|.+\.suo|.+\.(?:csproj|vbproj|vcxproj)\.user",
         "risky-ide-user-data", "warning", "Your editor's personal workspace: recent files, run settings and sometimes passwords"),
        (r"(?:\.ssh/)?known_hosts(?:\.old)?|\.ssh/config|\.ssh/authorized_keys2?", "risky-ssh-hosts", "warning",
         "SSH host or key list: names your servers, or the keys allowed into them"),
        (r"(?!(?:.*/)?Cargo\.toml\.orig$).+\.(?:bak|orig|swp|swo)|.+\.bak[-_.]?[\w.-]*|.+~", "risky-backup-copy", "warning",
         "Backup copy: may still hold details you removed from the real file"),
        (r".+\.(?:pst|ost|eml|msg|mbox|vcf|ics)", "risky-personal-export", "warning", "Exported mail, contacts or calendar"),
        (r"takeout-\d[\w.-]*\.(?:zip|tgz|tar\.gz)|WhatsApp Chat with .+\.(?:txt|zip)|(?:google_)?contacts\.csv|"
         r"(?:.+/)?Location History/.+|Records\.json|Timeline(?:Edits)?\.json|Semantic Location History/.+|"
         r"signal-\d{4}-\d{2}-\d{2}-[\d-]+\.backup|bookmarks_\d{1,2}_\d{1,2}_\d{2,4}\.html|apple_health_export/.+|"
         r"(?:.+/)?Chrome/(?:BrowserHistory|History)\.json",
         "risky-personal-export", "warning", "Your own data export: chats, contacts or your location history"),
        (r"(?:[\w .-]*[-_ ])?(?:passport[-_ ]?(?:scan|photo|copy|page|front|back)|(?:pay|salary)[-_ ]?slip|"
         r"bank[-_ ]?statement|tax[-_ ]?return|ir8a|nric[-_ ]?(?:front|back|scan|copy)?|mykad[-_ ]?(?:front|back)?|"
         r"driv(?:ing|ers?)[-_ ]?licen[cs]e[-_ ]?(?:front|back|scan)?|birth[-_ ]?cert(?:ificate)?)(?:[-_ ][\w -]*)?"
         r"\.(?:pdf|jpe?g|png|heic|webp)",
         "risky-personal-document", "warning", "A personal document by its name: an ID, payslip, bank or tax paper"),
        (r".+\.(?:gpx|tcx|fit)", "risky-location-track", "warning",
         "GPS track: shows where you went, and runs and rides usually start at home"),
    )
)


def check_file_name(rel_path: str) -> Finding | None:
    path = rel_path.replace("\\", "/")
    for pattern, rule_id, severity, message in _RULES:
        if pattern.search(path):
            return Finding(checker="risky-files", rule_id=rule_id, severity=severity, file_path=path, line_number=1,
                           message=message, metadata={"matched": path})
    return None
