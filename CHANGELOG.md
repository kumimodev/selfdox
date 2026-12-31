# Changelog

## 3.2.5

3.2.4 was prepared but never published, so 3.2.5 is the first release with the 3.2.4 changes below as well as these.

### Added
- **Keys in API request files.** Bruno (`.bru`) and REST Client (`.http`, `.rest`) files write headers and tokens without quotes (`x-api-key: …`, `token: …`). They are now read like settings files, and `{{variables}}` stay quiet. Postman and Insomnia exports are covered by the JSON reading below. Measured on 757 public request files from code search (counts only, deleted afterwards): 68 new findings in 36 files. 67 are real keys or tokens. One was a key its own comment called invalid.
- **Keys in workflow exports (n8n, Langflow, Flowise).** These JSON files keep a setting's name and its value in separate fields (`{"name": "x-api-key", "value": "…"}`, or `"openai_api_key": {"password": true, "value": "…"}`), so a key never sits next to its name on one line. JSON files are now read as a structure, and each value is judged under its name. `{{ $env.TOKEN }}` expressions and empty or named-variable values stay quiet. Deeply nested JSON is skipped safely. Measured on 575 public workflow exports from code search (counts only, deleted afterwards): 48 new warnings in 38 files, all real keys or tokens (ElevenLabs, RapidAPI, Astra DB, bearer tokens, a password), none of which were found before.
- **Secret keys sent to the browser.** Build tools copy settings named `VITE_…`, `NEXT_PUBLIC_…`, `REACT_APP_…`, `EXPO_PUBLIC_…` (and Nuxt, Gatsby, SvelteKit's `PUBLIC_…`) into the site's JavaScript, where every visitor can read them. A warning now names a setting of that kind that holds a secret: an OpenAI, Anthropic, Gemini or other AI key, a Stripe secret key, a Supabase service-role key, or a password. The AI SDKs' `dangerouslyAllowBrowser: true` gets the same warning. Publishable, anon, site and Firebase web keys are made to be public and stay quiet.
- **Supabase storage open to everyone.** A file policy on `storage.objects` whose only test is the bucket's name (`with check (bucket_id = 'avatars')`) lets visitors who are not signed in upload, replace or delete files: a warning. Reading a public bucket stays a note. Measured on 325 public Supabase SQL files from code search (counts only, deleted afterwards): 50 new warnings in 19 files, all real. Several were policies named "Auth upload", "Authenticated Upload Access" or "Private … Access" whose SQL never checks who is signed in.
- **Supabase tables created without row-level security.** A table created in `supabase/migrations` is reported when no migration ever switches row-level security on for it. The check reads every SQL file of the project, including loops that switch it on for every table. Measured on 50 fresh zero-star AI-builder apps (counts only, deleted afterwards): one project's 60 tables were first reported by mistake (it switched them on in a loop), now understood. The browser check found 2 real warnings there (an HMAC secret and an admin password inside browser code).
- **Supabase tables open to everyone.** With Supabase, every visitor's browser holds the public key, so row-level security policies are all that guards the rows. App builders and AI agents often switch them off "for development". SQL files now get:
  - a warning for `ALTER TABLE … DISABLE ROW LEVEL SECURITY`;
  - a warning for a policy that lets anyone update, delete or do everything with `USING (true)` / `WITH CHECK (true)`;
  - notes for policies that let anyone read, anyone add rows (a public form), or any signed-in user change every row.
  - Policies for the server's own `service_role` key, and those in tests, stay quiet or become notes. The words inside a policy's name ("Read access for all users") are not read as SQL.
  - Measured on 438 public Supabase migration files from GitHub code search (counts only, deleted afterwards): 31 warnings in 12 files, every one a table that any visitor can change or delete. One example: the `admins` table.
- **Fewer false alarms in apps made with AI app builders (Lovable, Bolt, v0).** Measured on 70 fresh zero-star apps of this kind (counts only, deleted afterwards): 87% of warnings and blocks were real, now 93%. All 13 blocks are real keys.
  - A `.env` holding only settings a web build shows every visitor anyway (`VITE_`, `NEXT_PUBLIC_`, `EXPO_PUBLIC_`, `REACT_APP_`…, plus URLs, ports and modes) is a note, not a warning. App builders commit one with the public Supabase address and publishable key. A name that says secret, private, password, admin or service role still warns.
  - Mapbox public tokens (`pk.…`) are made for the browser and are no longer called a credential. Secret ones (`sk.…`) still block.
  - A Facebook-token shape inside a picture's base64 data no longer blocks.
  - `/home/project` (the folder bolt.new and StackBlitz run every project in) names nobody.
- **The AI agent check also works with Antigravity CLI and Gemini CLI.** `selfdox agent-check --install --tool antigravity` writes `.agents/hooks.json` (`--global`: `~/.gemini/config/hooks.json`); `--tool gemini` writes `.gemini/settings.json`. selfdox recognises each tool's hook input by itself and answers the way that tool reads it. Antigravity ignores exit codes other than 0, so a block is `{"decision": "deny", "reason": …}` on stdout. After a shell command, the message is added to the command's output instead of replacing it. Files written in append mode are judged by what they add. `doctor` looks in all four tools' files. Checked against each tool's published hook format, with real hook events from the command line (the tools themselves were not run here).
- **The AI agent check now works with OpenAI Codex.** `selfdox agent-check --install --tool codex` adds it to the project's `.codex/hooks.json` (`--global`: `~/.codex/hooks.json`, or `$CODEX_HOME`). Codex sends every file edit as one `apply_patch` text; selfdox reads each file in it (added, changed, moved or deleted) and stops a key in the new lines, an edit to a git hook, or `.env` taken out of `.gitignore`. A patch run from a shell command (`apply_patch <<'EOF'`) is read the same way, and the rest of that command is checked as usual. After a shell command, Codex is told about any key the command wrote, as Claude Code is. `selfdox doctor` also looks in the Codex files. Checked against Codex's documented hook format (Codex itself was not run here): 1,451 benchmark files sent as patches got the same answer as plain file writes, and a check takes about 0.2 s.
- **AI coding tools: what their files give away.** 92 kinds of key now (the README and its feature card are updated).
  - **Keys pasted into an AI tool's settings** block: the `env` and `headers` of MCP servers in `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json`, `.gemini/settings.json`, `.codex/config.toml`, Continue, Roo, Kiro, opencode and Goose files, plus `--api-key …` flags and `Bearer …` headers there. Before, a key of a format selfdox did not know was only a warning there. References such as `${GITHUB_TOKEN}` and `${input:api-key}`, and placeholders, stay quiet. The rule applies only to those files.
  - Three key formats people often paste into those files: Supabase access tokens (`sbp_`), Firecrawl (`fc-`) and Context7 (`ctx7sk-`).
  - Values starting with "Your" (`YourSecurityToken123`) count as placeholders everywhere.
  - **AI logins and state by file name:** `.claude.json`, `.gemini/oauth_creds.json`, GitHub Copilot's `hosts.json`/`apps.json`, Aider's `oauth-keys.env`, Codex's `history.jsonl`.
  - **Instruction files that say they are private** (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Cursor and Windsurf rules, Copilot instructions…): a warning when the file says of itself that it is local only, git-ignored or must not be committed, yet it is in the project. Sentences about other files ("never commit `.env`") do not count.
  - **The dossier names the AI coding tools** whose instruction files a project publishes ("Codes with Claude Code and Cursor"), and reminds you that people write deploy steps and machine names in them.
  - Measured on public files found by GitHub code search (counts only, nothing kept): 1,199 AI settings files: 22 new blocks, all real keys (18 of them were warnings before); 1,332 instruction files: 1 new warning, a real one, and nothing else changed.
- **`selfdox agent-check`: checks what an AI coding agent is about to change, before it is written.** It works as a Claude Code hook (`selfdox agent-check --print-settings` prints the settings), or reads plain text for other tools (`--path <file>`, `--shell`).
  - It stops a key or password in a file the agent writes or edits, or typed into a shell command. It also stops `git commit --no-verify` / `-n` and `git push --no-verify`, turning the git hooks off, and taking `.env` or key files out of `.gitignore`. The agent is told why, with the value masked.
  - It also stops a command that copies a credentials file from the home folder (`cat ~/.aws/credentials >> app.py`, `cp ~/.ssh/id_ed25519 …`). Public keys (`.pub`) and plain reading are let through.
  - After each shell command it reads the files the command wrote in the repository, and tells the agent at once about any key there, however it got there. Files git ignores, and files that were already there, are left alone.
  - `selfdox agent-check --install` adds it to the project's `.claude/settings.json` (`--global`: `~/.claude/settings.json`), keeping every other setting; running it again changes nothing, and a broken settings file is left as it is.
  - About 0.2 s per check. A broken check never blocks the agent: it is reported and the edit goes on.
- **Unity games: the Unity organisation** (`organizationId` in `ProjectSettings/ProjectSettings.asset`) is a note, a dossier line ("Makes games in the Unity organisation …") and a strong link between projects. For one person it is usually their Unity account name. `selfdox apart` blocks adding the other project's organisation. Measured on 60 fresh zero-star Unity repositories (counts only, deleted afterwards): found in 23, and no other finding changed.
- **`selfdox doctor` says whether the AI agent check is on**, and how to turn it on.
- **Godot games and Apple app passwords.** Godot's `export_presets.cfg` keeps the passwords of the keys a game is signed with.
  - `keystore/release_password`, `keystore/debug_password` and `codesign/password` are now found even when short, as are Gradle's `storePassword "…"`, under one new kind: app signing password (a warning). Android's public debug password `android` stays quiet.
  - **Apple app-specific passwords** (four groups of four letters, used to notarise and upload apps) now block when a word next to them says what they are for: `notarization/apple_id_password`, `FASTLANE_APPLE_APPLICATION_SPECIFIC_PASSWORD`. The usual placeholder `abcd-efgh-ijkl-mnop` stays quiet.
  - `notarization/apple_team_id` counts as an Apple Team ID.
  - 88 kinds of key at this point.
- **Mobile app projects (Android, iOS, Flutter, React Native).** Measured on 64 fresh zero-star mobile app repositories (counts only, deleted afterwards): blocks went from 24 to 3.
  - The **Apple developer Team ID** (`DEVELOPMENT_TEAM` in Xcode projects, `team_id` in fastlane, `teamID` in export options) is a note, a dossier line ("Signs apps with …") and a strong link between projects. Every app the account signs carries it, and for a one-person account the App Store shows the developer's own name. `selfdox apart` blocks adding the other project's Team ID. Found in 8 of the 64 repositories. Placeholders such as `ABCDE12345` and `$(TEAM_ID)` stay quiet.
  - **Firebase app keys** in `google-services.json`, `GoogleService-Info.plist` and the `values.xml` that Android builds from it now warn instead of block, like Firebase web keys already did. They ship inside every copy of the app. This was 20 of the 24 blocks. A Google key anywhere else still blocks.
  - **App signing passwords written the Gradle (Groovy) way** (`storePassword "…"`, with no `=`) are found. Before, only `storePassword = "…"` and `key.properties` were.
  - **Android's `debug.keystore`** is a warning, not a block: Android Studio makes it for test builds, and published apps use another key. Release keystores (`.jks`, `.keystore`) still block.

- **Mobile numbers written the local way in 10 more countries:** the US and Canada (`(415) 829-…`), the UK (`07…`), India, Australia (`04…`), France (`06/07…`), Germany (`015…/016…/017…`), Brazil, Indonesia (`08…`), the Philippines (`09…`) and Spain. Before, a phone number was found only with its country code (`+44…`) or in the local style of Singapore, Malaysia, China, Taiwan, Japan and Korea.
  - Like the others, it needs a phone word on the same line, in English or the local language (Téléphone, Handy, Celular, Móvil, No HP…).
  - Film and example ranges (US 555, UK 07700 900, Australia 0491 570, France 06 39 98) and toll-free business lines stay quiet.
  - 33 fresh portfolio, CV and contact-page projects: 4 new warnings, all real phone numbers (in a scraped social-media dataset). The benchmark and scan speed are unchanged.

## 3.2.4

### Added
- **National ID numbers for 18 more countries.** India (Aadhaar and PAN), Brazil (CPF), Canada (SIN), the Netherlands (BSN), Poland (PESEL), Spain (DNI/NIE), Italy (codice fiscale), France (NIR), Belgium, Sweden (personnummer), Hong Kong (HKID), Thailand, Indonesia (NIK), Australia (TFN), Mexico (CURP), Germany (Steuer-ID), South Africa and the UK (National Insurance number). Before, only Singapore, Malaysia, China, Taiwan, the US, Korea and Japan were known.
  - Each one needs its check digit (or, with none, a real birth date inside) and its usual name on the same line, standing on its own. `validatePersonnummer("…")` or `new CodiceFiscale("…")` in a library's docs is a code name, not a label, and stays quiet. Well-known sample numbers from official docs stay quiet too.
  - 61 public projects about these IDs, mostly validator libraries: 8 blocks, all sample numbers in four of those libraries' READMEs. The first draft gave 55. The benchmark is unchanged, and so is scan speed: each check first looks for its own plain words, so a file with none of them costs nothing.
- **23 more key formats, found with no label next to them.** GitLab's other token kinds (CI job, deploy, runner, feed, OAuth app, SCIM…), PlanetScale, Databricks, Fly.io, Heroku (new format), Atlassian, Alibaba Cloud, Artifactory, 1Password account secret key, Amazon Bedrock, Azure app client secrets, Cloudflare Origin CA, Clojars, Dynatrace, Facebook, Square, live payment and shipping keys (Duffel, Shippo, EasyPost, Flutterwave), Harness, Octopus Deploy, OpenShift, MaxMind, Prefect, RubyGems, Sourcegraph, Brevo, Twilio and more DigitalOcean, Hugging Face and Grafana formats.
  - Measured against gitleaks' own 222 patterns with made-up keys: of the 111 key formats gitleaks recognises with no label, selfdox now catches 83 (was 37). Most of the rest are test-mode keys, left quiet on purpose. With a label next to the key, selfdox already caught 192 of 212.
  - The benchmark gives exactly the same findings as before; 40,859 library and package files gave 0 hits for the new formats.
  - Scan speed is unchanged: key patterns now jump straight to their fixed opening letters (a leading word-edge check had made Python search about 20 times slower for those patterns).
- **Keys and passwords labelled in other languages.**
  - Labels: Chinese (密码, 密钥, 口令, 令牌, simplified and traditional), Japanese (パスワード), Korean (비밀번호), and about 20 more languages (contraseña, Passwort, mot de passe, kata laluan…).
  - Layouts: settings files, code, and Chinese, Japanese and Korean sentences (`默认密码是…`). The value must be written in ASCII, so a placeholder written in the language itself stays quiet.
  - Before this, 0 of 168 such test cases were found (gitleaks finds none either).
- **Full-width punctuation.** `：` `＝` and the quotes “ ” 「 」 『 』 now count as `:` `=` and quotes, for English labels too.
- **Words inside documents.** The text of Word, Excel, PowerPoint and LibreOffice files and the text on PDF pages is now checked, now and in old commits. Before, only their metadata (author, company, title) was read.
  - Size caps: 8 MB of words per document. A 900 MB Word bomb is read in 0.03 s.
  - 8,000 damaged documents: 0 crashes.
- **More places a key hides:**
  - Small binary files: a SQLite database, a pickle, a compiled program. Their readable text is checked for real key formats (first 16 MB); before, only home folders were looked for.
  - `.bz2` and `.xz` compressed files, like `.gz`.
  - Base64-encoded text, such as a CI variable holding a whole `.env` or a cloud service-account file.
  - Keys written with escapes (`\u0067hp_…`, `&#103;hp_…`, `\x67hp_…`).
  - Database and data files deleted in old commits.
- **Personal details written the Chinese, Japanese and Korean way:**
  - Phone numbers next to 手机 / 電話番号 / 휴대폰 (and other local phone words), including local mobile formats for China, Taiwan, Japan and Korea.
  - Korean resident registration numbers and Japanese My Number (check digit tested).
  - Home addresses introduced as such (家庭住址, 我住在, 住所, 자택 주소), with a house or flat number.
  - Birth dates (出生日期, 生年月日, 생년월일).
  - Usual sample numbers (13800138000…) stay quiet.
- Reports mask every phone-length number on a personal-data line. Before, a number written twice in different ways (a `tel:` link and the text shown) was masked only where it matched. The two copies are now one finding.
- **One file can no longer stop an audit.** An unexpected error while checking a file becomes a note on that file ("selfdox could not finish checking this file, please report it"), and the scan goes on. `SELFDOX_DEBUG=1` raises it instead.
- Issue forms: Bug, Missed leak, False alarm and Idea. Blank issues go to a form, and security reports go to the private page.

### Fixed
- A key typed straight after Chinese, Japanese or Korean text (`我的密钥是ghp_…`) was missed. Python counts those characters as letters, so the edge of the key was not seen. Key formats now use ASCII edges.
- A setting that names a value in code (`process.env.DB_PASS1`, `"string.quoted.double"` in syntax highlighters) is no longer taken for a password.
- Keys in big or built files are found. A key inside a minified bundle written as one line of more than a million characters, in a text file over the 5 MB size limit (read up to 64 MB), or in a removed bundle whose line was longer than 20,000 characters in history, was skipped. These are now read in overlapping windows for real key formats only, so the cost stays linear: a 4.8 MB one-line bundle and an 8 MB bundle take about 3 s together.
- Committed build output (`dist/`, `build/`, `target/`) is checked for real key formats, which is how a key baked into a published web app leaks. Everything else in those folders stays skipped, and a folder you exclude yourself stays out.
- Awkward repositories were run through every command (audit, scan, fix, doctor, report): an empty repository, a plain folder, a shallow clone, a detached HEAD, a bare repository, submodules, worktrees, file names with new lines, spaces and emoji, symlink loops, links to home folders, unreadable files, non-UTF-8 commit messages, a Git LFS pointer, a 30 MB binary, 3,000 files and a 5 MB line. None crashed; unreadable files are still checked through history.
- Kubernetes Secrets are judged by what their values hold. Their values are base64-encoded, so before, selfdox guessed from the encoded text: a weak `devpassword` warned, while a database URL with a password or a registry login with a GitHub token (`.dockerconfigjson`) went unseen. Now each value is decoded and checked like plain text, including the logins inside registry configs; reports say "base64 of Zq8x********".
- A password written as a YAML block (`password: |` with the value on the next line) is found, and masked even when the value is long.
- Files inside a downloaded Helm chart (`charts/<name>-<version>.tgz`) are someone else's code: notes, not warnings. On 54 fresh GitOps, Helm, Kubernetes and Ansible repositories, the archive change below had turned chart authors' emails and an example key in a chart's README into warnings and a block.
- Archives are opened in every scan: a `.env` zipped into `backup.zip`, a settings file in a `.tar.gz`, a key in `dump.sql.gz`, one zip inside another. Before, only `selfdox scan --scan-archives` and `selfdox package` looked inside, so audits and commit checks saw only the archive's name. Archives up to 20 MB are opened (`--scan-archives` lifts that to 200 MB), and archives removed in an old commit are opened too: their files show as `git:<commit>:old.zip!/conf/.env`. Members, member size and the total unpacked size are capped, and encrypted members are skipped: a zip bomb, a zip of 30 zip bombs and a 100 MB gzip bomb each take about a tenth of a second, and 600 damaged archives caused no crash.
- Now found, the same secrets in other formats: XML elements (`<password>…</password>`), .NET `appSettings` and connection strings (`Server=…;Password=…;`), PHP `define('DB_PASSWORD', '…')`, passwords and tokens in URL queries (JDBC `?password=`, `?api_key=`), `.netrc` lines written by scripts, PowerShell `ConvertTo-SecureString "…" -AsPlainText`, `set PASSWORD=…` in batch files, PuTTY private keys, and AWS secret keys with JSON-escaped slashes. Variables, `{0}` placeholders, `<UserSecretsId>` and regular expressions stay quiet. On 51 fresh .NET, PHP, WordPress, Spring, PowerShell, Android and API-wrapper repositories this added no false warnings.

## 3.2.3

### Fixed
- Now found, from a check of what was still missed:
  - An AWS secret access key written as `aws_secret_access_key = …` (in `~/.aws/credentials` style files, YAML and code). Before, only the access key ID (`AKIA…`) was caught. AWS's own documented example key stays quiet.
  - A private key stored base64-encoded, as Kubernetes keeps it (`client-key-data:` in a kubeconfig, `tls.key:` in a Secret) and as CI variables often hold it. It blocks like a plain private key.
  - An npm token in `.npmrc` (`//registry.npmjs.org/:_authToken=…`); `${NPM_TOKEN}` stays quiet.
  - Unquoted passwords and tokens in `.pypirc`, `.npmrc`, kubeconfig and `~/.aws/credentials`, which have no file extension the settings check knew.
  - `.pypirc` is a saved login. GPS tracks (`.gpx`, `.tcx`, `.fit`) warn: runs and rides usually start at home. So do your own data exports: Google Takeout archives and its location history, exported WhatsApp chats, `contacts.csv`.
  - A date of birth (`DOB:` or `Born on` followed by a date); `01/01/2000`-style defaults stay quiet.
  - A Singapore mobile number written without +65 next to a word like "mobile", "HP" or "WhatsApp", and a home address in a public housing block (`Blk` and a block number, then a `#floor-unit` number). Shop and office addresses (a street and a postal code) stay quiet: a travel app's 120 shop addresses were the reason.
  - On 54 fresh repositories (portfolios, resumes, Kubernetes homelabs, fitness, AWS and npm projects), these rules added no false warnings; 1,423 warnings in that set were checked by hand, 98% real, and all 32 blocks were real. The benchmark and your-own-repos runs are unchanged.

- Second gap check, more planted (made-up) leaks:
  - Now found: HashiCorp Vault tokens (`hvs.`), Terraform Cloud tokens, New Relic, Notion (`secret_`, `ntn_`), Airtable, Figma, Mailgun, 1Password service accounts, Pulumi, Sentry, Docker Hub and Doppler config tokens. 56 kinds of key now.
  - A Supabase service-role key, the one that bypasses every database rule. The key itself says what it is, so the public "anon" key and the local development key printed by `supabase start` stay quiet.
  - Passwords typed on a command line in a script: `mysql -p…`, `sshpass -p …`, `curl -u user:…`, `ansible_password=…`. Variables (`$PASS`, `{{ vault_pw }}`) and `mysql -p` alone (it asks) stay quiet.
  - A passport number, a Malaysian mobile number without +60, a PayNow number, home map coordinates (`home: <lat>, <long>`) and an address after "I live at" or "my address is".
  - Files: Postman environment exports, `.vault-token`, `.terraformrc`, Firebase and Google service-account key files, `.ssh/authorized_keys`, macOS `.zsh_sessions` history, and personal documents by name (passport scans, payslips, bank statements, tax returns, ID card photos). A logo called `passport.png` or a `resume.pdf` stays quiet.
- Fewer false warnings: a file with five or more different phone numbers is a directory (cinemas, shops, hotlines), so its numbers are notes; your own number repeats as one value and still warns. `my_email@…` is a placeholder. `UID:…@app.local` in a calendar file is an event ID, not a machine. `/home/galaxy` is the Galaxy platform's own user.
- On 58 fresh repositories picked to trip these rules (Ansible, shell scripts, Supabase apps, Malaysian projects, travel and personal blogs, Terraform, Pulumi, Notion, Postman), the new rules raised no false warnings after the fix for the local development key, and found a real Supabase service-role key in a project's history. That set was the hardest so far: 60% real before this change and 71% after; most of what is left is one business's own contact number on every page and test data in API collections.

- Third gap check: the things that let someone log in as you, beyond API keys.
  - Now found in files: two-factor seeds (`otpauth://…?secret=`), wallet recovery words (12 to 24 words after `mnemonic` or `seed phrase`), wallet private keys (`PRIVATE_KEY=<64 hex>`), exported browser cookies (the Netscape `cookies.txt` format yt-dlp and scrapers use), and login headers pasted into scripts (`Authorization: Bearer …`, `Cookie: sessionid=…`).
  - Kept quiet: documentation seeds (`JBSWY3DP…` spells "Hello"; seeds that decode to readable text are test values), Hardhat's `test test … junk` words and its public test-account keys, the web3 docs example key, hash names (`private_key_sha256`), variables (`Bearer $TOKEN`).
  - Now flagged by name: password manager exports (Bitwarden, 1Password, LastPass, browser `Passwords.csv`), two-factor backups and recovery codes (Aegis, andOTP, 2FAS, `*-recovery-codes.txt`), `cookies.txt`, saved CLI logins (`gh` hosts, Codex and Claude credentials, gcloud default credentials, `pass` store, cargo/gem/composer credentials), Apple push keys (`AuthKey_*.p8`), Signal backups, browser bookmark exports and Apple Health exports. 61 kinds of key now.
  - On 56 fresh repositories picked to trip these rules (Hardhat and web3 projects, scrapers, yt-dlp tools, authenticator apps, API clients, dotfiles), the new rules added 5 blocks, all real wallet private keys (one test-network key in a committed `.env`, four in a project's history), and no false warnings. The benchmark gained only notes (a tutorial's test tokens).
- Speed: the first gap check made every scan about 10% slower, because one new pre-check ran a large search over every file. It is a plain word check now, and scans are back to 3.2.2's speed.

## 3.2.2

### Security
- A key or password longer than about 110 characters could be printed unmasked. A report line shows a window of 150 characters around a finding, and the window was cut before masking, so a long value lost its closing quote and the masker no longer saw it. Values are now masked on the whole line before the cut, in the terminal, JSON, HTML and SARIF reports. Found on a fresh set of public repositories, where two long tokens in shell profiles were shown in full. Semgrep findings are masked too: their source lines were shown as they were.

### Fixed
- Seventh accuracy set: 60 fresh repositories (personal websites, Home Assistant configs, Docker homelabs, notebooks, dotfiles) scored 78.4% real on the first count and 94.3% after these fixes, with all 4 remaining blocks real. Overall, with the eighth set: 7,090 hand-checked warnings from 439 repositories, 96% real. No real finding changed level in the benchmark or the planted-leak test.
  - Addresses in a Docker network the project's own compose file creates are notes everywhere in the repo, the docs included. Only Docker's 172.16.0.0/12 range counts, so a `macvlan` network on your LAN still warns.
  - Not a block any more: a placeholder private key in a JSON example (`YOUR_PRIVATE_KEY_PEM_CONTENT_HERE`; the check looked past the key's end) and `server.example-tailnet.ts.net`.
  - Notes or not reported: pip's "Requirement already satisfied … (10.3.9.90)" lines, boot2docker's `192.168.59.103` and WSL's `10.255.255.254`, `new URL(path, "http://<name>.local")` and `origin || "https://<name>.local"` in code, settings inside `.min.js` libraries, Home Assistant add-ons copied in by HACS (`custom_components/hacs/`, `.stubs/`), `*.js.LICENSE.txt` files, translated words written with JSON escapes (`Contrase\u00f1a`), seed scripts that print the accounts they create, and logs of a token's length.
- A long line with thousands of findings (a minified bundle, a data dump) took minutes: 6,000 findings on one 144 KB line took 47 s, because every finding re-read the whole line several times. Each line is now read once: the same line takes under a second, and 20,000 findings on a 480 KB line take about 2 s. Results are identical on every test set. On such a line, keys next to an address could also show part of their value; they are masked now.
- Now found: a key written without quotes in a settings file: `.env`, shell exports, YAML, Docker Compose, `.properties`, `.toml` and `.ini` (`POSTGRES_PASSWORD=…`, `api_token: …`). Before, only quoted values were checked, and only gitleaks, when installed, caught these. Program code and docs still need quotes, because there a bare name after `=` is another variable. On 66 fresh settings-heavy repositories this added 2 warnings, both real; the benchmark is unchanged.
- Now found: LangSmith (`lsv2_…`), Pinecone (`pcsk_…`), Tavily (`tvly-…`) and Perplexity (`pplx-…`) keys, which block like the other AI-service keys (41 kinds of key now), and a key set the way notebooks usually do it, `os.environ["SERVICE_API_KEY"] = "…"`, when it has no known prefix. Reading a key from the environment stays quiet.
- Now found: a key written with escaped quotes, as notebooks and JSON inside JSON store it (`"api_key = \"…\""`). It is masked like any other.
- Eighth set, 30 fresh notebook projects: 96.8% real on the first count and 97.4% after the fix below, all 3 blocks real (an OpenAI key, a database password in a connection string, a laptop name in a commit address). `/home/jupyterlab`, a hosted notebook service's own user, is not a person.

## 3.2.1

### Fixed
- The commit check now checks who the commit will be signed by before it is made: the git config, `--author` and `GIT_AUTHOR_*` all count. Another brand's identity, a blocked identity, or a machine name in the address (`me@my-laptop.local`) stops the commit. Before, these were only caught at push. A personal address you use on purpose is not mentioned on every commit.
- A brand's own repo no longer blocks the brand's own addresses. selfdox now knows a repo belongs to a brand when the account that owns it (`github.com/<brand>/...`) matches that brand. There, commits from the brand's domain or its GitHub noreply address pass, and the brand's name in front of a personal address is still blocked. Every other brand mentioned in such a repo is reported. Turn this off with `brand_separation.infer_repo_brand: false`, or set `repo_brand` yourself.
- Brand warnings say which word made a brand count, such as `Brand Gamma (from 'ブランドガンマ')`. A brand can match a nickname that looks nothing like its name, and the old message sent people looking for the name.

## 3.2.0

### Fixed
- **Accuracy measured: 96% of warnings are real**, on 6,257 hand-checked warnings from 349 repositories ([how](docs/accuracy.md)). On four fresh sets, the first count was 90.5%, 77%, 97% and 96%; after fixing what they showed, 98%, 85%, 99% and 97%. The benchmark is down to 158 warnings (from 269), with the same 3 blocks.
- Fifth set: "for example" in German, Spanish, French, Italian, Portuguese, Russian, Chinese, Japanese and Korean marks a sample; placeholder folders (`/home/tu_usuario`), names devices give themselves (`truenas.local`, `lgwebostv.lan`), Azure `address_prefix`/`address_space`, `your-machine.user-xxxxx.ts.net`, commented-out mounts and secret-scanner settings files are notes. Kept as warnings: addresses in a diagram's labels, home folders in `bench/` scripts, IPv6 prefixes that code defines, and `nas.local.<your domain>`.
- Sixth set: hand-typed IPv6 prefixes (`fd42:1234:5678::`, `fd00:dead:beef::`) and the default networks of the linuxserver.io WireGuard image and the wireguard-install script are notes.
- A placeholder Tailscale name (`machine-name.ts.net`) no longer blocks a commit, and a CI service signing commits (`…@gitlab`) is not a machine name. Also quiet now: OpenWrt's `openwrt.lan` and its uci sections (`dhcp.lan`), Kubernetes label names under `home.arpa`, a bare `172.16.0.0` in a list of reserved ranges, Docker networks written as `172.18.0.x`, postmarketOS's USB address, Rust `tests.rs` files, Obsidian plugins, and the `Cargo.toml.orig` cargo writes itself.
  - Not reported, or a note: version numbers that look like addresses (`pkg==10.3.3.141`, conda pins), addresses in form placeholders and "typically …" lines, VPN and IPv6 addresses in program comments, whole ranges that program code defines, cloud networks (`CidrBlock`, `addressPrefix`, files under an AWS/Azure/GCP folder), container networks in compose files, values inside `{{ … }}` templates and the same address in the project's docs, `x.x` templates, router and modem factory addresses, the addresses NordVPN, Proton VPN, Mullvad and OpenVPN give every user, the first Headscale addresses, Tailscale's own service addresses, `fd12:3456::` and other made-up IPv6 prefixes, netmask and `fc00::-fdff:…` spellings of whole ranges.
  - Folders: the container side of a mount (`-v ./data:/home/app`, `Volume=`), home folders named after the project folder or an `/etc/<app>` the same file uses, Azure `adminUsername` accounts, and `deploy`, `temp` and `…user` accounts.
  - Copied-in code: `themes/…`, `exampleSite/`, `vendor/` and similar folders, third-party `NOTICES` and licence files below the top folder, and a vendor's package signing key (`Docker Release`).
  - Samples: made-up settings in documentation pages, gitleaks guesses and tokens in tutorials, sample connection strings at `example.com`, keys such as `ghp_abcd…`, the name of another variable as a value, `pve1.example.lan`, VMware's `vsphere.local`, `no-reply@…internal`, and `.env` files whose values only point at a password manager or other variables. gitleaks' own guesses now pass the same "could this be a key" test as selfdox's.
  - Contact links (`mailto:`) are notes: you published them on purpose. They are still listed and in the dossier.
  - Code: `self.lan` and other attributes are not host names; a log line that only says whether a key is set (`apiKey ? "set" : "unset"`, `Boolean(token)`) is not a leak; a public CA bundle copied into an image is not a key file.
  - Device names: ESPHome hotspots (`Porch-Esphome`, `… Fallback`), `YourWiFiSSID` and `"..."` are not your Wi-Fi.
- Two checks added in this release were slow on hostile input: a line of 4,000 digits in an SVG took about 4 minutes, and a line with hundreds of local names took 0.3 s. Both are now plain code (under 2 ms), and a test keeps every hostile line under a second.
- Rules from your own settings (the private rules file, `.git/selfdox.yaml`, what `init` learns) are never softened: not as an example line, not as a sample, a template default, copied-in code or a generic network, even when they reuse a built-in rule name. Before, an address in your own network on a line with "e.g." became a note.
- Now found: a NAS named in `rsync host:/path` or `scp host:~/`, a MAC address after `hardware ethernet` (dhcpd), and a Wi-Fi or other password made of words (`plum-Orchard-88-lantern`).
- Checked so that no real leak gets hidden: a real address next to `example.com`, a home LAN address in a code comment, a `/24` your code firewalls, and a `#define` keep their warning. A new test plants 29 personal leaks in a made-up home lab and fails if any is missed.
- Half the noise gone: on the 14-project benchmark, warnings fell from 580 to 292 with the same 3 blocks (all real private keys). ansible-for-devops went from 106 warnings to 2, FastAPI from 101 to 23.
  - Addresses that tools give everyone (Docker Toolbox 192.168.99.x, VirtualBox and Vagrant 192.168.56.x, k3s, MicroK8s, minikube, Podman, libvirt, Docker Desktop) are notes.
  - A "generic" key guess from gitleaks inside tests is a note: it is a made-up value nearly every time. Named key types still warn or block.
  - A home folder of an account the same file creates (`useradd kuma` then `/home/kuma` in a Dockerfile) is not reported: it lives in a container.
  - A phone number in a translation file (the format example under a phone field) is a note.
- Textbook names (`alice@gmail.com`, `bob@…`) are not personal emails; home folders of service accounts (`/home/httpd`, `nginx`, `www-data`, `plex`, `homeassistant` and others) are not a person's; a TruffleHog guess inside a test file is a note, like a gitleaks guess.
- Secrets encrypted with SOPS (`ENC[AES256_GCM,…]`) or Ansible Vault are not reported: that is the safe way to keep them. The hotspot an ESPHome or Tasmota device opens for itself ("Porch-Cam Fallback Hotspot") is not your home Wi-Fi. On 50 zero-star Home Assistant and homelab repositories, possible-credential warnings fell from 159 to 20 and Wi-Fi name warnings from 29 to 16.
- Fewer false alarms found on 50 portfolio and dotfiles repositories: a public blockchain address (`0x` + 40 hex) and settings named for something public (`tokenAddress`, `secretName`, `tokenUrl`) are not reported as credentials, and a private address given as an example ("e.g. 192.168.2.1", "for example") is a note. On the benchmark this removed 9 more warnings, all of them documentation examples.
- The HTML report has a new look to match the README: dark glass panels, pink-to-cyan gradients and glowing links on the map. Labels are measured, so a long SSH key no longer spills out of its box. It prints in light colours. The README map and dossier pictures are redrawn from it (the dossier picture is 850 KB, compressed from 2.1 MB).
- Security tab: each rule has a plain name ("Private network address", never the value), how to fix it, a link to what each finding means, and a severity GitHub shows as High, Medium or Low. Checked against the official SARIF 2.1.0 schema: 0 errors.
- The terminal says when a folder is not a git repository, instead of "0 commits checked".
- README timings measured again on a quiet 4-core machine: Flask's full history with every check about 4 s (3.7–3.8 s in three runs), FastAPI's about 16 s.
- Rust unit tests, which live in the source file after `#[cfg(test)]`, are treated like a tests folder: made-up hosts and addresses there are notes.
- A whole address block such as `10.213.0.0/16` (a pool for containers, clusters or VPN clients) is a note; home networks are /24.
- The dossier no longer says you live in Tehran because code formats dates for an Iranian SMS service: in program code only a constant or environment setting (`TZ`, `TIME_ZONE`) counts as your time zone.
- gitleaks and TruffleHog results read in plain words: "Possible API key or password", "Possible MongoDB key or password (found by TruffleHog)", instead of "Detected a Generic API Key" and "Trufflehog detected secret (MongoDB)".

## 3.1.0 (23 Dec 2026)

### New
- GitHub Action rebuilt on `selfdox audit`: a job summary with the grade, each problem and how to fix it; line notes with the fix; outputs `grade`, `score`, `errors`, `warnings`, `sarif-file`; optional upload to the Security tab (`upload-sarif`); the dossier only when asked (`dossier: true`), because run summaries of public repositories are public. It now works on Windows runners, uses its own Python without changing yours, and says when the checkout has no history. Tested in CI on Linux, macOS and Windows against a planted mock leak.
- Action option `comment: true` (and `selfdox audit --pr-comment`): one pull request comment with the grade and what to fix, updated on each push instead of repeated, never added for a clean result, and harmless on fork pull requests.
- The summary and pull request comment show one row per kind once a kind repeats ("Private network address ×22: …, and 103 more places"), so one key is not buried under 22 addresses. Keys found by gitleaks get a real fix line (revoke first) instead of "Remove or replace it".
- When there are more than 10 notes of one kind, a closing note says the job summary lists every one (GitHub shows only 10 of each kind per step).
- Long histories are checked on up to 4 processes: FastAPI's 8,072 commits went from 55.6 s to 33.3 s, with identical findings (also checked on Flask). Commit and push checks stay on one process, where starting workers would cost more than it saves.
- The habit check that spots shared sentences is 5 times faster (7.7 s to 1.5 s on 268,414 sentences from one project's docs, identical results).
- `selfdox audit --summary FILE --sarif FILE --outputs FILE --annotations [--dossier]`, for any CI.
- Windows: git output is always read as UTF-8, so non-English file names and commit messages are no longer garbled. Tests no longer assume Linux file permissions, `HOME` or file names, and the signed-key test is skipped where gpg cannot make a throwaway key (macOS runners).
- README: a new look. A banner, a picture of the twelve kinds of trace, a live test badge, and an animated GIF where two made-up accounts are linked by the same login, SSH key, analytics account and commit times. The GIF is drawn in a browser by `scripts/demo_gif.py` from real `selfdox audit --json` output, and the script stops if selfdox does not report those links. `scripts/readme_art.py` draws the banner and cards. The example projects now share an SSH key and an analytics account.
- The Action runs on current versions of the Actions it uses, pinned to exact commits, so runs no longer warn that Node.js 20 is deprecated. Dependabot keeps them current.

### Fixed
- **A whole private key could appear in the output.** When gitleaks found a private key, its full text was shown in the terminal, the HTML and JSON reports, and in CI. Keys are now shown as their first line only (`-----BEGIN PRIVATE KEY----- ********`). TruffleHog's "redacted" text, which kept the start of a private key, is masked the same way. Checked on the benchmark: of 30 raw secrets gitleaks lists in 10 of the repositories, none appears unmasked in any output (terminal, JSON, HTML, job summary, SARIF, line notes).
- TruffleHog runs without checking keys (checking would send them to outside services), so a key only TruffleHog suspects is now a warning instead of a block. Keys the built-in rules or gitleaks also find still block. On the benchmark this removed 7 false blocks (pictures in notebooks and example connection strings); the 2 projects that fail are the ones with real private keys committed as examples.
- The JSON report and SARIF said version 2.1.0 instead of the real version.
- The Action's summary printed the runner's full folder path.

## 3.0.0

PortfolioGuard is now **selfdox**.

### New
- `selfdox audit`: files, full history and commit identities with a privacy grade, as text, HTML or JSON.
- Audit several repositories to see what links them to the same person.
- Behavioural fingerprints: commits made minutes apart (compared with chance), identical files and pictures, the same sentences, and the same writing habits link projects that share no name, email or key.
- `selfdox apart`: keep projects apart. Commits are checked for the same identity, commits minutes apart, and shared sentences or files.
- The web demo writes the dossier too, from the files dropped on it.
- The dossier: what a stranger could write about you, in plain sentences with sources, in the terminal, HTML and JSON.
- Detects your own username, computer name and networks automatically, and always blocks those.
- `selfdox init` saves your tailnet, machines and SSH hosts to a private rules file.
- Finds GPS positions in photos and author names in PDF and Office files.
- Finds secrets without any other tool installed, and masks them in all output.
- Scans the whole git history without any other tool installed.
- `selfdox audit --github` checks your own GitHub account: public repositories, gists and profile.
- The HTML report draws a map of what connects your repositories, with a button to hide the details.
- `selfdox fix` replaces leaks with placeholders and removes hidden data from photos and Office files.
- A web page that checks files inside your browser (`site/`).
- Finds ID numbers, phone numbers, bank details, MAC addresses, shell histories, AI chat logs, locations in videos and
  routes, and home folders inside compiled programs and source maps.
- `selfdox init` also learns your saved Wi-Fi networks and blocks them.
- The copyright name in a LICENSE file, and the author in package.json, pyproject.toml, Cargo.toml or CITATION.cff, links an anonymous project to the same name on commits elsewhere.
- Browser profile files, browser recordings (.har), network captures, Terraform state and Kubernetes login files.
- One key found by both gitleaks and TruffleHog is counted once.
- `selfdox apart` warns when you commit to both projects from the same trip abroad, and suggests `TZ=UTC`.
- Same-trip links: two projects with commits from the same faraway time zone on the same days, twice or more, are linked.
- The dossier spots trips: commits made in another time zone for a few days ("Was in time zone UTC+09:00 from 16 to 21 March: probably travelling"). Summer time and UTC are ignored.
- The dossier names the place where most photos were taken.
- Files with Chinese, accented or other non-English names are now read by the habit and language checks, and labelled correctly when not committed yet.
- The dossier no longer guesses a daily routine from fewer than 10 days of commits, and generic machine names such as `laptop.local` say nothing about you.
- The dossier names the languages you write in, from your commit messages, comments and notes (translations are skipped).
- The dossier reads email domains: a website you own (it matches your name), a university, or a likely employer.
- Code that leaks once it runs: personal data or passwords written to logs (visitors' IP addresses only get a note) (variables only, not plain text), stack traces sent to visitors, debug mode left on, session recording, trackers and public source maps. Warnings only.
- Personal editor files (Xcode's `xcuserdata` folder named after your Mac login, JetBrains `workspace.xml`, Visual Studio user files) and SSH host lists are flagged; the Xcode folder name goes into the dossier as your computer username.
- `selfdox apart` blocks a commit that adds a profile link or tracking ID the other project also has (a different Google Analytics property of the same account counts), and warns about a shared website domain.
- New guide: [How an anonymous project gets linked to you](docs/unmasking.md).
- More profiles: Steam, Ko-fi, Patreon, Buy Me a Coffee and GitHub Sponsors pages (shop items, join pages and placeholders are not profiles).
- Every new kind of finding comes with a plain "what to do" line in the terminal, HTML and JSON reports.
- Places in settings: precise coordinates typed into a settings file (Home Assistant's `latitude`/`longitude`, a weather app's `LAT`/`LON`) are a dossier line ("usually where the person lives") and a link; a warning for smart-home settings. Documentation defaults, Leaflet and Google Maps tutorial values, data files and tests are skipped.
- The text inside a Wi-Fi QR code (`WIFI:S:…;P:…;;`, as printed on guest Wi-Fi cards and in home-automation dashboards) is checked for a real password, and its network name counts as a Wi-Fi network (names such as Guest are ignored).
- Donation wallets: a Bitcoin (checksum verified, legacy and bc1), Ethereum or Monero address next to words like donate, tip or BTC, or in `FUNDING.yml`, is a note, a dossier line and a strong link; `apart` blocks posting the other project's wallet. On 50 zero-star repos (half of them crypto projects) every hit was a real donation address; contract lists and data files stay quiet.
- Chat bots: a Discord or Telegram user ID set as the bot's owner or admin is a note, a dossier line and a strong link (Discord IDs must carry a believable creation date; short Telegram IDs count only in Telegram bot code; @mentions are left alone, they are usually the bot itself). `t.me/` profiles are read too; bots and Telegram's own accounts such as BotFather are not. On 50 zero-star bot repos: 0 owner IDs after these rules (4 repos had mention-only hits before).
- Gravatar picture addresses are hashes of an email address: selfdox hashes the addresses it knows and names the match in the dossier.
- Your website: a `CNAME` file or the site address in a Hugo, Jekyll, Astro, Docusaurus or MkDocs config is a note and a dossier line ("Runs the website …"). It links to a project that uses an email address at the same domain; two addresses at one employer do not link.
- Tracking and ad IDs (Google Analytics including the account behind a `UA-` ID, Tag Manager, AdSense, Facebook Pixel, Amazon Associates) are notes, dossier lines and strong links: the same ID on two sites is how anonymous sites are traced to their owner. Google's own test IDs and placeholders are skipped; on the benchmark the only hit is one book site's real analytics ID.
- Time zone settings in config files (`TZ=Asia/Singapore`, `timezone: Europe/Berlin`) name a city: the dossier says "probably lives in or near …" when one zone clearly wins. Test files are skipped (one app's test data had 12 zones). On the benchmark the homelab repos show their owners' real home zones.
- Public profiles in your files (LinkedIn, ORCID with its check digit, Keybase, Mastodon, X, Bluesky, YouTube), and the accounts a project names as its own (`go.mod`, `package.json` and other manifests, a one-person `CODEOWNERS`, `FUNDING.yml`): a project moved to an anonymous account often still points to the old one. They are notes, dossier lines ("Has public profiles at …") and strong links between projects that share one.
- PGP public key blocks are read: the owner's name and email inside, and the key IDs of the key and its subkeys (checked against gpg). A key published in one project links to commits it signed in another.
- Keys that signed your commits are read from the raw commits (no gpg, no network): the SSH key inside an SSH signature, the PGP key ID of a GPG signature (1,200 of 1,200 sampled signatures match what gpg reports; GitHub's own website key is ignored). Only your own commits count. One signing key in two projects is a strong link; `audit --github` adds your account's signing keys and GPG keys. `selfdox apart` blocks a commit that would be signed with the key the other project's commits carry. 16,000 commits in 0.3 s.
- SSH public keys are recognised (only real ones: the key must decode to its own type). GitHub lists every account's public keys, so a key can lead to your account; its `user@machine` label names your login and computer. The same key in two projects is a strong link, the dossier names it, and `selfdox apart` blocks a commit that adds the other project's key. `fix --all` replaces the `user@machine` label with `user@host` and keeps the key. `audit --github` reads the public keys of your own account, so a repository holding one of them is shown as linked to your profile. On 14 popular repos: warnings only for one homelab's real labelled key; test and example keys are notes.
- File names give you away: the dossier says which phone, computer and chat apps you use (`PXL_…` is a Google Pixel, `WhatsApp Image … at …`, a Mac, Windows or Linux screenshot) and which language your computer is set to (`Bildschirmfoto`, `スクリーンショット`, 22 languages), also in the browser demo. Measured on public file names: Pixel 92%, WhatsApp 96%, Linux screenshots 99%, localised screenshot words 100%; 0 false claims in 25,739 file names of famous projects. These are hints, never links on their own.
- More files that should stay home, by name: saved logins of git, Docker, FileZilla, WinSCP, rclone, s3cmd, VS Code SFTP and Google API quickstarts (`token.pickle`), GnuPG secret keyrings, Ansible vault passwords, memory dumps, database dumps and SQLite databases (0 false alarms in 25,739 file names of famous projects).
- Options may come before the path: `selfdox --no-history` and `selfdox --json photo.jpg` work. Checking files takes `--json`.
- `fix --all` removes a home folder or name found in the words saved inside a picture or PDF (it used to skip them silently while saying they could be changed); for old commits such files are listed for removal, never edited in place. The preview names `--all` when it was used.
- `fix` cleans PDFs: author, title, subject and keywords (and the XMP copy) are blanked byte for byte, so the file still opens everywhere (360 real-world PDFs checked: all open with the same pages).
- `fix` on a file type it cannot clean now says to use exiftool, not that the file looks damaged.
- Words saved inside pictures and PDFs (PNG text such as an editor's export path, JPEG comments, a PDF title that is the original's full path) are checked like any other text, now and in old commits; `fix` already removes them.
- Word, Excel and PowerPoint files are read for the company Office was registered to (computer makers' defaults are skipped); `fix` already removes it.
- `selfdox apart` warns when a commit adds a company package server or work link that the other project also has.
- Links that only work inside a company (Slack messages, Jira tickets, SharePoint files, company Zoom rooms, ServiceNow, Linear) are found in files and commit messages, and the dossier says where you probably work.
- Leaks in old commits say when they were made and whether a remote already has them ("pushed, 14 Mar 2025" or "not pushed yet: only on this computer"), and the dossier says how long some of it has been public.
- Pasted shell prompts (`alice@alices-mbp:~/code$`) are found in files and commit messages: they show a login name and a computer name. `fix` replaces them with `user@host`.
- Commit identities are read on every branch, not just the current one, and from annotated release tags (the tagger's own name and email).
- 11 more key formats without any other tool: Google OAuth client secrets, Shopify, Groq, xAI, Replicate, Linear, Doppler, Postman, Grafana, Mapbox secret tokens and age private keys (37 kinds in all).
- Commit messages are read for leaks too: pasted error output often shows a home folder or machine name. The push check reads them, and `fix --history` cleans them with `--replace-message`. `install-hook` adds a commit-msg check, so a message that names your machine is stopped before the commit is made.
- Your keys on their way out: passwords built into Docker images, key files copied into them, secrets printed in disguise in public build logs, and workflows that run strangers' pull requests with your secrets.
- Lock files and `.npmrc` are read for a company's private package server, which names your employer; the dossier says so, and two projects using the same one get a hint (colleagues share it too).
- Fewer false alarms found by auditing real repositories: one finding per leak; block lists, `<placeholders>`, keys named as fake, Firebase web keys, hand-made map files and default subnets no longer block; gitleaks and TruffleHog respect `selfdox:ignore`.
- Files not committed yet are labelled, with a one-line way to keep them out of git. Backup copies (`.bak`, `.orig`, `~`) are flagged.
- The HTML report ends its summary with what to do next.
- `selfdox photo.jpg` checks single files, and `selfdox fix photo.jpg --write` cleans them.
- Personal email addresses written in files.
- GPS in photos inside Word, Excel, PowerPoint and PDF files, and `fix` cleans them.
- The audit warns when your next commit would publish a personal email.
- Wi-Fi network names and passwords, camera serial numbers, and a clock of when you commit.
- `audit --github` also finds your email in commits to other people's projects.
- `selfdox fix --history` plans a cleanup of old commits for git-filter-repo.
- `install-hook --global` checks every repository on the computer, and `audit --badge` writes a grade badge.
- Photos and risky files in old commits are checked too, not only text.
- `selfdox package dist/*` checks packages before you publish them, inside every archive.
- Next steps after each audit, typo suggestions, and `selfdox FOLDER` audits that folder.
- Large projects are scanned on every processor core.
- GitHub Action and pre-commit hook.
- `scan --changed-only`, `allowlist.yaml`, `scan --profile`, and optional TruffleHog archive and history scans.

### Fixed
- Installed git hooks no longer fail on every commit when PortfolioGuard was installed as a package.
- Commit checks read the staged content instead of the file on disk.
- Push checks cover every new commit instead of only the last one.
- Home folder paths are found for any username.
- gitleaks results from ignored folders such as `.venv` are left out.

### Changed
- Private addresses and personal emails are warnings. AI co-author lines are informational.
- ruff, semgrep, biome and TruffleHog key verification are off unless you enable them.
- `.portfolioguard.yaml` is now `.selfdox.yaml`, `PORTFOLIOGUARD_*` variables are now `SELFDOX_*`, and
  `portfolioguard:ignore` is now `selfdox:ignore`. The old private rules file in `~/.config` is still read.
- The cache moved from `.portfolioguard/` to inside `.git`.
- `install-hook` installs both the commit and the push check.
