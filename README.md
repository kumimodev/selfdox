<div align="center">

<img src="docs/banner.png" width="100%" alt="selfdox. Dox yourself before someone else does. See what a stranger can learn from your code, photos and commits. Then fix it.">

<a href="https://github.com/kumimodev/selfdox/actions/workflows/ci.yml"><img src="https://github.com/kumimodev/selfdox/actions/workflows/ci.yml/badge.svg" alt="Tests"></a> <img src="docs/badges/license.svg" alt="License: MIT"> <img src="docs/badges/python.svg" alt="Python 3.11+"> <img src="docs/badges/telemetry.svg" alt="Telemetry: none"> <img src="docs/badges/offline.svg" alt="Runs on your computer">

**[Try it](#try-it)** · [What it finds](#what-it-finds) · [Linked accounts](#can-your-projects-be-linked) ·
[The dossier](#the-dossier) · [Stay anonymous](#keep-an-anonymous-project-anonymous) · [Compare](#how-it-fits-with-other-tools)

</div>

<p align="center"><img src="docs/demo.gif" width="100%" alt="Two made-up GitHub projects, one under a real name and one anonymous. selfdox finds the same computer login, the same SSH key, the same analytics account and commits minutes apart, and decides: same person"></p>

<p align="center"><sub>Two made-up accounts with different names and emails. The four links are real selfdox output on them.</sub></p>

Removing your name is not enough. People get linked to their anonymous accounts by a home folder in a script, the GPS
position in a photo, a Wi-Fi name, the same analytics ID, or simply by committing to both projects within the same
few minutes. **selfdox finds those traces before someone else does, shows what they add up to, and helps you remove
them.** Secret scanners such as gitleaks and TruffleHog find your keys; selfdox finds *you*.

| 🔎 **Find** | 🔗 **Link** | 🧹 **Fix** |
|---|---|---|
| Secrets, your username, machine names, home network, GPS in photos, ID numbers, and everything in your *old* commits | What ties your projects together: shared details and keys, and habits such as commit timing, copied text and writing quirks | Safe replacements, metadata stripped from photos and documents, a cleanup plan for old commits, and hooks that stop the next leak |

Everything runs on your computer. Nothing is uploaded, and there is no telemetry.

## Try it

```bash
uvx --from git+https://github.com/kumimodev/selfdox selfdox audit
```

Or install it with `pipx install git+https://github.com/kumimodev/selfdox` and run `selfdox` inside any repository.
It needs Python 3.11+ and git, on Linux, macOS or Windows. There is nothing to configure: it learns your username,
computer name and network by itself.

You get a privacy grade, every leak with the line it is on, and the dossier: what a stranger could write about you.
Here is part of the result for the two made-up projects in the animation:

```text
  🔗 These repositories can be linked to the same person

    SSH keys              SHA256:1W2ewS2tqP5kZ7+6mzLn3s+beB4JAo9hmPJAzbJwIZ8
    Tracking and ad IDs   UA-48211673 (Google Analytics)
    Computer usernames    mquill
    Commits minutes apart 13 times, 2 min apart (about 1 expected by chance)

  📁 What a stranger could write about you

    Who            Goes by Marjorie Quill and nightowl.
    Where          Was within a few kilometres of 48.9, -2.3 when a photo
                   was taken. Was in time zone UTC+09:00 (Japan, Korea)
                   from 16 to 21 March 2026: probably travelling.
    Daily life     Makes 100% of commits in the evenings or at weekends,
                   so probably has a day job.
```

```bash
selfdox audit ~/code/portfolio ~/code/secret-blog   # can these two be linked?
selfdox fix --write                                 # clean it up (originals are backed up)
selfdox install-hook --global                       # stop the next leak in every repository
```

It works on single files too: `selfdox holiday.jpg cv.pdf` shows what they give away, and
`selfdox fix holiday.jpg --write` removes the hidden location and author details. The picture stays the same.

<details>
<summary><b>See the full terminal output of the demo</b></summary>

![Terminal output of selfdox audit on the two made-up repositories](docs/demo.svg)
</details>

## What it finds

<p align="center"><img src="docs/features.png" width="100%" alt="Twelve kinds of trace: you, where you are, when you sleep, who you are, your keys, your accounts, your network, where you work, your habits, your secrets, your past, and your users"></p>

<details>
<summary><b>Every check, with examples</b></summary>

| | Examples |
|---|---|
| **You** | Your username in `/home/you/…`, your computer's name, your home network, and pasted shell prompts such as `you@your-laptop:~$`. Detected automatically |
| **Where you are** | GPS positions in photos (also photos inside Word and PDF files), videos and running routes, Wi-Fi network names (they are on public maps), the time zone in your commits, and the city in a `TZ=Asia/Singapore` setting |
| **When you sleep** | Your commit times show your daily routine, and their time zone shows when you travelled. The report draws your day as a clock |
| **Who you are** | The languages you write in, personal emails in commits and files, author names in PDF, Office and photo files, copyright and package authors, camera serial numbers, phone numbers, bank details, ID numbers from 25 countries and regions ([the list](docs/detectors.md)), links to your profiles (LinkedIn, ORCID, Mastodon, Bluesky…) and your old account in `go.mod` or `package.json`, a Gravatar picture (a hash of your email), and the phone, chat apps and language your file names give away |
| **Your keys and IDs** | SSH and PGP public keys and the keys that signed your commits (each can be looked up on GitHub), analytics and ad IDs, the Apple developer Team ID in Xcode and fastlane files, the Unity organisation of a game, donation wallets, chat bot owner IDs, your website |
| **Your network** | Private IPs, Tailscale hostnames, `.lan` and `.local` machines |
| **Where you work** | Your company's private package server in a lock file or `.npmrc`, links that only work inside a company (a Slack message, a Jira ticket, a SharePoint file), and the company name Office saves in every document: a side project copied from a work laptop names your employer |
| **Your traces** | Shell and editor history, Xcode and JetBrains personal files, SSH host lists, AI chat logs and saved AI logins, AI instruction files (`CLAUDE.md`, `AGENTS.md`, `.cursorrules`) that say they are private, browser profiles and recordings, backup copies, `.DS_Store` files, home folders baked into compiled programs and source maps |
| **Your secrets** | 92 kinds of key and password, including keys pasted into AI tool settings (`.mcp.json`, `.cursor/mcp.json`, Claude Desktop, Codex, Gemini), plus everything [gitleaks](https://github.com/gitleaks/gitleaks) knows if it is installed |
| **Your past** | All of the above in *deleted* files, because old commits stay public, and in commit messages, where pasted error output shows your home folder. Each one says whether it was already pushed, and since when |
| **Your users** | Code that will leak once it runs: emails and passwords written to logs, stack traces sent to visitors, debug mode left on, secret keys sent to every visitor's browser (`VITE_OPENAI_API_KEY`), Firebase databases, Supabase tables and storage (row-level security never switched on, or policies that let anyone change rows or files) and storage buckets open to everyone, folder listings, session recording and trackers. Also your keys built into Docker images or shown in public build logs |

</details>

Secrets are always masked in the output, and photo positions are rounded. [The full list](docs/detectors.md).

## Can your projects be linked?

Give it several repositories and it looks for what connects them:

```bash
selfdox audit ~/code/work-portfolio ~/code/anonymous-blog
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/map-dark.svg">
  <img alt="Map of two repositories with different names and emails, joined by the same SSH key, the same Google Analytics account, the same computer username and commits made minutes apart" src="docs/map-light.svg" width="100%">
</picture>

It compares emails, names, GitHub account IDs (which survive a username change), computer usernames, machine names,
tailnets, Wi-Fi networks, camera serial numbers, document, licence and package authors, public profiles, analytics
and ad IDs (the classic way to trace an anonymous website), and reused secrets.

New to this? [How an anonymous project gets linked to you](docs/unmasking.md) lists every way, with what to do
about each.

### Your keys give you away

Public keys are made to be shared, so nobody hides them. But each key belongs to one person:

- **SSH keys** pasted into a server config. GitHub publishes every account's keys at `github.com/<name>.keys`, so
  anyone can look up whose key it is. The `user@machine` label after it names you and your computer.
- **Signed commits.** An SSH signature carries the whole key, and a GPG signature names its key. selfdox reads them
  straight from the commits (no gpg, no network) and checks them against what gpg reports.
- **PGP public keys** in a README carry your name and email, and their key IDs match every commit they signed.

The same goes for everything else that is public on purpose: an **analytics or ad ID** (lookup sites list every
website with the same Google Analytics or AdSense ID, which is how anonymous sites usually get traced), a **donation
wallet** (every payment is public), a **chat bot's owner ID**, a **Gravatar picture** (its address is a hash of your
email, and selfdox tells you which one) and your **website's domain**.

The same key or ID in two projects joins them on the map. `audit --github` adds the keys GitHub shows for your own account,
and `selfdox apart` stops a commit that would be signed with, or would add, the other project's key, profile, tracking
ID or wallet.

### Even with no shared detail, your habits link you

This is how anonymous accounts are usually unmasked, and no other tool checks it for you:

| Clue | What selfdox looks for |
|---|---|
| ⏱️ **Timing** | Commits to both projects within minutes of each other, again and again. It is compared with what two strangers with the same routine would show, so evening coders are not linked by accident |
| ✈️ **Trips** | Commits from the same faraway time zone on the same days in both projects. One shared trip is a hint (people meet at conferences); two link the projects |
| 🖼️ **Copied files** | Identical files and pictures in both projects, even under different names |
| ✍️ **Your sentences** | The same sentence in both projects: in comments, READMEs or commit messages |
| 🧬 **Your habits** | Commit message quirks (lower case, full stops, emoji, a favourite word) and code style (tabs, 3-space indents) |

Strong clues join the projects on the map. Weak ones are listed as hints, because on their own they prove little.
On 17 well-known unrelated repositories it found no false links, and it did link two projects that really share an
author.

### The dossier

Every audit ends with what a stranger could write about you, in plain sentences, each with the files it came from:

<p align="center"><picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/dossier-dark.png">
  <img alt="The dossier for the made-up author: her names, emails, her own domain, her employer from a lock file, rough location, time zone, a trip to Japan, sleeping hours, computer username, machine, Tailscale network, SSH key, analytics account, and why both projects are hers" src="docs/dossier-light.png" width="85%">
</picture></p>

The HTML report (`selfdox audit --html report.html`) has a **Hide details** button that blurs every value, so you
can share a screenshot without sharing yourself.

### Keep an anonymous project anonymous

Tell selfdox which projects must never be linked:

```bash
selfdox apart ~/code/portfolio ~/code/anonymous-blog   # these two must never be linked
selfdox install-hook --global
```

From then on, every commit in either project is checked against the other. A commit made under the other project's
name or email, or signed with its key, is stopped. You get a warning when a commit comes minutes after one in the
other project, comes from the same trip abroad, or repeats a sentence or a file from it. The list is saved in your
home folder, never in a repository.

## Check your whole GitHub account

```bash
selfdox audit --github --html report.html
```

This downloads your own public repositories and gists to a temporary folder, reads every commit, adds what your
profile shows, finds your email in commits you made to other people's projects, and draws the map. It uses your
[GitHub CLI](https://cli.github.com) login and only works for your own account.

## Code that will leak once it runs

selfdox also reads what your code will *do* once it runs, and warns (never blocks) about:

```
Code that will leak details once it runs

▲ Personal data or passwords written to logs: logs are kept for years, copied to other services and read by many people
    app.py:3
    │ logger.info(f"login for {user.email}")
```

It looks for emails and passwords written to logs, stack traces sent to visitors, debug mode left on, Firebase
databases anyone can write to, public storage buckets, folder listings, session recording and trackers.
It also spots your own keys on their way out: a password built into a Docker image (anyone who pulls it can read
it), a secret printed in a public build log in disguise, and workflows that run strangers' pull requests with your
secrets. It ignores plain text such as `"Password reset email sent"`, and on 94 small web apps every warning it
gave was real.

It even reads lock files for where your packages come from. A line like
`"resolved": "https://npm.acme-corp.com/…"` names your employer, and it is the first thing a public side project
copies from your work laptop.

## Clean it up

```bash
selfdox fix            # shows every change, writes nothing
selfdox fix --write    # applies them, after backing up the originals
```

It replaces home folders, addresses and machine names with placeholders, and removes hidden data from photos and
Office files without re-compressing them. Keys are never edited: those you have to revoke.

For old commits, `selfdox fix --history ~/cleanup.txt` writes the exact
[git-filter-repo](https://github.com/newren/git-filter-repo) command and replacements for you to run. selfdox never
rewrites history itself.

## Stop leaks before they leave

```bash
selfdox install-hook --global
```

This checks every commit, its message and every push in every repository on your computer, and keeps any hooks a
repository already has. The push check reads each new commit, so a leak you added and then deleted is still caught. Use
`selfdox install-hook` for just one repository.

Optional: `selfdox init` teaches it what this computer can see beyond the repository, such as your other Tailscale
machines, SSH hosts and saved Wi-Fi networks, so they are caught in every project. They are saved to a private file
in your home folder. Without it, selfdox still knows your username, computer name and network.

### With an AI coding agent

An agent writes files and runs commands faster than you read them. `selfdox agent-check` checks each edit before it is
written. It stops the edit when the new text holds a key or password, and it stops commands that would switch the leak
checks off. The agent is told why, with the value masked, and is asked to read it from an environment variable instead.

Run this once in a project (add `--global` for every project):

```bash
selfdox agent-check --install                      # Claude Code: .claude/settings.json
selfdox agent-check --install --tool codex         # OpenAI Codex: .codex/hooks.json
selfdox agent-check --install --tool antigravity   # Antigravity CLI: .agents/hooks.json
selfdox agent-check --install --tool gemini        # Gemini CLI: .gemini/settings.json
```

Each keeps your other settings. Type `/hooks` in the tool to see the check (Codex asks you to trust a new hook there
once). Codex sends each file edit as one patch, and selfdox checks every file in it. `selfdox agent-check --print-settings [--tool codex]` shows the
settings it adds. Other tools can pipe the new file text to
`selfdox agent-check --path <file>`, or a shell command to `selfdox agent-check --shell`. Exit code 2 means stop.

| Before it happens, it stops | After a command, it reports |
|---|---|
| A key or password in a file the agent writes or edits | A key in any file the command wrote in the repository, however it got there |
| A key typed into a shell command (`echo ghp_… >> notes.txt`) | |
| A command that copies a credentials file, such as `cat ~/.aws/credentials >> app.py` | |
| `git commit --no-verify` and `-n`, `git push --no-verify` | |
| Turning the hooks off (`core.hooksPath`, deleting or rewriting `.git/hooks`) | |
| Removing `.env`, key files and other secrets from `.gitignore` | |

It lets through warnings such as home folders and phone numbers (the commit check still shows them), files your
settings exclude, and files git ignores. A key that a command writes can only be reported once the command has run,
so the agent is told to remove it straight away. Each check takes about 0.2 s. Keep the commit hook installed as
well: it also covers anything written outside the agent.

### On GitHub

Add two lines to a workflow and every push and pull request gets a privacy grade, the problems in plain words with
how to fix them, and notes on the lines themselves:

```yaml
- uses: actions/checkout@v7
  with: { fetch-depth: 0 }   # full history
- uses: kumimodev/selfdox@v3.2.5
  with: { comment: true }    # optional: one comment on the pull request, updated on each push
```

<p align="center"><img src="docs/pr-comment.png" width="80%" alt="A pull request comment by selfdox: grade B, a Tailscale hostname to replace with a placeholder and a home folder path to replace with ~ or $HOME"></p>

It runs on Linux, macOS and Windows runners and takes about 5 seconds on Linux. Findings can also go to the Security
tab. The dossier is added only when you ask, because anyone can open the summary of a public repository's run. All options:
[CI](docs/ci.md).

<details>
<summary><b>pre-commit framework</b></summary>

```yaml
repos:
  - repo: https://github.com/kumimodev/selfdox
    rev: v3.2.5
    hooks:
      - id: selfdox
```
</details>


<details>
<summary><b>Before you publish a package</b></summary>

```bash
selfdox package dist/*
```

It checks wheels, tarballs and zips as they are, including what your repository never contained: build paths in source
maps and compiled files, a stray `.env`, or a photo with its GPS position.
</details>

## It blocks what is certain and warns about the rest

A private IP in a tutorial is not a leak. *Your* private IP is. So selfdox blocks only what is certainly a
problem: your own details, real secrets, photo locations and Tailscale hostnames. Everything else is a warning, and
block lists, `<placeholders>` and keys named as fake are recognised as such.

Measured on 14 well-known repositories, including Flask, FastAPI, Immich, popular dotfiles and homelab setups, with
gitleaks installed: **the only blocking results were 3 private keys**, committed on purpose as examples. See the
[benchmark](docs/benchmark.md), and run it yourself. On 7,090 hand-checked warnings from 439 repositories,
**96% were real** ([how this was measured](docs/accuracy.md)).

| Speed | |
|---|---|
| Commit check | about 0.3 s, most of it Python starting up |
| Flask's full history, 5,566 commits, with every check | about 4 s |
| FastAPI's full history, 8,229 commits | about 16 s |
| A 549-file package | 4 s |

To silence a line you have checked, add `selfdox:ignore` to it. See [configuration](docs/configuration.md) for
allowlists and your own rules.

## How it fits with other tools

| | gitleaks | TruffleHog | selfdox |
|---|:-:|:-:|:-:|
| Keys and passwords | ✔ 150+ kinds | ✔ 800+ kinds, can test if live | ✔ 92 kinds, and runs gitleaks if installed |
| Your username, computer and home network | | | ✔ found automatically |
| GPS in photos, videos and routes | | | ✔ |
| ID numbers, phone numbers, Wi-Fi names | | | ✔ |
| Where you work: company package servers, work links, the company in Office files | | | ✔ |
| Pasted shell prompts, words saved inside pictures | | | ✔ |
| Which phone, computer, chat apps and language your file names give away | | | ✔ |
| SSH public keys and commit-signing keys that lead to your GitHub account | | | ✔ |
| Says whether an old leak was already pushed | | | ✔ |
| Links between your projects | | | ✔ |
| Links through habits: timing, copied text and pictures, writing quirks | | | ✔ |
| Writes the dossier a stranger could write about you | | | ✔ |
| Warns before a commit links your anonymous project to you | | | ✔ |
| Cleans files for you | | | ✔ |

Use gitleaks or TruffleHog for the widest secret coverage. selfdox runs gitleaks for you when it is installed, and
adds what secret scanners do not look for.

## Questions

**Does anything leave my computer?** No. The network is used only when you ask: to download your own repositories
with `audit --github`, or to test found keys with TruffleHog.

**Can I use it on someone else?** The account check only works for the GitHub account you are signed in to.
Everything else reads files you already have. It is for checking yourself.

**It flagged something that is fine.** Add `selfdox:ignore` to the line. If it should not have been flagged at all,
please [open an issue](https://github.com/kumimodev/selfdox/issues/new?template=false-alarm.yml): false alarms are
bugs.

**Which systems does it run on?** Anywhere with Python 3.11+ and git. Every change is tested on Linux, macOS and
Windows with Python 3.11, 3.12 and 3.13.

**Which version should I use?** Pin an exact release such as `kumimodev/selfdox@v3.2.5`, or use `@v3` to get fixes
as they are released. Each release lists its changes in the [changelog](CHANGELOG.md).

**Is a clean result a guarantee?** No. It does not read text inside pictures, recognise faces or analyse writing style
in depth, and it cannot take back what was already copied. It finds the common, avoidable leaks.

## More

[Commands](docs/usage.md) · [How projects get linked](docs/unmasking.md) · [Everything it finds](docs/detectors.md) · [Configuration](docs/configuration.md) ·
[CI](docs/ci.md) · [How it works](docs/architecture.md) · [Benchmark](docs/benchmark.md) · [Accuracy](docs/accuracy.md) ·
[Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md)

<div align="center">

If selfdox found something you did not know you were leaking, a ⭐ helps the next person find it.

MIT licensed

</div>
