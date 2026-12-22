# Commands

| Command | What it does |
|---|---|
| `selfdox` | Same as `audit` on the current folder |
| `audit [REPO…]` | Files, full history and commit identities, with a grade. Several repos: finds links between them |
| `scan [FOLDER]` | Current files only. Without a folder: only what is staged for commit |
| `selfdox FILE…` | Checks photos, documents or any files on their own. `--json` for scripts |
| `fix [FOLDER or FILE…]` | Previews safe replacements for leaks. `--write` applies them. With files: strips hidden metadata |
| `apart REPO REPO…` | Keeps projects apart: the commit hook warns before a commit links one to another |
| `package FILE…` | Checks packages and folders before publishing, including inside archives |
| `install-hook` | Checks every commit, its message and every push in this repository. `--global`: in every repository |
| `init` | Saves your machines, networks and SSH hosts to a private rules file |
| `doctor` | Shows the active configuration and which external scanners are installed |

Run `selfdox COMMAND --help` for every option.

## audit

```bash
selfdox audit                              # this repository
selfdox audit repo-a repo-b                # and what links them
selfdox audit --github                     # your own public GitHub account (needs gh)
selfdox audit --html report.html           # page with the identity map (contains private details)
selfdox audit --badge selfdox.svg          # grade badge for your README
selfdox audit --json                       # for scripts
selfdox audit --no-history                 # faster, current files only
```

The audit reads more than files: every commit on every branch (a leak deleted later is still public), every
commit message, the name and email on commits and on release tags, and the words saved inside pictures and PDFs (an
editor's export path in a PNG, a JPEG comment, a PDF title that is the original's full path). Each leak in an old commit says when it was made and whether a
remote already has it: `(pushed, 14 Mar 2025)` means it is public, `(not pushed yet: only on this computer)` means
you can still fix it quietly before you push.

Every audit ends with **the dossier**: what a stranger could write about you, in plain sentences, each with its
source. `--json` includes it as `dossier`, and the HTML report shows it with a button that blurs every value.

| The dossier says | When |
|---|---|
| Your names, emails and GitHub account number | Seen on commits, or as authors in files and packages |
| You own a domain, study at a university, or probably work somewhere | An email domain on commits matches your name, ends in `.edu` or `.ac.*`, or is not a free email service |
| Where you work | A lock file or package setting downloads from a company's own package server, such as `npm.acme-corp.com`, or a link only works inside a company, such as a Slack message |
| The languages you write in | At least 5 lines and a tenth of your commit messages, comments and notes. Translations are skipped |
| Where you live and when you travelled | The usual time zone of your commits, and at least 2 days of commits in a zone more than an hour away. UTC is ignored |
| Where you take photos | GPS in photos, rounded to about 10 km. Three or more near one place: "probably home or work" |
| When you sleep, and whether you have a day job | At least 20 commits on at least 10 different days |
| Your computer, machines and networks | Home folder paths, machine names, Tailscale networks and private addresses. Generic names such as `laptop` are skipped |
| That two projects are yours | The strong links on the map |

With several repositories, the audit also compares **habits**, which link projects that share no name or email:

| Clue | Strong when |
|---|---|
| Commits minutes apart | 5 or more commits within 15 minutes of one in the other project, and at least 5 times what the same two schedules give when shifted by whole days |
| Same trip | Two or more trips: commits in both projects from the same time zone, more than an hour from home, on overlapping days |
| Same picture | Any identical picture |
| Same file | Two or more identical files, or one that is not a small config file. Common files (licences, lock files, `.gitignore`, vendored code) are skipped |
| Same sentences | Two or more, or one of 10 words or more. Licence text, URLs and template phrases are skipped |
| Same habits | Three or more shared commit-message or code-style habits |

Clues that are not strong are shown as hints, and do not join projects on the map. An account audit (`--github`)
skips habits, because one account's repositories are linked anyway.

**Grades** count distinct problems, not repeats. Each blocking problem costs 15 points and each warning 3 (at most 30
in total). A secret or a photo location limits the grade to D.

In a project with more than five contributors, the audit only shows *your* identity. Other people are counted, not
listed.

With `--github`, add `--include-private` to cover private repositories too. Each repository's own selfdox settings are
ignored there, because strangers do not see your exceptions.

## fix

```bash
selfdox fix                                # preview, nothing is written
selfdox fix --write                        # apply
selfdox fix --all                          # include things that only cause a warning
```

`--all` can change an address or folder that your code really needs, so read the preview before you apply it.

The same machine always gets the same placeholder, so documentation still makes sense afterwards. Files that should not
be tracked, such as a shell history, stay on your disk and are added to `.gitignore`. The originals are
copied to `~/.cache/selfdox/backups/` first. Review the result with `git diff`.

### Old commits

```bash
selfdox fix --history ~/cleanup.txt
```

This writes a replacements file for [git-filter-repo](https://github.com/newren/git-filter-repo) and prints the exact
command. The same replacements are applied to commit messages (`--replace-message`). selfdox does not rewrite
history itself, because that changes every commit and needs a force-push. If none of the commits is pushed yet, a
plain `git rebase -i` or `git commit --amend` is enough.

## apart

```bash
selfdox apart ~/code/portfolio ~/code/anonymous-blog   # keep these apart
selfdox apart                                          # list what is kept apart
```

The list is saved in `~/.config/selfdox/apart.yaml` (readable only by you). With the commit hook installed in each
project (`selfdox install-hook --global` covers all of them), every commit is checked against the other projects:

| Check | Result |
|---|---|
| Signed with a name or email used in the other project | Blocks |
| Adds a picture that is also in the other project | Blocks |
| Made within 15 minutes of a commit in the other project | Warns |
| Made from a faraway time zone that the other project also has commits from in the last two weeks | Warns: commit with `TZ=UTC` |
| Adds a sentence or a file that is also in the other project | Warns |
| Adds an SSH public key that is also in the other project | Blocks |
| Will be signed with the key that signed commits in the other project | Blocks |
| Adds a profile link, a tracking ID (Google Analytics, AdSense…) or a donation wallet that the other project also has | Blocks |
| Adds a site address (CNAME, site config) that the other project also has | Warns |
| Adds a company package server or work link that the other project also has | Warns |

## scan

```bash
selfdox scan                               # staged changes, exactly as they will be committed
selfdox scan .                             # the whole folder
selfdox scan --changed-only                # staged, unstaged and new files
selfdox scan --base origin/main            # what a branch changes
selfdox scan . --history                   # also every old commit
selfdox scan . --report-format sarif -o out.sarif
```

Report formats: `text`, `json`, `sarif`, `github-annotations`, `markdown`.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Nothing at or above `--fail-on` (default: `error`) |
| `1` | Problems found |
| `2` | The scan could not run properly, for example because of a configuration error |

## If a secret was already published

1. **Revoke it.** Bots copy public keys within minutes, so deleting the commit is not enough.
2. Remove it from history with [git-filter-repo](https://github.com/newren/git-filter-repo), then force-push.
3. Run `selfdox audit` again.
