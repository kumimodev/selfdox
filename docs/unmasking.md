# How an anonymous project gets linked to you

You made a second GitHub account, a new name and a new email. That is the easy part. Here is what still connects the
project to you, roughly from most to least obvious, and what selfdox does about each one. Every example is made up.

## 1. Details you typed

| What links you | Example | How to avoid it | selfdox |
|---|---|---|---|
| Your old email or name in a commit | `Marjorie Quill <marjorie@quill.example.dev>` on one early commit | Set `user.name` and `user.email` in the new repository before the first commit | Reads every commit on every branch and tag. `apart` blocks the commit |
| Your home folder | `rsync -a /home/mquill/site/ web:/srv` | `~`, `$HOME` or a relative path | Finds your own username automatically, also in old commits, commit messages and compiled files |
| Your computer's name | `scp backup.tgz quills-mbp.local:` or a pasted prompt `mquill@quills-mbp:~$` | Use placeholders | Learns your machine names and finds them |
| Your home network | `nas.tail1a2b3c.ts.net`, `192.168.1.20` | Keep private hosts out | Learns your tailnet and network |
| Your profiles | `linkedin.com/in/…`, `@you@mastodon.social`, an ORCID iD | Leave them out | A note, a dossier line and a link between projects |
| Your old account in the metadata | `module github.com/mquill/secret-blog` in `go.mod`, `"repository"` in `package.json` | Update every manifest after moving a project | Reads `go.mod`, `package.json`, `pyproject.toml`, `CODEOWNERS`, `FUNDING.yml` |

## 2. Things you published on purpose

They are safe to publish, so nobody hides them. But each one points to one person.

| What links you | Why | selfdox |
|---|---|---|
| An SSH public key | GitHub lists every account's keys at `github.com/<name>.keys` | Fingerprints each real key; the same key in two projects joins them |
| The key that signs your commits | An SSH signature carries the whole key, and a GPG signature names it | Reads signatures straight from the commits, no gpg, no network |
| A PGP public key | It carries your name and email | Reads the name, email and key IDs |
| A donation wallet | Every payment is public, and a search for the address finds every page that posts it | The same wallet in two projects joins them |
| An analytics or ad ID | Lookup sites list every website with the same Google Analytics, AdSense or Pixel ID | The same ID in two projects joins them |
| An Apple developer Team ID | Every app the account signs carries it, and the App Store shows a one-person account's own name | `DEVELOPMENT_TEAM` in an Xcode project, `team_id` in fastlane: the same ID in two projects joins them |
| A Unity organisation | For one person it is usually their Unity account name | `organizationId` in `ProjectSettings.asset`: the same name in two games joins them |
| Your website's domain | Its records and the site itself say who runs it | A `CNAME` or site config links to an email address at that domain |
| A Gravatar picture | The address is a hash of your email | Confirms which of your addresses it is |

## 3. Things your tools add without asking

| What links you | Example | selfdox |
|---|---|---|
| GPS in a photo | The location of your desk | Finds it in photos, videos, routes and photos inside documents; `fix` removes it |
| Author and company in documents | Word saves your name and your employer in every file | Finds and cleans it, also in PDFs |
| Text saved inside pictures | An editor's `exported from /home/you/…` in a PNG | Reads it and cleans it |
| Your phone in file names | `PXL_20250314_094122.jpg` is a Pixel, `Bildschirmfoto …` a German computer | A dossier line |
| Your employer's package server | A lock file resolved from `npm.yourcompany.com` | Finds it |
| Your time zone | `TZ=Asia/Singapore` in a compose file, and the offset on every commit | Names the city when one zone clearly wins |

## 4. Habits

Habits are the hardest to hide, because nothing is written down. selfdox compares projects:

- **Timing.** Commits to both projects minutes apart, again and again, compared with what two strangers with the same
  routine would show.
- **Trips.** Commits from the same faraway time zone on the same days.
- **Copies.** The same file, picture or sentence in both.
- **Style.** Commit message quirks and code style.

## Keep it apart

```bash
selfdox apart ~/code/portfolio ~/code/anonymous-blog
selfdox install-hook --global
```

From then on every commit in either project is checked against the other: same identity, same signing key, same SSH
key, same profile, same analytics or ad account, same website, same company server, a commit minutes after one in the
other project, or one from the same trip.

## What selfdox cannot see

Your writing style in prose, faces and text in screenshots, what you said elsewhere online, and anything outside the
files and history you give it. A clean result means none of the above was found, not that you are anonymous.
