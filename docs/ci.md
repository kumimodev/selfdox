# CI

## GitHub Action

```yaml
name: Privacy check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  selfdox:
    runs-on: ubuntu-latest   # macOS and Windows runners work too
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }   # give it every old commit
      - uses: kumimodev/selfdox@v3.2.3
```

What you get:

- **A job summary** with the privacy grade, every problem in plain words, where it is (old commits included), and
  how to fix it.
- **Notes on the lines themselves**, in the pull request's "Files changed" view.
- **A failed check** when something certain is found: your own details, real secrets, photo locations, Tailscale
  hostnames. Warnings are listed but do not fail the job unless you ask.

Repeats count once: one address in 40 files is one problem to fix.

### Options

| Input | Default | |
|---|---|---|
| `path` | `.` | Folder to check, relative to the workspace |
| `fail-on` | `error` | `error`, `warning` or `none` |
| `history` | `true` | Also check old commits and commit messages. Needs `fetch-depth: 0` (it tells you if the history is missing) |
| `dossier` | `false` | Add what a stranger could learn and write about you to the summary. Off by default, because anyone can open the summary of a public repository's run |
| `comment` | `false` | Add one comment to the pull request with the grade and what to fix. It is updated on each push, not repeated, and it is only added when there is something to fix. Needs `permissions: pull-requests: write` |
| `upload-sarif` | `false` | Show the findings in the Security tab. Needs `permissions: security-events: write` (and code scanning, free for public repositories) |

### Outputs

`grade` (A to F), `score` (0 to 100), `errors`, `warnings` and `sarif-file`. For example, to show the grade in a later
step:

```yaml
      - uses: kumimodev/selfdox@v3.2.3
        id: selfdox
        with: { fail-on: none }
      - run: echo "Privacy grade ${{ steps.selfdox.outputs.grade }}"
```

### A comment on each pull request

```yaml
on: pull_request
permissions:
  contents: read
  pull-requests: write
jobs:
  selfdox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 }
      - uses: kumimodev/selfdox@v3.2.3
        with: { comment: true }
```

Pull requests from forks get a read-only token, so they cannot be commented on. The job summary and the line notes
still show everything, and the job does not fail because of it.

### The Security tab

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v7
    with: { fetch-depth: 0 }
  - uses: kumimodev/selfdox@v3.2.3
    with: { upload-sarif: true }
```

## Before or after the push

A CI check runs *after* the push, so on a public repository the leak is already out. Use `selfdox install-hook`
to stop it on your computer, and CI as a second line of defence.

CI cannot know your own details: your username, computer name and network are only detected on your computer. Do not
commit your private rules file. If you need it in CI, store it as an encrypted secret, write it to a file, and point
`SELFDOX_PRIVATE_CONFIG` at that file.

## Other CI systems

The same reports come straight from the command, in any CI:

```bash
pipx install git+https://github.com/kumimodev/selfdox
selfdox audit . --no-self --summary summary.md --sarif selfdox.sarif --outputs results.txt
```

`--summary` appends Markdown, `--sarif` writes SARIF 2.1.0, `--outputs` appends `grade=…`, `score=…`, `errors=…` and
`warnings=…` lines, and `--annotations` prints GitHub annotations. The exit code is 1 when something at `--fail-on` or
above was found.
