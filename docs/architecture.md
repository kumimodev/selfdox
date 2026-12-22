# How it works

```
files, index or commits ─► rules ─► merge duplicates ─► allowlist ─► report
                           ├─ yours        whoami.py         your username, hostname and networks
                           ├─ network      rules_engine.py   private IPs, tailnets, internal hosts, home paths
                           ├─ secrets      secrets.py        built-in key formats, plus gitleaks if installed
                           ├─ metadata     file_metadata.py  GPS in photos, authors in documents
                           ├─ personal     pii.py            ID numbers (checksum verified), phones, bank details
                           ├─ file names   risky_files.py    shell histories, chat logs, key files
                           ├─ identity     git_identity.py   commit authors
                           └─ brands       rules_engine.py   identities you want kept apart

audit ─► exposure.py (facts per repository) ─► links ─► dossier.py (plain sentences)
           └─ fingerprint.py: commit times, file ids, sentences, habits ─┘
commit hook ─► apart.py: the same clues, against projects you keep apart
```

- **It scans what git will publish.** A commit check reads the staged version of each file, not the one on disk. A push
  check reads every line added by every new commit.
- **History is streamed.** `history.py` parses `git log -p` line by line, so memory use does not grow with the
  repository. Each leak is reported once, at the oldest commit that contains it.
  Lines over 20,000 characters, and changes made only inside a merge commit, are not covered.
- **"Yours" is worked out at runtime.** Your username, hostname and network ranges are read locally and kept in memory.
  Generic names such as `ubuntu` or `runner`, and default networks such as `192.168.1.x`, are ignored.
- **Output is safe to paste.** Secrets are masked in every report. Control characters in scanned files are removed, so a
  hostile file cannot take over your terminal.
- **Nothing is written to your project.** The cache lives inside `.git`. It is keyed by file content, rules and version.
- **The web page runs this same code.** `scripts/build_site.py` packs the package with Pyodide. The page's
  Content-Security-Policy forbids connections to any other site, so files cannot be uploaded.
- **Habits are compared with chance.** Close commit times are counted again with one project shifted by whole days, which
  keeps each daily routine but breaks real sessions. Only counts well above that baseline link two projects.
- **One leak, one finding.** When two rules match the same text, the stronger and more specific one is kept. Words in a
  block list, `<placeholders>` and keys named as fake are softened, because they are not leaks of the usual kind.
- **Symlinks are not followed.** Their target path is checked instead, because that is what git stores.
