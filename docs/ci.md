# CI

## GitHub Action

```yaml
name: Privacy check
on: [push, pull_request]
permissions:
  contents: read
jobs:
  selfdox:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with: { fetch-depth: 0 }
      - uses: kumimodev/selfdox@v3.0.0
        with:
          fail-on: error     # or warning, none
          history: "true"    # check old commits too
```

Findings appear on the changed lines and in the job summary.

A CI check runs *after* the push, so on a public repository the leak is already out. Use `selfdox install-hook`
to stop it on your computer, and CI as a second line of defence.

CI cannot know your own details. Do not commit your private rules file. If you need it in CI, store it as an encrypted
secret, write it to a file, and point `SELFDOX_PRIVATE_CONFIG` at that file.

## GitHub code scanning

```yaml
      - run: selfdox scan . --no-self --report-format sarif --output pg.sarif --fail-on none
      - uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: pg.sarif }
```
