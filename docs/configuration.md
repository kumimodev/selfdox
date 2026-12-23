# Configuration

selfdox works without any configuration. These files change its behaviour; all use the same format, and lists
extend the built-in rules.

| File | Use it for |
|---|---|
| `~/.config/selfdox/private-rules.yaml` | Your real details. Created by `selfdox init`, loaded automatically |
| `.selfdox.yaml` in a repository | Exceptions for that project. Safe to commit |
| `allowlist.yaml` in a repository | Reviewed findings, each with a reason |

Use `--private-config FILE` or `SELFDOX_PRIVATE_CONFIG` for another private file, and `none` to turn it off.

## Settings for one project only

Put them in `.git/selfdox.yaml`. Git never commits files inside `.git`, so this is the place for exceptions you
do not want to publish, for example an identity that your private rules block everywhere else:

```yaml
git_identity:
  allowed_emails: ["me@users.noreply.github.com"]
```

## Silence a finding

On one line:

```yaml
gateway: 192.168.50.1  # selfdox:ignore homelab-lan-ip
```

Without a rule name, every rule on that line is ignored. For whole folders, in `.selfdox.yaml`:

```yaml
general:
  exclude_globs: ["docs/examples/**"]
```

## Your own rules

```yaml
homelab_leaks:
  hostnames:
    - rule_id: yours-hostname
      severity: error            # error blocks, warning and info do not
      pattern: '(?i)\bthunderbox\b'
      message: Your machine name

git_identity:
  blocked_patterns: ['(?i)my-old-handle']   # never allowed as a commit author
```

Rules whose name starts with `yours-` also block inside test files, where other rules are only informational.

## Separate identities

Name your identities and mixing them becomes an error:

```yaml
brand_separation:
  brands:
    brand-alpha:
      display_name: Brand Alpha
      patterns: ['(?i)\bbrand-alpha\b']
    brand-beta:
      display_name: Brand Beta
      patterns: ['(?i)\bbrand-beta\b']
```

Run `selfdox scan . --repo-brand brand-alpha` to flag every other identity in that repository. Keep these names
in your private file: a public list of your identities is itself a leak.

## Change a built-in setting

Addresses every installation of a tool shares (Docker, Docker Toolbox, VirtualBox and Vagrant, k3s, MicroK8s, minikube,
Podman, libvirt, the usual router ranges) are notes, not warnings: they say nothing about your own network.

Lists extend the defaults. To replace one instead, name it under `replace`:

```yaml
replace: [homelab_leaks.generic_cidrs]
homelab_leaks:
  generic_cidrs: []          # treat 192.168.1.x like any other private address
git_identity:
  severity:
    personal_email: error    # block commits made with a personal email address
    ai_trailer: warning      # show AI co-author lines
```

To switch a group of checks off:

```yaml
code_privacy: {enabled: false}   # code that leaks once it runs: logs, debug mode, trackers, open databases
pii: {enabled: false}            # ID numbers, phone numbers, bank details
```

## External scanners

gitleaks runs when it is installed. TruffleHog also checks archives, binaries and history, without contacting any
service. Without that contact it cannot tell a real key from a look-alike, so what only TruffleHog finds there is a
warning; keys that selfdox or gitleaks also find still block. These are off by default:

```yaml
oss:
  trufflehog: {enabled: true}   # tests found keys against their provider, so it uses the network
  ruff: {enabled: true}
  semgrep: {enabled: true}      # downloads its rules
  biome: {enabled: true}
```
