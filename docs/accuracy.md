# How accurate is it?

Last measured: 23 Dec 2026, on selfdox 3.2 (not released yet).

**96% of the warnings selfdox gives are real**, measured on 2,032 warnings and blocks from 184 repositories, each
checked by hand. The planted-leak test finds all 29 of its leaks.

## What counts

- A **finding** here is a warning or a block: something selfdox asks you to look at. Notes are not counted: they are
  listed so you can see them, and they never fail a check.
- A finding is **real** when it points at something about the owner that a stranger could learn: an address on their
  network, a folder named after them, their email, a real key. It counts as real even when it was published on purpose.
- It is a **false alarm** when it is a sample, someone else's data, a value every user of a tool shares, or not what
  it looks like (a version number that looks like an address).
- The findings were labelled by the maintainer. The rules for each kind are written down, so the count can be
  repeated, but they are one person's judgement.

## Results

| Set | Repositories | Findings | Real, before this round | Real, now |
|---|--:|--:|--:|--:|
| Well-known projects ([benchmark](benchmark.md)) | 14 | 150 | 55% | **89%** |
| Small public projects, set A (current files) | 55 | 214 | 93% | **99.5%** |
| Small public projects, set B (with history) | 60 | 767 | 81% | **94%** |
| Small public projects, set C (with history) | 55 | 901 | 91% | **98%** |
| **All** | **184** | **2,032** | | **96%** |

- The fixes were made by looking at the well-known projects and at sets A and B, so their "now" numbers flatter.
- Set C is the fair test. It was scored before any change was made from it: 90.5% real at that point, and 98% after
  fixing what it showed.
- The well-known projects are the hard case. Large products such as Tailscale and Algo describe networks in their
  code and docs for everyone, while selfdox is built for people's own repositories. With gitleaks installed, its own
  guesses bring that set to 87%.

## Nothing real was hidden

Every finding that changed level was checked by hand. Four of the first fixes went too far, and were undone:

- A real address next to `example.com`: people swap their own domain for it and leave the address.
- `PATH=a:b:c` lists, which look like container mounts.
- Lines that say "by default".
- Files named `example.*`, which often hold the author's real values.

Recall is tested on every change by `tests/test_recall.py`: a made-up person's home lab with 29 planted personal
leaks (addresses, folders, local names, Wi-Fi, a location, MAC addresses, emails, a phone number, keys, a log line).
Three of these kinds were missed before this round: a NAS in an `rsync host:/path`, a MAC after `hardware ethernet`,
and a Wi-Fi password made of words.

## What stopped being a false alarm

- Version numbers that look like addresses (`nvidia-curand==10.3.3.141`).
- Addresses in form placeholders, VPN addresses in code comments, and ranges that program code defines.
- Cloud networks (`CidrBlock`, `addressPrefix`), container networks, template defaults, and the addresses a VPN
  provider gives every customer.
- Folders inside containers, and home folders named after the app.
- Samples: `pve1.example.lan`, tokens in tutorials, made-up settings in docs, `ghp_abcd…`, `fd12:3456::`.
- Code and themes copied from other people (`themes/`, `vendor/`), third-party licence lists, a vendor's package
  signing key, and `.env` files that only point at a password manager.
- Contact links (`mailto:`): they are listed as notes, because you published them on purpose.

## How the small projects were chosen

- They came from GitHub searches for recently updated zero-star repositories: homelab, dotfiles, Home Assistant,
  NixOS, Proxmox, ESPHome, Kubernetes, scripts and personal sites.
- Only counts were kept. Names were never written down, the key scanners (gitleaks, TruffleHog) were off, keys were
  never tested, and every copy was deleted afterwards.
- These sets are not published. The [benchmark](benchmark.md) of well-known projects can be re-run by anyone.

Found a false alarm? Please [report it](https://github.com/kumimodev/selfdox/issues/new?template=false-alarm.yml).
