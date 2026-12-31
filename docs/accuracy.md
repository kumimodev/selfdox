# How accurate is it?

Last measured: 24 Dec 2026, on selfdox 3.2.3. The totals below leave out two kinds of fresh set: the three (168
repositories) used for the gap checks in 3.2.3, and the sets each check added in 3.2.4 was tried on (see the
changelog). Those 3.2.4 checks, and the checks added in 3.2.5 (each tried on its own fresh set, see the changelog), left the benchmark unchanged.

**96% of the warnings selfdox gives are real**, measured on 7,090 warnings and blocks from 439 repositories, each
checked by hand. On projects it had never seen, the first count was 91%, 77%, 97%, 96%, 78% and 97% in six fresh
sets, before fixing what they showed. The planted-leak test finds all 29 of its leaks.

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
| Well-known projects ([benchmark](benchmark.md)) | 14 | 153 | 55% | **88%** |
| Small public projects, set A (current files) | 55 | 214 | 93% | **99.5%** |
| Small public projects, set B (with history) | 60 | 765 | 81% | **94%** |
| Small public projects, set C (with history) | 55 | 897 | 91% | **98%** |
| Small public projects, set D (with history) | 49 | 384 | 77% | **85%** |
| Small public projects, set E (with history) | 56 | 1,465 | 97% | **99%** |
| Small public projects, set F (with history) | 60 | 2,379 | 96% | **97%** |
| Small public projects, set G (with history) | 60 | 488 | 78% | **94%** |
| Notebook projects, set H (with history) | 30 | 345 | 97% | **97%** |
| **All** | **439** | **7,090** | | **96%** |

- The fixes were made by looking at these sets, so the "now" column flatters.
- The fair test is the first count on a fresh set, before any change was made from it.
  - Set C: 90.5% real.
  - Set D: 77% real. D has more apps and tools, a VPN app and Pi-hole and OpenWrt helpers, whose code and docs are
    full of built-in addresses.
  - What D showed was fixed: a placeholder Tailscale name (`machine-name.ts.net`) blocked 7 times and a CI service's
    name counted as a machine. All 8 blocks left in D are real.
  - Set E: 97% real, measured after C and D were fixed: dotfiles, NAS and Hyprland setups, homelab docs. Its fixes:
    words for "for example" in other languages, placeholder folders such as `/home/tu_usuario`, names devices give
    themselves (`truenas.local`), and the settings of secret scanners. Of its 39 blocks, 38 are real.
  - Set F: 96.3% real: Raspberry Pi, NixOS, Ansible, WireGuard, k3s and Discord bot projects. All 36 blocks are real.
    Its fixes: hand-typed IPv6 prefixes (`fd42:1234:5678::`) and the networks two popular WireGuard installers give
    everyone.
  - Set G: 78.4% real: personal websites, Home Assistant configs, Docker homelabs, notebooks and dotfiles. One
    smart-home product made 93 of its 127 false alarms: its guides list the Docker network it sets up for every
    user. Without it, the first count was 93%. Its fixes: addresses in a Docker network the project's own compose
    file creates (not a `macvlan` on your LAN), a placeholder key in a JSON example, `example-tailnet.ts.net`, pip's
    "Requirement already satisfied" lines, boot2docker's and WSL's fixed addresses, `new URL(path, "http://<name>.local")`,
    settings inside minified libraries, Home Assistant add-ons copied in by HACS, translated words written with JSON
    escapes (`Contrase\u00f1a`), seed scripts that print the test accounts they create, and logs of a token's length.
    All 4 blocks left are real. It also found a masking bug, fixed in the same round: a key longer than about 110
    characters could be printed in full when its report line was cut.
  - Set H: 96.8% real: 30 Jupyter notebook projects (machine learning, data analysis, LLM experiments). Nearly all
    of its warnings are home folders in notebook output, which name the person. All 3 blocks are real. What is still
    wrong: authors of downloaded books and papers kept for a search index, and one hosted service's user
    (`/home/jupyterlab`, fixed).
- Most of what is still wrong is addresses built into apps (a VPN app's own internal addresses), fake data in demo
  pages, and docs that suggest a network for everyone. selfdox cannot tell these from a person's own settings without
  missing real leaks, so they stay warnings.
- The well-known projects are a hard case of the same kind. Large products such as Tailscale and Algo describe networks
  in their code and docs for everyone, while selfdox is built for people's own repositories. With gitleaks installed,
  its own guesses bring that set to 85%.

## Nothing real was hidden

Every finding that changed level was checked by hand. Four of the first fixes went too far and were undone:

- A real address next to `example.com`: people swap their own domain for it and leave the address.
- `PATH=a:b:c` lists, which look like container mounts.
- Lines that say "by default".
- Files named `example.*`, which often hold the author's real values.

Set G caught one more, undone before release: a commented-out block under an `# Example` heading. Home Assistant
users keep the heading from the docs and write their own addresses below it.

Set E caught four more, also undone: an address written in a diagram's labels, a home folder in a `bench/` script,
an IPv6 prefix that code defines (often your own), and names under your own domain such as `nas.local.<domain>`.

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
