# False alarm benchmark

Run it yourself: `python scripts/benchmark.py`. It clones each repository and audits its current files with gitleaks
installed and no personal rules. Last run: 23 Dec 2026.

| Repository | Files | Blocks | Warns |
|---|--:|--:|--:|
| pallets/flask | 236 | 0 | 2 |
| fastapi/fastapi | 3,304 | 0 | 2 |
| immich-app/immich | 3,769 | 1 | 6 |
| louislam/uptime-kuma | 964 | 0 | 4 |
| trailofbits/algo | 292 | 0 | 9 |
| geerlingguy/ansible-for-devops | 237 | 2 | 0 |
| onedr0p/cluster-template | 177 | 0 | 0 |
| tailscale/tailscale | 3,267 | 0 | 28 |
| mathiasbynens/dotfiles | 36 | 0 | 0 |
| holman/dotfiles | 73 | 0 | 1 |
| thoughtbot/dotfiles | 83 | 0 | 0 |
| onedr0p/home-ops | 441 | 0 | 77 |
| khuedoan/homelab | 180 | 0 | 9 |
| jakevdp/PythonDataScienceHandbook | 260 | 0 | 17 |

**3 blocking results in 14 repositories, and all 3 are real private keys** that their projects committed on purpose as
examples. Placeholder names such as `tail1234.ts.net`, sample keys in tests and docs, and generic addresses only warn.

Warnings fell from 580 to 155 in 3.1.x and 3.2 without losing a real finding: addresses every installation of a
tool shares (such as Vagrant's 192.168.56.x), key guesses inside tests, Rust unit tests, addresses given as examples,
version numbers that look like addresses, ranges and comments in program code, cloud and container networks, and
samples in tutorials are now notes. 87% of the warnings left are real; see [accuracy](accuracy.md) for how each was
checked.

Warnings are worth a look but do not stop a commit. They include the home folders left in the Data Science Handbook's
notebook outputs, and the real internal addresses and hardware addresses two homelab repositories publish on purpose.

The code checks add a few warnings that are real: Immich writes the email of a failed login to its log, and Uptime
Kuma's test server prints a password. Tailscale commits an Xcode settings folder named after one developer's Mac login.
