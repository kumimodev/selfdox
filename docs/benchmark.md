# False alarm benchmark

Run it yourself: `python scripts/benchmark.py`. It clones each repository and audits its current files with gitleaks
installed and no personal rules. Last run: 22 Dec 2026.

| Repository | Files | Blocks | Warns |
|---|--:|--:|--:|
| pallets/flask | 236 | 0 | 11 |
| fastapi/fastapi | 3,304 | 0 | 101 |
| immich-app/immich | 3,770 | 1 | 24 |
| louislam/uptime-kuma | 964 | 0 | 32 |
| trailofbits/algo | 292 | 0 | 41 |
| geerlingguy/ansible-for-devops | 237 | 2 | 106 |
| onedr0p/cluster-template | 177 | 0 | 10 |
| tailscale/tailscale | 3,267 | 0 | 143 |
| mathiasbynens/dotfiles | 36 | 0 | 0 |
| holman/dotfiles | 73 | 0 | 1 |
| thoughtbot/dotfiles | 83 | 0 | 0 |
| onedr0p/home-ops | 441 | 0 | 86 |
| khuedoan/homelab | 180 | 0 | 12 |
| jakevdp/PythonDataScienceHandbook | 260 | 0 | 17 |

**3 blocking results in 14 repositories, and all 3 are real private keys** that their projects committed on purpose as
examples. Placeholder names such as `tail1234.ts.net`, sample keys in tests and docs, and generic addresses only warn.

Warnings are worth a look but do not stop a commit. They include the home folders left in the Data Science Handbook's
notebook outputs, and the real internal addresses and hardware addresses two homelab repositories publish on purpose.

The code checks add a few warnings that are real: Immich writes the email of a failed login to its log, and Uptime
Kuma's test server prints a password. Tailscale commits an Xcode settings folder named after one developer's Mac login.
