# False alarm benchmark

Run it yourself: `python scripts/benchmark.py`. It clones each repository and audits its current files with gitleaks
installed and no personal rules. Last run: 23 Dec 2026.

| Repository | Files | Blocks | Warns |
|---|--:|--:|--:|
| pallets/flask | 236 | 0 | 10 |
| fastapi/fastapi | 3,304 | 0 | 23 |
| immich-app/immich | 3,769 | 1 | 14 |
| louislam/uptime-kuma | 964 | 0 | 9 |
| trailofbits/algo | 292 | 0 | 31 |
| geerlingguy/ansible-for-devops | 237 | 2 | 2 |
| onedr0p/cluster-template | 177 | 0 | 2 |
| tailscale/tailscale | 3,267 | 0 | 74 |
| mathiasbynens/dotfiles | 36 | 0 | 0 |
| holman/dotfiles | 73 | 0 | 1 |
| thoughtbot/dotfiles | 83 | 0 | 0 |
| onedr0p/home-ops | 441 | 0 | 77 |
| khuedoan/homelab | 180 | 0 | 9 |
| jakevdp/PythonDataScienceHandbook | 260 | 0 | 17 |

**3 blocking results in 14 repositories, and all 3 are real private keys** that their projects committed on purpose as
examples. Placeholder names such as `tail1234.ts.net`, sample keys in tests and docs, and generic addresses only warn.

Warnings fell from 580 to 269 in 3.1.x without losing a real finding: addresses every installation of a tool shares
(such as Vagrant's 192.168.56.x and Docker Toolbox's 192.168.99.100), key guesses inside tests, Rust unit tests and
addresses given as examples are now notes.

Warnings are worth a look but do not stop a commit. They include the home folders left in the Data Science Handbook's
notebook outputs, and the real internal addresses and hardware addresses two homelab repositories publish on purpose.

The code checks add a few warnings that are real: Immich writes the email of a failed login to its log, and Uptime
Kuma's test server prints a password. Tailscale commits an Xcode settings folder named after one developer's Mac login.
