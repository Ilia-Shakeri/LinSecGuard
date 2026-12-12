# Supported environments

The [CI workflow](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml?query=branch%3Amain) records the tool versions installed for each run. Use the job for the exact revision when comparing results.

| Environment | Native proof |
| --- | --- |
| Ubuntu 22.04 | OpenSSH defaults, UFW status and sampled rule changes, systemd, sockets, permissions, auth summary, APT, and the controlled pilot |
| Ubuntu 24.04 | Same host checks as 22.04, plus the localhost Ansible example, real Whiptail navigation, and a real optional Lynis audit |
| Fedora 44 container | CLI smoke and cached DNF5 check |

Bash 4+ and GNU userland are the declared runtime. CI uses the Bash packages shipped by the environments above. Older Bash, YUM, firewalld, nftables, and iptables lack native coverage in this matrix. Their availability on a host does not prove that the local check can access useful data.

Fleet automation should start as a regular user. Reading SSH defaults, firewall rules, some journal data, and process ownership may require more permissions. The reports can show an incomplete check. Host updates and privileged changes use the separate `manage` path. See [operations](OPERATIONS.md).
