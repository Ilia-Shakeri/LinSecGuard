<p align="center">
  <img src="assets/linsecguard.svg" width="104" height="104" alt="LinSecGuard shield">
</p>

# LinSecGuard

LinSecGuard audits a Linux host from a Bash CLI or interactive menu. Review SSH defaults, firewall rules, services, file modes, listening sockets, login failures, and package updates in one run. Plan a supported host change with `manage`, then apply it explicitly.

[![Checks](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml)
[MIT License](LICENSE)

## Quick start

```bash
git clone https://github.com/Ilia-Shakeri/LinSecGuard.git
cd LinSecGuard
./LinSecGuard.sh --help
./LinSecGuard.sh audit "$HOME"
```

Run `./LinSecGuard.sh` to open the menu. Use `bash LinSecGuard.sh` if your checkout does not preserve executable permissions.

| Command | What it checks |
| --- | --- |
| `ssh` | Effective OpenSSH defaults and an optional expected port |
| `firewall` | Rules or status from UFW, firewalld, nftables, or the iptables pair |
| `services` | Running systemd services |
| `permissions [PATH]` | World-writable regular files below a path, defaulting to `/home` |
| `ports` | Local TCP and UDP listening sockets |
| `auth` | Up to ten SSH password failures from the available log sample |
| `updates` | An APT simulation or a DNF/YUM check using local package metadata |
| `audit [PATH]` | All seven checks in order |

Use `auth user VALUE` or `auth ip VALUE` to match a log field. Pass `auth --log-file FILE` to use a specific plain-text log. The SSH check reports configuration defaults. Listener output shows local sockets. Use a separate client to confirm network reachability.

| Exit | Meaning |
| --- | --- |
| 0 | Check completed without a flagged finding |
| 1 | At least one SSH or file-permission finding |
| 2 | Incomplete check, invalid input, or failed change |

A full audit runs every check and returns the highest status. Reports go to stdout and errors to stderr. Keep captured reports private because they can disclose host details.

## Plan a change

```bash
./LinSecGuard.sh manage permissions './shared file'
./LinSecGuard.sh manage --apply permissions './shared file'
```

The first command prints a plan. The second clears the world-write bit. Other commands handle an exact systemd unit, one UFW rule, or a package upgrade. Use the [operations guide](docs/OPERATIONS.md) for console requirements, SSH and firewall setup, and post-change checks.

## Requirements and settings

- Bash 4+ and GNU userland on Linux. Native smoke tests cover Ubuntu 22.04 and 24.04.
- Commands use the host tools they inspect. SSH, firewall, and auth data may require existing permissions. Python 3 is required for file-mode changes and IP validation.
- The default settings file is `LinSecGuard.conf` beside the launcher. Pass `--config FILE` before the command to use another file. `SSH_PORT` accepts a port from 1 to 65535 or a blank value. Existing `LOG_FILE` entries are accepted during migration. Use shell redirection for report retention.

## Development

LinSecGuard began as a first Bash project. The upgrade kept the menu and added scriptable checks, explicit exit codes, dry-run admin commands, and both fixture and native Linux tests.

Read the [upgrade map](ROADMAP.md) for the defect audit and checkpoints. See [Contributing](CONTRIBUTING.md) to run tests or reproduce an issue.
