<p align="center">
  <img src="assets/linsecguard.svg" width="104" height="104" alt="LinSecGuard shield">
</p>

# LinSecGuard

LinSecGuard is a Linux host audit tool with a Bash CLI and an optional Whiptail dashboard. It checks SSH, firewall rules, services, file permissions, listening sockets, login failures, and package updates. Save a compact report to compare audits after a change.

[![Checks](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml/badge.svg?branch=main)](https://github.com/Ilia-Shakeri/LinSecGuard/actions/workflows/checks.yml)
[Releases](https://github.com/Ilia-Shakeri/LinSecGuard/releases)
[MIT License](LICENSE)

![LinSecGuard's real Whiptail dashboard with the extended Lynis audit selected](assets/dashboard.png)

*Dashboard opened with `./LinSecGuard.sh` in an Ubuntu CI terminal.*

## Get started

Download the archive, `sbom.cdx.json`, and `SHA256SUMS` from the [latest release](https://github.com/Ilia-Shakeri/LinSecGuard/releases/latest) into the same directory.

```bash
sha256sum -c SHA256SUMS && tar -xzf linsecguard-1.0.0.tar.gz
cd linsecguard-1.0.0
./LinSecGuard.sh --version
./LinSecGuard.sh doctor
./LinSecGuard.sh audit --profile quick --one-file-system "$HOME"
```

Run `./LinSecGuard.sh` to open the dashboard. It opens Whiptail when installed and the terminal can display it. Otherwise it opens the text menu. Use `./LinSecGuard.sh menu` to choose the text menu or `./LinSecGuard.sh tui "$HOME"` to open the dashboard with a custom permission-scan path.

On Ubuntu, install the dashboard with `sudo apt install whiptail`. Add `lynis` to the install command if you also want the extended audit.

You can also clone [the source repo](https://github.com/Ilia-Shakeri/LinSecGuard) and run the same commands from its root.

## Checks and reports

| Command | Scope |
| --- | --- |
| `ssh` | Effective OpenSSH defaults and an optional expected port |
| `firewall` | UFW, firewalld, nftables, or the iptables pair |
| `services` | Running systemd units |
| `permissions [--one-file-system] [PATH]` | World-writable regular files |
| `ports` | Local TCP and UDP listening sockets |
| `auth [--log-file FILE] [user\|ip VALUE]` | Recent SSH password failures from an accessible sample |
| `updates` | APT simulation or a DNF, DNF5, or YUM check using local metadata |
| `audit` | Full audit by default, or quick audit for services, permissions, and listeners |
| `lynis` | Optional extended local audit using CISOfy's Lynis |

```bash
./LinSecGuard.sh audit --profile quick --format json "$HOME" > before.json
# Run the same audit again after a host change.
./LinSecGuard.sh audit --profile quick --format json "$HOME" > after.json
./LinSecGuard.sh compare before.json after.json
```

JSON stores the profile, filesystem scope, and check exit codes. The text audit includes host details. Keep text reports private.

## Fleet checks

```bash
mkdir -p reports
./LinSecGuard.sh fleet --profile quick --one-file-system "$HOME" > reports/linsecguard-audit-initial.json
./LinSecGuard.sh policy reports/linsecguard-audit-initial.json docs/examples/platform-policy.json
./LinSecGuard.sh export --columns check,status reports/linsecguard-audit-initial.json
```

Fleet mode is headless and read-only. Each check has a time limit and the JSON identifies partial results. The [enterprise guide](docs/ENTERPRISE.md) covers Ansible, team rules, expiring exceptions, drift, and report retention. The [pilot page](docs/PILOT.md) records measured results on two disposable Ubuntu hosts.

Audit exit codes are `0` for complete, `1` for an SSH or file-permission finding, and `2` for incomplete or invalid use. Comparison uses the same codes for equal statuses, changed statuses, and invalid input.

### Extended checks with Lynis

Install [Lynis](https://cisofy.com/documentation/lynis/) from your distro. In the Whiptail menu, choose **Extended host audit (Lynis)**. You can also run `./LinSecGuard.sh lynis` from the CLI. The report shows the hardening index, tests run, warning and suggestion counts, and known check IDs. Use `--format json` for automation or `--report FILE` to read a saved report offline. See [Lynis operation and exits](docs/OPERATIONS.md#lynis).

## Plan a change

```bash
./LinSecGuard.sh manage permissions './shared file'
./LinSecGuard.sh manage --apply permissions './shared file'
```

The first command prints a plan. The second clears the world-write bit. Other commands handle exact systemd units, UFW rules, and package upgrades. The [operations guide](docs/OPERATIONS.md) covers privileges, console access, and post-change checks.

## Requirements

- Linux, Bash 4+, and GNU userland. Run `doctor` to see which host tools are available.
- Whiptail for the dashboard. Python 3 for report comparison, file-mode changes, and IP validation.
- `LinSecGuard.conf` sits beside the launcher. Set `SSH_PORT` when you want to check an expected port. Pass `--config FILE` before a command to use another file.

## Project and tests

LinSecGuard began as a first Bash project. The rewrite shares one check engine across the CLI and both menus. It uses Python for JSON validation and safe file-mode changes. GitHub Actions runs ShellCheck, fixture tests, native Ubuntu host checks, Fedora DNF5, real Whiptail navigation, and a real Lynis audit on Ubuntu. Releases run the same gates and ship a reproducible archive with a checksum.

See the [roadmap](ROADMAP.md) for milestones, the [enterprise adoption plan](docs/ENTERPRISE.md) for fleet work, the [contributor guide](CONTRIBUTING.md) to run tests, and the [release notes](docs/RELEASE-NOTES.md) for the latest changes.

The [support matrix](docs/SUPPORT.md) lists verified tools, audit privileges, and how to get help or report a security issue privately.
