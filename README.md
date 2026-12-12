# LinSecGuard

LinSecGuard is a Bash tool for reviewing the state of a Linux host. The menu and CLI run the same seven read-only checks.

```bash
git clone https://github.com/Ilia-Shakeri/LinSecGuard.git
cd LinSecGuard
bash LinSecGuard.sh --help
bash LinSecGuard.sh audit /home
```

Run `bash LinSecGuard.sh` for the menu. A check exits with 0 when it completes without a flagged finding, 1 for an SSH or file-permission finding, or 2 for an incomplete check or invalid input. A full audit runs every check and returns the highest status.

| Command | Scope |
| --- | --- |
| `ssh` | Effective OpenSSH defaults and optional expected port |
| `firewall` | Rules or status from a supported local firewall tool |
| `services` | Running systemd services |
| `permissions [PATH]` | World-writable regular files below the supplied path |
| `ports` | Local TCP and UDP listening sockets |
| `auth [user\|ip VALUE]` | Ten recent matching SSH password failures from an accessible log source |
| `updates` | Available changes using locally cached package metadata |

Use Bash 4+ on Linux. Each command reports a missing dependency or failed inspection. Access to firewall rules, SSH defaults, and authentication logs depends on host permissions. Reports go to stdout and errors to stderr. Keep captured output private because it can disclose host details.

The default settings file is `LinSecGuard.conf` next to the script. Use `--config FILE` before the command to choose another. Set `SSH_PORT` to an expected port or leave it blank. An older `LOG_FILE` entry is accepted for migration.

## Host changes

`manage` prints a dry run. Add `--apply` to run a change with your current permissions. For example, inspect `bash LinSecGuard.sh manage permissions './shared file'` before applying it with `bash LinSecGuard.sh manage --apply permissions './shared file'`. The file action uses Python 3 and Linux procfs. It removes only the world-write bit from a regular file and rejects symlinks.

The CLI can also manage a named systemd service, adjust individual UFW rules, and run a package manager upgrade. Service stops, restarts, disables, UFW allow-rule removal, and source blocks require a local console and `--local-console`. Keep using the host tools for SSH edits, firewall setup, and reboot decisions. See [operations](docs/OPERATIONS.md).

Run `bash tests/checks.sh` on Linux for fixture tests. The GitHub workflow also runs ShellCheck and exercises the native tools on Ubuntu 22.04 and 24.04 runners. See the [upgrade map](ROADMAP.md) and [MIT license](LICENSE).
