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

Run `bash tests/checks.sh` on Linux for fixture tests. See the [upgrade map](ROADMAP.md) and [MIT license](LICENSE).
